import sys
import asyncio
import time
import logging

from cli import parse_args
from utils.target_parser import parse_targets, parse_ports
from core.tcp_scanner import AsyncTCPScanner
from core.udp_scanner import AsyncUDPScanner
from core.banner_grabber import grab_banner
from output.json_writer import save_results
from output.csv_writer import save_csv_results
from passive.dns_enum import do_dns_recon
from passive.whois_lookup import do_whois
from core.cve_checker import check_cve

def setup_logging(debug: bool):
    level = logging.DEBUG if debug else logging.INFO
    # Set up console logging
    logging.basicConfig(
        level=level,
        format='%(asctime)s [%(levelname)s] %(message)s',
        datefmt='%H:%M:%S'
    )
    # Remove root logger handlers if they exist to avoid duplicate prints
    for handler in logging.root.handlers[:]:
        logging.root.removeHandler(handler)
        
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(logging.Formatter('[%(levelname)s] %(message)s'))
    logging.getLogger().addHandler(console_handler)
    logging.getLogger().setLevel(level)

async def main():
    args = parse_args()
    setup_logging(getattr(args, 'debug', False))
    
    print(r"""
      _   _          _      _
     | \ | |  _   _ | |    | |
     |  \| | | | | || |    | |
     | . ` | | |_| || |___ | |___
     |_|\__|  \__,_||_____||_____|

   [ N. U. L. L. - No User Logged Locally ]
==================================================""")
    
    try:
        targets = parse_targets(args.target)
    except ValueError as e:
        logging.error(f"Error parsing arguments: {e}")
        sys.exit(1)
        
    start_time = time.time()
    results = {}
    scan_results = {
        "summary": {
            "total_targets": len(targets)
        },
        "hosts": {}
    }
    
    if getattr(args, 'passive', False):
        logging.info("MODE: Passive Reconnaissance (No Active TCP connect probes)")
        logging.info(f"Targets to recon: {len(targets)}")
        
        for ip in targets:
            logging.info(f"Gathering passive intel for: {ip}")
            host_data = {"passive_recon": {}}
            
            dns_data = do_dns_recon(ip)
            if dns_data["resolved_ip"] or dns_data["hostnames"]:
                logging.info(f"DNS Enum: Resolved to {dns_data['resolved_ip']}")
                if dns_data["hostnames"]:
                    logging.info(f"Hostnames: {', '.join(dns_data['hostnames'])}")
                host_data["passive_recon"]["dns"] = dns_data
                
            logging.info("Performing WHOIS lookup... (this may take a moment)")
            whois_data = do_whois(ip)
            host_data["passive_recon"]["whois_snippet"] = whois_data
            if "WHOIS Lookup failed" not in whois_data:
                logging.info("WHOIS Data acquired successfully.")
            else:
                logging.warning("WHOIS Data could not be acquired.")
                
            results[ip] = host_data
            
        scan_results["summary"]["mode"] = "passive_recon"
    else:
        # ACTIVE MODE
        ports = parse_ports(args.ports)
        logging.info(f"Targets to scan: {len(targets)}")
        logging.info(f"Ports per target: {len(ports)}")
        
        is_udp = getattr(args, 'udp', False)
        protocol_name = "UDP" if is_udp else "TCP"
        
        logging.info(f"Protocol: {protocol_name}")
        logging.info(f"Concurrency limit: {min(args.concurrency, 10 if getattr(args, 'low_noise', False) else args.concurrency)}")
        logging.info(f"Timeout: {args.timeout}s")
        if not is_udp:
            logging.info(f"Banner/TLS Grabbing: {'Disabled' if args.no_banner else 'Enabled'}")
        
        if getattr(args, 'low_noise', False):
            logging.warning("LOW NOISE MODE ENABLED: Delays injected and concurrency reduced.")
        if getattr(args, 'randomize_ports', False):
            logging.warning("PORT RANDOMIZATION ENABLED: Port scan order is randomized.")
        
        logging.info(f"Starting {protocol_name} scan...")
        
        if is_udp:
            scanner = AsyncUDPScanner(
                target_ips=targets, ports=ports, timeout=args.timeout,
                concurrency=args.concurrency, low_noise=getattr(args, 'low_noise', False),
                randomize_ports=getattr(args, 'randomize_ports', False)
            )
        else:
            scanner = AsyncTCPScanner(
                target_ips=targets, ports=ports, timeout=args.timeout,
                concurrency=args.concurrency, low_noise=getattr(args, 'low_noise', False),
                randomize_ports=getattr(args, 'randomize_ports', False)
            )
            
        results = await scanner.run()
        
        loop = asyncio.get_running_loop()
        
        for ip, data in results.items():
            open_ports = data["open_ports"]
            if open_ports:
                logging.info(f"{ip} has {len(open_ports)} open ports:")
                
                services = {}
                for port in sorted(open_ports):
                    banner = ""
                    cves = []
                    # We don't do banner grabbing on UDP via the generic banner_grabber yet
                    if not args.no_banner and not is_udp:
                        banner = await grab_banner(ip, port, timeout=args.timeout)
                        
                        if getattr(args, 'vuln', False):
                            if banner:
                                logging.debug(f"Checking CVEs for port {port}...")
                                cves = await loop.run_in_executor(None, check_cve, banner)
                            else:
                                logging.debug(f"Skipping CVE check for port {port}: No banner returned by the service.")
                    
                    services[str(port)] = {
                        "state": "open",
                        "banner": banner
                    }
                    
                    if getattr(args, 'vuln', False) and not is_udp:
                        services[str(port)]["vulnerabilities"] = cves
                    
                    banner_display = f" - Banner: {banner}" if banner else ""
                    print(f"    -> Port {port}/{protocol_name} {banner_display}")
                    
                    if cves:
                        logging.warning(f"Found {len(cves)} potential vulnerabilities for port {port}:")
                        for c in cves[:3]:
                            score_color = c['score']
                            print(f"         - {c['id']} (CVSS: {score_color}): {c['description']}")
                        if len(cves) > 3:
                            print(f"         - ... and {len(cves)-3} more (see report)")
                            
                results[ip]["services"] = services
                del results[ip]["open_ports"]
            else:
                logging.info(f"{ip}: No open ports found.")
                results[ip]["services"] = {}
                del results[ip]["open_ports"]
                
        scan_results["summary"]["mode"] = f"active_{protocol_name.lower()}_scan"
        scan_results["summary"]["total_ports"] = len(ports)

    end_time = time.time()
    scan_duration = round(end_time - start_time, 2)
    logging.info(f"Scan completed in {scan_duration} seconds.")
    
    scan_results["summary"]["scan_duration_seconds"] = scan_duration
    scan_results["hosts"] = results
    
    # Format choice
    if args.format == "json":
        save_results(scan_results, f"{args.output}.json")
    elif args.format == "csv":
        save_csv_results(scan_results, f"{args.output}.csv")

if __name__ == "__main__":
    if sys.platform == 'win32':
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        sys.exit(0)
