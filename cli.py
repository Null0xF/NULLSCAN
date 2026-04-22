import argparse

def parse_args():
    parser = argparse.ArgumentParser(
        description="NULLSCAN - A lightweight, async network scanner"
    )
    
    parser.add_argument(
        "target",
        type=str,
        help="Target IP, CIDR (e.g., 192.168.1.0/24), or Hostname"
    )
    
    parser.add_argument(
        "-p", "--ports",
        type=str,
        default="1-1000",
        help="Ports to scan (e.g., '80', '1-1000', '21,22,80,443'). Default: 1-1000."
    )
    
    parser.add_argument(
        "-o", "--output",
        type=str,
        default="nullscan_output",
        help="Output file name prefix. Default: nullscan_output"
    )
    
    parser.add_argument(
        "-f", "--format",
        type=str,
        choices=["json", "csv"],
        default="json",
        help="Output format. Default: json"
    )
    
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0,
        help="Connection timeout in seconds. Default: 1.0"
    )
    
    parser.add_argument(
        "-c", "--concurrency",
        type=int,
        default=500,
        help="Number of concurrent TCP connections. Default: 500"
    )
    
    parser.add_argument(
        "--udp",
        action="store_true",
        help="Enable UDP Application Scanning (Skips TCP)."
    )
    
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Disable banner grabbing (Service Detection)."
    )
    
    parser.add_argument(
        "--low-noise",
        action="store_true",
        help="Enable low noise mode (Random delays, reduced concurrency)."
    )
    
    parser.add_argument(
        "--passive",
        action="store_true",
        help="Enable Passive Reconnaissance strictly (DNS, Whois). Disables basic scanner."
    )
    
    parser.add_argument(
        "--randomize-ports",
        action="store_true",
        help="Randomize the scanning order of the ports."
    )
    
    parser.add_argument(
        "--vuln",
        action="store_true",
        help="Enable Vulnerability Correlation Engine (CVE lookup based on banners)."
    )
    
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable DEBUG level logging."
    )

    return parser.parse_args()
