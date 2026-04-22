import csv
from typing import Dict, Any
import logging

def save_csv_results(scan_results: Dict[str, Any], output_file: str):
    """
    Saves the scan results flattened into a CSV file.
    """
    hosts = scan_results.get("hosts", {})
    
    rows = []
    for ip, data in hosts.items():
        services = data.get("services", {})
        if not services:
            # Maybe it's a passive recon object
            passive = data.get("passive_recon", {})
            if passive:
                rows.append([ip, "PASSIVE", "", "Yes", ""])
            else:
                rows.append([ip, "DOWN", "", "", ""])
            continue
            
        for port, service_info in services.items():
            state = service_info.get("state", "unknown")
            banner = service_info.get("banner", "")
            
            cves_text = ""
            cves = service_info.get("vulnerabilities", [])
            if cves:
                # Store the IDs separated by semicolon
                cves_text = "; ".join([c["id"] for c in cves])
                
            rows.append([ip, port, state, banner, cves_text])
            
    try:
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(["Target IP", "Port", "State", "Banner", "CVEs"])
            writer.writerows(rows)
            
        logging.info(f"Results successfully saved to {output_file} (CSV format)")
    except Exception as e:
        logging.error(f"Failed to write CSV: {e}")
