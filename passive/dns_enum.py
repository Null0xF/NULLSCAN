import socket
from typing import Dict, Any, List

def do_dns_recon(target: str) -> Dict[str, Any]:
    """
    Performs basic DNS reconnaissance using standard socket library.
    Target can be an IP or a hostname.
    """
    results = {
        "target": target,
        "resolved_ip": None,
        "aliases": [],
        "hostnames": []
    }
    
    # Try resolving hostname to IP
    try:
        ip = socket.gethostbyname(target)
        results["resolved_ip"] = ip
        
        # Try getting more info (aliases, ip list)
        hostname, aliases, ip_list = socket.gethostbyname_ex(target)
        if hostname != target:
            results["hostnames"].append(hostname)
        results["aliases"] = aliases
        # Add IPs if not just the primary one
        if len(ip_list) > 1:
            results["resolved_ip"] = ip_list
    except socket.gaierror:
        # Might already be an IP or unresolvable
        pass

    # Try resolving IP to Hostname (Reverse DNS)
    try:
        # If the target is already an IP, we use it directly, else use the resolved one
        ip_to_reverse = results["resolved_ip"] if results["resolved_ip"] else target
        if isinstance(ip_to_reverse, list):
            ip_to_reverse = ip_to_reverse[0] # Just use the first one
            
        hostname, aliases, ip_list = socket.gethostbyaddr(ip_to_reverse)
        if hostname and hostname not in results["hostnames"]:
            results["hostnames"].append(hostname)
        for alias in aliases:
            if alias not in results["aliases"]:
                results["aliases"].append(alias)
    except Exception:
        pass
        
    return results
