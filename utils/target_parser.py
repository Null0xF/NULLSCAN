import ipaddress
import socket
from typing import List

def parse_targets(target_string: str) -> List[str]:
    """
    Parses a target string and returns a list of IP addresses.
    Supports single IP, CIDR, and hostname resolution.
    """
    targets = []
    
    # Try parsing as CIDR or single IP
    try:
        network = ipaddress.ip_network(target_string, strict=False)
        targets = [str(ip) for ip in network.hosts()]
        # If it's a /32 or single IP, network.hosts() might be empty or yield the IP
        if not targets:
            targets = [str(network.network_address)]
        return targets
    except ValueError:
        pass
        
    # If not a valid IP/CIDR, try resolving as hostname
    try:
        ip = socket.gethostbyname(target_string)
        return [ip]
    except socket.gaierror:
        raise ValueError(f"Could not resolve target: {target_string}")

def parse_ports(port_string: str) -> List[int]:
    """
    Parses a port string like '80', '1-1000', or '80,443,8080'.
    """
    ports = set()
    parts = port_string.split(',')
    
    for part in parts:
        part = part.strip()
        if '-' in part:
            try:
                start, end = part.split('-')
                start, end = int(start), int(end)
                if start > end:
                    start, end = end, start
                ports.update(range(start, end + 1))
            except ValueError:
                raise ValueError(f"Invalid port range: {part}")
        else:
            try:
                ports.add(int(part))
            except ValueError:
                raise ValueError(f"Invalid port: {part}")
                
    # Filter valid ports
    valid_ports = sorted([p for p in ports if 1 <= p <= 65535])
    if not valid_ports:
        raise ValueError("No valid ports specified.")
    return valid_ports
