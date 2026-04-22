import socket

def do_whois(target_ip: str, whois_server: str = "whois.iana.org") -> str:
    """
    Performs a raw WHOIS query via TCP socket to port 43.
    It does not hit the target directly, but the WHOIS registry.
    """
    try:
        # Create a socket instance
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect((whois_server, 43))
        
        # Send query
        query = f"{target_ip}\r\n"
        s.send(query.encode())
        
        # Receive response
        response = b""
        while True:
            data = s.recv(4096)
            if not data:
                break
            response += data
            
        s.close()
        
        # Try returning the parsed block (simplistic)
        decoded = response.decode('utf-8', errors='ignore')
        
        # Check if we are told to refer to another server
        for line in decoded.split('\n'):
            if "refer:" in line.lower() or "whois:" in line.lower():
                # E.g. "refer:        whois.ripe.net"
                parts = line.split()
                if len(parts) >= 2 and parts[1] != whois_server:
                    # Recursive call to the correct registrar
                    return do_whois(target_ip, parts[1])
                    
        # Filter out comments for readability
        clean_lines = [line.strip() for line in decoded.split('\n') if line and not line.startswith('%') and not line.startswith('#')]
        
        return "\n".join(clean_lines[:15]) # Return just the first 15 useful lines
        
    except Exception as e:
        return f"WHOIS Lookup failed: {e}"
