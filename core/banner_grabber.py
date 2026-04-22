import asyncio
import ssl

async def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """
    Attempts to grab the service banner from a given IP and port.
    Supports SSL/TLS extraction for common secure ports.
    """
    banner_text = ""
    cert_info = ""
    use_ssl = False
    
    if port in [443, 8443, 465, 993, 995]:
        use_ssl = True

    try:
        if use_ssl:
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            
            # Start SSL connection
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ssl_context),
                timeout=timeout
            )
            
            # Extract basic certificate info
            cert = writer.get_extra_info('peercert')
            if cert:
                # We do this try-except block just to format the cert securely
                try:
                    issuer = dict(x[0] for x in cert.get('issuer', []))
                    cn = issuer.get('commonName', 'Unknown')
                    not_after = cert.get('notAfter', 'Unknown')
                    cert_info = f"[TLS Cert: Issuer={cn}, Expires={not_after}] "
                except Exception:
                    pass
        else:
            # Standard connection
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=timeout
            )
            
        # Probes
        if port in [80, 443, 8080, 8443]:
            writer.write(b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")
        elif port in [25, 587, 465]:
            writer.write(b"EHLO nullscan.local\r\n")
            
        await writer.drain()
        
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
            writer.close()
            await writer.wait_closed()
            
            if data:
                banner_text = data.decode('utf-8', errors='ignore').strip()
                banner_text = banner_text[:150] # Trim it
        except asyncio.TimeoutError:
            writer.close()
            await writer.wait_closed()
            
    except Exception:
        pass
        
    final_banner = cert_info + banner_text
    return final_banner.strip()
