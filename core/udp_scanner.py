import asyncio
import socket
import random
from typing import List, Dict, Any, Optional

class AsyncUDPScanner:
    def __init__(self, target_ips: List[str], ports: List[int], timeout: float, concurrency: int, low_noise: bool = False, randomize_ports: bool = False):
        self.target_ips = target_ips
        self.ports = ports
        self.timeout = timeout
        
        self.low_noise = low_noise
        if self.low_noise:
            concurrency = min(concurrency, 10)
            
        self.semaphore = asyncio.Semaphore(concurrency)
        self.randomize_ports = randomize_ports
        self.results = {ip: {"open_ports": []} for ip in target_ips}
        
        # Predefined payloads for common UDP ports to stimulate a response
        self.payloads = {
            53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03", # DNS version.bind
            123: b"\x1b" + 47 * b"\0", # NTP v3 client request
            161: b"\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x04\x13\x25\x40\x1c\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00" # SNMPv2 public
        }

    async def _scan_port(self, ip: str, port: int) -> Optional[int]:
        """
        Sends an application-layer UDP probe and waits for a response.
        Without raw sockets, we only consider it "open" if it actively replies.
        """
        async with self.semaphore:
            if self.low_noise:
                await asyncio.sleep(random.uniform(0.5, 2.5))
                
            payload = self.payloads.get(port, b"")
            if not payload:
                # We skip ports we don't have a specific payload for in this basic UDP scanner
                # because an empty UDP packet might be ignored by the service.
                payload = b"\r\n"
                
            try:
                # UDP connect just associates the socket, it doesn't send anything
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, family=socket.AF_INET, proto=socket.IPPROTO_UDP),
                    timeout=self.timeout
                )
                
                writer.write(payload)
                await writer.drain()
                
                try:
                    data = await asyncio.wait_for(reader.read(1024), timeout=self.timeout)
                    writer.close()
                    await writer.wait_closed()
                    if data:
                        return port
                except asyncio.TimeoutError:
                    writer.close()
                    await writer.wait_closed()
                    return None
                    
            except Exception:
                return None
                
        return None

    async def run(self) -> Dict[str, Any]:
        tasks = []
        for ip in self.target_ips:
            ports_to_scan = list(self.ports)
            if self.randomize_ports:
                random.shuffle(ports_to_scan)
                
            for port in ports_to_scan:
                tasks.append(self._scan_ip_port(ip, port))
                
        await asyncio.gather(*tasks)
        return self.results
        
    async def _scan_ip_port(self, ip: str, port: int):
        open_port = await self._scan_port(ip, port)
        if open_port:
            self.results[ip]["open_ports"].append(open_port)
