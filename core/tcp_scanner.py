import asyncio
import socket
import random
from typing import List, Dict, Any, Optional

class AsyncTCPScanner:
    def __init__(self, target_ips: List[str], ports: List[int], timeout: float, concurrency: int, low_noise: bool = False, randomize_ports: bool = False):
        self.target_ips = target_ips
        self.ports = ports
        self.timeout = timeout
        
        # If low noise is enabled, heavily restrict concurrency
        self.low_noise = low_noise
        if self.low_noise:
            concurrency = min(concurrency, 10)
            
        self.semaphore = asyncio.Semaphore(concurrency)
        self.randomize_ports = randomize_ports
        self.results = {ip: {"open_ports": []} for ip in target_ips}
        
    async def _scan_port(self, ip: str, port: int) -> Optional[int]:
        """
        Attempts to establish a TCP connection to the specified ip and port.
        Returns the port number if successful, None otherwise.
        """
        async with self.semaphore:
            if self.low_noise:
                # Random delay between 0.5s and 2.5s simulated
                await asyncio.sleep(random.uniform(0.5, 2.5))
                
            try:
                # We use asyncio.wait_for to enforce the timeout
                fut = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(fut, timeout=self.timeout)
                
                # If we get here, connection was successful
                writer.close()
                await writer.wait_closed()
                return port
            except (asyncio.TimeoutError, ConnectionRefusedError, socket.error):
                return None
            except Exception:
                return None

    async def run(self) -> Dict[str, Any]:
        """
        Executes the TCP scan on all target IPs and ports concurrently.
        """
        tasks = []
        for ip in self.target_ips:
            ports_to_scan = list(self.ports)
            if self.randomize_ports:
                random.shuffle(ports_to_scan)
                
            for port in ports_to_scan:
                tasks.append(self._scan_ip_port(ip, port))
                
        # Run all tasks concurrently
        await asyncio.gather(*tasks)
        
        return self.results
        
    async def _scan_ip_port(self, ip: str, port: int):
        """Wrapper to update results map"""
        open_port = await self._scan_port(ip, port)
        if open_port:
            self.results[ip]["open_ports"].append(open_port)
