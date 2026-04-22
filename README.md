# NULLSCAN 🕵️‍♂️

Nullscan is a lightweight asynchronous network scanner built in Python for educational purposes.
The project was created to better understand how modern network scanners work internally by combining:

- asynchronous TCP/UDP port scanning
- service detection and TLS extraction
- passive reconnaissance
- vulnerability correlation
- structured reporting (JSON, CSV)

The goal is not to replace tools like Nmap, but to explore the underlying concepts behind network reconnaissance and vulnerability discovery.

---

## Features

### Asynchronous TCP & UDP Port Scanning
Uses Python’s `asyncio` to perform highly concurrent TCP connection attempts or application-layer UDP probes (DNS, NTP, SNMP), allowing faster scans compared to sequential socket scanning.

### Service Detection / Banner & TLS Grabbing
Attempts to identify services running on open ports by:
- mapping known ports
- grabbing service banners and extracting TLS/SSL Certificates (Issuer, Expiration) for HTTPS/SMTPS ports
- sending protocol-specific probes (HTTP, SMTP, etc.)

### Flexible Target Input
Supports:
- Single IPv4 addresses
- Hostnames
- CIDR ranges (e.g. `192.168.1.0/24`)

### Vulnerability Correlation
Analyzes detected service versions and queries the National Institute of Standards and Technology (NVD) Database API to identify potential known CVEs.
*(Note: CVE matching is best-effort and may produce false positives if banners lack specific versions).*

### Multi-Format Reporting (JSON & CSV)
Exports scan results into structured JSON or flat CSV formats for automation, ingestion into dashboards, or further Excel analysis.

### Low Noise Mode
Introduces randomized delays (`sleep(random.uniform)`) and forcefully reduces concurrency (`Semaphore`) to avoid generating highly predictable scanning patterns.

### Port Randomization
Randomizes scan order instead of scanning ports sequentially.

### Passive Reconnaissance Mode
Performs reconnaissance without directly connecting to target ports:
- DNS resolution
- CNAME discovery
- WHOIS lookup

---

## Project Structure
```text
nullscan/
├── cli.py
├── nullscan.py
├── README.md
├── Dockerfile
│
├── core/
│   ├── banner_grabber.py
│   ├── tcp_scanner.py
│   ├── udp_scanner.py
│   └── cve_checker.py
│
├── passive/
│   ├── dns_enum.py
│   └── whois_lookup.py
│
├── output/
│   ├── json_writer.py
│   └── csv_writer.py
│
└── utils/
    └── target_parser.py
```

---

## Installation

### Standard (Python 3.8+)
Clone the repository:
```bash
git clone https://github.com/yourusername/nullscan.git
cd nullscan
```
Ensure you have Python 3.8+ installed:
```bash
python --version
```

### Docker
Nullscan includes a `Dockerfile` for isolated environments.
```bash
docker build -t nullscan .
docker run -it nullscan -h
```

---

## Usage

### Basic Scan
Scans default ports on the target host.
```bash
python nullscan.py scanme.nmap.org
```

### Scan Specific Ports
```bash
python nullscan.py 192.168.1.0/24 -p 21,22,80,443
```

### UDP Application Scan
Skips TCP and checks for application-layer responses on common UDP ports.
```bash
python nullscan.py 8.8.8.8 -p 53,123,161 --udp
```

### Export to CSV and Disable Banners
```bash
python nullscan.py localhost -p 1-65535 --no-banner -f csv
```

### Advanced Scan (Low Noise, CVE checks, Logging Debug)
```bash
python nullscan.py target.com -p 1-1000 --randomize-ports --low-noise --vuln --debug
```

### Passive Reconnaissance
```bash
python nullscan.py target.com --passive
```

---

## Example Output

```json
{
  "target": "scanme.nmap.org",
  "open_ports": [
    {
      "port": 22,
      "service": "ssh",
      "banner": "OpenSSH"
    },
    {
      "port": 443,
      "service": "https",
      "banner": "[TLS Cert: Issuer=Let's Encrypt, Expires=2024] HTTP/1.1 200 OK",
      "vulnerabilities": [
          {
              "id": "CVE-202X-XXXX",
              "severity": "HIGH",
              "score": 8.0
          }
      ]
    }
  ]
}
```

---

## Why I Built This

I created Nullscan to better understand:
- asynchronous socket programming
- network reconnaissance workflows
- service fingerprinting
- vulnerability intelligence integration
- automation of scan reporting

This project helped me gain hands-on experience in concepts commonly used in offensive security and network assessment tools.

---

## Current Limitations
- TCP connect scanning and Application UDP only
- No raw packet crafting (No true SYN scanning)
- Limited service fingerprinting (relies on ASCII banner and TLS wrappers)
- CVE matching may generate false positives
- No OS fingerprinting (TTL analysis)

---

## Legal Disclaimer

This project is intended for educational and authorized security testing purposes only.

Only scan systems that:
- you own
- you have explicit permission to test

Unauthorized scanning may violate laws or organizational policies.