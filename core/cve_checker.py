import json
import urllib.request
import urllib.parse
import re
from typing import List, Dict, Any

def clean_banner_for_search(banner: str) -> str:
    """
    Cleans up a raw banner to extract a plausible product and version string.
    E.g., "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5" -> "OpenSSH 8.2"
    """
    if not banner:
        return ""
        
    # Remove common prefix noise
    banner = banner.replace("SSH-2.0-", "")
    banner = banner.split("\r\n")[0] # Take first line only
    
    # Try to find something like "Name/Version" or "Name Version"
    match = re.search(r'([A-Za-z0-9\-]+)[/_ ]([0-9]+(\.[0-9]+)+)', banner)
    if match:
        product = match.group(1)
        version = match.group(2)
        # NVD search is better with just product and base version
        return f"{product} {version}"
        
    return ""

def check_cve(banner: str) -> List[Dict[str, Any]]:
    """
    Queries the NIST NVD database for CVEs matching the banner.
    Note: NVD API without a key is rate limited to 5 requests per minute.
    This is a basic synchronous implementation intended to be run in an executor.
    """
    search_term = clean_banner_for_search(banner)
    if not search_term or len(search_term) < 4:
        return []

    encoded_term = urllib.parse.quote(search_term)
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={encoded_term}&resultsPerPage=5"
    
    req = urllib.request.Request(
        url, 
        headers={'User-Agent': 'Nullscan-V3-Scanner (educational)'}
    )
    
    vulnerabilities = []
    
    try:
        with urllib.request.urlopen(req, timeout=8.0) as response:
            if response.status == 200:
                data = json.loads(response.read().decode())
                cves = data.get("vulnerabilities", [])
                
                for item in cves:
                    cve = item.get("cve", {})
                    cve_id = cve.get("id", "UNKNOWN")
                    
                    # Extract description
                    descriptions = cve.get("descriptions", [])
                    desc_text = "No description"
                    for d in descriptions:
                        if d.get("lang") == "en":
                            desc_text = d.get("value")
                            break
                            
                    # Extract Metrics/Severity (CVSS V3 or V2)
                    metrics = cve.get("metrics", {})
                    severity = "UNKNOWN"
                    score = 0.0
                    
                    if "cvssMetricV31" in metrics:
                        cvss = metrics["cvssMetricV31"][0].get("cvssData", {})
                        severity = cvss.get("baseSeverity", "UNKNOWN")
                        score = cvss.get("baseScore", 0.0)
                    elif "cvssMetricV30" in metrics:
                        cvss = metrics["cvssMetricV30"][0].get("cvssData", {})
                        severity = cvss.get("baseSeverity", "UNKNOWN")
                        score = cvss.get("baseScore", 0.0)
                    elif "cvssMetricV2" in metrics:
                        cvss = metrics["cvssMetricV2"][0].get("cvssData", {})
                        severity = metrics["cvssMetricV2"][0].get("baseSeverity", "UNKNOWN")
                        score = cvss.get("baseScore", 0.0)
                        
                    vulnerabilities.append({
                        "id": cve_id,
                        "description": desc_text[:100] + "..." if len(desc_text) > 100 else desc_text,
                        "severity": severity,
                        "score": score
                    })
                    
    except urllib.error.HTTPError as e:
        if e.code == 403:
            # NVD API rate limits
            return [{"id": "RATE_LIMITED", "description": "NIST API Rate limit exceeded (5 req/min without key).", "severity": "INFO", "score": 0.0}]
    except Exception as e:
        # Ignore timeouts or connection issues silently to not ruin the scan output
        pass
        
    # Sort by score descending
    vulnerabilities.sort(key=lambda x: x["score"], reverse=True)
    return vulnerabilities
