import json
import datetime
from typing import Dict, Any

def save_results(results: Dict[str, Any], output_file: str):
    """
    Saves the scan results to a JSON file.
    """
    scan_data = {
        "metadata": {
            "timestamp": datetime.datetime.now().isoformat(),
            "scanner": "NULLSCAN V1"
        },
        "results": results
    }
    
    with open(output_file, 'w') as f:
        json.dump(scan_data, f, indent=4)
        
    print(f"\n[+] Results successfully saved to {output_file}")
