#!/usr/bin/env python3
"""Parse WES-NG CSV results"""
import csv
from pathlib import Path

class WESParser:
    def parse_file(self, csv_file):
        print(f"[*] Parsing {csv_file}")
        vulns = []
        
        with open(csv_file, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                cve_id = row.get('CVE', '')
                if cve_id and cve_id.startswith('CVE-'):
                    vulns.append({
                        'cve_id': cve_id,
                        'kb': row.get('KB', ''),
                        'title': row.get('Title', ''),
                        'detected_by': 'wes-ng'
                    })
        
        print(f"[✓] Found {len(set(v['cve_id'] for v in vulns))} unique CVEs")
        return vulns
    
    def parse_directory(self, directory):
        all_vulns = []
        for csv_file in Path(directory).glob('*.csv'):
            vulns = self.parse_file(csv_file)
            all_vulns.extend(vulns)
        return all_vulns

if __name__ == '__main__':
    parser = WESParser()
    results = parser.parse_directory('data/raw_scans/wes/')
    print(f"Total: {len(results)} findings")
