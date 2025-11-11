#!/usr/bin/env python3
"""Parse Nuclei JSONL scan results"""
import json
import re
from pathlib import Path

class NucleiParser:
    def __init__(self):
        self.cve_pattern = re.compile(r'CVE-\d{4}-\d{4,7}')
    
    def parse_file(self, jsonl_file):
        print(f"[*] Parsing {jsonl_file}")
        vulns = []
        
        with open(jsonl_file, 'r') as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                    template_id = entry.get('template-id', entry.get('templateID', ''))
                    
                    cve_id = None
                    if template_id.startswith('CVE-'):
                        cve_id = template_id.split('/')[0]
                    
                    if not cve_id and 'info' in entry:
                        cve_ids = entry['info'].get('classification', {}).get('cve-id', [])
                        if isinstance(cve_ids, list) and cve_ids:
                            cve_id = cve_ids[0]
                        elif isinstance(cve_ids, str):
                            cve_id = cve_ids
                    
                    if cve_id:
                        vulns.append({
                            'cve_id': cve_id,
                            'url': entry.get('matched-at', entry.get('host', '')),
                            'template': template_id,
                            'detected_by': 'nuclei'
                        })
                except json.JSONDecodeError:
                    continue
        
        print(f"[✓] Found {len(set(v['cve_id'] for v in vulns))} unique CVEs")
        return vulns
    
    def parse_directory(self, directory):
        all_vulns = []
        for file in Path(directory).glob('*.jsonl'):
            vulns = self.parse_file(file)
            all_vulns.extend(vulns)
        for file in Path(directory).glob('*.json'):
            vulns = self.parse_file(file)
            all_vulns.extend(vulns)
        return all_vulns

if __name__ == '__main__':
    parser = NucleiParser()
    results = parser.parse_directory('data/raw_scans/nuclei/')
    print(f"Total: {len(results)} findings")
