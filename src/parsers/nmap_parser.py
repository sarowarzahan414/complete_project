#!/usr/bin/env python3
"""Parse Nmap XML scan results"""
import xml.etree.ElementTree as ET
import re
import json
from pathlib import Path

class NmapParser:
    def __init__(self):
        self.cve_pattern = re.compile(r'CVE-\d{4}-\d{4,7}')
    
    def parse_file(self, xml_file):
        print(f"[*] Parsing {xml_file}")
        tree = ET.parse(xml_file)
        root = tree.getroot()
        
        vulns = []
        target_ip = root.find('.//address').get('addr') if root.find('.//address') is not None else 'unknown'
        
        for host in root.findall('.//host'):
            for port in host.findall('.//port'):
                port_id = port.get('portid')
                service = port.find('service')
                service_name = service.get('name', 'unknown') if service is not None else 'unknown'
                
                for script in port.findall('.//script'):
                    if 'vuln' in script.get('id', '').lower():
                        output = script.get('output', '')
                        cves = self.cve_pattern.findall(output)
                        
                        for cve in set(cves):
                            vulns.append({
                                'cve_id': cve,
                                'target_ip': target_ip,
                                'port': int(port_id),
                                'service': service_name,
                                'detected_by': 'nmap'
                            })
        
        print(f"[✓] Found {len(set(v['cve_id'] for v in vulns))} unique CVEs")
        return vulns
    
    def parse_directory(self, directory):
        all_vulns = []
        for xml_file in Path(directory).glob('*.xml'):
            vulns = self.parse_file(xml_file)
            all_vulns.extend(vulns)
        return all_vulns

if __name__ == '__main__':
    parser = NmapParser()
    results = parser.parse_directory('data/raw_scans/nmap/')
    print(f"Total: {len(results)} findings")
