#!/usr/bin/env python3
"""Fetch CVSS scores from NVD"""
import requests
import time
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))
from src.database.db_manager import DatabaseManager

class NVDFetcher:
    def __init__(self):
        self.nvd_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.db = DatabaseManager()
    
    def fetch_cvss(self, cve_id):
        """Fetch CVSS score for a CVE"""
        try:
            response = requests.get(f"{self.nvd_url}?cveId={cve_id}", timeout=30)
            if response.status_code == 200:
                data = response.json()
                vuln = data['vulnerabilities'][0]['cve']
                metrics = vuln.get('metrics', {})
                
                if 'cvssMetricV31' in metrics:
                    cvss = metrics['cvssMetricV31'][0]['cvssData']
                    return {
                        'cvss_score': cvss['baseScore'],
                        'cvss_severity': cvss['baseSeverity'],
                        'cvss_vector': cvss['vectorString']
                    }
            time.sleep(0.6)  # Rate limiting (5 req/sec max)
        except Exception as e:
            print(f"[!] Error fetching {cve_id}: {e}")
        return None
    
    def update_database(self):
        """Update database with CVSS scores"""
        conn = self.db.connect()
        cursor = conn.execute("SELECT cve_id FROM vulnerabilities WHERE cvss_score IS NULL")
        cve_list = [row[0] for row in cursor.fetchall()]
        
        print(f"[*] Fetching CVSS for {len(cve_list)} CVEs...")
        
        for i, cve_id in enumerate(cve_list, 1):
            print(f"  [{i}/{len(cve_list)}] {cve_id}")
            cvss_data = self.fetch_cvss(cve_id)
            
            if cvss_data:
                conn.execute("""
                    UPDATE vulnerabilities 
                    SET cvss_score = ?, cvss_severity = ?, cvss_vector = ?
                    WHERE cve_id = ?
                """, (cvss_data['cvss_score'], cvss_data['cvss_severity'], 
                      cvss_data['cvss_vector'], cve_id))
                conn.commit()
        
        print("[✓] Database updated with CVSS scores")

if __name__ == '__main__':
    fetcher = NVDFetcher()
    fetcher.update_database()
