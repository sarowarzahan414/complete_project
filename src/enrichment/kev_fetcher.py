#!/usr/bin/env python3
"""Fetch KEV data from CISA"""
import requests
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))
from src.database.db_manager import DatabaseManager

class KEVFetcher:
    def __init__(self):
        self.kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        self.db = DatabaseManager()
    
    def fetch_kev_catalog(self):
        """Fetch KEV catalog from CISA"""
        print("[*] Fetching KEV catalog from CISA...")
        
        try:
            response = requests.get(self.kev_url, timeout=30)
            if response.status_code == 200:
                data = response.json()
                kev_cves = {v['cveID'] for v in data.get('vulnerabilities', [])}
                print(f"[✓] Fetched {len(kev_cves)} KEV CVEs")
                return kev_cves
        except Exception as e:
            print(f"[!] Error: {e}")
            return set()
    
    def update_database(self):
        """Update database with KEV status"""
        kev_cves = self.fetch_kev_catalog()
        
        conn = self.db.connect()
        cursor = conn.execute("SELECT cve_id FROM vulnerabilities")
        
        kev_count = 0
        for row in cursor.fetchall():
            cve_id = row[0]
            is_kev = 1 if cve_id in kev_cves else 0
            conn.execute("UPDATE vulnerabilities SET is_kev = ? WHERE cve_id = ?", (is_kev, cve_id))
            if is_kev:
                kev_count += 1
        
        conn.commit()
        print(f"[✓] Marked {kev_count} CVEs as KEV")

if __name__ == '__main__':
    fetcher = KEVFetcher()
    fetcher.update_database()
