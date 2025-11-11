#!/usr/bin/env python3
"""Fetch EPSS scores from FIRST.org API"""
import requests
import time
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))
from src.database.db_manager import DatabaseManager

class EPSSFetcher:
    def __init__(self):
        self.api_url = "https://api.first.org/data/v1/epss"
        self.db = DatabaseManager()
    
    def fetch_scores(self, cve_list):
        """Fetch EPSS scores for list of CVEs"""
        print(f"[*] Fetching EPSS scores for {len(cve_list)} CVEs...")
        
        results = {}
        for i in range(0, len(cve_list), 100):  # Batch of 100
            batch = cve_list[i:i+100]
            cve_param = ','.join(batch)
            
            try:
                response = requests.get(f"{self.api_url}?cve={cve_param}", timeout=30)
                if response.status_code == 200:
                    data = response.json()
                    for entry in data.get('data', []):
                        results[entry['cve']] = {
                            'epss_score': float(entry['epss']),
                            'epss_percentile': float(entry['percentile'])
                        }
                time.sleep(0.6)  # Rate limiting
            except Exception as e:
                print(f"[!] Error: {e}")
        
        print(f"[✓] Fetched {len(results)} EPSS scores")
        return results
    
    def update_database(self):
        """Update database with EPSS scores"""
        conn = self.db.connect()
        cursor = conn.execute("SELECT cve_id FROM vulnerabilities")
        cve_list = [row[0] for row in cursor.fetchall()]
        
        scores = self.fetch_scores(cve_list)
        
        for cve_id, data in scores.items():
            conn.execute("""
                UPDATE vulnerabilities 
                SET epss_score = ?, epss_percentile = ?
                WHERE cve_id = ?
            """, (data['epss_score'], data['epss_percentile'], cve_id))
        
        conn.commit()
        print("[✓] Database updated with EPSS scores")

if __name__ == '__main__':
    fetcher = EPSSFetcher()
    fetcher.update_database()
