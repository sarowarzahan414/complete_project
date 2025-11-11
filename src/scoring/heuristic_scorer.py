#!/usr/bin/env python3
"""Hybrid scoring algorithm"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))
from src.database.db_manager import DatabaseManager

class HybristicScorer:
    def __init__(self):
        self.db = DatabaseManager()
        
        # Asset context (manually configured)
        self.assets = {
            '192.168.56.101': {'exposure': 'internal', 'criticality': 'high'},
            '192.168.56.106': {'exposure': 'dmz', 'criticality': 'critical'},
            'unknown': {'exposure': 'internal', 'criticality': 'medium'}
        }
    
    def calculate_score(self, vuln, asset_context):
        """Calculate hybrid risk score (0-100)"""
        
        # Tier 1: KEV Override
        if vuln.get('is_kev'):
            base_score = 95
        else:
            # Tier 2: EPSS-based score
            epss = vuln.get('epss_score') or 0
            if epss >= 0.7:
                base_score = 85
            elif epss >= 0.4:
                base_score = 70
            elif epss >= 0.1:
                base_score = 50
            elif epss >= 0.01:
                base_score = 30
            else:
                base_score = 15
            
            # Tier 3: Exploit availability
            if vuln.get('has_metasploit'):
                base_score += 10
            if vuln.get('has_exploitdb'):
                base_score += 5
            
            # Tier 4: CVSS severity (handle None)
            cvss = vuln.get('cvss_score') or 0
            if cvss >= 9.0:
                base_score += 5
            elif cvss >= 7.0:
                base_score += 3
            elif cvss >= 4.0:
                base_score += 1
        
        # Tier 5: Asset context
        exposure_mult = {'internet': 1.3, 'dmz': 1.15, 'internal': 1.0}
        criticality_mult = {'critical': 1.2, 'high': 1.1, 'medium': 1.0, 'low': 0.9}
        
        final_score = base_score * exposure_mult[asset_context['exposure']] * criticality_mult[asset_context['criticality']]
        
        return min(100, max(0, round(final_score, 2)))
    
    def score_all(self):
        """Score all findings in database"""
        print("[*] Calculating hybrid risk scores...")
        
        conn = self.db.connect()
        
        # Get all findings with vulnerability data
        cursor = conn.execute("""
            SELECT f.id, f.asset_ip, f.cve_id,
                   v.cvss_score, v.epss_score, v.is_kev,
                   v.has_metasploit, v.has_exploitdb
            FROM findings f
            JOIN vulnerabilities v ON f.cve_id = v.cve_id
        """)
        
        scored = 0
        for row in cursor.fetchall():
            finding_id = row[0]
            asset_ip = row[1]
            
            vuln = {
                'cve_id': row[2],
                'cvss_score': row[3],
                'epss_score': row[4],
                'is_kev': row[5],
                'has_metasploit': row[6],
                'has_exploitdb': row[7]
            }
            
            asset_context = self.assets.get(asset_ip, {'exposure': 'internal', 'criticality': 'medium'})
            
            risk_score = self.calculate_score(vuln, asset_context)
            
            # Also calculate baselines (handle None values)
            cvss_only = (vuln.get('cvss_score') or 0) * 10
            epss_only = (vuln.get('epss_score') or 0) * 100
            
            conn.execute("""
                UPDATE findings 
                SET risk_score = ?, cvss_only_score = ?, epss_only_score = ?
                WHERE id = ?
            """, (risk_score, cvss_only, epss_only, finding_id))
            
            scored += 1
        
        conn.commit()
        print(f"[✓] Scored {scored} findings")

if __name__ == '__main__':
    scorer = HybristicScorer()
    scorer.score_all()
