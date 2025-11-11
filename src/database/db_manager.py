#!/usr/bin/env python3
"""Database manager for vulnerability data"""
import sqlite3
from pathlib import Path

class DatabaseManager:
    def __init__(self, db_path='data/vuln_database.db'):
        self.db_path = db_path
        self.conn = None
    
    def connect(self):
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        return self.conn
    
    def initialize_schema(self):
        """Initialize database schema"""
        schema_file = Path(__file__).parent / 'schema.sql'
        with open(schema_file, 'r') as f:
            schema = f.read()
        
        conn = self.connect()
        conn.executescript(schema)
        conn.commit()
        print("[✓] Database schema initialized")
    
    def insert_vulnerability(self, cve_data):
        """Insert or update vulnerability"""
        conn = self.connect()
        conn.execute("""
            INSERT OR REPLACE INTO vulnerabilities 
            (cve_id, cvss_score, epss_score, epss_percentile, is_kev, 
             has_metasploit, has_exploitdb, description)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            cve_data['cve_id'],
            cve_data.get('cvss_score'),
            cve_data.get('epss_score'),
            cve_data.get('epss_percentile'),
            cve_data.get('is_kev', 0),
            cve_data.get('has_metasploit', 0),
            cve_data.get('has_exploitdb', 0),
            cve_data.get('description', '')
        ))
        conn.commit()
    
    def insert_finding(self, finding_data):
        """Insert finding"""
        conn = self.connect()
        
        # Handle missing asset_ip - use target_ip or default
        asset_ip = finding_data.get('asset_ip') or finding_data.get('target_ip') or 'unknown'
        
        conn.execute("""
            INSERT INTO findings 
            (asset_ip, cve_id, service, port, detected_by, risk_score)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            asset_ip,
            finding_data['cve_id'],
            finding_data.get('service', ''),
            finding_data.get('port'),
            finding_data['detected_by'],
            finding_data.get('risk_score')
        ))
        conn.commit()
    
    def get_all_vulnerabilities(self):
        """Get all vulnerabilities with full data"""
        conn = self.connect()
        cursor = conn.execute("""
            SELECT * FROM vulnerabilities 
            ORDER BY epss_score DESC
        """)
        return [dict(row) for row in cursor.fetchall()]
    
    def get_kev_vulnerabilities(self):
        """Get KEV-listed vulnerabilities"""
        conn = self.connect()
        cursor = conn.execute("""
            SELECT * FROM vulnerabilities 
            WHERE is_kev = 1
        """)
        return [dict(row) for row in cursor.fetchall()]

if __name__ == '__main__':
    db = DatabaseManager()
    db.initialize_schema()
    print("Database ready!")
