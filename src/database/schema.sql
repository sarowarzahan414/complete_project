-- Database schema for vulnerability prioritization

CREATE TABLE IF NOT EXISTS assets (
    ip TEXT PRIMARY KEY,
    hostname TEXT,
    os TEXT,
    exposure TEXT,  -- internal, dmz, internet
    criticality TEXT  -- low, medium, high, critical
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id TEXT PRIMARY KEY,
    cvss_score REAL,
    cvss_severity TEXT,
    cvss_vector TEXT,
    epss_score REAL,
    epss_percentile REAL,
    is_kev BOOLEAN DEFAULT 0,
    kev_date_added TEXT,
    has_metasploit BOOLEAN DEFAULT 0,
    has_exploitdb BOOLEAN DEFAULT 0,
    description TEXT,
    published_date TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_ip TEXT,
    cve_id TEXT,
    service TEXT,
    port INTEGER,
    detected_by TEXT,
    risk_score REAL,
    cvss_only_score REAL,
    epss_only_score REAL,
    random_score REAL,
    detection_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (asset_ip) REFERENCES assets(ip),
    FOREIGN KEY (cve_id) REFERENCES vulnerabilities(cve_id)
);

CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(cve_id);
CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_ip);
CREATE INDEX IF NOT EXISTS idx_findings_risk_score ON findings(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_kev ON vulnerabilities(is_kev);
CREATE INDEX IF NOT EXISTS idx_vuln_epss ON vulnerabilities(epss_score DESC);
