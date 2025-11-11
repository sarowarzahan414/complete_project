# AI-Assisted Vulnerability Prioritization Framework

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run Your Manual Scans
See MANUAL_SCANNING_GUIDE.md for exact commands

### 3. Run Complete Pipeline
```bash
python3 scripts/run_full_pipeline.py
```

This will:
- Parse all scan results
- Load CVEs to database
- Fetch EPSS, KEV, CVSS data
- Calculate hybrid risk scores
- Evaluate performance

## Project Structure

```
├── src/
│   ├── parsers/         # Parse scan results
│   ├── database/        # Database operations
│   ├── enrichment/      # Fetch threat intelligence
│   └── scoring/         # Risk scoring algorithms
├── evaluation/          # Performance metrics
├── scripts/             # Pipeline scripts
└── data/
    ├── raw_scans/       # Your scan results go here
    └── vuln_database.db # Generated database
```

## Individual Phases

If you want to run phases separately:

```bash
# Phase 1: Parse scans
python3 scripts/test_parsers.py

# Phase 2: Initialize database
python3 src/database/db_manager.py

# Phase 3: Enrich data
python3 src/enrichment/epss_fetcher.py
python3 src/enrichment/kev_fetcher.py
python3 src/enrichment/nvd_fetcher.py

# Phase 4: Score vulnerabilities
python3 src/scoring/heuristic_scorer.py

# Phase 5: Evaluate
python3 evaluation/metrics.py
```

## Viewing Results

```bash
# View database
sqlite3 data/vuln_database.db

# Top 10 vulnerabilities
sqlite3 data/vuln_database.db "SELECT cve_id, risk_score FROM findings ORDER BY risk_score DESC LIMIT 10;"

# KEV vulnerabilities
sqlite3 data/vuln_database.db "SELECT cve_id FROM vulnerabilities WHERE is_kev = 1;"
```
