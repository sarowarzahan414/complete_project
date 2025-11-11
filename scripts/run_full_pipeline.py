#!/usr/bin/env python3
"""
MASTER PIPELINE - Run everything in correct order
Usage: python3 scripts/run_full_pipeline.py
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

print("="*70)
print("AI-ASSISTED VULNERABILITY PRIORITIZATION - FULL PIPELINE")
print("="*70)

# Phase 1: Parse scans
print("\n[PHASE 1/5] Parsing scan results...")
from src.parsers.nmap_parser import NmapParser
from src.parsers.nuclei_parser import NucleiParser
from src.parsers.wes_parser import WESParser

nmap_parser = NmapParser()
nuclei_parser = NucleiParser()
wes_parser = WESParser()

all_vulns = []
all_vulns.extend(nmap_parser.parse_directory('data/raw_scans/nmap/'))
all_vulns.extend(nuclei_parser.parse_directory('data/raw_scans/nuclei/'))
all_vulns.extend(wes_parser.parse_directory('data/raw_scans/wes/'))

unique_cves = list(set(v['cve_id'] for v in all_vulns))
print(f"[✓] Parsed {len(all_vulns)} findings, {len(unique_cves)} unique CVEs")

# Phase 2: Initialize database and load CVEs
print("\n[PHASE 2/5] Loading to database...")
from src.database.db_manager import DatabaseManager

db = DatabaseManager()
db.initialize_schema()

# Insert vulnerabilities
for cve_id in unique_cves:
    db.insert_vulnerability({'cve_id': cve_id})

# Insert findings
for vuln in all_vulns:
    db.insert_finding(vuln)

print(f"[✓] Loaded {len(unique_cves)} CVEs and {len(all_vulns)} findings")

# Phase 3: Enrich with threat intelligence
print("\n[PHASE 3/5] Enriching with threat intelligence...")
from src.enrichment.epss_fetcher import EPSSFetcher
from src.enrichment.kev_fetcher import KEVFetcher
from src.enrichment.nvd_fetcher import NVDFetcher

epss_fetcher = EPSSFetcher()
epss_fetcher.update_database()

kev_fetcher = KEVFetcher()
kev_fetcher.update_database()

print("[*] Fetching CVSS scores (this may take a while)...")
nvd_fetcher = NVDFetcher()
nvd_fetcher.update_database()

print("[✓] Enrichment complete")

# Phase 4: Calculate risk scores
print("\n[PHASE 4/5] Calculating risk scores...")
from src.scoring.heuristic_scorer import HybristicScorer

scorer = HybristicScorer()
scorer.score_all()

print("[✓] Scoring complete")

# Phase 5: Evaluate results
print("\n[PHASE 5/5] Evaluating performance...")
from evaluation.metrics import VulnerabilityEvaluator

evaluator = VulnerabilityEvaluator()
results = evaluator.calculate_metrics()
if results:
    evaluator.print_results(results)

print("\n" + "="*70)
print("PIPELINE COMPLETE!")
print("="*70)
print("\nResults saved to: data/vuln_database.db")
print("View top vulnerabilities:")
print("  sqlite3 data/vuln_database.db 'SELECT cve_id, risk_score FROM findings ORDER BY risk_score DESC LIMIT 10;'")
