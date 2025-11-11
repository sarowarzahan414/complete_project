#!/usr/bin/env python3
"""Quick test - just parse and show results"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.parsers.nmap_parser import NmapParser
from src.parsers.nuclei_parser import NucleiParser
from src.parsers.wes_parser import WESParser

print("Testing parsers...")
print()

nmap = NmapParser().parse_directory('data/raw_scans/nmap/')
nuclei = NucleiParser().parse_directory('data/raw_scans/nuclei/')
wes = WESParser().parse_directory('data/raw_scans/wes/')

total = len(nmap) + len(nuclei) + len(wes)
unique = len(set([v['cve_id'] for v in nmap + nuclei + wes]))

print("Results:")
print(f"  Nmap: {len(nmap)} findings")
print(f"  Nuclei: {len(nuclei)} findings")
print(f"  WES: {len(wes)} findings")
print(f"  Total: {total} findings")
print(f"  Unique CVEs: {unique}")
