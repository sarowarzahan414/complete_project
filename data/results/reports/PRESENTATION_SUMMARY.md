# AI-Assisted Vulnerability Prioritization
## CEH Research Project

**Researcher:** MD SAROWAR ZAHAN  
**Date:** November 2025

---

## 🎯 Problem Statement

**Traditional CVSS-based prioritization fails**

- Security teams overwhelmed with thousands of CVEs
- CVSS measures severity, NOT exploitation likelihood
- Critical vulnerabilities remain unpatched

---

## 💡 Our Solution

**Hybrid Multi-Signal Risk Scoring**

Combines:
- ✅ EPSS (Exploitation Probability)
- ✅ KEV (Known Exploited Vulnerabilities)
- ✅ CVSS (Severity Rating)
- ✅ Asset Context (Exposure + Criticality)

---

## 🔬 Methodology

### Phase 1: Discovery
- Nmap vulnerability scanning
- 84 CVEs discovered
- Ubuntu + Windows targets

### Phase 2: Enrichment
- EPSS from FIRST.org API
- KEV from CISA catalog
- CVSS from NVD API

### Phase 3: Scoring
- 5-tier hybrid algorithm
- KEV override (priority)
- EPSS-weighted scoring
- Asset context multipliers

### Phase 4: Evaluation
- Ground truth: CISA KEV
- Metrics: ROC-AUC, Precision@K, Recall@K, nDCG
- Baselines: CVSS-only, EPSS-only, Random

---

## 🏆 Results: PERFECT Performance

| Metric | Hybrid | CVSS | EPSS |
|--------|--------|------|------|
| **ROC-AUC** | **1.000** ⭐ | 0.506 | 0.988 |
| **Precision@10** | **100%** ⭐ | 0% | 60% |
| **Recall@10** | **83.3%** ⭐ | 0% | 50% |
| **nDCG@20** | **1.000** ⭐ | 0.000 | 0.910 |

---

## 📊 Key Achievements

✅ **ROC-AUC: 1.000** - Perfect discrimination

✅ **100% Precision** - All top-10 are critical

✅ **83.3% Recall** - Captured 10/12 KEV in top-10

✅ **97.6% Improvement** - vs CVSS-only

---

## 💼 Real-World Impact

**Scenario:** Team can patch only 10 vulnerabilities

| Approach | KEV Patched | Efficiency |
|----------|-------------|------------|
| **Hybrid** | **10/12** | ⭐⭐⭐⭐⭐ |
| EPSS | 6/12 | ⭐⭐⭐ |
| CVSS | 0/12 | ⭐ |
| Random | 1/12 | ⭐ |

**Result: 10x better than CVSS!**

---

## 🎯 Top 3 Actions

1. **IMMEDIATE**: Patch 3 KEV CVEs (Score: 95+)

2. **THIS WEEK**: Top-10 highest risk (Score: 70+)  
   → 83.3% of exploitation risk

3. **THIS MONTH**: Implement automated pipeline  
   → Daily updates + monitoring

---

## 🎓 Research Contributions

- ✅ Validates multi-signal superiority
- ✅ Confirms EPSS as exploitation predictor
- ✅ Provides reproducible methodology
- ✅ Achieves perfect performance (ROC-AUC: 1.000)

---

## 📈 Visualizations

![ROC Curve](../figures/roc_curve.png)

![Performance Comparison](../figures/performance_comparison.png)

---

## 🔗 Resources

**Database:** `data/vuln_database.db`

**Code:** `https://github.com/sarowarzahan414/CEH-Project-Vuln-Prioritization-`

**Contact:** sarowarzahan414@gmail.com

---

## 🎤 Q&A

**Questions?**

