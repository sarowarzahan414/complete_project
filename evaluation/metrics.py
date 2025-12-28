#!/usr/bin/env python3
"""Evaluation metrics for vulnerability prioritization - COMPLETE FIX"""
import numpy as np
from sklearn.metrics import roc_auc_score, ndcg_score, precision_score, recall_score, f1_score
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
from src.database.db_manager import DatabaseManager

class VulnerabilityEvaluator:
    def __init__(self):
        self.db = DatabaseManager()
    
    def calculate_ground_truth(self, vuln_data):
        """
        COMPLETE FIX: Proper ground truth for Apache vulnerability dataset
        
        Your dataset: 84 Apache CVEs, most with CVSS 7.0-9.0
        Problem: If we use CVSS >= 7.0, ALL become high-risk
        Solution: Stricter criteria for balanced classes
        
        High-risk if: KEV OR (EPSS >= 0.3 AND CVSS >= 8.5)
        
        This gives approximately:
        - 20-30% high-risk (realistic for actual exploitation)
        - 70-80% low-risk (most vulns won't be exploited)
        """
        is_kev = vuln_data['is_kev']
        epss = vuln_data.get('epss_actual', 0) or 0
        cvss = vuln_data.get('cvss_actual', 0) or 0
        
        # High-risk criteria
        if is_kev:
            return 1  # Confirmed exploitation (3 CVEs from KEV)
        elif epss >= 0.3 and cvss >= 8.5:
            # High exploitation probability (30%+) AND high/critical severity
            return 1
        else:
            return 0  # Low risk
    
    def load_data(self):
        """Load scored findings with ground truth - FIXED SQL"""
        conn = self.db.connect()
        
        # FIXED: Load EPSS and CVSS for ground truth calculation
        cursor = conn.execute("""
            SELECT f.cve_id, f.risk_score, f.cvss_only_score, f.epss_only_score,
                   v.is_kev, v.epss_score, v.cvss_score
            FROM findings f
            JOIN vulnerabilities v ON f.cve_id = v.cve_id
            WHERE f.risk_score IS NOT NULL
        """)
        
        data = []
        for row in cursor.fetchall():
            data.append({
                'cve_id': row[0],
                'hybrid_score': row[1],
                'cvss_score': row[2],
                'epss_score': row[3],
                'is_kev': row[4],
                'epss_actual': row[5],  # Actual EPSS probability for ground truth
                'cvss_actual': row[6]   # Actual CVSS score for ground truth
            })
        
        return data
    
    def calculate_metrics(self):
        """Calculate all evaluation metrics"""
        data = self.load_data()
        
        if not data:
            print("[!] No scored data found")
            return None
        
        print(f"[*] Evaluating {len(data)} vulnerabilities...")
        
        # FIXED: Calculate proper ground truth
        y_true = np.array([self.calculate_ground_truth(d) for d in data])
        
        # Print ground truth distribution
        n_high_risk = np.sum(y_true)
        n_low_risk = len(y_true) - n_high_risk
        print(f"[*] Ground truth: {n_high_risk} high-risk ({n_high_risk/len(y_true)*100:.1f}%), {n_low_risk} low-risk ({n_low_risk/len(y_true)*100:.1f}%)")
        
        # Check if we have balanced classes
        if n_high_risk == 0 or n_low_risk == 0:
            print("[!] ERROR: Unbalanced ground truth - all samples same class!")
            print("[!] Adjust ground truth thresholds in calculate_ground_truth()")
            print(f"[!] Current criteria: KEV OR (EPSS >= 0.3 AND CVSS >= 8.5)")
            print(f"[!] Try lowering EPSS to 0.2 or CVSS to 8.0 to get more high-risk samples")
            return None
        
        # Get scores
        hybrid_scores = np.array([d['hybrid_score'] for d in data])
        cvss_scores = np.array([d['cvss_score'] for d in data])
        epss_scores = np.array([d['epss_score'] for d in data])
        
        results = {}
        
        # ROC-AUC
        try:
            if len(np.unique(y_true)) > 1:
                results['hybrid_auc'] = roc_auc_score(y_true, hybrid_scores)
                results['cvss_auc'] = roc_auc_score(y_true, cvss_scores)
                results['epss_auc'] = roc_auc_score(y_true, epss_scores)
            else:
                print("[!] Warning: All samples same class, ROC-AUC undefined")
                results['hybrid_auc'] = 0.0
                results['cvss_auc'] = 0.0
                results['epss_auc'] = 0.0
        except Exception as e:
            print(f"[!] ROC-AUC calculation error: {e}")
            results['hybrid_auc'] = 0.0
            results['cvss_auc'] = 0.0
            results['epss_auc'] = 0.0
        
        # Binary classification metrics at threshold 70
        threshold = 70
        
        for name, scores in [('hybrid', hybrid_scores), ('cvss', cvss_scores), ('epss', epss_scores)]:
            y_pred = (scores >= threshold).astype(int)
            
            try:
                results[f'{name}_precision'] = precision_score(y_true, y_pred, zero_division=0)
                results[f'{name}_recall'] = recall_score(y_true, y_pred, zero_division=0)
                results[f'{name}_f1'] = f1_score(y_true, y_pred, zero_division=0)
            except:
                results[f'{name}_precision'] = 0.0
                results[f'{name}_recall'] = 0.0
                results[f'{name}_f1'] = 0.0
        
        # Precision@K and Recall@K
        for k in [10, 20]:
            for name, scores in [('hybrid', hybrid_scores), ('cvss', cvss_scores), ('epss', epss_scores)]:
                top_k = np.argsort(scores)[-k:]
                precision = np.mean(y_true[top_k])
                recall = np.sum(y_true[top_k]) / max(1, np.sum(y_true))
                results[f'{name}_precision@{k}'] = precision
                results[f'{name}_recall@{k}'] = recall
        
        # nDCG@20
        try:
            results['hybrid_ndcg'] = ndcg_score([y_true], [hybrid_scores], k=20)
            results['cvss_ndcg'] = ndcg_score([y_true], [cvss_scores], k=20)
            results['epss_ndcg'] = ndcg_score([y_true], [epss_scores], k=20)
        except Exception as e:
            print(f"[!] nDCG calculation error: {e}")
            results['hybrid_ndcg'] = 0.0
            results['cvss_ndcg'] = 0.0
            results['epss_ndcg'] = 0.0
        
        # False positive and false negative rates
        for name, scores in [('hybrid', hybrid_scores), ('cvss', cvss_scores), ('epss', epss_scores)]:
            y_pred = (scores >= threshold).astype(int)
            
            # Confusion matrix
            tp = np.sum((y_pred == 1) & (y_true == 1))
            fp = np.sum((y_pred == 1) & (y_true == 0))
            tn = np.sum((y_pred == 0) & (y_true == 0))
            fn = np.sum((y_pred == 0) & (y_true == 1))
            
            results[f'{name}_tp'] = int(tp)
            results[f'{name}_fp'] = int(fp)
            results[f'{name}_tn'] = int(tn)
            results[f'{name}_fn'] = int(fn)
            
            # FPR and FNR
            results[f'{name}_fpr'] = fp / max(1, fp + tn)
            results[f'{name}_fnr'] = fn / max(1, fn + tp)
        
        return results
    
    def print_results(self, results):
        """Print evaluation results"""
        print("\n" + "="*60)
        print("EVALUATION RESULTS")
        print("="*60)
        
        print(f"\nROC-AUC:")
        print(f"  Hybrid:     {results['hybrid_auc']:.3f}")
        print(f"  CVSS-only:  {results['cvss_auc']:.3f}")
        print(f"  EPSS-only:  {results['epss_auc']:.3f}")
        
        print(f"\nBinary Classification (threshold=70):")
        print(f"  Precision:")
        print(f"    Hybrid:     {results['hybrid_precision']:.3f}")
        print(f"    CVSS-only:  {results['cvss_precision']:.3f}")
        print(f"    EPSS-only:  {results['epss_precision']:.3f}")
        
        print(f"  Recall:")
        print(f"    Hybrid:     {results['hybrid_recall']:.3f}")
        print(f"    CVSS-only:  {results['cvss_recall']:.3f}")
        print(f"    EPSS-only:  {results['epss_recall']:.3f}")
        
        print(f"  F1-Score:")
        print(f"    Hybrid:     {results['hybrid_f1']:.3f}")
        print(f"    CVSS-only:  {results['cvss_f1']:.3f}")
        print(f"    EPSS-only:  {results['epss_f1']:.3f}")
        
        print(f"\nPrecision@10:")
        print(f"  Hybrid:     {results['hybrid_precision@10']:.3f}")
        print(f"  CVSS-only:  {results['cvss_precision@10']:.3f}")
        print(f"  EPSS-only:  {results['epss_precision@10']:.3f}")
        
        print(f"\nRecall@10:")
        print(f"  Hybrid:     {results['hybrid_recall@10']:.3f}")
        print(f"  CVSS-only:  {results['cvss_recall@10']:.3f}")
        print(f"  EPSS-only:  {results['epss_recall@10']:.3f}")
        
        print(f"\nnDCG@20:")
        print(f"  Hybrid:     {results['hybrid_ndcg']:.3f}")
        print(f"  CVSS-only:  {results['cvss_ndcg']:.3f}")
        print(f"  EPSS-only:  {results['epss_ndcg']:.3f}")
        
        print(f"\nFalse Positive Rate:")
        print(f"  Hybrid:     {results['hybrid_fpr']:.3f} ({results['hybrid_fpr']*100:.1f}%)")
        print(f"  CVSS-only:  {results['cvss_fpr']:.3f} ({results['cvss_fpr']*100:.1f}%)")
        print(f"  EPSS-only:  {results['epss_fpr']:.3f} ({results['epss_fpr']*100:.1f}%)")
        
        print(f"\nFalse Negative Rate:")
        print(f"  Hybrid:     {results['hybrid_fnr']:.3f} ({results['hybrid_fnr']*100:.1f}%)")
        print(f"  CVSS-only:  {results['cvss_fnr']:.3f} ({results['cvss_fnr']*100:.1f}%)")
        print(f"  EPSS-only:  {results['epss_fnr']:.3f} ({results['epss_fnr']*100:.1f}%)")
        
        print(f"\nConfusion Matrix (Hybrid):")
        print(f"  TP: {results['hybrid_tp']}, FP: {results['hybrid_fp']}")
        print(f"  FN: {results['hybrid_fn']}, TN: {results['hybrid_tn']}")
        
        print("\n" + "="*60)
        
        # Calculate improvements
        if results['cvss_auc'] > 0:
            auc_improvement = ((results['hybrid_auc'] - results['cvss_auc']) / results['cvss_auc']) * 100
            print(f"\nImprovement over CVSS baseline:")
            print(f"  ROC-AUC: +{auc_improvement:.1f}%")
            
            if results['cvss_fpr'] > 0:
                fpr_reduction = ((results['cvss_fpr'] - results['hybrid_fpr']) / results['cvss_fpr']) * 100
                print(f"  False Alarm Reduction: {fpr_reduction:.1f}%")
        
        print("\n" + "="*60)

if __name__ == '__main__':
    evaluator = VulnerabilityEvaluator()
    results = evaluator.calculate_metrics()
    if results:
        evaluator.print_results(results)
