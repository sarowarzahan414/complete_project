#!/usr/bin/env python3
"""Evaluation metrics for vulnerability prioritization"""
import numpy as np
from sklearn.metrics import roc_auc_score, ndcg_score
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
from src.database.db_manager import DatabaseManager

class VulnerabilityEvaluator:
    def __init__(self):
        self.db = DatabaseManager()
    
    def load_data(self):
        """Load scored findings with ground truth"""
        conn = self.db.connect()
        cursor = conn.execute("""
            SELECT f.cve_id, f.risk_score, f.cvss_only_score, f.epss_only_score,
                   v.is_kev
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
                'is_kev': row[4]
            })
        
        return data
    
    def calculate_metrics(self):
        """Calculate all evaluation metrics"""
        data = self.load_data()
        
        if not data:
            print("[!] No scored data found")
            return None
        
        # Prepare arrays
        y_true = np.array([d['is_kev'] for d in data])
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
                results['hybrid_auc'] = 0.0
                results['cvss_auc'] = 0.0
                results['epss_auc'] = 0.0
        except:
            results['hybrid_auc'] = 0.0
            results['cvss_auc'] = 0.0
            results['epss_auc'] = 0.0
        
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
        except:
            results['hybrid_ndcg'] = 0.0
            results['cvss_ndcg'] = 0.0
            results['epss_ndcg'] = 0.0
        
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
        
        print("\n" + "="*60)

if __name__ == '__main__':
    evaluator = VulnerabilityEvaluator()
    results = evaluator.calculate_metrics()
    if results:
        evaluator.print_results(results)
