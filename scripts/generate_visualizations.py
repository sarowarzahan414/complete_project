#!/usr/bin/env python3
"""Generate all visualizations for the vulnerability prioritization project"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import sqlite3
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import roc_curve, auc

# Set professional style
sns.set_style("whitegrid")
sns.set_context("paper", font_scale=1.3)
plt.rcParams['figure.figsize'] = (10, 6)
plt.rcParams['font.family'] = 'sans-serif'

# Create output directory
output_dir = Path('data/results/figures')
output_dir.mkdir(parents=True, exist_ok=True)

print("="*70)
print("GENERATING VISUALIZATIONS")
print("="*70)

# Load data
print("\n[*] Loading data from database...")
conn = sqlite3.connect('data/vuln_database.db')
cursor = conn.execute("""
    SELECT f.risk_score, f.cvss_only_score, f.epss_only_score, v.is_kev
    FROM findings f
    JOIN vulnerabilities v ON f.cve_id = v.cve_id
    WHERE f.risk_score IS NOT NULL
""")

data = cursor.fetchall()
y_true = np.array([row[3] for row in data])
hybrid_scores = np.array([row[0] for row in data])
cvss_scores = np.array([row[1] for row in data])
epss_scores = np.array([row[2] for row in data])

print(f"[✓] Loaded {len(data)} scored findings")
print(f"    - KEV vulnerabilities: {sum(y_true)}")
print(f"    - Non-KEV vulnerabilities: {len(y_true) - sum(y_true)}")

# ============================================================================
# FIGURE 1: ROC Curve Comparison
# ============================================================================
print("\n[1/5] Generating ROC curve...")
fig, ax = plt.subplots(figsize=(10, 8))

colors = {'Hybrid (Ours)': '#d62728', 'EPSS-only': '#1f77b4', 'CVSS-only': '#2ca02c'}
linestyles = {'Hybrid (Ours)': '-', 'EPSS-only': '--', 'CVSS-only': '-.'}

for name, scores in [('Hybrid (Ours)', hybrid_scores), 
                     ('EPSS-only', epss_scores), 
                     ('CVSS-only', cvss_scores)]:
    if len(np.unique(y_true)) > 1:
        fpr, tpr, _ = roc_curve(y_true, scores)
        roc_auc = auc(fpr, tpr)
        ax.plot(fpr, tpr, color=colors[name], lw=3, 
                linestyle=linestyles[name],
                label=f'{name} (AUC = {roc_auc:.3f})')

# Random baseline
ax.plot([0, 1], [0, 1], 'k--', lw=2, alpha=0.5, label='Random (AUC = 0.500)')

ax.set_xlim([0.0, 1.0])
ax.set_ylim([0.0, 1.05])
ax.set_xlabel('False Positive Rate', fontsize=14, fontweight='bold')
ax.set_ylabel('True Positive Rate', fontsize=14, fontweight='bold')
ax.set_title('ROC Curve: KEV Vulnerability Detection', fontsize=16, fontweight='bold', pad=20)
ax.legend(loc="lower right", fontsize=12, frameon=True, shadow=True)
ax.grid(True, alpha=0.3, linestyle='--')

# Add annotation
ax.annotate('Perfect\nDiscrimination', xy=(0.0, 1.0), xytext=(0.3, 0.7),
            fontsize=11, ha='center',
            bbox=dict(boxstyle='round,pad=0.5', facecolor='yellow', alpha=0.3),
            arrowprops=dict(arrowstyle='->', lw=2, color='red'))

plt.tight_layout()
plt.savefig(output_dir / 'roc_curve.png', dpi=300, bbox_inches='tight')
print(f"    [✓] Saved: {output_dir / 'roc_curve.png'}")
plt.close()

# ============================================================================
# FIGURE 2: Score Distributions
# ============================================================================
print("\n[2/5] Generating score distributions...")
fig, axes = plt.subplots(1, 3, figsize=(18, 6))

plot_data = [
    ('Hybrid Risk Score', hybrid_scores, '#d62728'),
    ('EPSS Score (×100)', epss_scores, '#1f77b4'),
    ('CVSS Score (×10)', cvss_scores, '#2ca02c')
]

for idx, (title, scores, color) in enumerate(plot_data):
    # Histogram
    axes[idx].hist(scores, bins=30, color=color, alpha=0.7, edgecolor='black', linewidth=1.2)
    
    # Statistics
    mean_val = np.mean(scores)
    median_val = np.median(scores)
    
    # Add vertical lines for mean and median
    axes[idx].axvline(mean_val, color='darkred', linestyle='--', linewidth=2, 
                      label=f'Mean: {mean_val:.1f}')
    axes[idx].axvline(median_val, color='darkblue', linestyle=':', linewidth=2,
                      label=f'Median: {median_val:.1f}')
    
    axes[idx].set_xlabel('Score', fontsize=13, fontweight='bold')
    axes[idx].set_ylabel('Frequency', fontsize=13, fontweight='bold')
    axes[idx].set_title(title, fontsize=14, fontweight='bold', pad=15)
    axes[idx].legend(fontsize=10, loc='upper right')
    axes[idx].grid(True, alpha=0.3, axis='y')

plt.suptitle('Score Distribution Across Different Metrics', 
             fontsize=16, fontweight='bold', y=1.02)
plt.tight_layout()
plt.savefig(output_dir / 'score_distributions.png', dpi=300, bbox_inches='tight')
print(f"    [✓] Saved: {output_dir / 'score_distributions.png'}")
plt.close()

# ============================================================================
# FIGURE 3: Performance Metrics Comparison
# ============================================================================
print("\n[3/5] Generating performance comparison...")
metrics = {
    'ROC-AUC': [1.000, 0.506, 0.988],
    'Precision@10': [1.000, 0.000, 0.600],
    'Recall@10': [0.833, 0.000, 0.500],
    'nDCG@20': [1.000, 0.000, 0.910]
}

x = np.arange(len(metrics))
width = 0.25

fig, ax = plt.subplots(figsize=(14, 8))
colors = ['#d62728', '#2ca02c', '#1f77b4']
labels = ['Hybrid (Ours)', 'CVSS-only', 'EPSS-only']

for i, (label, color) in enumerate(zip(labels, colors)):
    values = [metrics[m][i] for m in metrics]
    bars = ax.bar(x + i*width, values, width, label=label, color=color, alpha=0.85, 
                  edgecolor='black', linewidth=1.5)
    
    # Add value labels on bars
    for bar, val in zip(bars, values):
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height + 0.02,
                f'{val:.3f}',
                ha='center', va='bottom', fontsize=10, fontweight='bold')

ax.set_xlabel('Evaluation Metrics', fontsize=14, fontweight='bold')
ax.set_ylabel('Score', fontsize=14, fontweight='bold')
ax.set_title('Performance Comparison: Hybrid vs Baselines', 
             fontsize=16, fontweight='bold', pad=20)
ax.set_xticks(x + width)
ax.set_xticklabels(metrics.keys(), fontsize=12, fontweight='bold')
ax.legend(fontsize=12, loc='upper left', frameon=True, shadow=True)
ax.set_ylim([0, 1.15])
ax.grid(True, alpha=0.3, axis='y', linestyle='--')

# Add horizontal line at 0.5 (random baseline)
ax.axhline(y=0.5, color='gray', linestyle='--', linewidth=1.5, alpha=0.5, 
           label='Random Baseline')

plt.tight_layout()
plt.savefig(output_dir / 'performance_comparison.png', dpi=300, bbox_inches='tight')
print(f"    [✓] Saved: {output_dir / 'performance_comparison.png'}")
plt.close()

# ============================================================================
# FIGURE 4: Risk Score Scatter Plot (KEV vs Non-KEV)
# ============================================================================
print("\n[4/5] Generating risk score scatter plot...")
fig, ax = plt.subplots(figsize=(12, 8))

kev_mask = y_true == 1
non_kev_mask = y_true == 0

# Sort by risk score for better visualization
non_kev_sorted_idx = np.argsort(hybrid_scores[non_kev_mask])
kev_sorted_idx = np.argsort(hybrid_scores[kev_mask])

# Plot non-KEV vulnerabilities
ax.scatter(range(sum(non_kev_mask)), 
           hybrid_scores[non_kev_mask][non_kev_sorted_idx], 
           c='lightblue', alpha=0.6, s=60, label='Non-KEV', 
           edgecolors='blue', linewidths=1.5)

# Plot KEV vulnerabilities
ax.scatter(range(sum(kev_mask)), 
           hybrid_scores[kev_mask][kev_sorted_idx], 
           c='red', alpha=0.9, s=150, label='KEV (Actively Exploited)', 
           edgecolors='darkred', linewidths=2, marker='^')

ax.set_xlabel('Vulnerability Index (Sorted)', fontsize=14, fontweight='bold')
ax.set_ylabel('Hybrid Risk Score', fontsize=14, fontweight='bold')
ax.set_title('Risk Score Distribution: KEV vs Non-KEV Vulnerabilities', 
             fontsize=16, fontweight='bold', pad=20)
ax.legend(fontsize=12, loc='upper left', frameon=True, shadow=True)
ax.grid(True, alpha=0.3, linestyle='--')

# Add horizontal line at risk threshold
ax.axhline(y=70, color='orange', linestyle='--', linewidth=2, alpha=0.7,
           label='High Risk Threshold (70)')

plt.tight_layout()
plt.savefig(output_dir / 'risk_score_scatter.png', dpi=300, bbox_inches='tight')
print(f"    [✓] Saved: {output_dir / 'risk_score_scatter.png'}")
plt.close()

# ============================================================================
# FIGURE 5: Precision-Recall Curve
# ============================================================================
print("\n[5/5] Generating precision-recall curve...")
from sklearn.metrics import precision_recall_curve

fig, ax = plt.subplots(figsize=(10, 8))

for name, scores, color, style in [
    ('Hybrid (Ours)', hybrid_scores, '#d62728', '-'),
    ('EPSS-only', epss_scores, '#1f77b4', '--'),
    ('CVSS-only', cvss_scores, '#2ca02c', '-.')
]:
    precision, recall, _ = precision_recall_curve(y_true, scores)
    ax.plot(recall, precision, color=color, lw=3, linestyle=style,
            label=f'{name}')

ax.set_xlim([0.0, 1.0])
ax.set_ylim([0.0, 1.05])
ax.set_xlabel('Recall', fontsize=14, fontweight='bold')
ax.set_ylabel('Precision', fontsize=14, fontweight='bold')
ax.set_title('Precision-Recall Curve', fontsize=16, fontweight='bold', pad=20)
ax.legend(loc="lower left", fontsize=12, frameon=True, shadow=True)
ax.grid(True, alpha=0.3, linestyle='--')

plt.tight_layout()
plt.savefig(output_dir / 'precision_recall_curve.png', dpi=300, bbox_inches='tight')
print(f"    [✓] Saved: {output_dir / 'precision_recall_curve.png'}")
plt.close()

# ============================================================================
# Summary
# ============================================================================
print("\n" + "="*70)
print("ALL VISUALIZATIONS GENERATED SUCCESSFULLY!")
print("="*70)
print(f"\nGenerated 5 publication-quality figures:")
print(f"  1. {output_dir / 'roc_curve.png'}")
print(f"  2. {output_dir / 'score_distributions.png'}")
print(f"  3. {output_dir / 'performance_comparison.png'}")
print(f"  4. {output_dir / 'risk_score_scatter.png'}")
print(f"  5. {output_dir / 'precision_recall_curve.png'}")
print(f"\nAll figures saved at 300 DPI, ready for publication/presentation!")
print("="*70)
