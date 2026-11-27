import csv
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, classification_report
)

WITHOUT_PROB_CSV = r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part2\output\parsed_without_prob.csv'
WITH_PROB_CSV    = r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part2\output\parsed_with_prob.csv'

def load_csv(path):
    with open(path, newline='', encoding='utf-8') as f:
        return list(csv.DictReader(f))

def metrics(true, pred, label):
    acc  = accuracy_score(true, pred)
    prec = precision_score(true, pred, average='macro', zero_division=0)
    rec  = recall_score(true, pred, average='macro', zero_division=0)
    f1   = f1_score(true, pred, average='macro', zero_division=0)
    print(f"\n{'='*60}")
    print(f"  {label}")
    print(f"{'='*60}")
    print(f"  Sample size : {len(true)}")
    print(f"  Accuracy    : {acc:.4f}")
    print(f"  Macro Prec  : {prec:.4f}")
    print(f"  Macro Recall: {rec:.4f}")
    print(f"  Macro F1    : {f1:.4f}")
    print(f"\n  Classification Report:")
    print(classification_report(true, pred, zero_division=0))
    return acc, f1

rows_wo = load_csv(WITHOUT_PROB_CSV)
rows_wi = load_csv(WITH_PROB_CSV)

true_wo  = [r['true_label']            for r in rows_wo]
dt1_wo   = [r['predicted_label_tree1'] for r in rows_wo]
dt2_wo   = [r['predicted_label_tree2'] for r in rows_wo]
llm_wo   = [r['llm_prediction']        for r in rows_wo]
llm_wi   = [r['llm_prediction']        for r in rows_wi]

# DT metrics use the without-prob CSV (same DT predictions in both)
acc_dt1, f1_dt1 = metrics(true_wo, dt1_wo, "Decision Tree 1")
acc_dt2, f1_dt2 = metrics(true_wo, dt2_wo, "Decision Tree 2")
acc_wo,  f1_wo  = metrics(true_wo, llm_wo,  "LLM – without confidence scores")
acc_wi,  f1_wi  = metrics(true_wo, llm_wi,  "LLM – with confidence scores")

# Summary comparison table
print(f"\n{'='*60}")
print(f"  SUMMARY COMPARISON")
print(f"{'='*60}")
header = f"  {'Model':<28} | {'Accuracy':>8} | {'Macro F1':>8}"
print(header)
print(f"  {'-'*28}-+-{'-'*8}-+-{'-'*8}")
for name, acc, f1 in [
    ("DT1",                 acc_dt1, f1_dt1),
    ("DT2",                 acc_dt2, f1_dt2),
    ("LLM without prob",    acc_wo,  f1_wo),
    ("LLM with prob",       acc_wi,  f1_wi),
]:
    print(f"  {name:<28} | {acc:>8.4f} | {f1:>8.4f}")
print()
