import json
import pandas as pd
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    classification_report
)

# Load final data
with open(r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\output\final_data_without_prob.json') as f:
    data = json.load(f)

predictions = [item[3] for item in data]
true_labels = [item[1] for item in data]

accuracy  = accuracy_score(true_labels, predictions)
precision = precision_score(true_labels, predictions, average='macro', zero_division=0)
recall    = recall_score(true_labels, predictions, average='macro', zero_division=0)
f1        = f1_score(true_labels, predictions, average='macro', zero_division=0)

print(f"Sample size : {len(data)}")
print(f"Accuracy    : {accuracy:.4f} ({accuracy*100:.2f}%)")
print(f"Precision   : {precision:.4f}")
print(f"Recall      : {recall:.4f}")
print(f"F1 Score    : {f1:.4f}")
print()
print("Classification Report:")
print(classification_report(true_labels, predictions, zero_division=0))

# Save mismatches
mismatch_path = r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\output\mismatched_predictions.txt'
with open(mismatch_path, 'w') as f:
    f.write("List of mismatched predictions and actual labels:\n")
    for i, (pred, actual) in enumerate(zip(predictions, true_labels)):
        if pred != actual:
            f.write(f"Row {i}: Prediction = {pred}, Actual Label = {actual}\n")
print(f"Mismatched predictions saved to: {mismatch_path}")

# Load no-missing-features baseline
baseline_path = r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part2\output\parsed_without_prob.csv'
df_base = pd.read_csv(baseline_path)
base_acc = accuracy_score(df_base['true_label'], df_base['llm_prediction'])
base_f1  = f1_score(df_base['true_label'], df_base['llm_prediction'], average='macro', zero_division=0)

# Comparison table
print()
print(f"{'Model':<32} | {'Accuracy':>8} | {'Macro F1':>8}")
print(f"{'-'*32}-+-{'-'*8}-+-{'-'*8}")
print(f"{'LLM - No missing features':<32} | {base_acc:>8.4f} | {base_f1:>8.4f}")
print(f"{'LLM - Missing 1 feature':<32} | {accuracy:>8.4f} | {f1:>8.4f}")
print(f"{'LLM - Missing 24 features':<32} | {0.6280:>8.4f} | {0.6182:>8.4f}")
