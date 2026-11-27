import pandas as pd
import numpy as np
import pickle
from sklearn.tree import _tree

MODEL_PATH   = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\dt_seed2.pkl"
XTEST_PATH   = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\X_test.csv"
YTEST_PATH   = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\y_test.csv"
DATA_PATH    = r"D:\KP_IDS-LLM\Dataset_RTiot\RT_IOT2022_balanced.csv"
OUTPUT_PATH  = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\processed\rt_2_500.csv"

with open(MODEL_PATH, "rb") as f:
    model = pickle.load(f)

X_test = pd.read_csv(XTEST_PATH, index_col=0)
y_test = pd.read_csv(YTEST_PATH, index_col=0).squeeze()

df_all = pd.read_csv(DATA_PATH)
X_all = df_all.drop(columns=["Attack_type", "Attack_category"])

# Q1/Q3 per feature for low/medium/high binning
q1 = X_all.quantile(0.25)
q3 = X_all.quantile(0.75)

tree_  = model.tree_
feature_names = list(X_test.columns)

node_feature = [
    feature_names[i] if i != _tree.TREE_UNDEFINED else None
    for i in tree_.feature
]

def categorize(val, feat):
    if val <= q1[feat]:
        return "low"
    elif val > q3[feat]:
        return "high"
    return "medium"

def extract_path(row):
    x = pd.DataFrame([row], columns=feature_names)
    node_ids = model.decision_path(x).indices
    steps = []
    for nid in node_ids:
        feat = node_feature[nid]
        if feat is None:          # leaf node
            continue
        level = categorize(row[feat], feat)
        steps.append(f"{feat} is {level}")
    return " -> ".join(steps)

class_names = model.classes_
proba = model.predict_proba(X_test)
y_pred = model.predict(X_test)
confidence = proba.max(axis=1)

records = []
for i, idx in enumerate(X_test.index):
    path_str = extract_path(X_test.loc[idx])
    records.append({
        "sample_index":    idx,
        "true_label":      y_test.loc[idx],
        "predicted_label": y_pred[i],
        "confidence":      round(confidence[i], 4),
        "path":            path_str,
    })

out = pd.DataFrame(records)
out.to_csv(OUTPUT_PATH, index=False)

print(f"Saved {len(out)} rows to {OUTPUT_PATH}")
print(f"\nFirst 2 rows:")
print(out.head(2).to_string())
