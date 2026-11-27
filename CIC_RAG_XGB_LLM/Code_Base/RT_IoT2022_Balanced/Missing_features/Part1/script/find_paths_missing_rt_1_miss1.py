import pickle
import json
import random
import numpy as np
import pandas as pd
from sklearn.tree import _tree

# ─── Paths ───────────────────────────────────────────────────────────────────
MODEL_PATH  = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\dt_seed1.pkl"
XTEST_PATH  = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\X_test.csv"
YTEST_PATH  = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\y_test.csv"
OUTPUT_PATH = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part1\output\dt_1_missing_1.json"

MAX_PATHS = 20

# ─── Load ─────────────────────────────────────────────────────────────────────
with open(MODEL_PATH, "rb") as f:
    model = pickle.load(f)

X_test = pd.read_csv(XTEST_PATH, index_col=0)
if "Unnamed: 0" in X_test.columns:
    X_test = X_test.drop(columns=["Unnamed: 0"])

y_test = pd.read_csv(YTEST_PATH, index_col=0).squeeze()

# ─── Feature setup ────────────────────────────────────────────────────────────
feature_names = list(X_test.columns)
n_features    = len(feature_names)
N_MISSING     = 1
print(f"n_features = {n_features},  N_MISSING = {N_MISSING}")

# ─── Quartiles from X_test ───────────────────────────────────────────────────
q1 = X_test.quantile(0.25)
q3 = X_test.quantile(0.75)

# ─── Pre-generate missing index sets (same seed → same list across both scripts)
random.seed(42)
random_list = [random.sample(range(n_features), N_MISSING) for _ in range(500)]

# ─── Tree internals ──────────────────────────────────────────────────────────
tree_ = model.tree_


def categorize(val, feat_name):
    if val <= q1[feat_name]:
        return "low"
    elif val > q3[feat_name]:
        return "high"
    return "medium"


def walk(node_id, row, missing_set, feat_dict, path_steps, paths):
    """Recursively walk the decision tree.

    Present feature  → take correct branch, label low/medium/high.
    Missing feature  → fork both branches, label unknown.
    Leaf             → record (feat_dict, path_desc, pred_class, prob).
    """
    if len(paths) >= MAX_PATHS:
        return

    feat_idx = tree_.feature[node_id]

    # ── Leaf node ─────────────────────────────────────────────────────────────
    if feat_idx == _tree.TREE_UNDEFINED:
        leaf_vals  = tree_.value[node_id][0]
        total      = leaf_vals.sum()
        pred_idx   = int(np.argmax(leaf_vals))
        pred_class = model.classes_[pred_idx]
        prob       = round(100.0 * leaf_vals[pred_idx] / total, 2)
        path_desc  = " ".join(path_steps)
        paths.append([dict(feat_dict), path_desc, pred_class, prob])
        return

    feat_name = feature_names[feat_idx]
    threshold = tree_.threshold[node_id]
    left      = tree_.children_left[node_id]
    right     = tree_.children_right[node_id]

    if feat_idx in missing_set:
        # ── Missing: fork both branches ───────────────────────────────────────
        new_dict  = {**feat_dict,  feat_name: "unknown"}
        new_steps = path_steps + [f"{feat_name} is unknown."]
        walk(left,  row, missing_set, new_dict, new_steps, paths)
        walk(right, row, missing_set, new_dict, new_steps, paths)
    else:
        # ── Present: take correct branch ──────────────────────────────────────
        val   = row[feat_name]
        level = categorize(val, feat_name)
        new_dict  = {**feat_dict,  feat_name: level}
        new_steps = path_steps + [f"{feat_name} is {level}."]
        if val <= threshold:
            walk(left,  row, missing_set, new_dict, new_steps, paths)
        else:
            walk(right, row, missing_set, new_dict, new_steps, paths)


# ─── Main loop ───────────────────────────────────────────────────────────────
results = []

for i, (idx, row) in enumerate(X_test.iterrows()):
    true_label  = str(y_test.loc[idx])
    missing_set = set(random_list[i])
    paths       = []
    walk(0, row, missing_set, {}, [], paths)
    results.append([true_label, paths])

# ─── Save ─────────────────────────────────────────────────────────────────────
with open(OUTPUT_PATH, "w") as f:
    json.dump(results, f)

# ─── Stats ────────────────────────────────────────────────────────────────────
path_counts = [len(r[1]) for r in results]
print(f"Total samples    : {len(results)}")
print(f"Avg paths/sample : {sum(path_counts) / len(path_counts):.2f}")
print(f"Samples >1 path  : {sum(1 for c in path_counts if c > 1)}")
print(f"Samples at cap   : {sum(1 for c in path_counts if c >= MAX_PATHS)}")
print(f"Output saved to  : {OUTPUT_PATH}")
