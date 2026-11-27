r"""
view_results_all.py
Displays results produced by batch_run.py.

The model name is read FROM THE DATA (each record carries a "model" field),
so the report always tells you which LLM produced these numbers.

Usage:
    python view_results_all.py results/results_llama3.1-8b_with_prob.json
    python view_results_all.py results/results_cic_xgb_qwen2.5_7b.json
    python view_results_all.py results/results_cic_xgb_mistral_7b.json
    python view_results_all.py results/results_cic_xgb_gpt-3.5-turbo.json
    python view_results_all.py "C:\Users\khush\sem_2\RA-2026\XGBoost-model\CIC_XGB_LLM\Code_Base\results\results_cic_gpt-3.5-turbo.json"               # uses the most recent file in results/
"""
import json
import sys
import textwrap
from pathlib import Path
from collections import Counter
from sklearn.metrics import classification_report

_HERE = Path(__file__).resolve().parent
RESULTS_DIR = _HERE / "results"

CLASSES = ["BenignTraffic", "DDoS", "DoS", "Mirai", "Recon", "Spoofing", "Brute_Force", "Web-Based"]
SEP = "-" * 60
SEP2 = "=" * 60


def load_json(path):
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)

    results = raw["results"]
    if not results:
        return []

    # Newer runners (test_sample.py) use true_label/llm_pred/dt1_pred and put
    # the model at the top level. Translate to this viewer's key names.
    if "true_label" in results[0]:
        model = raw.get("model", "unknown")
        results = [{
            "model":        model,
            "row_index":    r.get("index"),
            "Label":        r.get("true_label"),
            "gpt_choice":   r.get("llm_pred"),
            "gpt_reason":   r.get("llm_reasoning", ""),
            "tree1_pred":   r.get("dt1_pred"),
            "tree1_conf":   r.get("dt1_conf"),
            "tree2_pred":   r.get("dt2_pred"),
            "tree2_conf":   r.get("dt2_conf"),
            "trees_agreed": r.get("trees_agree"),
        } for r in results]
    return results


def resolve_path():
    """Use the CLI arg if given, else the newest file in results/."""
    if len(sys.argv) > 1:
        p = Path(sys.argv[1])
        if not p.exists():
            sys.exit(f"ERROR: file not found: {p}")
        return p

    if not RESULTS_DIR.exists():
        sys.exit(f"ERROR: no results dir at {RESULTS_DIR}. Run batch_run.py first.")

    files = sorted(RESULTS_DIR.glob("results_*.json"), key=lambda f: f.stat().st_mtime)
    if not files:
        sys.exit(f"ERROR: no result files in {RESULTS_DIR}. Run batch_run.py first.")

    print(f"(no file given -- using most recent: {files[-1].name})")
    return files[-1]


def wrap_text(text, width=54, indent="               "):
    lines = text.strip().splitlines()
    result = []
    for line in lines:
        if len(line) <= width:
            result.append(line)
        else:
            result.extend(textwrap.wrap(line, width))
    return ("\n" + indent).join(result[:6])


def get_model_name(data):
    """Pull the model from the data itself; warn if a file mixes models."""
    models = {d.get("model", "unknown") for d in data}
    if len(models) > 1:
        print(f"  WARNING: this file mixes multiple models: {sorted(models)}")
    return sorted(models)[0] if models else "unknown"


# ── Section 1: Overall Summary ────────────────────────────────────────────────
def print_summary(data, model_name):
    total = len(data)
    correct = sum(1 for d in data if d["Label"] == d["gpt_choice"])
    errors = sum(1 for d in data if d["gpt_choice"] in ("ERROR", "Unknown"))
    acc = (correct / total * 100) if total else 0.0

    # Decision-tree-only accuracy, computed from the same samples
    t1_correct = sum(1 for d in data if d.get("tree1_pred") == d["Label"])
    t2_correct = sum(1 for d in data if d.get("tree2_pred") == d["Label"])
    t1_acc = (t1_correct / total * 100) if total else 0.0
    t2_acc = (t2_correct / total * 100) if total else 0.0

    agreed = sum(1 for d in data if d.get("trees_agreed"))
    disagreed = total - agreed

    print("\n" + SEP)
    print(f"  OVERALL ACCURACY SUMMARY")
    print(f"  MODEL: {model_name}      (n = {total})")
    print(SEP)

    rows = [
        ("XGB 1 alone", t1_acc),
        ("XGB 2 alone", t2_acc),
        (f"XGB + LLM ({model_name})", acc),
    ]
    best = max(r[1] for r in rows)
    for label, a in rows:
        marker = " << best" if a == best else ""
        bar = "#" * int(a / 2)
        print(f"  {label:<34}  {a:5.1f}%  {bar}{marker}")

    print(SEP)
    print(f"  XGBs agreed:    {agreed}/{total}")
    print(f"  XGBs disagreed: {disagreed}/{total}   (where the LLM actually arbitrates)")
    if errors:
        print(f"  API errors:      {errors}  <-- these count as wrong; rerun if high")
    print(SEP)


# ── Section 2: Accuracy specifically where the forests disagreed ────────────────
def print_disagreement_analysis(data, model_name):
    dis = [d for d in data if not d.get("trees_agreed")]
    if not dis:
        print("\n  (No samples where the forests disagreed.)")
        return

    total = len(dis)
    llm_correct = sum(1 for d in dis if d["Label"] == d["gpt_choice"])
    t1_correct = sum(1 for d in dis if d.get("tree1_pred") == d["Label"])
    t2_correct = sum(1 for d in dis if d.get("tree2_pred") == d["Label"])

    print("\n" + SEP)
    print(f"  WHERE THE XGBS DISAGREED  (n = {total})")
    print(f"  This is where {model_name} adds value or hurts")
    print(SEP)
    print(f"  XGB 1 right:  {t1_correct:>4}/{total}  ({t1_correct/total*100:5.1f}%)")
    print(f"  XGB 2 right:  {t2_correct:>4}/{total}  ({t2_correct/total*100:5.1f}%)")
    print(f"  LLM right:     {llm_correct:>4}/{total}  ({llm_correct/total*100:5.1f}%)")
    print(SEP)


# ── Section 3: Per-Class F1 ───────────────────────────────────────────────────
def print_per_class(data, model_name):
    y_true = [d["Label"] for d in data]
    y_pred = [d["gpt_choice"] for d in data]
    report = classification_report(
        y_true, y_pred, labels=CLASSES, output_dict=True, zero_division=0
    )

    if "macro avg" not in report:
        print("\n" + SEP)
        print(f"  PER-CLASS F1  (model: {model_name}, n={len(data)})")
        print("  No scorable predictions in this file.")
        print(SEP)
        return

    print("\n" + SEP)
    print(f"  PER-CLASS F1  (model: {model_name}, n={len(data)})")
    print(SEP)
    print(f"  {'Class':<16} {'Precision':>12} {'Recall':>12} {'F1':>12} {'Support':>8}")
    print(f"  {'-'*16} {'-'*12} {'-'*12} {'-'*12} {'-'*8}")
    for cls in CLASSES:
        r = report.get(cls, {})
        p = r.get("precision", 0)
        rc = r.get("recall", 0)
        f1 = r.get("f1-score", 0)
        sup = int(r.get("support", 0))
        bar = "#" * int(f1 * 10)
        print(f"  {cls:<16} {p:>12.6f} {rc:>12.6f} {f1:>12.6f} {sup:>8}  {bar}")
    macro = report["macro avg"]
    
    print(f"  {'-'*16} {'-'*12} {'-'*12} {'-'*12} {'-'*8}")
    print(
        f"  {'macro avg':<16} {macro['precision']:>12.6f}"
        f" {macro['recall']:>12.6f} {macro['f1-score']:>12.6f}"
        f" {int(macro['support']):>8}"
    )
    print(SEP)

# ── Section 4: Sample predictions (see how THIS model explains itself) ────────
def print_samples(data, model_name, n=10):
    print("\n" + SEP)
    print(f"  SAMPLE EXPLANATIONS FROM {model_name}  (first {n})")
    print(SEP)
    for i, d in enumerate(data[:n], 1):
        actual = d["Label"]
        predicted = d["gpt_choice"]
        reason = d.get("gpt_reason", "").strip()
        tick = "[OK]" if predicted == actual else "[WRONG]"
        print(f"\n  Sample {i}  (row {d.get('row_index', '?')})")
        print(f"    XGB 1:    {d.get('tree1_pred')} ({d.get('tree1_conf')}%)")
        print(f"    XGB 2:    {d.get('tree2_pred')} ({d.get('tree2_conf')}%)")
        print(f"    Actual:    {actual}")
        print(f"    Predicted: {predicted} {tick}")
        if reason:
            print(f"    LLM said:  \"{wrap_text(reason)}\"")
    print("\n" + SEP)


# ── Section 5: Worst cases ────────────────────────────────────────────────────
def print_worst_cases(data, model_name, n=3):
    wrong = [d for d in data if d["Label"] != d["gpt_choice"]]
    print("\n" + SEP)
    print(f"  WORST CASES from {model_name}  (first {n} incorrect)")
    print(SEP)
    for i, d in enumerate(wrong[:n], 1):
        reason = d.get("gpt_reason", "").strip()
        print(f"\n  Case {i}  (row {d.get('row_index', '?')})")
        print(f"    Actual:    {d['Label']}")
        print(f"    Predicted: {d['gpt_choice']} [WRONG]")
        print(f"    LLM said:  \"{wrap_text(reason)}\"")
    print(f"\n  ({len(wrong)} wrong out of {len(data)} samples)")
    print("\n" + SEP)


# ── Section 6: What the model over/under-predicts ─────────────────────────────
def print_prediction_distribution(data, model_name):
    true_counts = Counter(d["Label"] for d in data)
    pred_counts = Counter(d["gpt_choice"] for d in data)

    print("\n" + SEP)
    print(f"  PREDICTION BIAS  ({model_name})")
    print(SEP)
    print(f"  {'Class':<16} {'Actual':>8} {'Predicted':>10} {'Diff':>7}")
    print(f"  {'-'*16} {'-'*8} {'-'*10} {'-'*7}")
    all_labels = sorted(set(true_counts) | set(pred_counts))
    for cls in all_labels:
        t = true_counts.get(cls, 0)
        p = pred_counts.get(cls, 0)
        diff = p - t
        flag = ""
        if diff > 0:
            flag = f"  +{diff} over"
        elif diff < 0:
            flag = f"  {diff} under"
        print(f"  {cls:<16} {t:>8} {p:>10} {diff:>7}{flag}")
    print(SEP)


# ── Main ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    path = resolve_path()
    data = load_json(path)

    if not data:
        sys.exit("ERROR: results file is empty.")

    model_name = get_model_name(data)

    print("\n" + SEP2)
    print("  IDS-LLM RESULTS VIEWER")
    print(f"  File:  {path.name}")
    print(f"  Model: {model_name}")
    print(SEP2)

    print_summary(data, model_name)
    print_disagreement_analysis(data, model_name)
    print_per_class(data, model_name)
    print_prediction_distribution(data, model_name)
    print_samples(data, model_name, n=10)
    print_worst_cases(data, model_name, n=3)

    print(SEP2 + "\n")