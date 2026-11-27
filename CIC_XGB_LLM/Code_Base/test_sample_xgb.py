"""
test_sample_xgb.py
XGBoost + LLM test runner for CICIoT2023 dataset
CICIoT2023 IDS — XGBoost Test Runner (saves results to JSON)

Trains two XGBoost classifiers, extracts a representative decision path for
each test sample, turns those paths into prose, asks an LLM to adjudicate, and
saves every per-sample result plus aggregate metrics to a JSON file named after
the dataset and the LLM, e.g. results_cic_xgb_llama3.1_8b.json.

Use view_result.py afterwards to display a saved JSON WITHOUT re-running.

WHAT IS DIFFERENT ABOUT A BOOSTED ENSEMBLE
------------------------------------------
A DecisionTreeClassifier has exactly one root-to-leaf path per sample, and that
path IS the explanation. XGBoost does not: it is an additive ensemble, and for
8 classes at 100 rounds it holds 800 regression trees, each contributing a
log-odds increment rather than a class. There is no `.tree_` and no
`.decision_path()` to call.

So this file defines a REPRESENTATIVE path: among the trees that belong to the
predicted class, take the one whose leaf contributed the most to that class's
score, and describe that tree's root-to-leaf path. That is a design choice, not
a fact about the model -- the path shown to the LLM is the single largest
contributor among many, not the whole reason for the prediction. State that
explicitly in any write-up; a reviewer will otherwise ask.

Confidence comes from predict_proba over the FULL ensemble, so the number the
LLM sees is the model's real confidence even though the path is partial.

XGBOOST-SPECIFIC GOTCHAS HANDLED HERE
-------------------------------------
  * Parameter names differ from LightGBM:
        feature_fraction  -> colsample_bytree
        bagging_fraction  -> subsample
        bagging_freq      -> (no equivalent; subsampling is per tree)
        verbose=-1        -> verbosity=0
    Passing the LightGBM names raises or is silently ignored depending on the
    version, and a silently ignored subsample setting makes both models
    identical.
  * XGBoost's sklearn API will not accept string class labels. Targets are
    LabelEncoded to 0..n-1 here, and the encoder is attached to each model so
    path extraction can map predictions back to real category names.
  * XGBoost splits on `value < Split` (strictly less), where LightGBM uses
    `value <= threshold`. Getting this backwards sends samples down the wrong
    branch and every extracted path is silently wrong.
  * Trees are read via `get_booster().trees_to_dataframe()`; there is no
    `dump_model()` equivalent with the same shape.

WHY BOTH MODELS NEED SUBSAMPLING
--------------------------------
Without colsample_bytree / subsample, boosting is fully deterministic, the
random_state has nothing to randomise, and the two models come out IDENTICAL --
trees_agreed would be 500/500 and the LLM would have nothing to arbitrate.

Check `Models agreed` in the output. If it is at or near 100%, lower
FEATURE_FRACTION until the two models genuinely disagree.

RESUMABLE
---------
Results are written after every sample. Re-running the same command skips
samples already in the JSON, so a long local-model run can be interrupted and
picked up later. --refresh starts over.

Sampling is seeded, so a given --runs value always scores the same rows across
every model. That matters because an LLM is not deterministic even at
temperature=0; once a sample is in the JSON its answer is frozen and the
reported metrics stop drifting between runs.

USAGE
-----
  python test_sample_xgb.py --runs 500 --model llama3.1:8b
  python test_sample_xgb.py --runs 500 --model qwen2.5:7b
  python test_sample_xgb.py --runs 500 --model mistral:7b
  python test_sample_xgb.py --runs 500 --model gpt-3.5-turbo --backend openai
  python test_sample_xgb.py --all   --model llama3.1:8b
  python test_sample_xgb.py --index 42 --model llama3.1:8b
  python test_sample_xgb.py --runs 500 --model llama3.1:8b --refresh

Each model writes its own file, so results never overwrite each other. Use the
SAME --runs value for every model, or you will be comparing different rows.
"""

from pathlib import Path
import argparse
import json
import os
import re
import sys
import warnings
from datetime import datetime

if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import numpy as np
import pandas as pd
from dotenv import load_dotenv
from openai import OpenAI
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    confusion_matrix,
)

# ── Paths ─────────────────────────────────────────────────────────────────────
_HERE = Path(__file__).resolve().parent
_RESULTS_DIR = _HERE / "results"

_BASE = (r"C:\Users\khush\sem_2\RA-2026\XGBoost-model\CIC_XGB_LLM\Code_Base"
         r"\Unmissing_features\8_categories(decision tree + LLM)"
         r"\Part1(Decision trees training + Path Extraction+Serialization)\source")

TRAIN_CSV = _BASE + r"\second_50000.csv"
TEST_CSV  = _BASE + r"\combined_test.csv"
ENV_PATH  = r"C:\Users\khush\sem_2\RA-2026\XGBoost-model\CIC_XGB_LLM\Code_Base\.env"

DATASET_TAG = "cic_xgb"     # in the result filename; keeps LGBM and DT runs separate
RANDOM_SEED = 42

# ── Model config ──────────────────────────────────────────────────────────────
# FEATURE_FRACTION maps to XGBoost's colsample_bytree (sklearn's max_features).
# BAGGING_FRACTION maps to subsample. Both are needed for random_state to have
# any effect at all -- without them the two models are byte-identical.
N_ESTIMATORS      = 100
MAX_DEPTH         = 9
FEATURE_FRACTION  = 0.7      # lower this if the two models agree too often
BAGGING_FRACTION  = 0.8
LEARNING_RATE     = 0.3      # XGBoost's default; named here so it is recorded
SEED_1, SEED_2    = 17, 2

# ── LLM endpoints. The URL decides which server is reached -- not the API key.
OLLAMA_BASE_URL = "http://localhost:11434/v1"
OPENAI_BASE_URL = "https://api.openai.com/v1"

LABELS = ("BenignTraffic", "Brute_Force", "DDoS", "DoS", "Mirai",
          "Recon", "Spoofing", "Web-Based")

SYSTEM_PROMPT = (
    "Your task is to evaluate 2 decision paths from two different gradient boosting models analyzing network traffic data, "
    "each supported by a decision path and a stated confidence rate. "
    "Begin your response by stating the most likely type of traffic start by 'Most likely type of traffic: ' "
    "and choose exactly from ['BenignTraffic', 'DDoS', 'Brute_Force', 'Spoofing', 'DoS', 'Recon', 'Web-Based', 'Mirai']. "
    "Then, specify 'The most plausible path is from the first model' or 'The most plausible path is from the second model', "
    "depending on which path you believe provides the most accurate explanation based on the path descriptions. "
    "Provide a rationale for your choice, considering the descriptions and any other relevant data provided in the paths.\n"
    "Below are the brief definitions for each category.\n"
    "BenignTraffic: Network traffic that is legitimate and poses no threat.\n"
    "DDoS: Multiple compromised systems flood a target with traffic.\n"
    "Brute_Force: Systematically tries all possible password combinations.\n"
    "Spoofing: Masquerades as another by falsifying data.\n"
    "DoS: Makes a service unavailable by overwhelming it.\n"
    "Recon: Gathers information to identify vulnerabilities.\n"
    "Web-Based: Exploits web application vulnerabilities (SQLi, XSS, etc.).\n"
    "Mirai: Malware that infects IoT devices to form a DDoS botnet."
)


# ── Feature categorisation (mirrors path_search_revised_1.py) ─────────────────
def categorize_std(v):
    if v == 0: return 'zero'
    if v <= 0.38: return 'low'
    if v <= 9.8:  return 'medium'
    return 'high'

def categorize_iat(v):
    if v == 0:              return 'zero'
    if v <= 0.02:           return 'extremely low'
    if v <= 41462904.01:    return 'low'
    if v <= 78690612.0:     return 'midly low'
    if v <= 83469472.0:     return 'medium'
    if v <= 133481500.0:    return 'midly high'
    if v <= 167246344.0:    return 'high'
    return 'extremely high'

def categorize_variance(v):
    if v == 0:    return 'zero'
    if v <= 0.39: return 'extremely low'
    if v <= 0.64: return 'low'
    if v <= 0.83: return 'midly low'
    if v <= 0.95: return 'midly high'
    if v <= 0.97: return 'high'
    return 'extremely high'

def categorize_fin_count(v):
    if v == 0:    return 'zero'
    if v <= 0.05: return 'extremely low'
    if v <= 0.08: return 'low'
    if v <= 0.32: return 'midly low'
    if v <= 0.35: return 'midly high'
    if v <= 0.47: return 'high'
    return 'extremely high'

def categorize_ack_count(v):
    if v == 0:    return 'zero'
    if v <= 0.02: return 'low'
    if v <= 0.13: return 'medium'
    return 'high'

def _level(v, thresholds):
    if v == 0: return 'zero'
    for i, t in enumerate(thresholds, 1):
        if v <= t: return f'level {i}'
    return f'level {len(thresholds)+1}'

def categorize_rst_count(v):
    return _level(v, [0.5,1.32,4.3,5.44,39.4,89.1,115.55,178.75,240.9,284.45,287.0,732.1,1266.6,6170.85])

def categorize_magnitude(v):
    return _level(v, [10.39,10.63,10.68,11.04,11.12,11.14,53.6])

def categorize_tot_size(v):
    return _level(v, [56.38,66.45,85.75,98.2,292.18,350.8,478.82,902.01,2347.6])

def categorize_number(v):
    return _level(v, [6.0,7.01,7.5,9.28,9.5,9.56,11.5,12.75])

def categorize_avg(v):
    return _level(v, [53.88,55.42,56.22,59.13,60.58,66.04,98.91,203.92,380.76,1382.54])

def categorize_radius(v):
    return _level(v, [5.41,5.87,8.31,48.07,56.66,69.8,81.55,278.51,753.63])

def categorize_tot_sum(v):
    return _level(v, [303.1,354.75,435.1,442.75,557.26,700.96,1398.8,1616.65,3884.2,37934.4])

def categorize_syn_count(v):
    return _level(v, [0.05,0.1,0.15,0.25,0.29,0.45,0.65,0.7,1.55,1.7,1.75])

def categorize_flow_duration(v):
    return _level(v, [0.15,0.2,0.39,0.59,3.07,3.52,17.93,20.54,38.82,72.36,516.47])

def categorize_weight(v):
    return _level(v, [77.83,79.94,83.68,90.03,126.97,140.4,193.08])

def categorize_duration(v):
    return _level(v, [54.0,57.0,61.5,62.75,84.4,100.6,116.55,160.4,246.5])

def categorize_srate(v):
    return _level(v, [1.34,6.95,22.49,29.92,34.16,73.62,107.41,695.91])

def categorize_covariance(v):
    return _level(v, [1.12,90.4,97.33,4959.5,6269.43,18379.3,19281.41,81486.11,86125.98,915674.0,1051078.34,2317899.75])

def categorize_min(v):
    return _level(v, [52.0,60.5,67.7,67.95,290.12,786.0,1504.0])

def categorize_max(v):
    return _level(v, [54.2,64.31,74.7,80.8,90.5,140.5,364.0,466.88,873.25,3076.5,3093.8])

def categorize_header_length(v):
    return _level(v, [7715.2,23286.3,27577.7,82721.44,150021.5,156572.95,180764.0,220049.1,221395.0,427410.41,1000736.09])

def categorize_rate(v):
    return _level(v, [3.37,7.23,25.51,28.62,74.44,106.78,114.73,292.85,372.16,1169.08])

def categorize_urg_count(v):
    return _level(v, [12.1,14.65,36.65,64.35,86.1,188.85,340.9])

CATEGORIZERS = {
    'Std':           categorize_std,
    'IAT':           categorize_iat,
    'rst_count':     categorize_rst_count,
    'Magnitue':      categorize_magnitude,
    'Tot_size':      categorize_tot_size,
    'Number':        categorize_number,
    'AVG':           categorize_avg,
    'Radius':        categorize_radius,
    'Tot_sum':       categorize_tot_sum,
    'syn_count':     categorize_syn_count,
    'flow_duration': categorize_flow_duration,
    'Weight':        categorize_weight,
    'Duration':      categorize_duration,
    'Srate':         categorize_srate,
    'Covariance':    categorize_covariance,
    'Min':           categorize_min,
    'Max':           categorize_max,
    'Header_Length': categorize_header_length,
    'Rate':          categorize_rate,
    'urg_count':     categorize_urg_count,
    'fin_count':     categorize_fin_count,
    'ack_count':     categorize_ack_count,
    'Variance':      categorize_variance,
}

FEAT_DESC_ZERO = {
    'flow_duration': "The Duration of the packet's flow",
    'Header_Length': "Packet header length",
    'Duration': "Time-to-Live",
    'Rate': "Rate of packet transmission",
    'Srate': "Rate of outbound packets transmission",
    'fin_flag_number': "Count of FIN flags",
    'syn_flag_number': "Count of SYN flags",
    'rst_flag_number': "Count of RST flags",
    'psh_flag_number': "Count of PSH flags",
    'ack_flag_number': "Count of ACK flags",
    'ece_flag_number': "Count of ECE flags",
    'cwr_flag_number': "Count of CWR flags",
    'ack_count': "Number of packets with an ACK flag",
    'syn_count': "Number of packets with a SYN flag",
    'fin_count': "Number of packets with a FIN flag",
    'urg_count': "Number of packets with an URG flag",
    'rst_count': "Number of packets with an RST flag",
    'Tot_sum': "Total sum of packets lengths",
    'Min': "Minimum packet length in the flow",
    'Max': "Maximum packet length in the flow",
    'AVG': "Average packet length in the flow",
    'Std': "Standard deviation of packet length",
    'Tot_size': "Packet's length",
    'IAT': "The time difference between two consecutive packets",
    'Number': "The total number of packets",
    'Magnitue': "Magnitude",
    'Radius': "Radius",
    'Covariance': "Covariance",
    'Variance': "Variance",
    'Weight': "Weight",
}

FEAT_DESC = {
    'flow_duration': "On a scale from Level 1 to Level 12, the Duration of the packet's flow",
    'Header_Length': "On a scale from Level 1 to Level 12, Packet header length",
    'Duration': "On a scale from Level 1 to Level 10, Time-to-Live",
    'Rate': "On a scale from Level 1 to Level 11, Rate of packet transmission",
    'Srate': "On a scale from Level 1 to Level 9, Rate of outbound packets transmission",
    'ack_count': "Number of packets with an ACK flag",
    'syn_count': "On a scale from Level 1 to Level 12, Number of packets with a SYN flag",
    'fin_count': "Number of packets with a FIN flag",
    'urg_count': "On a scale from Level 1 to Level 8, Number of packets with an URG flag",
    'rst_count': "On a scale from Level 1 to Level 15, number of packets with an RST flag",
    'Tot_sum': "On a scale from Level 1 to Level 11, Total sum of packets lengths",
    'Min': "On a scale from Level 1 to Level 8, Minimum packet length in the flow",
    'Max': "On a scale from Level 1 to Level 12, Maximum packet length in the flow",
    'AVG': "On a scale from Level 1 to Level 11, average packet length in the flow",
    'Std': "Standard deviation of packet length",
    'Tot_size': "On a scale from Level 1 to Level 10, Packet's length",
    'IAT': "The time difference between two consecutive packets",
    'Number': "On a scale from Level 1 to Level 9, the total number of packets",
    'Magnitue': "On a scale from Level 1 to Level 8, Magnitude",
    'Radius': "On a scale from Level 1 to Level 10, Radius",
    'Covariance': "On a scale from Level 1 to Level 13, Covariance",
    'Variance': "Variance",
    'Weight': "On a scale from Level 1 to Level 8, Weight",
    'HTTP': "Application layer protocol is HTTP",
    'HTTPS': "Application layer protocol is HTTPS",
    'DNS': "Application layer protocol is DNS",
    'Telnet': "Application layer protocol is Telnet",
    'SMTP': "Application layer protocol is SMTP",
    'SSH': "Application layer protocol is SSH",
    'IRC': "Application layer protocol is IRC",
    'TCP': "Transport layer protocol is TCP",
    'UDP': "Transport layer protocol is UDP",
    'DHCP': "Application layer protocol is DHCP",
    'ARP': "Link layer protocol is ARP",
    'ICMP': "Network layer protocol is ICMP",
    'IPv': "Network layer protocol is IP",
    'LLC': "Link layer protocol is LLC",
    'fin_flag_number': "Count of FIN flags",
    'syn_flag_number': "Count of SYN flags",
    'rst_flag_number': "Count of RST flags",
    'psh_flag_number': "Count of PSH flags",
    'ack_flag_number': "Count of ACK flags",
    'ece_flag_number': "Count of ECE flags",
    'cwr_flag_number': "Count of CWR flags",
}

NUMERICAL_FEATURES = [
    'flow_duration','Header_Length','Duration','Rate','Srate','Drate',
    'ack_count','syn_count','fin_count','urg_count','rst_count',
    'Tot_sum','Min','Max','AVG','Std','Tot_size','IAT','Number',
    'Magnitue','Radius','Covariance','Variance','Weight',
    'fin_flag_number','syn_flag_number','rst_flag_number',
    'psh_flag_number','ack_flag_number','ece_flag_number','cwr_flag_number',
]
FLAG_FEATURES = ['HTTP','HTTPS','DNS','Telnet','SMTP','SSH','IRC','TCP','UDP',
                 'DHCP','ARP','ICMP','IPv','LLC']


def create_description(row_dict):
    parts = []
    for feat in NUMERICAL_FEATURES:
        val = row_dict.get(feat)
        if val is not None and pd.notnull(val):
            desc = FEAT_DESC_ZERO.get(feat, feat) if val == 'zero' else FEAT_DESC.get(feat, feat)
            parts.append(f"{desc} is {val}.")
    for feat in FLAG_FEATURES:
        if row_dict.get(feat) == 1:
            parts.append(f"{FEAT_DESC.get(feat, feat)}.")
    if row_dict.get('psh_flag_number') == 1:
        parts.append("The psh(push) flag exists in this traffic")
    if row_dict.get('rst_flag_number') == 1 and row_dict.get('rst_count') != 'zero':
        parts.append("The rst(reset) flag exists in this traffic")
    if row_dict.get('ack_flag_number') == 1 and row_dict.get('ack_count') != 'zero':
        parts.append("The ack(Acknowledgment) flag exists in this traffic")
    if row_dict.get('syn_flag_number') == 1 and row_dict.get('syn_count') != 'zero':
        parts.append("The syn(Synchronize) flag exists in this traffic")
    return ' '.join(parts)


# ── Setup ─────────────────────────────────────────────────────────────────────
def make_client(backend, model_name):
    """Build the LLM client. base_url is what selects the server, not the key."""
    load_dotenv(ENV_PATH, override=True)     # the .env file wins over stale shell vars
    if backend == "openai":
        api_key = os.getenv("OPENAI_API_KEY")
        if not api_key or api_key == "ollama":
            sys.exit("ERROR: a real OPENAI_API_KEY is required for --backend openai "
                     f"(found: {api_key!r})")
        base_url = OPENAI_BASE_URL
        client = OpenAI(api_key=api_key, base_url=base_url)
    else:
        base_url = OLLAMA_BASE_URL
        client = OpenAI(api_key="ollama", base_url=base_url)   # key ignored by Ollama
    print(f"  endpoint: {base_url}   model: {model_name}")
    return client


def train_models():
    """Train the two XGBoost models from the CIC training CSV."""
    print("Loading training data and fitting models...")
    train_df = pd.read_csv(TRAIN_CSV)
    train_df.rename(columns={'Tot sum': 'Tot_sum', 'Tot size': 'Tot_size',
                             'Protocol Type': 'Protocol_Type'}, inplace=True)
    X = train_df.drop(columns=['label'])
    y = train_df['label']
    feature_names = list(X.columns)

    # XGBoost's sklearn API requires integer targets 0..n-1; unlike LightGBM it
    # will not take string class names.
    le = LabelEncoder().fit(y)
    y_enc = le.transform(y)

    X_train, _, y_train, _ = train_test_split(
        X, y_enc, test_size=4000, random_state=2
    )

    common = dict(
        n_estimators=N_ESTIMATORS,
        max_depth=MAX_DEPTH,
        learning_rate=LEARNING_RATE,
        colsample_bytree=FEATURE_FRACTION,   # XGBoost's max_features
        subsample=BAGGING_FRACTION,          # row subsampling, applied per tree
        objective="multi:softprob",
        num_class=len(le.classes_),
        tree_method="hist",
        verbosity=0,
        n_jobs=-1,
    )
    clf1 = XGBClassifier(**common, random_state=SEED_1).fit(X_train, y_train)
    clf2 = XGBClassifier(**common, random_state=SEED_2).fit(X_train, y_train)

    # Attach the decoder so path extraction can map indices back to real names.
    clf1.label_encoder_ = le
    clf2.label_encoder_ = le

    print(f"  Models trained on {len(X_train)} rows, "
          f"{len(le.classes_)} classes: {list(le.classes_)}")
    print(f"  Config: {N_ESTIMATORS} rounds, depth {MAX_DEPTH}, lr {LEARNING_RATE}, "
          f"colsample {FEATURE_FRACTION}, subsample {BAGGING_FRACTION}, "
          f"seeds {SEED_1}/{SEED_2}")
    return clf1, clf2, feature_names


def load_test_set(feature_names):
    test_df = pd.read_csv(TEST_CSV)
    test_df.rename(columns={'Tot sum': 'Tot_sum', 'Tot size': 'Tot_size',
                            'Protocol Type': 'Protocol_Type'}, inplace=True)
    missing = [f for f in feature_names if f not in test_df.columns]
    if missing:
        sys.exit(f"ERROR: test CSV is missing {len(missing)} training columns: {missing[:5]}")
    return test_df


# ── Representative path extraction ────────────────────────────────────────────
# trees_to_dataframe() is expensive, so cache one parsed dump per model.
_DUMP_CACHE = {}


def _dump(clf):
    """XGBoost's trees as {tree_index: {node_id: node_row}}.

    XGBoost exposes its structure as a flat DataFrame (one row per node) rather
    than LightGBM's nested dicts, so it gets reshaped into a per-tree lookup
    keyed by node ID for O(1) traversal.
    """
    key = id(clf)
    if key not in _DUMP_CACHE:
        df = clf.get_booster().trees_to_dataframe()
        _DUMP_CACHE[key] = {int(t): g.set_index("ID").to_dict("index")
                            for t, g in df.groupby("Tree")}
    return _DUMP_CACHE[key]


def _walk(nodes, root_id, sample, name_to_idx):
    """Walk one XGBoost tree down to its leaf.

    Returns (visited_feature_dict, leaf_value).

    Note the comparison: XGBoost takes the 'Yes' branch when value < Split
    (STRICTLY less), where LightGBM uses <=. Reversing this silently routes
    every sample down the wrong branch.

    For leaf rows, trees_to_dataframe() stores the leaf output in the 'Gain'
    column -- that is the log-odds contribution used to rank trees.
    """
    visited = {}
    node = nodes[root_id]
    while node["Feature"] != "Leaf":
        fname = node["Feature"]
        fi = name_to_idx.get(fname)
        if fi is None:                     # feature not in our column list
            break
        val = float(sample[fi])
        visited[fname] = val
        node = nodes[node["Yes"] if val < float(node["Split"]) else node["No"]]
    return visited, float(node["Gain"])


def get_path_description_and_confidence(clf, sample_array, feature_names):
    """
    XGBoost has no single decision path -- it is an additive ensemble. We pick a
    REPRESENTATIVE path: among the trees belonging to the predicted class, the
    one whose leaf contributed most to that class's score.

    Confidence is predict_proba over the whole ensemble, NOT one tree's leaf, so
    the number the LLM sees is the model's real confidence.

    Returns (description_str, predicted_label, confidence_pct).
    """
    x = sample_array.reshape(1, -1)
    proba      = clf.predict_proba(x)[0]
    pred_idx   = int(np.argmax(proba))
    confidence = round(float(proba.max()) * 100, 2)
    pred_label = str(clf.label_encoder_.classes_[pred_idx])

    trees_by_id = _dump(clf)
    num_class   = len(clf.label_encoder_.classes_)
    name_to_idx = {n: i for i, n in enumerate(feature_names)}

    # Multiclass boosting interleaves trees: round 0 class 0, round 0 class 1,
    # ... so tree t serves class (t % num_class).
    best_visited, best_value = {}, -np.inf
    for t, nodes in trees_by_id.items():
        if num_class > 1 and (t % num_class) != pred_idx:
            continue
        visited, leaf_value = _walk(nodes, f"{t}-0", sample_array, name_to_idx)
        if leaf_value > best_value:
            best_visited, best_value = visited, leaf_value

    feat_dict = dict(best_visited)
    for feat, categorizer in CATEGORIZERS.items():
        if feat in feat_dict:
            feat_dict[feat] = categorizer(feat_dict[feat])
    feat_dict.pop('Protocol_Type', None)          # not used in descriptions

    return create_description(feat_dict), pred_label, confidence


# ── LLM ───────────────────────────────────────────────────────────────────────
def build_prompt(path1, pred1, conf1, path2, pred2, conf2):
    return (
        "Please evaluate the following two different paths, each generated by a different gradient boosting model, "
        "and choose the single path that makes the most sense based on the descriptions and predictions."
        "Provide reasons for your choice:\n"
        f"Path from first_model:\nPath_Description: {path1}.\n"
        f"Prediction result for above path description:{pred1}\n"
        f"Prediction confidence rate for above path description:{conf1}\n"
        f"Path from second_model:\nPath_Description: {path2}.\n"
        f"Prediction result for above path description:{pred2}\n"
        f"Prediction confidence rate for above path description:{conf2}"
    )


def call_llm(client, model_name, user_content):
    response = client.chat.completions.create(
        model=model_name,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": user_content},
        ],
        temperature=0,
    )
    return response.choices[0].message.content.strip()


def parse_llm_label(text):
    """Pull the category out of the LLM's reply; 'Unknown' if it can't be found."""
    m = re.search(r"Most likely type of traffic:\s*\*{0,2}\s*([\w-]+)", text, re.IGNORECASE)
    if m:
        raw = m.group(1).strip()
        for lbl in LABELS:
            if lbl.lower() == raw.lower():
                return lbl
    for lbl in LABELS:                            # fallback: scan the whole reply
        if re.search(rf"\b{re.escape(lbl)}\b", text, re.IGNORECASE):
            return lbl
    return "Unknown"


# ── One sample ────────────────────────────────────────────────────────────────
def run_one(client, model_name, clf1, clf2, test_df, feature_names, position):
    row    = test_df.iloc[position]
    actual = str(row['label'])
    # Reindex to the training column order -- a CSV whose columns drifted would
    # otherwise feed the wrong value to every split.
    sample = row[feature_names].values.astype(float)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        path1, pred1, conf1 = get_path_description_and_confidence(clf1, sample, feature_names)
        path2, pred2, conf2 = get_path_description_and_confidence(clf2, sample, feature_names)

    llm_text = call_llm(client, model_name,
                        build_prompt(path1, pred1, conf1, path2, pred2, conf2))
    llm_pred = parse_llm_label(llm_text)
    correct  = (llm_pred == actual)

    print(f"  idx={position:<6} true={actual:<14} m1={pred1:<14} m2={pred2:<14} "
          f"llm={llm_pred:<14} {'OK' if correct else 'X'}")

    # Key names kept as dt1_/dt2_ so view_result.py reads these files unchanged.
    return {
        "index":         int(position),
        "true_label":    actual,
        "dt1_pred":      pred1,
        "dt1_conf":      conf1,
        "dt1_path":      path1,
        "dt2_pred":      pred2,
        "dt2_conf":      conf2,
        "dt2_path":      path2,
        "trees_agree":   bool(pred1 == pred2),
        "llm_pred":      llm_pred,
        "llm_reasoning": llm_text,
        "correct":       bool(correct),
    }


# ── Metrics ───────────────────────────────────────────────────────────────────
def macro_scores(y_true, y_pred):
    p, r, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="macro", labels=list(LABELS), zero_division=0
    )
    return round(float(p), 4), round(float(r), 4), round(float(f1), 4)


def compute_metrics(results):
    """Metrics for the LLM and for both XGBoost models.

    The LLM is scored only on samples where a category could be parsed, so its
    denominator can be smaller than the models'. 'unparseable' reports the gap --
    quote it alongside the accuracy, since dropping failures flatters the LLM
    relative to a classifier that always emits a valid label.
    """
    y_true = [r["true_label"] for r in results]
    out = {"total": len(results)}

    for tag in ("dt1", "dt2"):
        y_p = [r[f"{tag}_pred"] for r in results]
        p, rc, f1 = macro_scores(y_true, y_p)
        out[f"{tag}_accuracy"]        = round(float(accuracy_score(y_true, y_p)), 4)
        out[f"{tag}_precision_macro"] = p
        out[f"{tag}_recall_macro"]    = rc
        out[f"{tag}_f1_macro"]        = f1

    out["trees_agreed"] = int(sum(r["trees_agree"] for r in results))

    valid = [(r["true_label"], r["llm_pred"]) for r in results
             if r["llm_pred"] in LABELS]
    out["unparseable"] = len(results) - len(valid)
    out["scored"]      = len(valid)

    if not valid:
        return out

    yt, yl = zip(*valid)
    p, rc, f1 = macro_scores(yt, yl)
    out["accuracy"]         = round(float(accuracy_score(yt, yl)), 4)
    out["precision_macro"]  = p
    out["recall_macro"]     = rc
    out["f1_macro"]         = f1
    out["confusion_matrix"] = confusion_matrix(yt, yl, labels=list(LABELS)).tolist()
    out["confusion_labels"] = list(LABELS)

    # The number that isolates the LLM's contribution: where the models already
    # agree the LLM mostly echoes them, so overall accuracy is dominated by the
    # models rather than by the arbitration.
    dis = [r for r in results if not r["trees_agree"] and r["llm_pred"] in LABELS]
    out["n_disagree"] = len(dis)
    out["accuracy_on_disagree"] = (
        round(sum(r["correct"] for r in dis) / len(dis), 4) if dis else None
    )
    return out


# ── Persistence ───────────────────────────────────────────────────────────────
def result_path(model_name):
    _RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    safe = model_name.replace(":", "_").replace("/", "_")
    return _RESULTS_DIR / f"results_{DATASET_TAG}_{safe}.json"


def load_existing(path):
    """Return {index: record} from a previous run, for resuming."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        print(f"  WARNING: {path.name} is unreadable, starting fresh.")
        return {}
    return {int(r["index"]): r for r in data.get("results", []) if "index" in r}


def save_json(path, model_name, backend, results, n_requested):
    """Rewrite the whole file. Called after every sample so an interrupted run
    keeps everything it has already paid for."""
    results = sorted(results, key=lambda r: r["index"])
    payload = {
        "dataset":       "CICIoT2023",
        "base_model":    "XGBoost",
        "model":         model_name,
        "backend":       backend,
        "timestamp":     datetime.now().isoformat(timespec="seconds"),
        "random_seed":   RANDOM_SEED,
        "n_requested":   n_requested,
        "num_samples":   len(results),
        "labels":        list(LABELS),
        "train_csv":     TRAIN_CSV,
        "test_csv":      TEST_CSV,
        "xgb_config": {
            "n_estimators":     N_ESTIMATORS,
            "max_depth":        MAX_DEPTH,
            "learning_rate":    LEARNING_RATE,
            "colsample_bytree": FEATURE_FRACTION,
            "subsample":        BAGGING_FRACTION,
            "seeds":            [SEED_1, SEED_2],
        },
        "path_method": ("representative path: among trees of the predicted "
                        "class, the one with the highest leaf contribution"),
        "system_prompt": SYSTEM_PROMPT,
        "metrics":       compute_metrics(results) if results else {},
        "results":       results,
    }
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    tmp.replace(path)                   # atomic: a crash mid-write can't corrupt it
    return payload


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description="CICIoT2023 XGBoost IDS test runner")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--index", type=int, default=None, help="single sample position")
    g.add_argument("--runs", type=int, default=1, help="number of samples (seeded)")
    g.add_argument("--all", action="store_true", help="run the whole test set")
    ap.add_argument("--model", type=str, default="llama3.1:8b", help="LLM model name")
    ap.add_argument("--backend", choices=("ollama", "openai"), default="ollama",
                    help="which server to call (default: ollama)")
    ap.add_argument("--refresh", action="store_true",
                    help="ignore saved results and re-query every sample")
    args = ap.parse_args()

    client = make_client(args.backend, args.model)
    clf1, clf2, feature_names = train_models()
    test_df = load_test_set(feature_names)
    n = len(test_df)
    print(f"Loaded {n} test samples.\n")

    if args.index is not None:
        if not (0 <= args.index < n):
            sys.exit(f"--index must be 0..{n-1}")
        positions = [args.index]
    elif args.all:
        positions = list(range(n))
    else:
        # Seeded, without replacement: a given --runs always scores the same
        # rows, each exactly once, so runs stay comparable across LLMs.
        rng = np.random.default_rng(RANDOM_SEED)
        positions = sorted(rng.choice(n, size=min(args.runs, n), replace=False).tolist())

    out_path = result_path(args.model)
    done = {} if args.refresh else load_existing(out_path)
    if done:
        print(f"Resuming: {len(done)} sample(s) already in {out_path.name}")

    results = [done[p] for p in positions if p in done]
    todo    = [p for p in positions if p not in done]
    print(f"Running {len(todo)} new sample(s) through {args.model} "
          f"({len(results)} reused)...\n")

    for pos in todo:
        try:
            rec = run_one(client, args.model, clf1, clf2, test_df, feature_names, pos)
        except Exception as e:
            # Not saved, so the next run retries it rather than freezing a failure.
            print(f"  idx={pos:<6} FAILED: {e}")
            continue
        results.append(rec)
        save_json(out_path, args.model, args.backend, results, len(positions))

    if not results:
        sys.exit("No results to score.")

    payload = save_json(out_path, args.model, args.backend, results, len(positions))
    m = payload["metrics"]

    print("\n" + "=" * 60)
    print(f"  METRICS — {args.model}  (n={m['total']})")
    print("=" * 60)
    print(f"  XGB1 accuracy   : {m['dt1_accuracy']:.4f}   "
          f"(macro P/R/F1 {m['dt1_precision_macro']:.4f} / "
          f"{m['dt1_recall_macro']:.4f} / {m['dt1_f1_macro']:.4f})")
    print(f"  XGB2 accuracy   : {m['dt2_accuracy']:.4f}   "
          f"(macro P/R/F1 {m['dt2_precision_macro']:.4f} / "
          f"{m['dt2_recall_macro']:.4f} / {m['dt2_f1_macro']:.4f})")
    agree_pct = 100.0 * m['trees_agreed'] / m['total']
    print(f"  Models agreed   : {m['trees_agreed']}/{m['total']}  ({agree_pct:.1f}%)")
    if agree_pct >= 99.0:
        print("  WARNING: the two models almost never disagree. Lower "
              "FEATURE_FRACTION or the LLM has nothing to arbitrate.")
    print("-" * 60)
    print(f"  LLM scored      : {m['scored']}   (unparseable {m['unparseable']})")
    if m.get("scored"):
        print(f"  LLM accuracy    : {m['accuracy']:.4f}")
        print(f"  Precision(macro): {m['precision_macro']:.4f}")
        print(f"  Recall   (macro): {m['recall_macro']:.4f}")
        print(f"  F1-score (macro): {m['f1_macro']:.4f}")
        if m.get("accuracy_on_disagree") is not None:
            print(f"  LLM accuracy where the models disagreed: "
                  f"{m['accuracy_on_disagree']:.4f}  (n={m['n_disagree']})")
        else:
            print("  The models agreed on every scored sample -- "
                  "the LLM had nothing to arbitrate.")
    print("=" * 60)
    print(f"\nSaved results to: {out_path}")
    print(f"View later with:  python view_result.py --model {args.model} "
          f"--dataset {DATASET_TAG}")


if __name__ == "__main__":
    main()