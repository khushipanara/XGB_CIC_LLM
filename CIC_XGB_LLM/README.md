# CIC_XGB_LLM — XGBoost + LLM Network Intrusion Detection (CICIoT2023)

An explainable intrusion-detection pipeline for the **CICIoT2023** dataset. Two
**XGBoost** classifiers (trained with different random seeds) each produce a
prediction, a confidence score and a representative decision path. The paths are
turned into natural-language descriptions and handed to a **Large Language Model**
(OpenAI GPT or a local Ollama model), which picks the final traffic category and
explains its reasoning.

Based on the methodology of *"Transforming Network Intrusion Detection Using Large
Language Models"* (Wu et al., IEEE CCNC 2025), adapted from single decision trees to
XGBoost.

> **About file names:** many scripts still carry names from the earlier
> decision-tree / random-forest version of this project (`dt_17.py`, `dt_2.py`,
> `8_categories(decision tree + LLM)`, `dt1_pred` …). The names were kept on purpose;
> the code inside them now trains and uses **XGBoost**.

For step-by-step installation and run instructions, see **[SETUP.md](SETUP.md)**.

---

## How it works

```
CICIoT2023 CSV (train: second_50000.csv, test: combined_test.csv)
        │
        ▼
Two XGBoost models  (seed 17 and seed 2, 100 rounds, max_depth 9,
                     colsample_bytree 0.7, subsample 0.8)
        │
        ▼
Representative path per model
  (among the trees of the predicted class, the tree whose leaf contributed most
   to that class score — XGBoost has no single root-to-leaf path)
        │
        ▼
Path serialization → plain-English feature levels ("Level 1 … Level 11")
        │
        ▼
LLM prompt: path + prediction + confidence from BOTH models
        │
        ▼
LLM → "Most likely type of traffic: <class>" + rationale
```

**8 classes:** BenignTraffic, Brute_Force, DDoS, DoS, Mirai, Recon, Spoofing, Web-Based.

Confidence comes from `predict_proba` over the full ensemble. The path shown to the
LLM is the single largest contributor, not the whole reason for the prediction —
keep that in mind when interpreting the explanations.

---

## Results (saved in `Code_Base/results/`)

500 seeded test samples (`--runs 500`, seed 42), temperature 0.

| Model | Accuracy | Precision (macro) | Recall (macro) | F1 (macro) | Acc. on 29 disagreements |
|---|---|---|---|---|---|
| XGBoost model 1 (seed 17) | 0.906 | 0.907 | 0.906 | 0.905 | — |
| XGBoost model 2 (seed 2)  | 0.902 | 0.903 | 0.902 | 0.902 | — |
| XGB + **gpt-3.5-turbo** (OpenAI) | 0.904 | 0.904 | 0.903 | 0.903 | 0.379 |
| XGB + **llama3.1:8b** (Ollama)   | **0.910** | **0.912** | **0.910** | **0.910** | **0.483** |
| XGB + **mistral:7b** (Ollama)    | 0.906 | 0.907 | 0.906 | 0.905 | 0.414 |
| XGB + **qwen2.5:7b** (Ollama)    | 0.904 | 0.908 | 0.904 | 0.904 | 0.379 |

- The two XGBoost models agreed on **471 / 500** samples; the LLM only changes the
  outcome on the remaining **29**.
- `llama3.1:8b` gave the best overall result (91.0% accuracy).
- View any result file with `python view_results_all.py results/<file>.json`
  (see SETUP.md, Step 7).

---

## Folder structure (main files)

```
CIC_XGB_LLM/
├── README.md / SETUP.md / requirements.txt / .env.example
├── flowchart.png, PROJECT_OVERVIEW.md, Detection_Reasoning_Examples.md
└── Code_Base/
    ├── .env                         ← you create this (API key)
    ├── test_sample_xgb.py           ★ MAIN: trains 2 XGBoost models + LLM, saves results JSON
    ├── view_results_all.py          ★ view a saved results JSON (no LLM calls)
    ├── parallel_request.py          batch LLM caller for the step-by-step pipeline
    ├── test_sample_gpt.py, test_single_sample.py, batch_run.py,
    │   view_results.py, view_results_old.py      older helpers (see SETUP.md)
    ├── results/                     results_cic_xgb_<model>.json
    ├── Unmissing_features/
    │   ├── 8_categories(decision tree + LLM)/
    │   │   ├── Part1(...)/script/   dt_17.py, dt_2.py (XGBoost training),
    │   │   │                        path_search_revised_1.py / _2.py (path extraction)
    │   │   ├── Part1(...)/source/   second_50000.csv (train), combined_test.csv (test)
    │   │   └── Part2(...)/dt_compare_<model>/dt_compare/   prompt building + evaluation
    │   ├── 8_categories(LLM only)/  LLM-only baseline
    │   └── Benign_Threat(decision tree + LLM)/   binary benign-vs-threat variant
    └── Missing_features/            robustness experiment (1/3/5/7 missing features)
```

---

## Dependencies

All pinned in `requirements.txt` (Python **3.11**). Key packages: `xgboost 3.2.0`,
`scikit-learn 1.9.0`, `pandas 3.0.3`, `numpy 2.4.6`, `openai 2.53.0`,
`python-dotenv`, `typer`, `aiohttp`, `tiktoken`, `jupyter`.

LLM back-ends: OpenAI API (`gpt-3.5-turbo`) **or** [Ollama](https://ollama.com)
(`llama3.1:8b`, `mistral:7b`, `qwen2.5:7b`) — Ollama needs no paid key.

---

## Citation

```bibtex
@inproceedings{Dongming2024trans,
  title     = {Transforming Network Intrusion Detection Using Large Language Models},
  author    = {Wu, D. and Peng, Z. and Chen, M. and Liu, Y.},
  booktitle = {IEEE Consumer Communications & Networking Conference (CCNC)},
  year      = {2025}
}
```
