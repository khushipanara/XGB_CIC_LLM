# CIC_RAG_XGB_LLM — XGBoost + RAG + LLM Network Intrusion Detection (CICIoT2023)

An explainable intrusion-detection pipeline for the **CICIoT2023** dataset that adds a
**RAG (Retrieval-Augmented Generation)** layer on top of the XGBoost + LLM approach.

1. Two **XGBoost** classifiers (seeds 17 and 2) each produce a prediction, a
   confidence score and a representative decision path.
2. The paths are serialized into natural language.
3. **RAG:** for every sample where the two models disagree, the most similar past
   samples (by path description) are retrieved from a **FAISS** vector index and
   added to the prompt with their known labels.
4. A **Large Language Model** (OpenAI GPT or local Ollama) adjudicates and explains.

Based on *"Transforming Network Intrusion Detection Using Large Language Models"*
(Wu et al., IEEE CCNC 2025).

> **About file names:** many scripts keep names from the earlier decision-tree /
> random-forest version (`dt_17.py`, `dt_2.py`, `8_categories(decision tree + LLM)`,
> `dt_compare_gpt-3.5-turbo-16k` …). They were kept on purpose; the code inside now
> uses **XGBoost**.

For installation and run instructions, see **[SETUP.md](SETUP.md)**.

---

## Two ways to run

| | What it does | Uses RAG? |
|---|---|---|
| **A. Quick runner** — `Code_Base/test_sample_xgb.py` | Trains both XGBoost models, asks the LLM per sample, saves `results/results_cic_xgb_<model>.json` | **No** — this script is the XGBoost + LLM baseline (same as the CIC_XGB_LLM project) |
| **B. RAG pipeline** — `dt_compare/2.05a … 2.05e` scripts | Builds a FAISS index of path descriptions, retrieves top-3 similar cases for each disagreement, sends RAG-augmented prompts to the LLM, evaluates RAG vs. no-RAG | **Yes** |

> The two raw `rag/corpus_embeddings.jsonl` files (295 MB and 364 MB) are left out of
> the GitHub repo because of the 100 MB file limit. The prebuilt FAISS indexes are
> included, so RAG runs as-is. See SETUP.md, Step 8, to regenerate the embeddings.

A full before/after diagram of the RAG pipeline is in
`Code_Base/Unmissing_features/8_categories(decision tree + LLM)/Part2(...)/dt_compare_gpt-3.5-turbo-16k/dt_compare/RAG_PIPELINE.md`.

---

## How the RAG pipeline works

```
Part1: XGBoost model 1 + model 2 → processed/1_5000.csv, 2_5000.csv (paths + predictions)
        │
        ├─► 1.1-input_file_integration.py → 2.0-file_prep.py
        │      → matching_predictions.json  (only rows where the models disagree)
        │
        └─► 2.05a-rag_prepare_corpus.py   (all path descriptions + labels)
               → parallel_request.py --model text-embedding-3-small
               → 2.05b-rag_build_index.py  → rag/corpus.index (FAISS)
                        │
2.05c-rag_prepare_queries.py → parallel_request.py (embeddings)
                        │
2.05d-rag_retrieve.py   → matching_predictions_with_rag.json (top-3 neighbours, own row excluded)
                        │
2.1 / 2.2-file_prep.py  → RAG-augmented prompts (with / without confidence)
                        │
parallel_request.py     → LLM responses
                        │
2.05e-rag_evaluate.py   → RAG metrics vs. the saved no-RAG baseline (baseline_no_rag/)
3.0-evaluation.py       → final metrics
```

**8 classes:** BenignTraffic, Brute_Force, DDoS, DoS, Mirai, Recon, Spoofing, Web-Based.

---

## Results — quick runner (saved in `Code_Base/results/`)

500 seeded test samples (`--runs 500`, seed 42), temperature 0, **no RAG**.

| Model | Accuracy | Precision (macro) | Recall (macro) | F1 (macro) | Acc. on 29 disagreements |
|---|---|---|---|---|---|
| XGBoost model 1 (seed 17) | 0.906 | 0.907 | 0.906 | 0.905 | — |
| XGBoost model 2 (seed 2)  | 0.902 | 0.903 | 0.902 | 0.902 | — |
| XGB + **gpt-3.5-turbo**  | 0.908 | 0.908 | 0.908 | 0.907 | 0.448 |
| XGB + **llama3.1:8b**    | **0.910** | **0.912** | **0.910** | **0.910** | **0.483** |
| XGB + **mistral:7b**     | 0.906 | 0.907 | 0.906 | 0.905 | 0.414 |
| XGB + **qwen2.5:7b**     | 0.904 | 0.908 | 0.904 | 0.904 | 0.379 |

The two XGBoost models agreed on 471 / 500 samples; the LLM decides the other 29.

**RAG results:** run `2.05e-rag_evaluate.py` (SETUP.md, Step 8). It prints the
RAG-augmented metrics next to the no-RAG baseline stored in `dt_compare/baseline_no_rag/`.

---

## Folder structure (main files)

```
CIC_RAG_XGB_LLM/
├── README.md / SETUP.md / requirements.txt / .env.example
├── flowchart.png, flow.txt, PROJECT_OVERVIEW.md, Detection_Reasoning_Examples.md
└── Code_Base/
    ├── .env                          ← you create this
    ├── test_sample_xgb.py            ★ quick runner (XGBoost + LLM, no RAG)
    ├── view_results_all.py           ★ view a saved results JSON
    ├── parallel_request.py           ★ batch caller for LLM prompts AND embeddings
    ├── test_single_sample.py, test_single_sample_old.py, view_results_old.py   older helpers
    ├── results/                      results_cic_xgb_<model>.json
    ├── Unmissing_features/8_categories(decision tree + LLM)/
    │   ├── Part1(...)/script/        dt_17.py, dt_2.py, path_search_revised_1.py / _2.py
    │   ├── Part1(...)/source/        second_50000.csv (train), combined_test.csv (test)
    │   └── Part2(...)/dt_compare_gpt-3.5-turbo-16k/dt_compare/
    │         1.0 … 2.0, 2.05a … 2.05e (RAG), 2.1 … 3.0, RAG_PIPELINE.md,
    │         rag/ (corpus + FAISS index), baseline_no_rag/
    ├── Missing_features/             missing-feature experiment (miss1 has RAG scripts too)
    └── RT_IoT2022_Balanced/          legacy copy of an RT-IoT2022 experiment — not used here
```

`Dataset_RTiot/` and `Code_Base/RT_IoT2022_Balanced/` are left over from another
experiment and are not needed for the CICIoT2023 pipeline.

---

## Dependencies

Pinned in `requirements.txt` (Python **3.11**): `xgboost 3.2.0`, `scikit-learn 1.9.0`,
`pandas 3.0.3`, `numpy 2.4.6`, `openai 2.53.0`, **`faiss-cpu 1.15.0`** (RAG index),
`python-dotenv`, `typer`, `aiohttp`, `tiktoken`, `jupyter`.

LLM back-ends: OpenAI (`gpt-3.5-turbo`, `gpt-3.5-turbo-16k`, embeddings
`text-embedding-3-small`) or [Ollama](https://ollama.com) (`llama3.1:8b`,
`mistral:7b`, `qwen2.5:7b`).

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
