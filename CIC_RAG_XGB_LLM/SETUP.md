# Setup Guide — CIC_RAG_XGB_LLM (XGBoost + RAG + LLM, CICIoT2023)

Step-by-step instructions to run this project on a new machine. Commands are for
**Windows PowerShell**; Mac/Linux differences are noted.

---

## Prerequisites

- **Python 3.11** (tested with 3.11.9) — https://www.python.org/downloads/
- An LLM back-end:
  - **Ollama** (free, local) — https://ollama.com — for `llama3.1:8b`, `mistral:7b`, `qwen2.5:7b`
  - **OpenAI API key** — for `gpt-3.5-turbo` / `gpt-3.5-turbo-16k`, **and for the RAG
    embeddings** (`text-embedding-3-small`)
- ~5 GB free disk, 16 GB RAM recommended

---

## Step 1 — Get the project

Copy or unzip the whole `CIC_RAG_XGB_LLM` folder. **Keep the folder structure and
file names exactly as they are.**

```powershell
cd <where-you-put-it>\CIC_RAG_XGB_LLM
```

---

## Step 2 — Fix the hard-coded paths (required)

Some scripts contain absolute paths from the original author's machine. Several of
them point to this folder, and a few point to the sibling project **CIC_XGB_LLM**.
Point **all** of them to **your copy of this folder**.

VS Code → **Edit → Replace in Files** (`Ctrl+Shift+H`), files to include `*.py`:

| Find | Replace with (example) |
|---|---|
| `C:\Users\khush\sem_2\RA-2026\XGBoost-model\CIC_RAG_XGB_LLM` | `D:\Projects\CIC_RAG_XGB_LLM` |
| `C:\Users\khush\sem_2\RA-2026\XGBoost-model\CIC_XGB_LLM` | `D:\Projects\CIC_RAG_XGB_LLM` |
| `C:\\Users\\khush\\sem_2\\RA-2026\\XGBoost-model\\CIC_RAG_XGB_LLM` | `D:\\Projects\\CIC_RAG_XGB_LLM` |
| `C:\\Users\\khush\\sem_2\\RA-2026\\XGBoost-model\\CIC_XGB_LLM` | `D:\\Projects\\CIC_RAG_XGB_LLM` |

Files affected:

| File | Line(s) | Points to |
|---|---|---|
| `Code_Base/test_sample_xgb.py` | 112, 118 | train/test CSV folder and `.env` (**main runner**) |
| `Code_Base/Unmissing_features/8_categories(decision tree + LLM)/Part1(...)/script/dt_17.py` | 25, 139 | training CSV / output |
| `.../script/dt_2.py` | 26, 145 | training CSV / output |
| `.../script/path_search_revised_1.py` | 2509, 2537 | path-description text files |
| `.../script/path_search_revised_2.py` | 1856 | test CSV |
| `Code_Base/view_results_old.py` | 8, 17 | old helper — optional |

The RAG scripts (`2.05a` … `2.05e`) and `parallel_request.py` use relative paths and
need no changes. On Mac/Linux use forward-slash paths.

---

## Step 3 — Create a virtual environment and install packages

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Mac / Linux: `python3.11 -m venv venv && source venv/bin/activate && pip install -r requirements.txt`
(first delete the Windows-only line `pywinpty==3.0.5` from `requirements.txt`).

---

## Step 4 — Configure the LLM back-end

```powershell
copy .env.example Code_Base\.env
```

Edit `Code_Base/.env`:

```ini
OPENAI_API_KEY=ollama            # local Ollama only (no RAG embeddings)
# or
OPENAI_API_KEY=sk-your-real-key  # OpenAI — needed for gpt-* models and for RAG embeddings
```

Ollama models:

```powershell
ollama pull llama3.1:8b
ollama pull mistral:7b       # optional
ollama pull qwen2.5:7b       # optional
Invoke-RestMethod http://localhost:11434/v1/models
```
If the check fails, run `ollama serve` in another window.

> Never share your `.env` file — it contains your key.

---

## Step 5 — Quick demo (one sample, XGBoost + LLM, no RAG)

```powershell
cd Code_Base
python test_sample_xgb.py --index 42 --model llama3.1:8b
# OpenAI:
python test_sample_xgb.py --index 42 --model gpt-3.5-turbo --backend openai
```

Trains both XGBoost models (~1 min), prints both representative paths, the LLM's
answer and reasoning, and saves `results/results_cic_xgb_<model>.json`.

---

## Step 6 — Full evaluation run, no RAG (reproduces the README table)

From `Code_Base/`:

```powershell
python test_sample_xgb.py --runs 500 --model llama3.1:8b
python test_sample_xgb.py --runs 500 --model mistral:7b
python test_sample_xgb.py --runs 500 --model qwen2.5:7b
python test_sample_xgb.py --runs 500 --model gpt-3.5-turbo --backend openai
```

| Option | Meaning |
|---|---|
| `--index N` | one specific test sample |
| `--runs N` | N seeded samples (use the **same N for every model**) |
| `--all` | whole test set |
| `--model NAME` | LLM name |
| `--backend ollama\|openai` | default `ollama` |
| `--refresh` | ignore saved results and start over |

Runs are resumable. Expected: accuracy ≈ 0.904–0.910, macro-F1 ≈ 0.904–0.910
(llama3.1:8b best at ~0.910).

---

## Step 7 — View saved results

From `Code_Base/`:

```powershell
python view_results_all.py results/results_cic_xgb_llama3.1_8b.json
python view_results_all.py results/results_cic_xgb_mistral_7b.json
python view_results_all.py results/results_cic_xgb_qwen2.5_7b.json
python view_results_all.py results/results_cic_xgb_gpt-3.5-turbo.json
```

---

## Step 8 — RAG pipeline (all features present)

The RAG index (`dt_compare/rag/corpus.index`) and intermediate files are already
included, so you can start at any step. To rebuild everything from scratch, run all
steps in order.

> **Not included in the GitHub repository:** the two raw corpus embedding files
> `dt_compare/rag/corpus_embeddings.jsonl` (295 MB) and
> `Missing_features/.../dt_compare_missing_features_miss1/rag/corpus_embeddings.jsonl` (364 MB)
> are larger than GitHub's 100 MB file limit. You only need them to **rebuild** the
> FAISS index (`2.05b`). Retrieval (`2.05c`–`2.05e`) works with the included
> `corpus.index`. To recreate them, run step 8.3 (a small OpenAI embedding cost).

```powershell
# run from the CIC_RAG_XGB_LLM folder
$ROOT = (Get-Location).Path
$P1 = "Code_Base\Unmissing_features\8_categories(decision tree + LLM)\Part1(Decision trees training + Path Extraction+Serialization)"
$P2 = "Code_Base\Unmissing_features\8_categories(decision tree + LLM)\Part2(Prompt formation + GPT_Response + Evaluation)\dt_compare_gpt-3.5-turbo-16k"
$DC = "$ROOT\$P2\dt_compare"
```

**8.1 — Paths from both XGBoost models** (optional; outputs are included)

```powershell
python "$P1\script\dt_17.py"            # optional retrain
python "$P1\script\dt_2.py"
cd $P1                                    # must run from the Part1(...) folder
python script\path_search_revised_1.py   # -> processed\1_5000.csv
python script\path_search_revised_2.py   # -> processed\2_5000.csv
cd $ROOT
copy "$P1\processed\*_5000.csv" "$DC\input\"
```

**8.2 — Integrate and select the disagreement rows** (run from the `dt_compare_gpt-3.5-turbo-16k` folder)

```powershell
cd $P2
python dt_compare\1.0-file_check.py
python dt_compare\1.1-input_file_integration.py
python dt_compare\2.0-file_prep.py       # -> dt_compare\matching_predictions.json
cd $ROOT
```

**8.3 — Build the RAG corpus + FAISS index** (one-time)

```powershell
python "$DC\2.05a-rag_prepare_corpus.py"           # -> rag\corpus_requests.jsonl, corpus_metadata.json
cd Code_Base
python parallel_request.py "$DC\rag\corpus_requests.jsonl" "$DC\rag\corpus_embeddings.jsonl" `
    --model text-embedding-3-small --base-url https://api.openai.com/v1
cd $ROOT
python "$DC\2.05b-rag_build_index.py"              # -> rag\corpus.index
```

**8.4 — Retrieve similar cases for each disagreement**

```powershell
python "$DC\2.05c-rag_prepare_queries.py"          # -> rag\query_requests.jsonl
cd Code_Base
python parallel_request.py "$DC\rag\query_requests.jsonl" "$DC\rag\query_embeddings.jsonl" `
    --model text-embedding-3-small --base-url https://api.openai.com/v1
cd $ROOT
python "$DC\2.05d-rag_retrieve.py"                 # -> matching_predictions_with_rag.json (top-3)
```

**8.5 — Build RAG-augmented prompts and ask the LLM**

```powershell
cd $P2
python dt_compare\2.1-file_prep.py      # -> analysis_input_with_prob.jsonl   (with confidence)
python dt_compare\2.2-file_prep.py      # -> analysis_input_without_prob.jsonl
cd "$ROOT\Code_Base"
python parallel_request.py "$DC\analysis_input_with_prob.jsonl" "$DC\analysis_input_with_prob_results.jsonl" `
    --model gpt-3.5-turbo-16k --base-url https://api.openai.com/v1
python parallel_request.py "$DC\analysis_input_without_prob.jsonl" "$DC\analysis_input_without_prob_results.jsonl" `
    --model gpt-3.5-turbo-16k --base-url https://api.openai.com/v1
#   local model instead:  --model llama3.1:8b --base-url http://localhost:11434/v1 --max-requests-per-minute 30
cd $ROOT
```

**8.6 — Evaluate RAG vs. no-RAG**

```powershell
python "$DC\2.05e-rag_evaluate.py"
```

Prints accuracy / macro precision / recall / F1 for the RAG run (with and without
confidence scores) next to the saved no-RAG baseline in `dt_compare\baseline_no_rag\`,
and writes `dt_compare\output\data_with_prob.json` / `data_without_prob.json`.

> If your `.env` says `OPENAI_API_KEY=ollama` but you want OpenAI embeddings, add
> `--api-key sk-your-real-key` to the `parallel_request.py` embedding commands.

---

## Step 9 (optional) — Missing-features experiment

`Code_Base/Missing_features/` repeats the experiment with 1 / 3 / 5 / 7 features
randomly removed. `dt_compare_missing_features_miss1` also has its own RAG scripts
(`2.05a` … `2.05d`).

```powershell
$M1 = "Code_Base\Missing_features\Part1(Decision trees training + Path Extraction+Serialization)"
$M2 = "Code_Base\Missing_features\Part2(Prompt formation + GPT_Response + Evaluation)"
$MD = "$ROOT\$M2\dt_compare_missing_features_miss1"

# 1. paths with a missing feature (notebooks; fix absolute paths inside them first)
cd "$M1\script"
jupyter nbconvert --to notebook --execute find_paths_1.ipynb --output find_paths_1.ipynb
jupyter nbconvert --to notebook --execute find_paths_2.ipynb --output find_paths_2.ipynb
cd $ROOT
copy "$M1\missing_feature\1_missing\dt_*_1_missing.json" "$MD\input\"

# 2. prompts (run from the Part2(...) folder)
cd $M2
python dt_compare_missing_features_miss1\0.0-file_integration.py
python dt_compare_missing_features_miss1\1.1-input_file_integration.py
python dt_compare_missing_features_miss1\2.0-file_prep.py
cd $ROOT

# 2b. optional RAG for this branch: 2.05a -> embeddings -> 2.05b -> 2.05c -> embeddings -> 2.05d
#     (same pattern as Step 8.3 / 8.4, using the files in $MD\rag\)

# 3. LLM
cd Code_Base
python parallel_request.py "$MD\output\analysis_input.jsonl" "$MD\output\analysis_input_results.jsonl" --model llama3.1:8b
cd $ROOT

# 4. evaluate
cd $M2
python dt_compare_missing_features_miss1\2.1-file_integration.py
python dt_compare_missing_features_miss1\2.2-file_integration.py
python dt_compare_missing_features_miss1\3.0-evaluation.py
cd $ROOT
```

Change `random.sample(all_features, 1)` in both notebooks to drop more features, and
use the matching `miss3` / `miss5` / `miss7` folder. `1.2-rep.py` / `1.3-rep.py` are
retry helpers — skip them on a fresh run.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `FileNotFoundError` with `C:\Users\khush\...` in the path | Step 2 not done. |
| `FileNotFoundError: dt_compare/input/...` | The `1.0`–`2.4` scripts must be run from the `dt_compare_gpt-3.5-turbo-16k` folder as `python dt_compare\<script>.py`. |
| `FileNotFoundError: source/combined_test.csv` | Run `path_search_revised_*.py` from the `Part1(...)` folder. |
| `AssertionError` in `2.05d-rag_retrieve.py` | The number of query embeddings doesn't match `matching_predictions.json` — re-run 2.05c and its embedding call. |
| `ModuleNotFoundError: faiss` | `pip install faiss-cpu==1.15.0` (included in requirements.txt). |
| `401 Unauthorized` on embeddings | Embeddings use OpenAI — put a real key in `.env` or pass `--api-key`. |
| `ConnectionRefusedError` on port 11434 | Ollama not running — `ollama serve`. |
| `model 'xxx' not found` | `ollama list`; use the exact name. |
| `--backend` / `--model` mismatch (401/404) | Ollama models need `--backend ollama`; `gpt-*` need `--backend openai`. |
| Numbers don't change between runs | `test_sample_xgb.py` resumed from a saved file — add `--refresh`. |
| `Server disconnected` with Ollama | Lower `--max-requests-per-minute`; set `OLLAMA_NUM_PARALLEL=1`. |
| `pip` fails on `pywinpty` (Mac/Linux) | Remove that line from `requirements.txt`. |
| `JSONDecodeError` on a `.jsonl` | File created with a BOM — create JSONL with Python, not PowerShell `Set-Content`. |
| `UnicodeEncodeError` | Use PowerShell / Windows Terminal, not `cmd.exe`. |
