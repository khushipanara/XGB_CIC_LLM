# Setup Guide — CIC_XGB_LLM (XGBoost + LLM, CICIoT2023)

Step-by-step instructions to run this project on a new machine. Commands are for
**Windows PowerShell**; Mac/Linux equivalents are given where they differ.

---

## Prerequisites

- **Python 3.11** (tested with 3.11.9) — https://www.python.org/downloads/
- **One** LLM back-end:
  - **Ollama** (free, local) — https://ollama.com — recommended, or
  - an **OpenAI API key** (for `gpt-3.5-turbo`)
- ~5 GB free disk (dataset CSVs + Ollama model), 16 GB RAM recommended

---

## Step 1 — Get the project

Copy or unzip the whole `CIC_XGB_LLM` folder. **Keep the folder structure and file
names exactly as they are** — scripts locate data relative to these folders.

```powershell
cd <where-you-put-it>\CIC_XGB_LLM
```

---

## Step 2 — Fix the hard-coded paths (required)

Several scripts contain absolute paths from the original author's machine, e.g.

```
C:\Users\khush\sem_2\RA-2026\XGBoost-model\CIC_XGB_LLM\...
```

Replace that prefix with the location of **your** copy. The quickest way is
VS Code → **Edit → Replace in Files** (`Ctrl+Shift+H`), restricted to `*.py`:

| Find | Replace with (example) |
|---|---|
| `C:\Users\khush\sem_2\RA-2026\XGBoost-model\CIC_XGB_LLM` | `D:\Projects\CIC_XGB_LLM` |
| `C:\\Users\\khush\\sem_2\\RA-2026\\XGBoost-model\\CIC_XGB_LLM` | `D:\\Projects\\CIC_XGB_LLM` |

(The second row is the same path written with double back-slashes, which some files use.)

Files that need it:

| File | Line(s) | What it points to |
|---|---|---|
| `Code_Base/test_sample_xgb.py` | 113, 119 | training/test CSV folder and `.env` — **needed for the main run** |
| `Code_Base/Unmissing_features/8_categories(decision tree + LLM)/Part1(...)/script/dt_17.py` | 25, 139 | training CSV / output |
| `.../script/dt_2.py` | 26, 145 | training CSV / output |
| `.../script/path_search_revised_1.py` | 2509, 2537 | test CSV / output CSV |
| `.../script/path_search_revised_2.py` | 1856 | test CSV / output CSV |

These older helper scripts point to a **different, earlier project folder**
(`...\CIC_RF_LLM\...`). Change them to this folder only if you want to use them:
`test_sample_gpt.py` (75, 78, 80), `test_single_sample.py` (25, 31, 36),
`view_results.py` (8–13), `Missing_features/Part1(...)/script/find_paths_1.py` (52),
`find_paths_2.py` (1535), and the `find_paths_1/2.ipynb` notebooks.

On Mac/Linux, use forward-slash paths, e.g. `/home/you/CIC_XGB_LLM/Code_Base/...`.

---

## Step 3 — Create a virtual environment and install packages

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Mac / Linux:
```bash
python3.11 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

> On Mac/Linux, remove the line `pywinpty==3.0.5` from `requirements.txt` first —
> it is a Windows-only package.

---

## Step 4 — Configure the LLM back-end

Copy the example file and fill it in:

```powershell
copy .env.example Code_Base\.env
```

`Code_Base/.env` should contain **one** of:

```ini
# Option A — local Ollama (free)
OPENAI_API_KEY=ollama

# Option B — OpenAI
OPENAI_API_KEY=sk-your-real-key
```

**If you use Ollama:**

```powershell
# install from https://ollama.com, then:
ollama pull llama3.1:8b
ollama pull mistral:7b      # optional
ollama pull qwen2.5:7b      # optional
Invoke-RestMethod http://localhost:11434/v1/models    # should list the models
```
(Mac/Linux: `curl http://localhost:11434/v1/models`.) If the check fails, run
`ollama serve` in a separate window and leave it open.

> Never commit or share your `.env` file — it holds your API key.

---

## Step 5 — Quick demo (one sample, end to end)

```powershell
cd Code_Base
python test_sample_xgb.py --index 42 --model llama3.1:8b
```

What happens: both XGBoost models are trained (~1 min), sample 42 is classified,
both representative paths are printed, the LLM gives its answer and reasoning, and
the result is saved to `results/results_cic_xgb_llama3.1_8b.json`.

With OpenAI instead:
```powershell
python test_sample_xgb.py --index 42 --model gpt-3.5-turbo --backend openai
```

---

## Step 6 — Full evaluation run (reproduces the README results)

From `Code_Base/`:

```powershell
python test_sample_xgb.py --runs 500 --model llama3.1:8b
python test_sample_xgb.py --runs 500 --model mistral:7b
python test_sample_xgb.py --runs 500 --model qwen2.5:7b
python test_sample_xgb.py --runs 500 --model gpt-3.5-turbo --backend openai
```

| Option | Meaning |
|---|---|
| `--index N` | run one specific test sample |
| `--runs N` | run N seeded samples (same rows every time — use the **same N for every model**) |
| `--all` | run the whole test set |
| `--model NAME` | LLM name (`llama3.1:8b`, `mistral:7b`, `qwen2.5:7b`, `gpt-3.5-turbo`) |
| `--backend ollama\|openai` | default `ollama` |
| `--refresh` | ignore saved results and start over |

Runs are **resumable**: results are written after every sample, so an interrupted
run continues where it stopped. Each model writes its own file in `results/`.

At the end the script prints accuracy, macro precision/recall/F1, the confusion
matrix, and how often the two models agreed. Expected (500 samples):

| LLM | Accuracy | F1 (macro) |
|---|---|---|
| llama3.1:8b | ~0.910 | ~0.910 |
| mistral:7b | ~0.906 | ~0.905 |
| qwen2.5:7b | ~0.904 | ~0.904 |
| gpt-3.5-turbo | ~0.904 | ~0.903 |

Small differences (±0.5%) between machines are normal — LLMs are not perfectly
deterministic even at temperature 0.

---

## Step 7 — View saved results (no LLM calls)

From `Code_Base/`:

```powershell
python view_results_all.py results/results_cic_xgb_llama3.1_8b.json
python view_results_all.py results/results_cic_xgb_mistral_7b.json
python view_results_all.py results/results_cic_xgb_qwen2.5_7b.json
python view_results_all.py results/results_cic_xgb_gpt-3.5-turbo.json
```

Prints the model used, overall metrics, per-class report, sample predictions with
LLM reasoning, and the worst errors.

---

## Step 8 (optional) — Step-by-step pipeline

The single script above covers the whole experiment. The original multi-script
pipeline is still available if you want each stage's files on disk.
(Complete Step 2's path fixes for `dt_17.py`, `dt_2.py` and `path_search_revised_*.py` first.)

### A. All features present

```powershell
# run from the CIC_XGB_LLM folder
$P1  = "Code_Base\Unmissing_features\8_categories(decision tree + LLM)\Part1(Decision trees training + Path Extraction+Serialization)"
$P2  = "Code_Base\Unmissing_features\8_categories(decision tree + LLM)\Part2(Prompt formation + GPT_Response + Evaluation)\dt_compare_gpt-3.5-turbo-16k"
$ROOT = (Get-Location).Path

# 1. (optional) retrain the two XGBoost models
python "$P1\script\dt_17.py"
python "$P1\script\dt_2.py"

# 2. extract + serialize paths  -> $P1\processed\1_5000.csv and 2_5000.csv
#    (must be run from the Part1(...) folder — they use source\ and processed\ relative paths)
cd $P1
python script\path_search_revised_1.py
python script\path_search_revised_2.py
cd $ROOT

# 3. copy them to where Part 2 expects them
copy "$P1\processed\1_5000.csv" "$P2\dt_compare\input\"
copy "$P1\processed\2_5000.csv" "$P2\dt_compare\input\"

# 4. build prompts — these scripts MUST be run from the dt_compare_gpt-3.5-turbo-16k folder
cd $P2
python dt_compare\1.0-file_check.py
python dt_compare\1.1-input_file_integration.py
python dt_compare\2.0-file_prep.py      # keeps only rows where the two models disagree
python dt_compare\2.1-file_prep.py      # -> dt_compare\analysis_input_with_prob.jsonl
python dt_compare\2.2-file_prep.py      # -> dt_compare\analysis_input_without_prob.jsonl

# 5. send prompts to the LLM (run from Code_Base)
cd "$ROOT\Code_Base"
$DC = "$ROOT\$P2\dt_compare"
python parallel_request.py "$DC\analysis_input_without_prob.jsonl" "$DC\analysis_input_without_prob_results.jsonl" `
    --model llama3.1:8b --base-url http://localhost:11434/v1 --max-requests-per-minute 30
#   OpenAI instead:  --model gpt-3.5-turbo --base-url https://api.openai.com/v1
#   repeat with analysis_input_with_prob.jsonl -> analysis_input_with_prob_results.jsonl

# 6. evaluate (again from the dt_compare_gpt-3.5-turbo-16k folder)
cd "$ROOT\$P2"
python dt_compare\2.3-file_integration.py
python dt_compare\2.4-file_integration.py
python dt_compare\3.0-evaluation.py
cd $ROOT
```

The evaluation scripts default to the **without-confidence** variant. For the
with-confidence variant, edit the file names inside `2.3`, `2.4` and `3.0`
(`without_prob` → `with_prob`).

### B. Missing features (robustness test)

```powershell
$M1 = "Code_Base\Missing_features\Part1(Decision trees training + Path Extraction+Serialization)"
$M2 = "Code_Base\Missing_features\Part2(Prompt formation + GPT_Response + Evaluation)"

# 1. extract paths with 1 random feature removed (Jupyter notebooks)
cd "$M1\script"
jupyter nbconvert --to notebook --execute find_paths_1.ipynb --output find_paths_1.ipynb
jupyter nbconvert --to notebook --execute find_paths_2.ipynb --output find_paths_2.ipynb
cd $ROOT
#    -> $M1\missing_feature\1_missing\dt_1_1_missing.json, dt_2_1_missing.json
copy "$M1\missing_feature\1_missing\dt_*_1_missing.json" "$M2\dt_compare_missing_features_miss1\input\"

# 2. build prompts — run from the Part2(...) folder
cd $M2
python dt_compare_missing_features_miss1\0.0-file_integration.py
python dt_compare_missing_features_miss1\1.1-input_file_integration.py
python dt_compare_missing_features_miss1\2.0-file_prep.py   # -> ...miss1\output\analysis_input.jsonl

# 3. LLM
cd "$ROOT\Code_Base"
$O = "$ROOT\$M2\dt_compare_missing_features_miss1\output"
python parallel_request.py "$O\analysis_input.jsonl" "$O\analysis_input_results.jsonl" --model llama3.1:8b

# 4. evaluate
cd "$ROOT\$M2"
python dt_compare_missing_features_miss1\2.1-file_integration.py
python dt_compare_missing_features_miss1\2.2-file_integration.py
python dt_compare_missing_features_miss1\3.0-evaluation.py
cd $ROOT
```

- To drop more features, change `selected_features = random.sample(all_features, 1)`
  in both notebooks, and use the matching `miss3` / `miss5` / `miss7` folder.
- The notebooks contain absolute paths to the original machine — fix them like in Step 2.
- `1.2-rep.py` / `1.3-rep.py` are retry helpers for failed API calls; skip them on a fresh run.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `FileNotFoundError: ...second_50000.csv` or `...\.env` | Step 2 not done — the absolute paths still point to the original machine. |
| Path contains `CIC_RF_LLM` / `GBM-model` | You are running an older helper script; use `test_sample_xgb.py`, or fix that file's paths (Step 2). |
| `ConnectionRefusedError` / `Connection error` on port 11434 | Ollama is not running — start `ollama serve`. |
| `model 'xxx' not found` (404) | Run `ollama list` and pass the exact name to `--model`. |
| `401 Unauthorized` | You used `--backend openai` with `OPENAI_API_KEY=ollama`, or the key is wrong / out of credit. |
| OpenAI model name with Ollama (or vice versa) | `--backend` and `--model` must match: Ollama models ↔ `--backend ollama`, `gpt-*` ↔ `--backend openai`. |
| `Models agreed` ≈ 100% | The two XGBoost models are identical — lower `FEATURE_FRACTION` in `test_sample_xgb.py`. |
| Numbers differ from a previous run with the same `--runs` | The run resumed from an old results file — add `--refresh`. |
| `pip install` fails on `pywinpty` (Mac/Linux) | Delete that line from `requirements.txt`. |
| `JSONDecodeError` on a `.jsonl` file | The file was created with a BOM (e.g. PowerShell `Set-Content`). Always create JSONL from Python. |
| `UnicodeEncodeError` when printing | Use PowerShell or Windows Terminal (UTF-8), not old `cmd.exe`. |
| `Server disconnected` during `parallel_request.py` | Local model overloaded — lower `--max-requests-per-minute`, set `OLLAMA_NUM_PARALLEL=1`. |
| Notebook kernel not found | `python -m ipykernel install --user --name venv --display-name "venv"` and select it. |
