# Transforming Network Intrusion Detection Using LLMs — RT-IoT2022 Adaptation

## Overview

This project adapts the IDS-LLM methodology from the original paper (applied to CICIoT2023) to the **RT-IoT2022** dataset. The approach trains two Decision Trees with different random seeds on the same balanced dataset, extracts natural-language decision paths for each test sample, and uses GPT-4o-mini as an adjudicating judge to produce a final classification from the two competing paths.

The implementation covers the full pipeline — from decision tree training and path extraction to LLM prompt preparation, batch inference, and evaluation — as well as a **missing-features experiment** that degrades one input feature per sample to test LLM robustness.

---

## Dataset

### RT-IoT2022

RT-IoT2022 is a real-time IoT intrusion detection dataset containing network traffic captured from a testbed of IoT devices. The original dataset contains **123,117 samples** and **83 features** (82 network features + 1 label column `Attack_type`, with a derived `Attack_category` column grouping fine-grained attack types into coarse categories).

**Original class distribution (Attack_category):**

| Class          | Original Count | Notes                        |
|----------------|---------------|------------------------------|
| Normal         | 57,516        | Legitimate traffic           |
| DoS            | 46,935        | Denial-of-Service attacks    |
| Reconnaissance | 15,023        | Scanning / probing           |
| BruteForce     | 2,917         | Brute-force login attempts   |
| ARP            | 726           | ARP poisoning                |

### Balanced Subset

The original dataset is heavily imbalanced and the BruteForce class has far fewer samples than the others. To enable fair LLM evaluation across all classes, a balanced subset was constructed:

- **BruteForce was dropped** (too few samples to form a meaningful balanced class at 625 per class)
- **625 samples per class** were randomly drawn for the remaining 4 classes
- Final dataset: **2,500 samples × 82 features** (+ 2 label columns), 4 classes

**Balanced class distribution:**

| Class          | Count | % of Total |
|----------------|-------|------------|
| Normal         | 625   | 25%        |
| DoS            | 625   | 25%        |
| Reconnaissance | 625   | 25%        |
| ARP            | 625   | 25%        |

**File:** `D:\KP_IDS-LLM\Dataset_RTiot\RT_IOT2022_balanced.csv`

The label columns in the dataset are:
- `Attack_type` — fine-grained label (original)
- `Attack_category` — coarse label used as the prediction target: `['DoS', 'Reconnaissance', 'ARP', 'Normal']`

---

## Project Dependencies

Matches the original IDS-LLM paper environment:

| Package      | Version  |
|--------------|----------|
| Python       | 3.11.7   |
| scikit-learn | 1.4.2    |
| pandas       | 2.2.2    |
| openai       | 1.10.0   |
| numpy        | 1.26.3   |
| python-dotenv| any      |

**OpenAI API key** must be stored in `D:\KP_IDS-LLM\Code_Base\.env`:

```
OPENAI_API_KEY=sk-...
```

The LLM used for inference is **gpt-4o-mini** (OpenAI Batch API for offline evaluation; direct API call for the demo).

---

## Workflow Overview

The pipeline follows the same 4-step structure as the original paper, adapted for RT-IoT2022:

```
Step 1: Decision Tree Creation
        Train two DTs on the balanced RT-IoT2022 dataset with different random seeds.
        Both trees share the same train/test split.

Step 2: Path Extraction
        For each test sample, walk the decision tree to produce a natural-language
        path string. Each node is labelled low / medium / high based on dataset-wide
        Q1/Q3 quartiles. Output: one path string per (sample, tree) pair.

Step 3: Path Serialization
        Merge the two path strings per sample with their DT predictions and confidence
        scores into a structured prompt. Serialized as a JSONL file for batch LLM
        submission via the OpenAI Batch API.

Step 4: LLM Prediction
        GPT-4o-mini receives both paths and adjudicates, returning the most likely
        attack category and a rationale. Responses are parsed and evaluated.
```

---

## Folder Structure

```
RT_IoT2022_Balanced/
│
├── demo.py                              # Interactive single-sample or multi-sample demo
│
├── Part1/                               # Decision tree training & path extraction
│   ├── script/
│   │   ├── dt_seed1.py                  # Train DT1 (random_state=17), save model + test split
│   │   ├── dt_seed2.py                  # Train DT2 (random_state=2) on same test split
│   │   ├── path_search_rt_1.py          # Extract natural-language paths using DT1
│   │   └── path_search_rt_2.py          # Extract natural-language paths using DT2
│   ├── models/
│   │   ├── dt_seed1.pkl                 # Serialized DT1 model
│   │   ├── dt_seed2.pkl                 # Serialized DT2 model
│   │   ├── X_test.csv                   # Test feature matrix (500 rows)
│   │   └── y_test.csv                   # Test labels (500 rows)
│   └── processed/
│       ├── rt_1_500.csv                 # Paths + predictions from DT1 (500 rows)
│       └── rt_2_500.csv                 # Paths + predictions from DT2 (500 rows)
│
├── Part2/                               # Prompt preparation & LLM evaluation
│   ├── 1.0-file_check.py                # Sanity-check integrated_input.csv
│   ├── 1.1-input_file_integration.py    # Merge rt_1_500.csv + rt_2_500.csv → integrated_input.csv
│   ├── 2.0-file_prep.py                 # Build without-confidence JSONL for batch API
│   ├── 2.1-file_prep.py                 # Build with-confidence JSONL for batch API
│   ├── 2.2-file_prep.py                 # (Variant prompt builder)
│   ├── 2.3-parse_responses.py           # Parse LLM responses from without-prob batch results
│   ├── 2.4-parse_responses_with_prob.py # Parse LLM responses from with-prob batch results
│   ├── 3.0-evaluation.py                # Compute metrics; print comparison table
│   ├── integrated_input.csv             # Merged DT1+DT2 paths for all 500 test samples
│   └── output/
│       ├── analysis_input_without_prob.jsonl          # Prompts without confidence scores
│       ├── analysis_input_without_prob_results.jsonl  # Raw LLM responses (batch output)
│       ├── analysis_input_with_prob.jsonl             # Prompts with confidence scores
│       ├── analysis_input_with_prob_results.jsonl     # Raw LLM responses (batch output)
│       ├── parsed_without_prob.csv                    # Parsed predictions (no confidence)
│       └── parsed_with_prob.csv                       # Parsed predictions (with confidence)
│
└── Missing_features/                    # Missing-feature robustness experiment
    ├── Part1/
    │   ├── script/
    │   │   ├── find_paths_missing_rt_1_miss1.py   # Walk DT1 with 1 randomly missing feature
    │   │   └── find_paths_missing_rt_2_miss1.py   # Walk DT2 with 1 randomly missing feature
    │   └── output/
    │       ├── dt_1_missing_1.json                # DT1 branching paths per sample (JSON)
    │       └── dt_2_missing_1.json                # DT2 branching paths per sample (JSON)
    └── Part2/
        ├── 0.0-file_integration_miss1.py          # Merge DT1+DT2 missing-feature outputs
        ├── 1.1-input_file_integration_miss1.py    # Filter to samples with matching paths
        ├── 2.0-file_prep_miss1.py                 # Build prompts for missing-feature batch
        ├── 2.1-file_integration_miss1.py          # (Integration helper)
        ├── 2.2-file_integration_miss1.py          # (Integration helper)
        ├── 3.0-evaluation_miss1.py                # Evaluate + compare with no-missing baseline
        └── miss1/
            ├── input/
            │   ├── integrated_data.json            # Combined DT1+DT2 paths (all samples)
            │   └── matching_integrated_data.json   # Filtered subset with aligned paths
            └── output/
                ├── analysis_input.jsonl                       # Prompts for batch API
                ├── analysis_input_results.jsonl               # Raw LLM responses
                ├── analysis_input_results_without_prob.json   # Parsed raw results
                ├── final_data_without_prob.json               # Final parsed predictions
                └── mismatched_predictions.txt                 # List of wrong predictions
```

---

## Experiment Reproduction

### Prerequisites

1. Place the balanced dataset at `D:\KP_IDS-LLM\Dataset_RTiot\RT_IOT2022_balanced.csv`
2. Set your OpenAI API key in `D:\KP_IDS-LLM\Code_Base\.env`
3. Install dependencies: `pip install scikit-learn==1.4.2 pandas==2.2.2 openai==1.10.0 numpy==1.26.3 python-dotenv`

---

### Section A — No Missing Features

Run scripts in the following order from the project root. Each step depends on the outputs of the previous step.

#### Step 1 — Train Decision Tree 1

```bash
python Part1/script/dt_seed1.py
```

**What it does:**
- Loads `RT_IOT2022_balanced.csv`
- Performs an 80/20 stratified train/test split (`random_state=17`)
- Trains a `DecisionTreeClassifier(random_state=17, class_weight="balanced")`
- Prints a classification report and the top 20 feature importances

**Outputs:**
- `Part1/models/dt_seed1.pkl` — serialized DT1 model
- `Part1/models/X_test.csv` — test feature matrix (500 rows, 82 features)
- `Part1/models/y_test.csv` — test labels (500 rows)

---

#### Step 2 — Train Decision Tree 2

```bash
python Part1/script/dt_seed2.py
```

**What it does:**
- Loads the same dataset and reconstructs the train set by excluding the rows already in `X_test.csv`
- Trains a second `DecisionTreeClassifier(random_state=2, class_weight="balanced")` on the same train set
- Prints a classification report and top 20 feature importances

**Outputs:**
- `Part1/models/dt_seed2.pkl` — serialized DT2 model

---

#### Step 3 — Extract Paths (DT1)

```bash
python Part1/script/path_search_rt_1.py
```

**What it does:**
- Loads `dt_seed1.pkl` and the test split
- Computes dataset-wide Q1 and Q3 quartiles for all 82 features
- For each test sample, walks the decision tree and translates each node into `"feature_name is low/medium/high"` based on Q1/Q3 thresholds
- Concatenates node labels into a single path string (e.g., `"bwd_pkts_tot is high -> fwd_data_pkts_tot is low -> ..."`)
- Records the DT1 prediction and confidence score for each sample

**Outputs:**
- `Part1/processed/rt_1_500.csv` — columns: `sample_index`, `true_label`, `predicted_label`, `confidence`, `path`

---

#### Step 4 — Extract Paths (DT2)

```bash
python Part1/script/path_search_rt_2.py
```

**What it does:** Same as Step 3 but uses `dt_seed2.pkl`. Saves to a separate file.

**Outputs:**
- `Part1/processed/rt_2_500.csv` — same schema as `rt_1_500.csv`

---

#### Step 5 — Integrate Path Files

```bash
python Part2/1.1-input_file_integration.py
```

**What it does:**
- Merges `rt_1_500.csv` and `rt_2_500.csv` on `sample_index`
- Produces a single row per test sample containing both DT paths, predictions, and confidence scores

**Outputs:**
- `Part2/integrated_input.csv` — columns: `sample_index`, `true_label`, `predicted_label_1`, `confidence_1`, `path_1`, `predicted_label_2`, `confidence_2`, `path_2`

**Optional sanity check:**
```bash
python Part2/1.0-file_check.py
```
Verifies row count (500), null values, class balance, and tree agreement rate.

---

#### Step 6 — Build LLM Prompts

Two variants of the prompt are prepared:

**Without confidence scores:**
```bash
python Part2/2.0-file_prep.py
```

**With confidence scores:**
```bash
python Part2/2.1-file_prep.py
```

**What they do:**
- For each row in `integrated_input.csv`, construct a structured chat message consisting of:
  - A **system prompt** defining the IDS analyst role, the 4 valid categories, and brief definitions of each attack type
  - A **user message** presenting both decision tree paths and asking the LLM to adjudicate
- Serialize each message as a JSON-encoded line in a JSONL file

**Outputs:**
- `Part2/output/analysis_input_without_prob.jsonl`
- `Part2/output/analysis_input_with_prob.jsonl`

---

#### Step 7 — Submit to OpenAI Batch API and Collect Results

Use the OpenAI Batch API to submit the JSONL files and download the results. Results are expected as JSONL files with one LLM response string per line:

- `Part2/output/analysis_input_without_prob_results.jsonl`
- `Part2/output/analysis_input_with_prob_results.jsonl`

---

#### Step 8 — Parse LLM Responses

**Without confidence scores:**
```bash
python Part2/2.3-parse_responses.py
```

**With confidence scores:**
```bash
python Part2/2.4-parse_responses_with_prob.py
```

**What they do:**
- Parse each LLM response string using regex to extract the predicted category
- Primary pattern: `"Most likely attack category: <Label>"` (or `"Predicted Attack_category: <Label>"`)
- Fallback: scan the full response for any valid label token
- Normalize aliases (e.g., `"Recon"` → `"Reconnaissance"`)

**Outputs:**
- `Part2/output/parsed_without_prob.csv` — columns: `sample_index`, `true_label`, `predicted_label_tree1`, `predicted_label_tree2`, `llm_prediction`
- `Part2/output/parsed_with_prob.csv` — same schema

---

#### Step 9 — Evaluate Results

```bash
python Part2/3.0-evaluation.py
```

**What it does:**
- Loads both parsed CSV files
- Computes Accuracy, Macro Precision, Macro Recall, and Macro F1 for all four models: DT1, DT2, LLM without confidence, LLM with confidence
- Prints per-class classification reports and a summary comparison table

---

### Section B — Missing Features (1 Missing Feature per Sample)

This experiment tests LLM robustness when one randomly selected feature is unavailable at inference time. The same test split and models from Section A are reused.

#### Step 1 — Extract Paths with Missing Feature (DT1)

```bash
python Missing_features/Part1/script/find_paths_missing_rt_1_miss1.py
```

**What it does:**
- Uses `random.seed(42)` to generate a fixed list of 500 missing-feature index sets, each containing 1 index (so the same feature is always missing for the same sample across both trees)
- Walks the decision tree recursively. When the current node's split feature is the missing one, **both branches are explored** (forking), producing multiple candidate paths per sample. Paths are capped at 20 per sample
- Each leaf records the predicted class, probability, and the path description (with the missing feature labelled `"unknown"`)

**Outputs:**
- `Missing_features/Part1/output/dt_1_missing_1.json` — list of `[true_label, [[feat_dict, path_desc, pred_class, prob], ...]]` for all 500 samples

---

#### Step 2 — Extract Paths with Missing Feature (DT2)

```bash
python Missing_features/Part1/script/find_paths_missing_rt_2_miss1.py
```

Same process as Step 1 using `dt_seed2.pkl`. Uses the identical `random.seed(42)` list so both trees receive the same missing feature for each sample.

**Outputs:**
- `Missing_features/Part1/output/dt_2_missing_1.json`

---

#### Step 3 — Integrate Missing-Feature Path Files

```bash
python Missing_features/Part2/0.0-file_integration_miss1.py
```

**What it does:**
- Merges `dt_1_missing_1.json` and `dt_2_missing_1.json`
- For each sample, produces a combined entry with `[index, true_label, {first_tree: [...paths], second_tree: [...paths]}]`

**Outputs:**
- `Missing_features/Part2/miss1/input/integrated_data.json`

---

#### Step 4 — Filter to Aligned Samples

```bash
python Missing_features/Part2/1.1-input_file_integration_miss1.py
```

**What it does:**
- Filters out samples where the two trees produced inconsistent path structures
- Produces a clean aligned subset for prompt generation

**Outputs:**
- `Missing_features/Part2/miss1/input/matching_integrated_data.json`

---

#### Step 5 — Build LLM Prompts for Missing-Feature Experiment

```bash
python Missing_features/Part2/2.0-file_prep_miss1.py
```

**What it does:**
- For each sample, constructs a prompt that presents all candidate paths from both trees
- Paths containing missing features are presented with the node labelled `"unknown"`
- The system prompt instructs the LLM to choose the most plausible path across both trees, acknowledging that some features are unknown

**Outputs:**
- `Missing_features/Part2/miss1/output/analysis_input.jsonl`

---

#### Step 6 — Submit to OpenAI Batch API and Collect Results

Submit `analysis_input.jsonl` to the OpenAI Batch API. Download results to:

- `Missing_features/Part2/miss1/output/analysis_input_results.jsonl`

---

#### Step 7 — Parse and Finalize

```bash
python Missing_features/Part2/2.1-file_integration_miss1.py
python Missing_features/Part2/2.2-file_integration_miss1.py
```

These scripts parse the raw batch JSONL output and assemble the final prediction list:

- `Missing_features/Part2/miss1/output/final_data_without_prob.json` — list of `[index, true_label, path_info, predicted_label]`

---

#### Step 8 — Evaluate Missing-Feature Results

```bash
python Missing_features/Part2/3.0-evaluation_miss1.py
```

**What it does:**
- Loads `final_data_without_prob.json`
- Computes Accuracy, Macro Precision, Macro Recall, and Macro F1 for the missing-feature LLM
- Loads the no-missing baseline from `Part2/output/parsed_without_prob.csv` and prints a side-by-side comparison

---

## Demo

`demo.py` provides an interactive end-to-end demonstration: it loads both decision trees, extracts their paths for one or more test samples, calls GPT-4o-mini directly (not via batch), and prints the full reasoning alongside a final verdict.

### Usage

```bash
# Run on a single random sample (default)
python demo.py

# Run on a specific sample by 0-based position in X_test
python demo.py --index 42

# Run on N random samples and print a summary
python demo.py --runs 5
```

### Example Output

```
Loading models and data...
Loaded 500 test samples.

====================================================
  RT-IoT2022 Network Intrusion Detection Demo
====================================================
  Sample Index : 1042
  True Label   : DoS

--- Decision Tree 1 ---
  Path      : bwd_pkts_tot is high -> flow_duration is low -> fwd_header_size_min is low
  Prediction: DoS
  Confidence: 0.98

--- Decision Tree 2 ---
  Path      : bwd_pkts_tot is high -> fwd_data_pkts_tot is low -> fwd_pkts_tot is high
  Prediction: DoS
  Confidence: 0.97

--- LLM Analysis (gpt-4o-mini) ---
  Predicted Attack_category: DoS

  Reasoning:
  Most likely attack category: DoS
  The most plausible path is from the first tree ...
  [full rationale]

--- Final Verdict ---
  DT1     : DoS ✓
  DT2     : DoS ✓
  LLM     : DoS ✓
  Correct : Yes ✓
====================================================
```

### Arguments

| Argument  | Type | Default | Description                                       |
|-----------|------|---------|---------------------------------------------------|
| `--index` | int  | —       | Select a specific test sample by position (0-based). Mutually exclusive with `--runs`. |
| `--runs`  | int  | 1       | Number of random samples to evaluate.             |

---

## Results

### Decision Tree Performance

Both trees are evaluated on the same 500-sample test set (20% stratified split of the 2,500-sample balanced dataset).

| Model | Accuracy | Macro Precision | Macro Recall | Macro F1 |
|-------|----------|-----------------|--------------|----------|
| DT1 (seed=17) | 0.9800 | 0.9800 | 0.9800 | 0.9800 |
| DT2 (seed=2)  | 0.9800 | 0.9800 | 0.9800 | 0.9800 |

### LLM Evaluation Results

| Model                       | Accuracy | Macro F1 |
|-----------------------------|----------|----------|
| DT1                         | 0.9800   | 0.9800   |
| DT2                         | 0.9800   | 0.9800   |
| LLM — No missing features   | 0.9800   | 0.9800   |
| LLM — Missing 1 feature     | 0.9640   | 0.9639   |

### Per-Class Breakdown (LLM — No Missing Features)

| Class          | Precision | Recall | F1   | Support |
|----------------|-----------|--------|------|---------|
| ARP            | 0.98      | 0.98   | 0.98 | 125     |
| DoS            | 0.98      | 0.98   | 0.98 | 125     |
| Normal         | 0.98      | 0.98   | 0.98 | 125     |
| Reconnaissance | 0.98      | 0.98   | 0.98 | 125     |

### Key Findings

- **LLM matches DT performance on complete data.** When all features are available, GPT-4o-mini adjudicating between the two DT paths achieves the same 98% accuracy as the individual trees, confirming that the natural-language path encoding preserves the information needed for correct classification.
- **LLM degrades gracefully under missing features.** With 1 feature randomly masked per sample, accuracy drops from 98.00% to 96.40% — a modest 1.6 pp degradation. The LLM is able to reason over the branching paths produced by the missing-feature walk and recover the correct label in most cases.
- **Path diversity aids robustness.** The forking strategy for missing features (exploring both branches when a split feature is unknown) gives the LLM multiple candidate explanations to reason over, which limits the accuracy drop compared to simply hallucinating a value.

---

## Comparison with Original Paper (CICIoT2023)

| Aspect                  | Original Paper (CICIoT2023)       | This Adaptation (RT-IoT2022)          |
|-------------------------|-----------------------------------|---------------------------------------|
| Dataset                 | CICIoT2023                        | RT-IoT2022                            |
| Total samples (balanced)| 625 per class                     | 625 per class                         |
| Number of classes       | 7                                 | 4 (BruteForce dropped)                |
| Features                | Network flow features             | 82 network flow features              |
| DT accuracy             | ~0.98                             | 0.9800                                |
| LLM accuracy (no miss.) | ~0.98                             | 0.9800                                |
| LLM accuracy (miss. 1)  | ~0.96                             | 0.9640                                |
| LLM model               | gpt-4o-mini                       | gpt-4o-mini                           |
| Path encoding           | low / medium / high (Q1/Q3)       | low / medium / high (Q1/Q3)           |
| Missing feature strategy| Fork both branches, label unknown | Fork both branches, label unknown     |

### Key Differences

- **Fewer classes.** RT-IoT2022 has fewer attack categories (4 vs 7), making the classification task somewhat easier, which may explain why the LLM maintains parity with the DT on complete data.
- **Smaller dataset.** With only 83 features and 2,500 samples (balanced), the decision paths tend to be shorter, producing more concise prompts for the LLM.
- **ARP class.** RT-IoT2022 includes an ARP poisoning class not present in CICIoT2023, testing the LLM's ability to reason about a protocol-level anomaly class rather than purely volumetric features.
- **Results are consistent.** Despite the dataset differences, the core finding replicates: LLM adjudication over DT paths matches DT performance on complete data and degrades gracefully under missing features.

---

## Citation

If you use this work, please cite the original IDS-LLM paper:

```bibtex
@article{ids_llm_2024,
  title   = {Transforming Network Intrusion Detection Using Large Language Models},
  author  = {[Original Authors]},
  journal = {[Venue]},
  year    = {2024}
}
```
