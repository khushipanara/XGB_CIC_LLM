# RAG pipeline — before / after

## BEFORE RAG (original pipeline)

```
Part1 (decision trees)
  Tree1, Tree2 walk each of 5,000 test samples
        │
        ▼
processed/1_5000.csv, 2_5000.csv   (path, prediction, confidence per tree)
        │
        ▼
1.1-input_file_integration.py  →  integrated_data.json  (merge both trees per row)
        │
        ▼
2.0-file_prep.py  →  matching_predictions.json
        (keep ONLY the 584 rows where Tree1 ≠ Tree2 — the rest are auto-classified
         by tree agreement, no LLM involved)
        │
        ▼
2.1-file_prep.py (with confidence)  /  2.2-file_prep.py (without confidence)
        →  builds the GPT prompt from ONLY:
             • Path_1 + Prediction_1 (+ Confidence_1)
             • Path_2 + Prediction_2 (+ Confidence_2)
        →  analysis_input_with_prob.jsonl / analysis_input_without_prob.jsonl
        │
        ▼
parallel_request.py --model gpt-3.5-turbo-16k
        →  analysis_input_*_results.jsonl
        │
        ▼
2.3 / 2.4-file_integration.py  →  updated_matching_predictions_*.json
        │
        ▼
3.0-evaluation.py  →  accuracy / F1 / confusion matrix
```

Inputs to the LLM per sample: **2 things** — Tree1's path+prediction(+confidence), Tree2's path+prediction(+confidence).

## AFTER RAG (current pipeline)

Everything above is unchanged except **one new block inserted between `2.0-file_prep.py` and `2.1`/`2.2-file_prep.py`**, plus a one-time offline corpus build:

```
Part1 (decision trees)                                    [unchanged]
        │
        ▼
processed/1_5000.csv, 2_5000.csv                           [unchanged]
        │
        ├──────────────────────────────────────┐
        │                                       │
        ▼                                       ▼
1.1-input_file_integration.py          2.05a-rag_prepare_corpus.py
   → integrated_data.json                → all 10,000 (5,000 × 2 trees) path
        │                                   descriptions + labels
        ▼                                       │
2.0-file_prep.py                                ▼
   → matching_predictions.json          parallel_request.py --model
     (584 disagreement rows)              text-embedding-3-small
        │                                       │
        │                                       ▼
        │                              2.05b-rag_build_index.py
        │                                → rag/corpus.index  (FAISS)
        │                                       │
        └──────────────┬────────────────────────┘
                        ▼
              2.05c-rag_prepare_queries.py
                (for each of the 584 disagreement rows, combine
                 both trees' path text into one query)
                        │
                        ▼
              parallel_request.py --model text-embedding-3-small
                        │
                        ▼
              2.05d-rag_retrieve.py
                (FAISS top-3 nearest neighbors per query, excluding
                 the sample's own row)
                        │
                        ▼
              matching_predictions_with_rag.json
                (= matching_predictions.json + "Retrieved_Examples":
                 3 similar historical cases + their confirmed label)
                        │
                        ▼
        2.1-file_prep.py (with confidence)  /  2.2-file_prep.py (without confidence)
                →  builds the GPT prompt from:
                     • Path_1 + Prediction_1 (+ Confidence_1)
                     • Path_2 + Prediction_2 (+ Confidence_2)
                     • 3 retrieved similar cases + their labels   ← NEW
                →  analysis_input_with_prob.jsonl / analysis_input_without_prob.jsonl
                        │
                        ▼
              parallel_request.py --model gpt-3.5-turbo-16k        [unchanged]
                        │
                        ▼
              2.3 / 2.4-file_integration.py                        [unchanged]
                        │
                        ▼
              3.0-evaluation.py  /  2.05e-rag_evaluate.py           [unchanged / new comparison]
```

Inputs to the LLM per sample: **3 things** — Tree1's path+prediction(+confidence), Tree2's path+prediction(+confidence), **+ 3 retrieved similar historical cases with their confirmed traffic type**.

The only thing that changed in the prompt itself is one appended paragraph before "Path from first_tree..." — everything else (system prompt, both tree paths, downstream parsing/evaluation) is byte-for-byte the same as before.

## Results (gpt-3.5-turbo-16k, 584 disagreement samples)

| Scenario | Baseline (no RAG) | RAG-augmented | Change |
|---|---|---|---|
| With confidence score — accuracy (584-sample subset) | 60.79% | 52.05% | −8.7 pts |
| With confidence score — F1 (macro) | 62.18% | 57.76% | −4.4 pts |
| Without confidence score — accuracy (584-sample subset) | 44.69% | 48.29% | +3.6 pts |
| Without confidence score — F1 (macro) | 41.85% | 49.71% | +7.9 pts |
| **With confidence score — full 5,000-sample pipeline** | **78.60%** | **77.58%** | **−1.0 pt** |
| **Without confidence score — full 5,000-sample pipeline** | **76.72%** | **77.14%** | **+0.4 pts** |

Root cause of the mixed result: retrieved "similar historical cases" match ground truth only ~46% of the time. When the LLM already has a strong signal (confidence scores), that noisy extra context tends to drag it off a correct answer more often than it helps. When it doesn't have that strong signal, the same noisy context is a net positive. Two attempts to raise retrieval quality (excluding the disagreement rows from the corpus; switching from text-embedding to raw-feature k-NN) both made the proxy metric worse (24% and 32% respectively), likely because these 584 samples are, by definition, a class-boundary region where nearest-neighbor retrieval struggles for the same structural reason the two trees disagree there.
