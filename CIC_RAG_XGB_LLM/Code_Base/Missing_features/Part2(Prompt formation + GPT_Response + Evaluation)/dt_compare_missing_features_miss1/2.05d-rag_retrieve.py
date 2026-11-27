"""
RAG step 4/4 - retrieve similar historical cases for each disagreement-analog
sample (missing-features variant).

Writes rag/retrieved_by_row.json: {row_index: [{"description", "label"}, ...]}.
This is a SEPARATE side file, not merged into matching_integrated_data.json -
that file's entries are plain lists (not dicts), and downstream scripts
(2.1/2.2-file_integration.py) rely on appending gpt_choice/gpt_reason at fixed
list positions, so inserting a new field there would shift those positions
and silently break the eval pipeline. 2.0-file_prep.py loads this side file
directly by row index instead.

Run this after 2.05c-rag_prepare_queries.py and the parallel_request.py
embedding call on rag/query_requests.jsonl.
"""
import json
import os
import numpy as np
import faiss

TOP_K = 3
SEARCH_BUFFER = TOP_K + 5  # extra candidates so we can drop self-matches and still have TOP_K left

HERE = os.path.dirname(__file__)
RAG_DIR = os.path.join(HERE, 'rag')

with open(os.path.join(HERE, 'input', 'matching_integrated_data.json')) as f:
    matching_integrated_data = json.load(f)

with open(os.path.join(RAG_DIR, 'corpus_metadata.json')) as f:
    corpus_metadata = json.load(f)

embeddings = []
with open(os.path.join(RAG_DIR, 'query_embeddings.jsonl')) as f:
    for line in f:
        embeddings.append(json.loads(line))

assert len(embeddings) == len(matching_integrated_data), (
    f"Got {len(embeddings)} query embeddings but {len(matching_integrated_data)} disagreement samples - "
    "did the embedding call fail for some rows?"
)

query_vectors = np.array(embeddings, dtype='float32')
faiss.normalize_L2(query_vectors)

index = faiss.read_index(os.path.join(RAG_DIR, 'corpus.index'))
scores, indices = index.search(query_vectors, SEARCH_BUFFER)

retrieved_by_row = {}
for (row_index, label, trees), entry_scores, entry_indices in zip(matching_integrated_data, scores, indices):
    retrieved = []
    for score, doc_idx in zip(entry_scores, entry_indices):
        if doc_idx < 0:
            continue
        doc = corpus_metadata[doc_idx]
        if doc['row'] == row_index:
            continue  # skip the sample's own paths (present for both trees)
        retrieved.append({
            "description": doc['text'],
            "label": doc['label'],
            "similarity": float(score),
        })
        if len(retrieved) == TOP_K:
            break
    retrieved_by_row[row_index] = retrieved

with open(os.path.join(RAG_DIR, 'retrieved_by_row.json'), 'w') as f:
    json.dump(retrieved_by_row, f, indent=2)

print(f"Attached retrieved examples to {len(retrieved_by_row)} entries -> rag/retrieved_by_row.json")
