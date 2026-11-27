"""
RAG step 4/4 - retrieve similar historical cases and merge them into matching_predictions.

For each disagreement sample, searches the FAISS corpus index for the most
similar past samples (by natural-language path description) and keeps the
top TOP_K, excluding any corpus document that came from the same Row (a
sample's own path is always in the corpus and would otherwise just retrieve
itself). Writes matching_predictions_with_rag.json with an added
"Retrieved_Examples" field per entry - this is what 2.1/2.2-file_prep.py
now read from.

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

with open(os.path.join(HERE, 'matching_predictions.json')) as f:
    matching_predictions = json.load(f)

with open(os.path.join(RAG_DIR, 'corpus_metadata.json')) as f:
    corpus_metadata = json.load(f)

# parallel_request.py sorts its output by task_id and strips the task_id before
# writing (see inplace_sort_jsonl), so each line here is just the embedding
# vector, already in the same order as query_requests.jsonl / matching_predictions.json
embeddings = []
with open(os.path.join(RAG_DIR, 'query_embeddings.jsonl')) as f:
    for line in f:
        embeddings.append(json.loads(line))

assert len(embeddings) == len(matching_predictions), (
    f"Got {len(embeddings)} query embeddings but {len(matching_predictions)} disagreement samples - "
    "did the embedding call fail for some rows?"
)

query_vectors = np.array(embeddings, dtype='float32')
faiss.normalize_L2(query_vectors)

index = faiss.read_index(os.path.join(RAG_DIR, 'corpus.index'))
scores, indices = index.search(query_vectors, SEARCH_BUFFER)

for entry, entry_scores, entry_indices in zip(matching_predictions, scores, indices):
    own_row = entry['Row']
    retrieved = []
    for score, doc_idx in zip(entry_scores, entry_indices):
        if doc_idx < 0:
            continue
        doc = corpus_metadata[doc_idx]
        if doc['row'] == own_row:
            continue  # skip the sample's own path (present for both trees)
        retrieved.append({
            "description": doc['text'],
            "label": doc['label'],
            "similarity": float(score),
        })
        if len(retrieved) == TOP_K:
            break
    entry['Retrieved_Examples'] = retrieved

with open(os.path.join(HERE, 'matching_predictions_with_rag.json'), 'w') as f:
    json.dump(matching_predictions, f, indent=4)

print(f"Attached retrieved examples to {len(matching_predictions)} entries -> matching_predictions_with_rag.json")
