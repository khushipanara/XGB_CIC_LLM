"""
RAG step 2/4 - build the FAISS index from the corpus embeddings (missing-features variant).

parallel_request.py sorts its output by task_id and strips the task_id before
writing (see inplace_sort_jsonl in parallel_request.py), so each line of
rag/corpus_embeddings.jsonl is just the embedding vector, already in the same
order as corpus_requests.jsonl / corpus_metadata.json.
"""
import json
import os
import numpy as np
import faiss

HERE = os.path.dirname(__file__)
RAG_DIR = os.path.join(HERE, 'rag')

with open(os.path.join(RAG_DIR, 'corpus_metadata.json')) as f:
    corpus_metadata = json.load(f)

embeddings = []
with open(os.path.join(RAG_DIR, 'corpus_embeddings.jsonl')) as f:
    for line in f:
        embeddings.append(json.loads(line))

assert len(embeddings) == len(corpus_metadata), (
    f"Got {len(embeddings)} embeddings but {len(corpus_metadata)} corpus documents - "
    "did the embedding call fail for some rows?"
)

vectors = np.array(embeddings, dtype='float32')
faiss.normalize_L2(vectors)

index = faiss.IndexFlatIP(vectors.shape[1])
index.add(vectors)
faiss.write_index(index, os.path.join(RAG_DIR, 'corpus.index'))

print(f"Built FAISS index with {index.ntotal} vectors (dim={vectors.shape[1]}) -> rag/corpus.index")
