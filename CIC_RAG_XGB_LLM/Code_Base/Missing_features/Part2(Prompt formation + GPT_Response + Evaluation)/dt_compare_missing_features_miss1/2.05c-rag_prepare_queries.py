"""
RAG step 3/4 - build query embedding requests for the 1,152 disagreement-analog
samples (missing-features variant).

For each entry in input/matching_integrated_data.json, combine every path
description from both trees (there can be more than one per tree, since a
missing feature can send a sample down multiple possible branches) into a
single query text. Writes rag/query_requests.jsonl in the same order as
matching_integrated_data.json, ready for parallel_request.py.

Next step: from Code_Base/, run
  python parallel_request.py "<this folder>/rag/query_requests.jsonl" "<this folder>/rag/query_embeddings.jsonl" --model text-embedding-3-small
then run 2.05d-rag_retrieve.py.
"""
import json
import os

HERE = os.path.dirname(__file__)
RAG_DIR = os.path.join(HERE, 'rag')
os.makedirs(RAG_DIR, exist_ok=True)

with open(os.path.join(HERE, 'input', 'matching_integrated_data.json')) as f:
    matching_integrated_data = json.load(f)

with open(os.path.join(RAG_DIR, 'query_requests.jsonl'), 'w') as f:
    for row_index, label, trees in matching_integrated_data:
        descriptions = [path[1] for paths in trees.values() for path in paths]
        query_text = ' '.join(descriptions)
        f.write(json.dumps(query_text) + '\n')

print(f"Wrote {len(matching_integrated_data)} query requests to rag/query_requests.jsonl")
