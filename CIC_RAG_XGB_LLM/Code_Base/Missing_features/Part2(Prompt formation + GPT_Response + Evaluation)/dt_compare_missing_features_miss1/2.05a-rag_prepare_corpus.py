"""
RAG step 1/4 - build the retrieval corpus (missing-features variant).

Reads input/integrated_data.json (all 5,000 test samples; entries are
[row_index, label, {"first_tree": [...], "second_tree": [...]}], where each
tree's path list can have MULTIPLE entries because a missing feature can send
a sample down more than one possible branch). Flattens every individual
path's natural-language description across both trees into a corpus document
tagged with the row's ground-truth label. Writes:
  - rag/corpus_metadata.json   one entry per document, same order as the embedding requests
  - rag/corpus_requests.jsonl  one json-encoded text string per line, ready for parallel_request.py

Uses the full, unfiltered 5,000-row corpus (not excluding the 1,152
disagreement-analog rows) - for the Unmissing_features RAG pipeline,
excluding those rows from the corpus made retrieval quality WORSE, not
better, so this doesn't repeat that filtering here.

Next step: from Code_Base/, run
  python parallel_request.py "<this folder>/rag/corpus_requests.jsonl" "<this folder>/rag/corpus_embeddings.jsonl" --model text-embedding-3-small
then run 2.05b-rag_build_index.py.
"""
import json
import os

HERE = os.path.dirname(__file__)
RAG_DIR = os.path.join(HERE, 'rag')
os.makedirs(RAG_DIR, exist_ok=True)

with open(os.path.join(HERE, 'input', 'integrated_data.json')) as f:
    integrated_data = json.load(f)

corpus_metadata = []
for row_index, label, trees in integrated_data:
    for tree_name, paths in trees.items():
        for path in paths:
            _features, description, prediction, _probability = path
            corpus_metadata.append({
                "row": row_index,
                "tree": tree_name,
                "label": label,
                "prediction": prediction,
                "text": description,
            })

with open(os.path.join(RAG_DIR, 'corpus_metadata.json'), 'w') as f:
    json.dump(corpus_metadata, f, indent=2)

with open(os.path.join(RAG_DIR, 'corpus_requests.jsonl'), 'w') as f:
    for doc in corpus_metadata:
        f.write(json.dumps(doc['text']) + '\n')

print(f"Wrote {len(corpus_metadata)} corpus documents to rag/corpus_metadata.json and rag/corpus_requests.jsonl")
