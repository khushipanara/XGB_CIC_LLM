"""
RAG step 1/4 - build the retrieval corpus.

Reads the two trees' serialized-path CSVs (input/1_5000.csv, input/2_5000.csv)
and turns every row's natural-language path description (the `path` column -
despite the name, `search_string` holds the raw "if (...) then class:" rule
string, not the natural-language text; `path` is what 2.1/2.2-file_prep.py
already send to the LLM as Path_Description) into a corpus document tagged
with its ground-truth label. Writes:
  - rag/corpus_metadata.json   one entry per document, same order as the embedding requests
  - rag/corpus_requests.jsonl  one json-encoded text string per line, ready for parallel_request.py

Corpus includes all 5,000 rows from both trees (10,000 docs), including the
584 disagreement rows. Two variants were tried and rejected empirically:
excluding disagreement rows from this text-embedding corpus (retrieval
accuracy dropped 46%->24%), and switching to raw-feature k-NN instead of text
embeddings (46%->32%). Both underperformed this simpler, unfiltered version,
most likely because text-embedding-3-small on these templated sentences
("On a scale from Level 1 to Level X, ... is level Y") matches on sentence
structure more than semantic content, so filtering the corpus by "cleanliness"
doesn't move the needle the way it would for a content-sensitive embedding.

Next step: from Code_Base/, run
  python parallel_request.py "<this folder>/rag/corpus_requests.jsonl" "<this folder>/rag/corpus_embeddings.jsonl" --model text-embedding-3-small
then run 2.05b-rag_build_index.py.
"""
import json
import os
import pandas as pd

HERE = os.path.dirname(__file__)
RAG_DIR = os.path.join(HERE, 'rag')
os.makedirs(RAG_DIR, exist_ok=True)

df1 = pd.read_csv(os.path.join(HERE, 'input', '1_5000.csv'))
df2 = pd.read_csv(os.path.join(HERE, 'input', '2_5000.csv'))

corpus_metadata = []
for tree_num, df in [(1, df1), (2, df2)]:
    for row in df.index:
        corpus_metadata.append({
            "row": int(row),
            "tree": tree_num,
            "label": df.loc[row, 'label'],
            "prediction": df.loc[row, 'prediction'],
            "text": df.loc[row, 'path'],
        })

with open(os.path.join(RAG_DIR, 'corpus_metadata.json'), 'w') as f:
    json.dump(corpus_metadata, f, indent=2)

with open(os.path.join(RAG_DIR, 'corpus_requests.jsonl'), 'w') as f:
    for doc in corpus_metadata:
        f.write(json.dumps(doc['text']) + '\n')

print(f"Wrote {len(corpus_metadata)} corpus documents to rag/corpus_metadata.json and rag/corpus_requests.jsonl")
