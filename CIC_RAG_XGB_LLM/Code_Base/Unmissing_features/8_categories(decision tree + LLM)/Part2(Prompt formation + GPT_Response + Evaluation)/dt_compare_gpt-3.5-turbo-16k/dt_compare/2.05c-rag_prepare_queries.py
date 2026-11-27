"""
RAG step 3/4 - build the query embedding requests for the disagreement samples.

For every sample in dt_compare/matching_predictions.json (the rows where the two
trees disagree - these are the only ones that ever reach the LLM), look up both
trees' natural-language path descriptions (the `path` column - see the note in
2.05a-rag_prepare_corpus.py about the misleading column names) by Row and
combine them into a single query text. Writes rag/query_requests.jsonl in the
same order as matching_predictions.json, ready for parallel_request.py.

Next step: from Code_Base/, run
  python parallel_request.py "<this folder>/rag/query_requests.jsonl" "<this folder>/rag/query_embeddings.jsonl" --model text-embedding-3-small
then run 2.05d-rag_retrieve.py.
"""
import json
import os
import pandas as pd

HERE = os.path.dirname(__file__)
RAG_DIR = os.path.join(HERE, 'rag')
os.makedirs(RAG_DIR, exist_ok=True)

df1 = pd.read_csv(os.path.join(HERE, 'input', '1_5000.csv'))
df2 = pd.read_csv(os.path.join(HERE, 'input', '2_5000.csv'))

with open(os.path.join(HERE, 'matching_predictions.json')) as f:
    matching_predictions = json.load(f)

with open(os.path.join(RAG_DIR, 'query_requests.jsonl'), 'w') as f:
    for entry in matching_predictions:
        row = entry['Row']
        query_text = df1.loc[row, 'path'] + ' ' + df2.loc[row, 'path']
        f.write(json.dumps(query_text) + '\n')

print(f"Wrote {len(matching_predictions)} query requests to rag/query_requests.jsonl")
