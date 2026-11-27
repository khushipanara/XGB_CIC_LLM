# XGB_CIC_LLM — XGBoost + LLM Intrusion Detection on CICIoT2023

Two versions of the same explainable intrusion-detection pipeline on the
CICIoT2023 dataset (8 traffic classes). In both, two XGBoost models explain their
predictions as plain-language decision paths, and a Large Language Model (local
Ollama or OpenAI GPT) makes the final call and gives its reasoning.

| Folder | What it is | Start here |
|---|---|---|
| [`CIC_XGB_LLM/`](CIC_XGB_LLM) | XGBoost + LLM | [README](CIC_XGB_LLM/README.md) · [SETUP](CIC_XGB_LLM/SETUP.md) |
| [`CIC_RAG_XGB_LLM/`](CIC_RAG_XGB_LLM) | XGBoost + **RAG** (FAISS + OpenAI embeddings) + LLM | [README](CIC_RAG_XGB_LLM/README.md) · [SETUP](CIC_RAG_XGB_LLM/SETUP.md) |

Each folder is a self-contained project with its own `requirements.txt`,
`.env.example`, data, and saved results. Follow that folder's SETUP.md from start
to finish.

> The two raw `rag/corpus_embeddings.jsonl` files in CIC_RAG_XGB_LLM are not in this
> repository (each is over GitHub's 100 MB limit). The prebuilt FAISS indexes are
> included. See CIC_RAG_XGB_LLM/SETUP.md, Step 8, to regenerate the embeddings.
