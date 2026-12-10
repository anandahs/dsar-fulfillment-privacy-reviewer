"""RAG over the policy rules: finds the 3 best rules for a question. Everything runs on this machine.

    1. Indexing  (once, on the first search):  every rule in data/policies is stored twice, by meaning and by exact words
    2. Searching (every time):  meaning search + word search -> merge (RRF) -> rerank -> best 3

The design follows returns_agent_with_evals/retrieval.py. Qdrant runs in memory, so there is nothing to start, and the
index is always built from the current policy files.
"""
from __future__ import annotations

import os
import threading
from functools import lru_cache
from pathlib import Path

os.environ.setdefault("FASTEMBED_CACHE_PATH", str(Path(__file__).resolve().parent.parent.parent / ".cache" / "fastembed"))

from fastembed.rerank.cross_encoder import TextCrossEncoder  # noqa: E402  (after the cache path is set)
from qdrant_client import QdrantClient, models  # noqa: E402

from mcp_servers.privacy_tools.citations import load_rules  # noqa: E402

COLLECTION = "policies"
PREFETCH = 10        # candidates taken from each search
RRF_K = 60
TOP_K = 3            # rules returned
search_lock = threading.Lock()                                   # the models are not safe to use from two threads


# Turns text into a "meaning" vector: "hide the reporting record" matches "suspicious activity report"
def by_meaning(text):
    return models.Document(text=text, model="BAAI/bge-small-en-v1.5")


# Turns text into a "words" vector (BM25): "SAR" matches only passages that contain "SAR"
def by_words(text):
    return models.Document(text=text, model="Qdrant/bm25")


# ======================================== 1. INDEXING

# Builds the in-memory index once and keeps it. The models load here, on the first search.
@lru_cache(maxsize=1)
def get_qdrant():

    # Step 1: create an empty collection that can hold both kinds of vectors
    qdrant = QdrantClient(":memory:")
    qdrant.create_collection(
        COLLECTION,
        vectors_config={"meaning": models.VectorParams(size=384, distance=models.Distance.COSINE)},
        sparse_vectors_config={"words": models.SparseVectorParams(modifier=models.Modifier.IDF)},
    )

    # Step 2: store each rule with its two vectors, and keep the rule id and text with it
    for number, (rule_id, rule) in enumerate(sorted(load_rules().items())):
        point = models.PointStruct(
            id=number,
            vector={"meaning": by_meaning(rule["text"]), "words": by_words(rule["text"])},
            payload={"rule_id": rule_id, "text": rule["text"]},
        )
        qdrant.upsert(COLLECTION, [point])
    return qdrant


# Scores how well a passage answers a question. Loaded on first use.
@lru_cache(maxsize=1)
def get_reranker():
    return TextCrossEncoder("Xenova/ms-marco-MiniLM-L-6-v2")


# ======================================== 2. SEARCHING

# Steps 1 to 3: the best 10 rules after merging the meaning search and the word search
def merged_top_10(query):

    # Step 1: search by meaning (10 results)
    meaning_search = models.Prefetch(query=by_meaning(query), using="meaning", limit=PREFETCH)

    # Step 2: search by exact words (10 results)
    words_search = models.Prefetch(query=by_words(query), using="words", limit=PREFETCH)

    # Step 3: Qdrant runs both searches first ("prefetch"), then merges them into one top 10 with RRF
    result = get_qdrant().query_points(
        COLLECTION,
        prefetch=[meaning_search, words_search],
        query=models.RrfQuery(rrf=models.Rrf(k=RRF_K)),          # RRF: a rule ranked high in both lists comes first
        limit=PREFETCH,
    )
    return [point.payload for point in result.points]


# Step 4: rerank. Gives each of the 10 a score for how well it answers the question, highest first
def rerank(query, candidates):
    scores = list(get_reranker().rerank(query, [rule["text"] for rule in candidates]))
    scored = [(float(scores[i]), candidates[i]) for i in range(len(candidates))]
    scored.sort(key=lambda pair: pair[0], reverse=True)
    return scored


# Both orders, for the demo: "merged" is the order before reranking, "reranked" the order after it
def search_steps(query):
    with search_lock:
        merged = merged_top_10(query)
        return {"merged": merged, "reranked": rerank(query, merged)}


# Step 5: the 3 best rules, as the tool returns them
def search(query):
    best = search_steps(query)["reranked"][:TOP_K]
    return [{"rule_id": rule["rule_id"], "text": rule["text"], "score": score} for score, rule in best]
