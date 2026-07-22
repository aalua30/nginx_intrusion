"""A lightweight, deterministic embedding for request fingerprints.

ChromaDB's default embedding downloads and runs a ~80 MB ONNX transformer, which
adds ~50 s of startup and a heavy dependency — far too much for short, highly
structured fingerprints like ``GET /probe/N.php status=404 ua=Mozilla``.

This hashing embedding maps character 3-grams into a fixed-dimension, L2-normed
vector. It needs no model download, is instant, and is fully deterministic
across processes (uses ``hashlib``, not the salted built-in ``hash``), so the
persisted vector store stays consistent between runs. Cosine similarity over
these vectors is more than enough to cluster structurally-similar attack probes.
"""

from __future__ import annotations

import hashlib
import math
from typing import Sequence


class HashEmbedding:
    def __init__(self, dim: int = 256):
        self.dim = dim

    @staticmethod
    def name() -> str:
        return "nids-hash"

    @staticmethod
    def is_legacy() -> bool:
        # Use the modern (config-based) EmbeddingFunction contract.
        return False

    @staticmethod
    def default_space() -> str:
        return "cosine"

    @staticmethod
    def supported_spaces() -> list[str]:
        return ["cosine", "l2", "ip"]

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        for tok in str(text).lower().split():
            padded = f"  {tok}  "
            for i in range(len(padded) - 2):
                gram = padded[i : i + 3]
                h = int(hashlib.md5(gram.encode()).hexdigest(), 16) % self.dim
                vec[h] += 1.0
        norm = math.sqrt(sum(x * x for x in vec)) or 1.0
        return [x / norm for x in vec]

    def __call__(self, input: Sequence[str]) -> list[list[float]]:
        return [self._embed_one(t) for t in input]

    # ChromaDB 1.5's EmbeddingFunction protocol calls these on the query/add
    # paths; both delegate to __call__.
    def embed_documents(self, input: Sequence[str]) -> list[list[float]]:
        return self(input)

    def embed_query(self, input: Sequence[str]) -> list[list[float]]:
        return self(input)

    # Required so ChromaDB can persist/rebuild the collection's EF config.
    def get_config(self) -> dict:
        return {"dim": self.dim}

    @classmethod
    def build_from_config(cls, config: dict) -> "HashEmbedding":
        return cls(**config)
