"""Tests for batched ChromaDB fingerprint writes.

One upsert() call per row measured ~340ms/call against a real PersistentClient
on this machine — for a detect run with hundreds of malicious rows that adds
minutes of wall time for no benefit, since Chroma's upsert already accepts
batched ids/documents/metadatas. add_fingerprints_batch must issue exactly one
underlying call for the whole batch.
"""

from pathlib import Path

from nids.config import Config
from nids.store import Store


def _cfg(tmp_path: Path) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
    )


def test_add_fingerprints_batch_issues_one_upsert_call(tmp_path, monkeypatch):
    store = Store(_cfg(tmp_path))
    col = store._ensure_chroma()
    if col is None:
        return  # chromadb not installed in this environment — nothing to test

    calls = []
    monkeypatch.setattr(col, "upsert", lambda **kw: calls.append(kw))

    store.add_fingerprints_batch(
        ids=["a", "b"],
        texts=["GET /x", "GET /y"],
        metadatas=[{"ip": "1.1.1.1"}, {"ip": "2.2.2.2"}],
    )

    assert len(calls) == 1
    assert calls[0]["ids"] == ["a", "b"]
    assert calls[0]["documents"] == ["GET /x", "GET /y"]
    assert calls[0]["metadatas"] == [{"ip": "1.1.1.1"}, {"ip": "2.2.2.2"}]


def test_add_fingerprints_batch_empty_is_noop(tmp_path):
    store = Store(_cfg(tmp_path))
    store.add_fingerprints_batch(ids=[], texts=[], metadatas=[])  # must not raise


def test_add_fingerprints_batch_findable_by_similarity(tmp_path):
    store = Store(_cfg(tmp_path))
    if store._ensure_chroma() is None:
        return
    store.add_fingerprints_batch(
        ids=["evt-1"], texts=["GET /admin/config.php status=404 ua=sqlmap"],
        metadatas=[{"ip": "9.9.9.9", "reason": "rf"}],
    )
    hits = store.similar_fingerprints("GET /admin/config.php status=404 ua=sqlmap")
    assert hits and hits[0]["metadata"]["ip"] == "9.9.9.9"
