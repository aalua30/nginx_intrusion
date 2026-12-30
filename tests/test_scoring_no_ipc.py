"""Scoring a request must not create multiprocessing locks.

With n_jobs=-1, every predict call made joblib build a thread pool, and
Python's ThreadPool creates a real multiprocessing lock. On Linux under
Python 3.14 that is a named POSIX semaphore in /dev/shm, created and removed
per scored request by `watch`. When /dev/shm entries were removed from
outside the process, cleanup failed with "FileNotFoundError ... in
multiprocessing/synchronize.py _cleanup" on the console.
"""

from __future__ import annotations

import multiprocessing.synchronize as synchronize

import pytest

from nids.detector import Detector
from nids.models import RateDetector, load_models, train_models
from nids.store import Store
from tests.test_observe_only import _cfg, _entry, _traffic


def _training():
    """Normal traffic plus SQLi probes, so the forest has an attack class.

    Without one, rf_scores() returns zeros and never reaches the forest, and
    the lock this file guards against is never created.
    """
    probes = [_entry(f"10.9.0.{i % 4}", "/App/Report.aspx?id=1' OR '1'='1", 700000 + i, 500)
              for i in range(40)]
    return _traffic() + probes


@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    base = tmp_path_factory.mktemp("trained")
    cfg = _cfg(base)
    store = Store(cfg)
    train_models(_training(), cfg, store)
    models = load_models(store, cfg)
    assert 1 in list(models.rf.classes_)
    return cfg, store, models


def test_loaded_forests_score_with_one_job(loaded):
    _, _, models = loaded
    assert models.rf.n_jobs == 1
    assert models.iso.n_jobs == 1


SCORE_IN_FRESH_PROCESS = r"""
import json, sys
import multiprocessing.synchronize as synchronize
sys.path.insert(0, sys.argv[1])
created = []
real = synchronize.SemLock.__init__
def spy(self, *a, **kw):
    created.append(type(self).__name__)
    return real(self, *a, **kw)
synchronize.SemLock.__init__ = spy

from tests.test_observe_only import _cfg, _entry, _traffic
from tests.test_scoring_no_ipc import _training
from pathlib import Path
from nids.detector import Detector
from nids.models import RateDetector, load_models
from nids.store import Store
cfg = _cfg(Path(sys.argv[2]))
store = Store(cfg)
det = Detector(load_models(store, cfg), store, cfg, RateDetector(cfg))
traffic = _training()
det.evaluate(traffic)
for e in traffic[:5]:
    det.evaluate_stream(_entry(e.ip, e.path, 900000), traffic[:3])
print(json.dumps(created))
"""


def test_scoring_creates_no_multiprocessing_locks(loaded):
    """As `watch` runs: a fresh process that loads the bundle and scores.

    Run in a subprocess because training in this process already started
    joblib's pool, which would hide the per-call locks.
    """
    import json
    import subprocess
    import sys
    from pathlib import Path

    cfg, _, _ = loaded
    root = Path(__file__).resolve().parent.parent
    out = subprocess.run(
        [sys.executable, "-c", SCORE_IN_FRESH_PROCESS, str(root), str(cfg.data_dir)],
        capture_output=True, text=True, timeout=300, cwd=root,
    )
    assert out.returncode == 0, out.stderr[-2000:]
    assert json.loads(out.stdout.strip().splitlines()[-1]) == []
