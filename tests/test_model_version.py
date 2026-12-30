"""A model saved by one scikit-learn version must not load silently under another.

scikit-learn does not promise that an estimator pickled by one version scores
the same under another; it only warns, in a long multi-line message, and
carries on. In production a `pip install -r requirements.txt` moved the venv
from 1.9.0 to 1.10.0 under a model trained with 1.9.0. These tests pin the
replacement behaviour: one clear line naming both versions and the fix, a
`health` problem Wazuh can alert on, and a requirements pin that matches the
interpreter the tests run under.
"""

from __future__ import annotations

import json
import re
import warnings
from pathlib import Path

import joblib
import numpy as np
import pytest
import sklearn
import sklearn.base
from sklearn.ensemble import IsolationForest
from sklearn.exceptions import InconsistentVersionWarning

from nids.behavior import BehaviorModel, load_behavior
from nids.config import Config
from nids.health import health_checks, run_health
from nids.model_version import (
    SKLEARN_VERSION,
    load_checked,
    model_version_checks,
    mismatch_message,
)
from nids.models import Models, load_models
from nids.siem import EventLog
from nids.store import Store

ROOT = Path(__file__).resolve().parent.parent
OLD = "0.0.1"


def _cfg(tmp_path):
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", nginx_bin="no-such-nginx-binary",
        reference_logs=(),
    )


@pytest.fixture
def env(tmp_path):
    EventLog._shared.clear()
    cfg = _cfg(tmp_path)
    cfg.model_dir.mkdir(parents=True, exist_ok=True)
    store = Store(cfg)
    yield cfg, store
    store.close()
    EventLog._shared.clear()


def _iso():
    return IsolationForest(n_estimators=3, random_state=0).fit(np.zeros((4, 2)))


def _dump(obj, path, monkeypatch, version):
    """Pickle ``obj`` as if scikit-learn ``version`` had saved it."""
    with monkeypatch.context() as m:
        m.setattr(sklearn.base, "__version__", version)
        joblib.dump(obj, path)


def _bundle():
    iso = _iso()
    return Models(rf=iso, iso=iso, feature_names=["a", "b"])


# ------------------------------------------------------------------ loading

def test_load_checked_reports_the_version_that_saved_the_file(tmp_path, monkeypatch):
    path = tmp_path / "m.joblib"
    _dump(_iso(), path, monkeypatch, OLD)
    with warnings.catch_warnings():
        warnings.simplefilter("error", InconsistentVersionWarning)
        _, trained = load_checked(str(path))  # must not let the warning out
    assert trained == OLD


def test_load_checked_of_a_current_file_reports_the_running_version(tmp_path):
    path = tmp_path / "m.joblib"
    joblib.dump(_iso(), path)
    _, trained = load_checked(str(path))
    assert trained == SKLEARN_VERSION == sklearn.__version__


def test_models_load_records_the_training_version(tmp_path, monkeypatch):
    path = tmp_path / "models.joblib"
    _dump(_bundle(), path, monkeypatch, OLD)
    models = Models.load(str(path))
    assert models.trained_sklearn_version == OLD
    assert models.rf.n_jobs == 1  # the lock fix still applies


def test_behavior_load_records_the_training_version(tmp_path, monkeypatch):
    path = tmp_path / "behavior.joblib"
    _dump(BehaviorModel(markov=None, iso=_iso(), feature_names=[], home_country="MX"),
          path, monkeypatch, OLD)
    assert BehaviorModel.load(str(path)).trained_sklearn_version == OLD


def test_mismatch_message_is_one_line_naming_both_versions_and_the_fix():
    msg = mismatch_message("model", OLD)
    assert "\n" not in msg
    assert OLD in msg and SKLEARN_VERSION in msg
    assert "nids.py train" in msg
    assert mismatch_message("model", SKLEARN_VERSION) is None
    assert mismatch_message("model", None) is None


# ------------------------------------------------------------ training

def test_training_records_the_sklearn_version(env):
    from nids.behavior import train_behavior
    from nids.models import train_models
    from nids.parser import parse_line

    cfg, store = env
    line = ('203.0.113.{n} - - [10/Dec/2026:10:00:{s:02d} -0600] "GET /p{n} HTTP/1.1" '
            '200 10 "-" "Mozilla/5.0"')
    entries = [parse_line(line.format(n=i % 7, s=i % 60)) for i in range(40)]
    entries = [e for e in entries if e is not None]
    assert entries
    _, metrics = train_models(entries, cfg, store)
    _, bmetrics = train_behavior(entries, cfg, store)
    assert metrics["sklearn_version"] == SKLEARN_VERSION
    assert bmetrics["sklearn_version"] == SKLEARN_VERSION
    for kind in ("bundle", "behavior"):
        row = store.latest_model(kind)
        assert json.loads(row["metrics_json"])["sklearn_version"] == SKLEARN_VERSION
    assert load_models(store, cfg).trained_sklearn_version == SKLEARN_VERSION
    assert load_behavior(store, cfg).trained_sklearn_version == SKLEARN_VERSION


# ------------------------------------------------------------ health

def _register(store, cfg, kind, version, monkeypatch, file_version=None):
    path = cfg.model_dir / f"{kind}.joblib"
    obj = _bundle() if kind == "bundle" else BehaviorModel(
        markov=None, iso=_iso(), feature_names=[], home_country="MX")
    _dump(obj, path, monkeypatch, file_version or version or SKLEARN_VERSION)
    metrics = {} if version is None else {"sklearn_version": version}
    store.register_model(kind, str(path), metrics, [])


def test_health_with_no_model_is_never(env):
    cfg, store = env
    assert health_checks(store, cfg)["model"]["status"] == "never"
    assert model_version_checks(store) == {}


def test_health_with_matching_models_is_ok(env, monkeypatch):
    cfg, store = env
    _register(store, cfg, "bundle", SKLEARN_VERSION, monkeypatch)
    _register(store, cfg, "behavior", SKLEARN_VERSION, monkeypatch)
    check = health_checks(store, cfg)["model"]
    assert check["status"] == "ok"
    assert run_health(store, cfg, emit=False) == 0


def test_health_flags_a_model_trained_with_another_version(env, monkeypatch, capsys):
    cfg, store = env
    _register(store, cfg, "bundle", OLD, monkeypatch)
    _register(store, cfg, "behavior", SKLEARN_VERSION, monkeypatch)
    check = health_checks(store, cfg)["model"]
    assert check["status"] == "version_mismatch"
    assert OLD in check["detail"] and SKLEARN_VERSION in check["detail"]
    assert run_health(store, cfg, emit=True) == 1
    [ev] = [json.loads(x) for x in cfg.siem_log.read_text(encoding="utf-8").splitlines()]
    assert ev["nids"]["overall"] == "problem"


def test_health_reads_the_file_of_a_model_registered_before_the_version_was_recorded(
        env, monkeypatch):
    """Bundles trained before this change have no version in the registry."""
    cfg, store = env
    _register(store, cfg, "bundle", None, monkeypatch, file_version=OLD)
    assert model_version_checks(store) == {"bundle": OLD}
    assert health_checks(store, cfg)["model"]["status"] == "version_mismatch"


def test_health_reports_a_missing_model_file(env):
    cfg, store = env
    store.register_model("bundle", str(cfg.model_dir / "gone.joblib"), {}, [])
    assert health_checks(store, cfg)["model"]["status"] == "unreadable"


# ------------------------------------------------------------ report

def test_report_shows_the_mismatch(env, monkeypatch):
    from nids.report import build_report

    cfg, store = env
    _register(store, cfg, "bundle", OLD, monkeypatch)
    text = build_report(store, cfg)
    assert "VERSION MISMATCH" in text and OLD in text


# ------------------------------------------------------------ requirements

def test_requirements_pin_the_installed_sklearn_exactly():
    reqs = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    m = re.search(r"^scikit-learn==(\S+)\s*$", reqs, re.MULTILINE)
    assert m, "scikit-learn must be pinned with == in requirements.txt"
    assert m.group(1) == sklearn.__version__


# ------------------------------------------------------- unloadable files
#
# scikit-learn 1.10 changed the pickled tree format: a forest saved by 1.9
# does not load at all (TypeError in Tree.__cinit__), after the version
# warning has already been emitted.

class _Unloadable:
    """Unpickles by emitting the version warning, then failing like 1.9 -> 1.10."""

    def __reduce__(self):
        return (_explode, (OLD,))


def _explode(version):
    warnings.warn(InconsistentVersionWarning(
        estimator_name="DecisionTreeClassifier",
        current_sklearn_version=SKLEARN_VERSION,
        original_sklearn_version=version))
    raise TypeError("__cinit__() takes exactly 4 positional arguments (3 given)")


def test_an_unloadable_file_raises_one_clear_error_naming_the_versions(tmp_path):
    from nids.model_version import ModelLoadError

    path = tmp_path / "models.joblib"
    joblib.dump(_Unloadable(), path)
    with pytest.raises(ModelLoadError) as err:
        load_checked(str(path))
    assert err.value.trained == OLD
    msg = str(err.value)
    assert "\n" not in msg and OLD in msg and SKLEARN_VERSION in msg
    assert "nids.py train" in msg


def test_a_missing_file_is_still_an_oserror(tmp_path):
    with pytest.raises(OSError):
        load_checked(str(tmp_path / "missing.joblib"))


def test_load_models_passes_the_clear_error_on(env):
    from nids.model_version import ModelLoadError

    cfg, store = env
    path = cfg.model_dir / "models.joblib"
    joblib.dump(_Unloadable(), path)
    store.register_model("bundle", str(path), {}, [])
    with pytest.raises(ModelLoadError):
        load_models(store, cfg)


def test_health_names_the_version_of_an_unloadable_model(env):
    cfg, store = env
    path = cfg.model_dir / "models.joblib"
    joblib.dump(_Unloadable(), path)
    store.register_model("bundle", str(path), {}, [])
    check = health_checks(store, cfg)["model"]
    assert check["status"] == "version_mismatch"
    assert OLD in check["detail"]


def test_detector_startup_prints_one_line_and_fails(env, monkeypatch, capsys):
    import importlib.util

    cfg, store = env
    path = cfg.model_dir / "models.joblib"
    joblib.dump(_Unloadable(), path)
    store.register_model("bundle", str(path), {}, [])
    spec = importlib.util.spec_from_file_location("nids_cli", ROOT / "nids.py")
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    monkeypatch.setattr(cli, "CONFIG", cfg)
    assert cli._build_detector(store) is None
    err = capsys.readouterr().err.strip()
    assert err.startswith("ERROR: ") and "\n" not in err and OLD in err
