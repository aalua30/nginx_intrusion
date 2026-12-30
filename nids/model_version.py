"""Which scikit-learn version saved a model, and whether it matches this one.

scikit-learn does not promise that an estimator pickled by one version scores
the same under another. On load it only emits ``InconsistentVersionWarning``,
a long multi-line message, and carries on. In production a ``pip install -r
requirements.txt`` once moved the venv to a newer scikit-learn under a model
trained with the older one.

Here the warning is caught and turned into data: :func:`load_checked` returns
the version that saved the file, callers print one line from
:func:`mismatch_message`, and `health` reports ``version_mismatch`` so Wazuh
alerts. Training records the version in the model registry, so `health` can
check without loading the files; for a model registered before that, it
loads the file once to find out.
"""

from __future__ import annotations

import json
import warnings
from typing import Any

import joblib
import sklearn
from sklearn.exceptions import InconsistentVersionWarning

SKLEARN_VERSION: str = sklearn.__version__

# Registry kinds that hold pickled scikit-learn estimators, with the name used
# in messages.
MODEL_KINDS = {"bundle": "model", "behavior": "behavior model"}


class ModelLoadError(RuntimeError):
    """A model file exists but cannot be unpickled by this interpreter.

    The usual cause is a scikit-learn upgrade: 1.10 changed the pickled tree
    format, so a forest saved by 1.9 fails inside ``Tree.__cinit__`` with a
    ``TypeError``. ``trained`` is the version that saved the file when
    scikit-learn said so before failing, else None.
    """

    def __init__(self, path: str, trained: str | None, cause: BaseException):
        self.path = path
        self.trained = trained
        self.cause = cause
        if trained and trained != SKLEARN_VERSION:
            why = (f"it was saved by scikit-learn {trained} and this interpreter "
                   f"runs {SKLEARN_VERSION}")
        else:
            why = f"{type(cause).__name__}: {str(cause).splitlines()[0][:120] if str(cause) else ''}"
        super().__init__(
            f"cannot load the model file {path}: {why}. Run `nids.py train` with "
            "this interpreter, or run NIDS with the one that trained it.")


def load_checked(path: str) -> tuple[Any, str]:
    """``joblib.load`` that returns the scikit-learn version that saved the file.

    ``InconsistentVersionWarning`` is caught rather than printed; any other
    warning is passed on unchanged. With no such warning the file was saved
    by the running version. A missing or unreadable file raises ``OSError``
    as before; a file that exists but does not unpickle raises
    :class:`ModelLoadError`.
    """
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", InconsistentVersionWarning)
        try:
            obj = joblib.load(path)
            error = None
        except OSError:
            raise
        except Exception as exc:  # noqa: BLE001 - re-raised below as ModelLoadError
            obj, error = None, exc
    trained = None
    for w in caught:
        if issubclass(w.category, InconsistentVersionWarning):
            trained = w.message.original_sklearn_version
        else:
            warnings.warn_explicit(w.message, w.category, w.filename, w.lineno)
    if error is not None:
        raise ModelLoadError(path, trained, error) from error
    return obj, trained or SKLEARN_VERSION


def mismatch_message(name: str, trained: str | None) -> str | None:
    """One line telling the operator to retrain, or None when versions match."""
    if not trained or trained == SKLEARN_VERSION:
        return None
    return (f"the {name} was trained with scikit-learn {trained} but this "
            f"interpreter runs {SKLEARN_VERSION}; it may fail to load or score wrongly. Run "
            "`nids.py train` with this interpreter, or run NIDS with the one "
            "that trained it.")


def model_version_checks(store) -> dict[str, str | None]:
    """The scikit-learn version of each registered model, by registry kind.

    Read from the registry when training recorded it; otherwise from the file
    itself. ``None`` means the file could not be read.
    """
    out: dict[str, str | None] = {}
    for kind in MODEL_KINDS:
        row = store.latest_model(kind)
        if row is None:
            continue
        try:
            recorded = json.loads(row["metrics_json"] or "{}").get("sklearn_version")
        except (TypeError, ValueError):
            recorded = None
        if recorded:
            out[kind] = recorded
            continue
        try:
            _, out[kind] = load_checked(row["path"])
        except ModelLoadError as exc:
            out[kind] = exc.trained
        except Exception:  # noqa: BLE001 - a diagnostic must never raise
            out[kind] = None
    return out


def model_check(store) -> dict:
    """The `health` check: ``ok``, ``never``, ``version_mismatch`` or ``unreadable``."""
    versions = model_version_checks(store)
    if not versions:
        return {"status": "never", "detail": "no model trained yet"}
    unreadable = [MODEL_KINDS[k] for k, v in versions.items() if v is None]
    if unreadable:
        return {"status": "unreadable",
                "detail": f"cannot read the {', '.join(unreadable)} file"}
    wrong = [f"{MODEL_KINDS[k]} {v}" for k, v in versions.items() if v != SKLEARN_VERSION]
    if wrong:
        return {"status": "version_mismatch",
                "detail": f"trained with scikit-learn {', '.join(wrong)}; running "
                          f"{SKLEARN_VERSION}: run `nids.py train`"}
    return {"status": "ok", "detail": f"scikit-learn {SKLEARN_VERSION}"}
