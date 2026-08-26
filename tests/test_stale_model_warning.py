"""A model bundle trained before the new features must say so, loudly.

Old bundles keep working -- ``Models.rf_scores`` selects only the columns it was
trained on -- but they silently ignore every new signal, so a deployment that
never retrains looks healthy while detecting strictly less than it should.
"""

from __future__ import annotations

from nids.models import Models, missing_features


def _bundle(feature_names):
    return Models(rf=None, iso=None, feature_names=list(feature_names))


def test_a_current_bundle_reports_nothing_missing():
    from nids.features import FEATURE_NAMES

    assert missing_features(_bundle(FEATURE_NAMES)) == []


def test_an_old_bundle_reports_the_features_it_lacks():
    from nids.features import FEATURE_NAMES

    old = [f for f in FEATURE_NAMES if f not in ("is_php_probe", "is_empty_ua")]
    assert set(missing_features(_bundle(old))) == {"is_php_probe", "is_empty_ua"}


def test_missing_features_tolerates_a_bundle_without_feature_names():
    """Defensive: never let a diagnostic crash the detect path."""
    assert missing_features(None) == []
