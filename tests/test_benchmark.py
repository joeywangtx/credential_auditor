"""Gate on the labeled detection benchmark (data/benchmark/).

These assertions are deliberately floors, not exact matches: the corpus is
allowed to grow, and a couple of placeholder-shaped false positives are
tracked in labels.json. What must not regress is recall (no planted secret or
malicious fixture may be missed) and untracked precision (no *new* false
positive).
"""

import pytest

from credaudit.benchmark import load_labels, run_all


@pytest.fixture(scope="module")
def results():
    """Run the whole benchmark once per module and share the scores across tests."""
    return run_all()


def test_no_false_negatives(results):
    """Recall must stay perfect: no planted secret or malicious fixture may be missed."""
    for cat in ("secrets", "extensions", "settings"):
        s = results[cat]
        assert s.fn == 0, f"{cat} missed: {s.fn_detail}"


def test_no_untracked_false_positives(results):
    """Every false positive must already be listed in labels.json; a new one fails."""
    for cat in ("secrets", "extensions", "settings"):
        s = results[cat]
        assert s.untracked_fp == 0, f"{cat} new false positive(s): {s.fp_detail}"


def test_secrets_precision_floor(results):
    """Secrets precision stays above a floor, so noise can't creep up unnoticed."""
    # 0.909 today (20 TP out of 22 flagged lines; the 2 FPs are tracked placeholders); alert if it drops.
    assert results["secrets"].precision >= 0.85


def test_secrets_match_expected_pattern(results):
    """Each caught secret was caught by the pattern and severity its label expects."""
    # A positive caught by the wrong pattern (or at the wrong severity) is a TP
    # on the scorecard, but it means the labels and the patterns disagree.
    assert not results["secrets"].notes, results["secrets"].notes


def test_extensions_and_settings_are_exact(results):
    """Extensions and settings are rule-based with no fuzzy matching, so they must be
    exact: no FP, no FN, right category and severity."""
    for cat in ("extensions", "settings"):
        s = results[cat]
        assert s.fp == 0 and s.fn == 0
        assert not s.notes, f"{cat} category/severity mismatch: {s.notes}"


def test_overall_f1_floor(results):
    """Headline F1 across all categories stays at or above 0.90."""
    assert results["overall"].f1 >= 0.90


def test_every_case_is_scored(results):
    """Case counts don't shrink, so good scores can't come from a smaller corpus."""
    # guards against a fixture file going missing (which would silently shrink the corpus)
    assert results["secrets"].total >= 55
    assert results["extensions"].total == 10
    assert results["settings"].total == 7


def test_labels_reference_existing_fixtures():
    """Every file and directory named in labels.json actually exists on disk."""
    from credaudit.benchmark import BENCHMARK_ROOT

    labels = load_labels()
    for entry in labels["secrets"]["positives"] + labels["secrets"]["negatives"]:
        assert (BENCHMARK_ROOT / entry["file"]).is_file(), entry["file"]
    for case in labels["extensions"]["cases"] + labels["settings"]["cases"]:
        assert (BENCHMARK_ROOT / case["dir"]).is_dir(), case["dir"]
