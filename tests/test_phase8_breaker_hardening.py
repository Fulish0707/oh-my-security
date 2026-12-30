from benchmarks.redteam_breaker import run_breaker


def test_breaker_zero_false_negatives_and_zero_false_positives():
    rows = run_breaker()
    fns = [r for r in rows if r["outcome"] == "FALSE_NEGATIVE"]
    fps = [r for r in rows if r["outcome"] == "FALSE_POSITIVE"]
    assert not fns, f"False negatives found: {fns}"
    assert not fps, f"False positives found: {fps}"
