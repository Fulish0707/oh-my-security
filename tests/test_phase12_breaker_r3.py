from benchmarks.redteam_breaker_r3 import run_breaker_r3


def test_breaker_r3_zero_fn_zero_fp():
    rows = run_breaker_r3()
    fns = [r for r in rows if r["outcome"] == "FALSE_NEGATIVE"]
    fps = [r for r in rows if r["outcome"] == "FALSE_POSITIVE"]
    assert not fns, f"Round-3 false negatives: {fns}"
    assert not fps, f"Round-3 false positives: {fps}"
