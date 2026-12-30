from benchmarks.redteam_breaker_r4 import run_breaker_r4


def test_breaker_r4_zero_fn_zero_fp():
    rows = run_breaker_r4()
    fns = [r for r in rows if r["outcome"] == "FALSE_NEGATIVE"]
    fps = [r for r in rows if r["outcome"] == "FALSE_POSITIVE"]
    assert not fns, f"Round-4 false negatives: {fns}"
    assert not fps, f"Round-4 false positives: {fps}"
