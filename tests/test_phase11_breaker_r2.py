from benchmarks.redteam_breaker_r2 import run_breaker_r2


def test_breaker_r2_zero_fn_zero_fp():
    rows = run_breaker_r2()
    fns = [r for r in rows if r["outcome"] == "FALSE_NEGATIVE"]
    fps = [r for r in rows if r["outcome"] == "FALSE_POSITIVE"]
    assert not fns, f"Round-2 false negatives: {fns}"
    assert not fps, f"Round-2 false positives: {fps}"
