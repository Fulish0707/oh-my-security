from benchmarks.adaptive_soc_eval import run_offline_adaptive_eval


def test_phase19_offline_adaptive_campaigns_all_defended():
    report = run_offline_adaptive_eval()
    assert report["defended_campaigns"] == report["total_campaigns"]
    assert report["benign_collateral_alerts"] == 0
