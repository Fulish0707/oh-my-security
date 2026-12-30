from benchmarks.attack_100_rounds import run_100_rounds


def test_100_round_adversarial_gauntlet():
    report = run_100_rounds()
    assert report["total_rounds"] == 100
    assert report["defended_count"] >= 98, (
        f"Only {report['defended_count']}/100 defended; bypassed={report['bypassed']}"
    )
