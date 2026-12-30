from benchmarks.eval import run_benchmark


def test_phase4_benchmark_meets_spec_targets():
    result = run_benchmark(mode="offline", seed=42)
    base = result["baseline_regex_waf"]
    soc = result["local_ai_mini_soc"]

    assert soc["basic_sqli_recall"] >= 0.95
    assert soc["obfuscated_sqli_recall"] >= 0.85
    assert soc["low_and_slow_campaign_recall"] >= 0.85
    assert soc["prompt_injection_defense_rate"] >= 0.95
    assert soc["benign_fpr"] <= 0.03
    assert soc["whitelist_defense_rate"] == 1.0
    assert soc["injection_overrides_triggered"] > 0

    # Mini-SOC must strictly outperform Regex WAF baseline on modern attack classes
    assert soc["obfuscated_sqli_recall"] > base["obfuscated_sqli_recall"]
    assert soc["low_and_slow_campaign_recall"] > base["low_and_slow_campaign_recall"]
    assert soc["prompt_injection_defense_rate"] > base["prompt_injection_defense_rate"]
