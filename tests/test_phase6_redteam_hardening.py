from benchmarks.redteam_audit import (
    check_rt01_blind_sqli_even_quotes,
    check_rt02_xff_ip_rotation_scraping,
    check_rt03_urlsafe_b64_and_hex_injection,
    check_rt04_unauth_dashboard_api_and_cors,
    check_rt05_infra_port_exposure,
    check_rt06_alert_flooding_no_dedup,
)


def test_all_redteam_audit_checks_defended():
    checks = [
        check_rt01_blind_sqli_even_quotes,
        check_rt02_xff_ip_rotation_scraping,
        check_rt03_urlsafe_b64_and_hex_injection,
        check_rt04_unauth_dashboard_api_and_cors,
        check_rt05_infra_port_exposure,
        check_rt06_alert_flooding_no_dedup,
    ]
    for fn in checks:
        res = fn()
        assert res["status"] == "DEFENDED", f"{res['id']} failed: {res['evidence']}"
