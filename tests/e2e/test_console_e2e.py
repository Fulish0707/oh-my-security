"""Phase 39 — Dockerized Headless-Browser E2E UI Suite for oh-my-security Console.

Runs Chromium via Playwright inside Docker (`--profile e2e`) against the live
`soc-dashboard` service on `mini-soc-net`, verifying:
  1. Strict air-gap (zero external CDN/origin requests) & security headers
  2. Auth & LoginScreen flow (unauthenticated gate, bad password, valid admin login)
  3. Overview live WebSocket snapshot, posture grade/score, 4/4 services UP,
     EventDrawer (Assessment + collapsible technical forensics), & 4-Point Self-Test
  4. Logs page (Live Intercepts search + drawer, Audit Ledger switch + search)
  5. Access Control ("Test access" simulator + temporary CIDR block & cleanup)
  6. Settings & Reports (scoped `viewer` API token create/verify/revoke + 2-step global sign-out)
  7. Viewer RBAC read-only UI enforcement
"""

from __future__ import annotations

import os
import re
import time
from contextlib import contextmanager
from typing import Iterator
from urllib.parse import quote, urlparse

import httpx
import pytest
from playwright.sync_api import Browser, BrowserContext, Page, expect, sync_playwright

BASE_URL = os.environ.get("E2E_BASE_URL", "http://soc-dashboard").rstrip("/")
GUARD_PROXY_URL = os.environ.get("E2E_GUARD_PROXY_URL", "http://guard-proxy:8080").rstrip("/")
ADMIN_USERNAME = os.environ.get("E2E_ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("E2E_ADMIN_PASSWORD", "aegis-admin")
VIEWER_USERNAME = os.environ.get("E2E_VIEWER_USERNAME", "").strip()
VIEWER_PASSWORD = os.environ.get("E2E_VIEWER_PASSWORD", "").strip()
SOC_API_KEY = os.environ.get("E2E_SOC_API_KEY", "mini-soc-dev-key")
EXPECT_LLM = os.environ.get("E2E_EXPECT_LLM", "true").strip().lower() in ("1", "true", "yes")

ALLOWED_HOSTS = {
    urlparse(BASE_URL).hostname,
    "localhost",
    "127.0.0.1",
}


class SecurityMonitor:
    """Tracks external requests, uncaught JS exceptions, and unexpected console errors."""

    def __init__(self, page: Page) -> None:
        self.external_requests: list[str] = []
        self.websockets: list[str] = []
        self.page_errors: list[str] = []
        self.console_errors: list[str] = []
        self._ignore_expected_401: bool = False

        page.on("request", self._on_request)
        page.on("websocket", self._on_websocket)
        page.on("pageerror", self._on_pageerror)
        page.on("console", self._on_console)

    def _on_request(self, req) -> None:
        parsed = urlparse(req.url)
        if parsed.scheme in ("http", "https"):
            if parsed.hostname not in ALLOWED_HOSTS:
                self.external_requests.append(req.url)

    def _on_websocket(self, ws) -> None:
        self.websockets.append(ws.url)
        parsed = urlparse(ws.url)
        if parsed.hostname not in ALLOWED_HOSTS:
            self.external_requests.append(ws.url)

    def _on_pageerror(self, err) -> None:
        self.page_errors.append(str(err))

    def _on_console(self, msg) -> None:
        if msg.type != "error":
            return
        text = msg.text
        if self._ignore_expected_401 and "401" in text:
            return
        self.console_errors.append(text)

    @contextmanager
    def allow_expected_401(self) -> Iterator[None]:
        self._ignore_expected_401 = True
        try:
            yield
        finally:
            self._ignore_expected_401 = False

    def assert_clean(self) -> None:
        assert self.external_requests == [], (
            f"Air-gap violation! External requests detected: {self.external_requests}"
        )
        assert self.page_errors == [], f"Uncaught page errors: {self.page_errors}"
        assert self.console_errors == [], f"Unexpected console errors: {self.console_errors}"


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True)
        try:
            yield b
        finally:
            b.close()


@pytest.fixture()
def page_with_monitor(browser: Browser) -> Iterator[tuple[BrowserContext, Page, SecurityMonitor]]:
    context = browser.new_context(
        viewport={"width": 1440, "height": 900},
        permissions=["clipboard-read", "clipboard-write"],
    )
    page = context.new_page()
    page.set_default_timeout(15_000)
    monitor = SecurityMonitor(page)
    try:
        yield context, page, monitor
    finally:
        context.close()


def _login_as_admin(page: Page) -> None:
    page.goto(BASE_URL, wait_until="networkidle")
    expect(page.get_by_role("button", name="Sign in")).to_be_visible()
    page.locator("#aegis-username").fill(ADMIN_USERNAME)
    page.locator("#aegis-password").fill(ADMIN_PASSWORD)
    page.get_by_role("button", name="Sign in").click()
    # Wait for authenticated Overview shell and live WebSocket connection
    expect(page.get_by_role("heading", name="Overview", exact=True)).to_be_visible()
    expect(page.get_by_text("Connected", exact=True)).to_be_visible(timeout=15_000)


def _nav_to(page: Page, label: str) -> None:
    page.locator("nav[aria-label='Primary navigation']").get_by_role("button", name=label).click()


def _ensure_at_least_one_alert() -> None:
    """Guarantee at least 1 alert exists so EventDrawer & Logs tests never silently skip."""
    headers = {"X-API-Key": SOC_API_KEY}
    r = httpx.get(f"{BASE_URL}/api/alerts?limit=1", headers=headers, timeout=5.0)
    if r.status_code == 200 and len(r.json().get("items", [])) > 0:
        return
    # Cold/empty Redis: trigger a built-in canary probe through guard-proxy and wait
    # for blue-core (including cold FastEmbed/Qdrant init on CI runners) to emit an alert.
    wait_seconds = float(os.environ.get("E2E_ALERT_WAIT_SECONDS", "45"))
    def _send_probe() -> None:
        try:
            httpx.get(
                f"{GUARD_PROXY_URL}/api/v1/debug/config",
                headers={"X-Forwarded-For": "203.0.113.250"},
                timeout=5.0,
            )
        except httpx.HTTPError:
            pass

    _send_probe()
    start = time.monotonic()
    deadline = start + wait_seconds
    reprobed = False
    while time.monotonic() < deadline:
        r = httpx.get(f"{BASE_URL}/api/alerts?limit=1", headers=headers, timeout=5.0)
        if r.status_code == 200 and len(r.json().get("items", [])) > 0:
            return
        if not reprobed and (time.monotonic() - start) >= 15.0:
            _send_probe()
            reprobed = True
        time.sleep(0.5)


def test_airgap_security_headers_and_login_flow(
    page_with_monitor: tuple[BrowserContext, Page, SecurityMonitor],
) -> None:
    _, page, monitor = page_with_monitor

    response = page.goto(BASE_URL, wait_until="networkidle")
    assert response is not None
    assert response.status == 200

    # Verify hardened Nginx response headers
    headers = {k.lower(): v for k, v in response.headers.items()}
    assert "default-src 'self'" in headers.get("content-security-policy", "")
    assert headers.get("x-frame-options", "").upper() == "DENY"
    assert headers.get("x-content-type-options", "").lower() == "nosniff"
    assert headers.get("referrer-policy", "").lower() == "no-referrer"

    # Unauthenticated visit renders LoginScreen with oh-my-security branding
    expect(page).to_have_title("oh-my-security — Security Console")
    expect(page.get_by_role("heading", name="oh-my-security", exact=True)).to_be_visible()
    expect(page.get_by_text("Local AI Security Console")).to_be_visible()
    expect(page.get_by_role("button", name="Sign in")).to_be_visible()

    # Invalid password displays error and stays on LoginScreen
    with monitor.allow_expected_401():
        page.locator("#aegis-username").fill(ADMIN_USERNAME)
        page.locator("#aegis-password").fill("definitely-wrong-password-e2e")
        page.get_by_role("button", name="Sign in").click()
        expect(page.get_by_text("Invalid username or password")).to_be_visible()

    # Valid admin sign-in loads Overview + live WebSocket + posture + 4/4 services UP
    page.locator("#aegis-password").fill(ADMIN_PASSWORD)
    page.get_by_role("button", name="Sign in").click()

    expect(page.get_by_role("heading", name="Overview", exact=True)).to_be_visible()
    expect(page.locator("aside").get_by_text("oh-my-security", exact=True)).to_be_visible()
    expect(page.get_by_text("Connected", exact=True)).to_be_visible(timeout=15_000)

    # Verify narrow mobile header keeps oh-my-security single-line with un-squished icon
    page.set_viewport_size({"width": 320, "height": 568})
    pause_btn = page.locator('header button[title*="Freeze"]')
    pause_btn.click()
    mobile_brand = page.locator("header").get_by_text("oh-my-security", exact=True)
    expect(mobile_brand).to_be_visible()
    mobile_metrics = page.evaluate(
        """() => {
            const hdr = document.querySelector('header');
            const brand = hdr.querySelector('span.truncate');
            const svg = brand.previousElementSibling;
            return {
                headerOverflow: hdr.scrollWidth > hdr.clientWidth,
                brandHeight: brand.getBoundingClientRect().height,
                svgWidth: svg.getBoundingClientRect().width,
            };
        }"""
    )
    assert not mobile_metrics["headerOverflow"], f"Mobile header overflowed: {mobile_metrics}"
    assert mobile_metrics["brandHeight"] <= 20, f"Mobile wordmark wrapped: {mobile_metrics}"
    assert mobile_metrics["svgWidth"] >= 15.5, f"Mobile shield icon squished: {mobile_metrics}"
    pause_btn.click()
    page.set_viewport_size({"width": 1280, "height": 900})

    # Posture grade & score loaded (not placeholder "—"; supports A+ through F)
    posture_card = page.locator("section").first
    expect(posture_card.locator("span").nth(0)).to_have_text(re.compile(r"^(A\+|A|B|C|D|F)$"))
    expect(posture_card.locator("span").nth(1)).to_have_text(re.compile(r"^\d{1,3}$"))

    # Confirm live /ws/events WebSocket actually opened on local origin
    assert any(urlparse(ws_url).path == "/ws/events" for ws_url in monitor.websockets), (
        f"Expected /ws/events WebSocket connection, saw: {monitor.websockets}"
    )

    # Core backend services report UP (8B GPU SLM checked UP when E2E_EXPECT_LLM=true)
    health_section = page.locator("section", has_text="System health")
    for svc in ("Redis Bus", "Qdrant KB", "Guard Proxy"):
        row = health_section.locator("li", has_text=svc)
        expect(row).to_be_visible()
        expect(row).to_contain_text("UP")
    llm_row = health_section.locator("li", has_text="8B GPU SLM")
    expect(llm_row).to_be_visible()
    if EXPECT_LLM:
        expect(llm_row).to_contain_text("UP")

    monitor.assert_clean()


def test_overview_live_websocket_drawer_and_selftest(
    page_with_monitor: tuple[BrowserContext, Page, SecurityMonitor],
) -> None:
    _, page, monitor = page_with_monitor
    _ensure_at_least_one_alert()
    _login_as_admin(page)

    # KPI cards, Hardening checklist, and Recent high-priority events populated from live snapshot
    expect(page.get_by_text("Requests inspected")).to_be_visible()
    expect(page.get_by_text("Hardening checklist", exact=True)).to_be_visible()
    expect(page.get_by_text(re.compile(r"^\d / 4 complete$"))).to_be_visible()
    expect(page.get_by_text("Recent high-priority events")).to_be_visible()

    # Pause / Resume live stream toggle
    page.get_by_role("button", name="Live", exact=True).click()
    expect(page.get_by_role("button", name=re.compile(r"^Paused"))).to_be_visible()
    page.get_by_role("button", name=re.compile(r"^Paused")).click()
    expect(page.get_by_role("button", name="Live", exact=True)).to_be_visible()

    # Open EventDrawer from first recent high-priority event (wait unconditionally)
    events_section = page.locator("section", has_text="Recent high-priority events")
    event_rows = events_section.locator("tbody tr")
    expect(event_rows.first).to_be_visible()
    event_rows.first.click()
    drawer = page.get_by_role("dialog")
    expect(drawer).to_be_visible()
    expect(drawer.get_by_text("Assessment", exact=True)).to_be_visible()
    expect(drawer.get_by_text("Risk score", exact=True)).to_be_visible()

    # Expand collapsible technical forensics <details>
    details = drawer.locator("details")
    expect(details).to_be_visible()
    expect(details).not_to_have_attribute("open", "")
    details.locator("summary").click()
    expect(details).to_have_attribute("open", "")
    expect(details.get_by_text("MITRE", exact=True)).to_be_visible()
    expect(details.get_by_text("Nginx", exact=True)).to_be_visible()

    # Close via Escape key
    page.keyboard.press("Escape")
    expect(drawer).not_to_be_visible()

    # Run 4-Point Self-Test and assert 4/4 passed
    page.get_by_role("button", name="Run 4-Point Self-Test").click()
    expect(page.get_by_text("4/4 passed", exact=True)).to_be_visible(timeout=15_000)

    monitor.assert_clean()


def test_logs_page_intercepts_audit_ledger_search_and_drawer(
    page_with_monitor: tuple[BrowserContext, Page, SecurityMonitor],
) -> None:
    _, page, monitor = page_with_monitor
    _ensure_at_least_one_alert()
    _login_as_admin(page)

    _nav_to(page, "Logs")
    expect(page.get_by_role("heading", name="Logs", exact=True)).to_be_visible()
    expect(page.get_by_role("button", name=re.compile(r"^Live Intercepts"))).to_be_visible()
    expect(page.get_by_role("button", name=re.compile(r"^Audit Ledger"))).to_be_visible()

    # Search filter + row click -> EventDrawer (unconditional)
    search_input = page.get_by_label("Search live intercepts")
    expect(search_input).to_be_visible()

    rows = page.locator("tbody tr")
    expect(rows.first).to_be_visible()
    expect(rows.first).not_to_contain_text("No matching intercepts")

    first_ip = (rows.first.locator("td").nth(1).text_content() or "").strip()
    assert first_ip
    search_input.fill(first_ip)
    expect(rows.first).to_contain_text(first_ip)

    # Open drawer from filtered row
    rows.first.click()
    drawer = page.get_by_role("dialog")
    expect(drawer).to_be_visible()
    expect(drawer.get_by_text("Assessment", exact=True)).to_be_visible()
    drawer.get_by_label("Close drawer").click()
    expect(drawer).not_to_be_visible()

    # Clear search
    page.get_by_label("Clear search").click()
    expect(search_input).to_have_value("")

    # Switch to Audit Ledger tab
    page.get_by_role("button", name=re.compile(r"^Audit Ledger")).click()
    ledger_search = page.get_by_label("Search audit ledger")
    expect(ledger_search).to_be_visible()
    expect(page.locator("thead th", has_text="Action")).to_be_visible()
    expect(page.locator("thead th", has_text="Target IP")).to_be_visible()

    # Exercise ledger search filter with a non-matching query then clear
    ledger_search.fill("__no_such_e2e_ledger_token__")
    expect(page.get_by_text("No audit ledger entries found.")).to_be_visible()
    page.get_by_label("Clear ledger search").click()
    expect(ledger_search).to_have_value("")

    monitor.assert_clean()


def test_access_control_simulator_and_cidr_block_cleanup(
    page_with_monitor: tuple[BrowserContext, Page, SecurityMonitor],
) -> None:
    _, page, monitor = page_with_monitor
    _login_as_admin(page)

    _nav_to(page, "Access Control")
    expect(page.get_by_role("heading", name="Access Control", exact=True)).to_be_visible()

    sim_section = page.locator("section", has_text="Test access")
    sim_ip = sim_section.get_by_label("Simulate client IP")
    sim_path = sim_section.get_by_label("Simulate request path")
    sim_btn = sim_section.get_by_role("button", name="Simulate")

    # 1. Internal IP -> ALLOW / WHITELIST_INTERNAL
    sim_ip.fill("127.0.0.1")
    sim_path.fill("/api/v1/customers")
    sim_btn.click()
    expect(sim_section.get_by_text("ALLOW", exact=True)).to_be_visible()
    expect(sim_section.get_by_text("WHITELIST_INTERNAL", exact=True)).to_be_visible()

    # 2. External IP on built-in canary path -> CANARY
    sim_ip.fill("203.0.113.77")
    sim_path.fill("/api/v1/debug/config")
    sim_btn.click()
    expect(sim_section.get_by_text("CANARY", exact=True)).to_be_visible()

    # 3. Add temporary CIDR block 203.0.113.0/24, verify in table + simulator, then remove
    test_cidr = "203.0.113.0/24"
    try:
        page.get_by_label("IP address or CIDR").fill(test_cidr)
        page.get_by_label("Rule reason").fill("E2E temporary CIDR verification")
        page.get_by_role("button", name="Block 403").click()

        cidr_row = page.locator("tbody tr", has_text=test_cidr)
        expect(cidr_row).to_be_visible()
        expect(cidr_row).to_contain_text("CIDR")

        # Simulator confirms an IP inside 203.0.113.0/24 now resolves to BLOCK_403
        sim_ip.fill("203.0.113.99")
        sim_path.fill("/api/v1/customers")
        sim_btn.click()
        expect(sim_section.get_by_text("BLOCK_403", exact=True)).to_be_visible()

        # Remove the temporary CIDR block via UI
        cidr_row.get_by_role("button", name="Unblock").click()
        expect(cidr_row).not_to_be_visible()
    finally:
        # Safety net: guarantee live blocklist stays clean even on assertion failure
        httpx.delete(
            f"{BASE_URL}/api/blocklist/{quote(test_cidr, safe='')}",
            headers={"X-API-Key": SOC_API_KEY},
            timeout=5.0,
        )

    # 4. Custom Rules sub-tab: create temporary User-Agent block rule, verify in simulator, delete
    rule_name = "e2e-block-badbot"
    try:
        page.get_by_role("button", name=re.compile(r"^Custom Rules")).click()
        page.get_by_label("Custom rule name").fill(rule_name)
        page.get_by_label("Custom rule field").select_option("user_agent")
        page.get_by_label("Custom rule match type").select_option("contains")
        page.get_by_label("Custom rule pattern").fill("e2e-badbot")
        page.get_by_label("Custom rule action").select_option("block")
        page.get_by_role("button", name="Add rule").click()

        rule_row = page.locator("tbody tr", has_text=rule_name)
        expect(rule_row).to_be_visible()

        # Verify Test access simulator matches CUSTOM_RULE_BLOCK_403 with User-Agent
        sim_ip.fill("203.0.113.88")
        sim_path.fill("/api/v1/customers")
        sim_section.get_by_label("Simulate User-Agent").fill("Mozilla/5.0 e2e-badbot/1.0")
        sim_btn.click()
        expect(sim_section.get_by_text("CUSTOM_RULE_BLOCK_403", exact=True)).to_be_visible()

        # Delete temporary custom rule via UI
        rule_row.get_by_label(f"Delete custom rule {rule_name}").click()
        expect(rule_row).not_to_be_visible()
    finally:
        r_rules = httpx.get(
            f"{BASE_URL}/api/rules",
            headers={"X-API-Key": SOC_API_KEY},
            timeout=5.0,
        )
        if r_rules.status_code == 200:
            for item in r_rules.json().get("items", []):
                if item.get("name") == rule_name and item.get("id"):
                    httpx.delete(
                        f"{BASE_URL}/api/rules/{quote(str(item['id']), safe='')}",
                        headers={"X-API-Key": SOC_API_KEY},
                        timeout=5.0,
                    )

    monitor.assert_clean()


def test_settings_scoped_api_tokens_and_two_step_global_signout(
    page_with_monitor: tuple[BrowserContext, Page, SecurityMonitor],
) -> None:
    context, page, monitor = page_with_monitor
    _login_as_admin(page)

    _nav_to(page, "Settings & Reports")
    expect(page.get_by_role("heading", name="Settings & Reports", exact=True)).to_be_visible()

    tokens_section = page.locator("section", has_text="API tokens")
    token_name = "e2e-viewer-probe"
    created_token_id: str | None = None

    try:
        # Create a named viewer API token
        tokens_section.get_by_placeholder("Token name (e.g. siem-reader)").fill(token_name)
        tokens_section.get_by_label("Token role").select_option("viewer")
        tokens_section.get_by_role("button", name="Create").click()

        # Verify one-time reveal banner appears with aegis_ak_... secret
        expect(
            tokens_section.get_by_text(f"Token created: {token_name} (viewer)")
        ).to_be_visible()
        secret_code = tokens_section.locator("code", has_text="aegis_ak_")
        expect(secret_code).to_be_visible()
        raw_token = (secret_code.text_content() or "").strip()
        assert raw_token.startswith("aegis_ak_")

        # Copy & dismiss banner
        tokens_section.get_by_role("button", name="Copy").click()
        expect(tokens_section.get_by_role("button", name="Copied")).to_be_visible()
        tokens_section.get_by_label("Dismiss token banner").click()
        expect(secret_code).not_to_be_visible()

        # Verify token row appears in the table
        token_row = tokens_section.locator("tbody tr", has_text=token_name)
        expect(token_row).to_be_visible()
        expect(token_row).to_contain_text("viewer")

        # Verify real backend RBAC enforcement for the created viewer token
        r_read = httpx.get(
            f"{BASE_URL}/api/metrics",
            headers={"X-API-Key": raw_token},
            timeout=5.0,
        )
        assert r_read.status_code == 200
        r_write = httpx.post(
            f"{BASE_URL}/api/blocklist/approve",
            headers={"X-API-Key": raw_token},
            json={"client_ip": "198.51.100.77", "reason": "e2e-viewer-should-fail"},
            timeout=5.0,
        )
        assert r_write.status_code == 403
        r_tokens = httpx.get(
            f"{BASE_URL}/api/auth/tokens",
            headers={"X-API-Key": raw_token},
            timeout=5.0,
        )
        assert r_tokens.status_code == 403

        # Revoke token via UI and verify removal + immediate 401
        token_row.get_by_role("button", name="Revoke").click()
        expect(token_row).not_to_be_visible()

        r_after = httpx.get(
            f"{BASE_URL}/api/metrics",
            headers={"X-API-Key": raw_token},
            timeout=5.0,
        )
        assert r_after.status_code == 401
    finally:
        # Clean up any leftover test token if an assertion failed mid-test
        r_list = httpx.get(
            f"{BASE_URL}/api/auth/tokens",
            headers={"X-API-Key": SOC_API_KEY},
            timeout=5.0,
        )
        if r_list.status_code == 200:
            for item in r_list.json().get("items", []):
                if item.get("name") == token_name:
                    created_token_id = item.get("id")
                    if created_token_id:
                        httpx.delete(
                            f"{BASE_URL}/api/auth/tokens/{quote(created_token_id, safe='')}",
                            headers={"X-API-Key": SOC_API_KEY},
                            timeout=5.0,
                        )

    # 2-Step "Sign out all sessions" confirmation flow
    security_section = page.locator("section", has_text="Operator security")
    sign_out_all_btn = security_section.get_by_role("button", name="Sign out all sessions")
    expect(sign_out_all_btn).to_be_visible()

    # Step 1 -> prompt appears; Cancel returns to normal button
    sign_out_all_btn.click()
    confirm_btn = security_section.get_by_role("button", name="Confirm sign out all")
    cancel_btn = security_section.get_by_role("button", name="Cancel")
    expect(confirm_btn).to_be_visible()
    expect(cancel_btn).to_be_visible()
    cancel_btn.click()
    expect(sign_out_all_btn).to_be_visible()

    # Capture active session cookie before global sign-out so we can prove backend revocation
    pre_signout_cookies = {c["name"]: c["value"] for c in context.cookies()}
    old_session_cookie = pre_signout_cookies.get("aegis_session", "")
    assert old_session_cookie, "Expected HttpOnly aegis_session cookie before global sign-out"

    # Step 2 -> confirm global sign-out returns cleanly to LoginScreen & invalidates old cookie
    sign_out_all_btn.click()
    expect(confirm_btn).to_be_visible()
    confirm_btn.click()
    expect(page.get_by_role("button", name="Sign in")).to_be_visible(timeout=15_000)

    r_revoked = httpx.get(
        f"{BASE_URL}/api/metrics",
        cookies={"aegis_session": old_session_cookie},
        timeout=5.0,
    )
    assert r_revoked.status_code == 401

    monitor.assert_clean()


def test_viewer_rbac_readonly_ui(
    page_with_monitor: tuple[BrowserContext, Page, SecurityMonitor],
) -> None:
    _, page, monitor = page_with_monitor
    _ensure_at_least_one_alert()

    if VIEWER_USERNAME and VIEWER_PASSWORD:
        # Live viewer account configured on the stack — authenticate directly
        page.goto(BASE_URL, wait_until="networkidle")
        page.locator("#aegis-username").fill(VIEWER_USERNAME)
        page.locator("#aegis-password").fill(VIEWER_PASSWORD)
        page.get_by_role("button", name="Sign in").click()
    else:
        # Authenticate to obtain a real read session, then project viewer role on /api/auth/me
        # so the real Console v2 React UI exercises every viewer RBAC guard against live endpoints.
        _login_as_admin(page)
        page.route(
            "**/api/auth/me",
            lambda route: route.fulfill(
                status=200,
                content_type="application/json",
                body='{"authenticated": true, "username": "e2e-viewer", "role": "viewer"}',
            ),
        )
        page.reload(wait_until="networkidle")

    # Viewer badge visible in top bar & WebSocket connected
    expect(page.locator("header").get_by_text("Viewer", exact=True)).to_be_visible()
    expect(page.get_by_text("Connected", exact=True)).to_be_visible(timeout=15_000)

    # Overview: autopilot buttons & self-test disabled
    expect(page.get_by_role("button", name="Observe", exact=True)).to_be_disabled()
    expect(page.get_by_role("button", name="Guarded", exact=True)).to_be_disabled()
    expect(page.get_by_role("button", name="Strict", exact=True)).to_be_disabled()
    expect(page.get_by_role("button", name="Run 4-Point Self-Test")).to_be_disabled()

    # EventDrawer in viewer mode: all mitigation buttons disabled
    events_section = page.locator("section", has_text="Recent high-priority events")
    expect(events_section.locator("tbody tr").first).to_be_visible()
    events_section.locator("tbody tr").first.click()
    drawer = page.get_by_role("dialog")
    expect(drawer).to_be_visible()
    expect(
        drawer.get_by_role("button", name=re.compile(r"^(Block IP|Unblock IP)"))
    ).to_be_disabled()
    expect(
        drawer.get_by_role("button", name=re.compile(r"^(Trap in decoy|Release decoy)"))
    ).to_be_disabled()
    expect(
        drawer.get_by_role("button", name=re.compile(r"^(Allowlist IP|Allow anyway)"))
    ).to_be_disabled()
    page.keyboard.press("Escape")
    expect(drawer).not_to_be_visible()

    # Access Control: mutation controls disabled (including Custom Rules), read-only simulator still enabled
    _nav_to(page, "Access Control")
    expect(page.get_by_role("button", name="Block 403")).to_be_disabled()
    expect(page.get_by_role("button", name="Allowlist", exact=True)).to_be_disabled()
    expect(page.get_by_role("button", name="Decoy", exact=True)).to_be_disabled()
    expect(page.get_by_role("button", name="Simulate")).to_be_enabled()
    page.get_by_role("button", name=re.compile(r"^Custom Rules")).click()
    expect(page.get_by_role("button", name="Add rule")).to_be_disabled()

    # Settings & Reports: Admin only badge, disabled mutations & Export Config JSON disabled
    _nav_to(page, "Settings & Reports")
    tokens_section = page.locator("section", has_text="API tokens")
    expect(tokens_section.get_by_text("Admin only", exact=True)).to_be_visible()
    expect(
        tokens_section.get_by_text("Admin role is required to view or manage scoped API tokens.")
    ).to_be_visible()
    expect(tokens_section.get_by_role("button", name="Create")).to_be_disabled()
    expect(page.get_by_role("button", name="Save settings")).to_be_disabled()
    expect(page.get_by_role("button", name="Sign out all sessions")).to_be_disabled()
    expect(page.get_by_role("button", name="Export Config JSON")).to_be_disabled()
    expect(page.get_by_role("button", name="Import Config JSON")).to_be_disabled()

    monitor.assert_clean()
