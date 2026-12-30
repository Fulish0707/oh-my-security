"""Phase 40: Production Ops & Air-Gap Deployment Kit Tests.

Verifies:
1. Decoupled REDIS_PASSWORD support with arbitrary special characters (`P@ss:w/rd#2026?%`)
   across blue-core, guard-proxy, and target-api (without breaking embedded URL creds or empty pw).
2. docker-compose.prod.yml uses clean REDIS_URL + separate REDIS_PASSWORD and deterministic image tags.
3. scripts/airgap_bundle.sh passes `bash -n` and `--dry-run` export/load, and scripts/airgap_bundle.ps1
   exists with valid PS 5.1 structure and consistent image/mode definitions.
4. .github/workflows/ci.yml is valid YAML and wires the Playwright `e2e-browser` job with teardown.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "blue-core"))
sys.path.insert(0, str(ROOT / "guard-proxy"))
sys.path.insert(0, str(ROOT / "target-api"))

from config import redis_from_url_kwargs  # noqa: E402
import guard_middleware as gm  # noqa: E402
import blocklist as target_blocklist  # noqa: E402
import logger as target_logger  # noqa: E402
import tarpit as target_tarpit  # noqa: E402

SPECIAL_PW = "P@ss:w/rd#2026?%&+=~"


def test_blue_core_redis_from_url_kwargs_decouples_special_chars() -> None:
    # Separate REDIS_PASSWORD with arbitrary special characters passed cleanly
    kw = redis_from_url_kwargs("redis://redis:6379/0", SPECIAL_PW, decode_responses=True)
    assert kw == {"decode_responses": True, "password": SPECIAL_PW}

    # Empty password does not inject password kwarg
    kw_empty = redis_from_url_kwargs("redis://redis:6379/0", "", decode_responses=True)
    assert kw_empty == {"decode_responses": True}
    assert "password" not in kw_empty

    # None password does not inject password kwarg
    kw_none = redis_from_url_kwargs("redis://redis:6379/0", None, decode_responses=True)
    assert kw_none == {"decode_responses": True}

    # Embedded URL password is respected and not overwritten by REDIS_PASSWORD
    kw_embedded = redis_from_url_kwargs(
        "redis://:embedded-secret@redis:6379/0",
        SPECIAL_PW,
        decode_responses=True,
    )
    assert kw_embedded == {"decode_responses": True}
    assert "password" not in kw_embedded


def test_guard_proxy_components_pass_decoupled_redis_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class _DummyRedis:
        async def aclose(self) -> None:
            return None

    def _fake_from_url(url: str, **kwargs: Any) -> _DummyRedis:
        calls.append((url, kwargs))
        return _DummyRedis()

    monkeypatch.setattr(gm.redis, "from_url", _fake_from_url)

    async def _exercise() -> None:
        components = [
            gm.FailOpenBlocklist("redis://redis:6379/0", redis_password=SPECIAL_PW),
            gm.FailOpenAllowlistStore("redis://redis:6379/0", redis_password=SPECIAL_PW),
            gm.FailOpenCanaryStore("redis://redis:6379/0", redis_password=SPECIAL_PW),
            gm.FailOpenPolicyStore("redis://redis:6379/0", redis_password=SPECIAL_PW),
            gm.FailOpenDeceptionStore("redis://redis:6379/0", redis_password=SPECIAL_PW),
            gm.AdaptiveTarpit(redis_url="redis://redis:6379/0", redis_password=SPECIAL_PW),
            gm.AsyncRedisLogShipper("redis://redis:6379/0", redis_password=SPECIAL_PW),
        ]
        for comp in components:
            await comp.start()
            await comp.stop()

    asyncio.run(_exercise())
    assert len(calls) == 7
    for url, kwargs in calls:
        assert url == "redis://redis:6379/0"
        assert kwargs.get("password") == SPECIAL_PW

    # Embedded credentials in URL must not be overwritten
    calls.clear()

    async def _exercise_embedded() -> None:
        bl = gm.FailOpenBlocklist("redis://:urlpw@redis:6379/0", redis_password=SPECIAL_PW)
        await bl.start()
        await bl.stop()

    asyncio.run(_exercise_embedded())
    assert len(calls) == 1
    assert "password" not in calls[0][1]


def test_target_api_components_pass_decoupled_redis_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class _DummyRedis:
        async def aclose(self) -> None:
            return None

    def _fake_from_url(url: str, **kwargs: Any) -> _DummyRedis:
        calls.append((url, kwargs))
        return _DummyRedis()

    monkeypatch.setattr(target_logger.redis, "from_url", _fake_from_url)
    monkeypatch.setattr(target_blocklist.redis, "from_url", _fake_from_url)
    monkeypatch.setattr(target_tarpit.redis, "from_url", _fake_from_url)

    async def _exercise() -> None:
        shipper = target_logger.AsyncRedisLogShipper(
            "redis://redis:6379/0", redis_password=SPECIAL_PW
        )
        bl = target_blocklist.FailOpenBlocklist(
            "redis://redis:6379/0", redis_password=SPECIAL_PW
        )
        tp = target_tarpit.AdaptiveTarpit(
            redis_url="redis://redis:6379/0", redis_password=SPECIAL_PW
        )
        for comp in (shipper, bl, tp):
            await comp.start()
            await comp.stop()

    asyncio.run(_exercise())
    assert len(calls) == 3
    for url, kwargs in calls:
        assert url == "redis://redis:6379/0"
        assert kwargs.get("password") == SPECIAL_PW


def test_prod_compose_decouples_redis_password_and_sets_deterministic_images() -> None:
    prod_data = yaml.safe_load((ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8"))
    services = prod_data["services"]

    for svc_name in ("guard-proxy", "blue-core", "blue-core-api"):
        env = services[svc_name]["environment"]
        assert env["REDIS_URL"] == "redis://redis:6379/0"
        assert "REDIS_PASSWORD" not in env["REDIS_URL"]
        assert "REDIS_PASSWORD" in str(env["REDIS_PASSWORD"])

    # Deterministic image names required for offline `docker load` + `--no-build`
    assert services["guard-proxy"]["image"] == "aegis/guard-proxy:latest"
    assert services["blue-core"]["image"] == "aegis/blue-core:latest"
    assert services["blue-core-api"]["image"] == "aegis/blue-core:latest"
    assert services["soc-dashboard"]["image"] == "aegis/soc-dashboard:latest"

    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "URL-safe chars" not in env_example
    assert "REDIS_PASSWORD=" in env_example


def test_airgap_bundle_scripts_syntax_and_dry_run() -> None:
    sh_path = ROOT / "scripts" / "airgap_bundle.sh"
    ps1_path = ROOT / "scripts" / "airgap_bundle.ps1"
    assert sh_path.is_file()
    assert ps1_path.is_file()

    # Bash script must use strict LF line endings and strict mode
    sh_bytes = sh_path.read_bytes()
    assert b"\r\n" not in sh_bytes, "airgap_bundle.sh must use LF line endings"
    sh_text = sh_bytes.decode("utf-8")
    assert "set -euo pipefail" in sh_text
    assert "SHA256SUMS.txt" in sh_text

    # PowerShell script must be PS 5.1 compatible (no PS7-only null-coalescing/chaining)
    ps1_text = ps1_path.read_text(encoding="utf-8")
    assert 'ValidateSet("export", "load")' in ps1_text
    assert "SHA256SUMS.txt" in ps1_text
    assert "aegis/guard-proxy:latest" in ps1_text
    assert "aegis/blue-core:latest" in ps1_text
    assert "aegis/soc-dashboard:latest" in ps1_text

    if shutil.which("bash"):
        syntax = subprocess.run(
            ["bash", "-n", str(sh_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert syntax.returncode == 0, f"bash -n failed: {syntax.stderr}"

        dry_export = subprocess.run(
            ["bash", str(sh_path), "export", "--dry-run", "--include-models"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert dry_export.returncode == 0, f"export --dry-run failed: {dry_export.stderr}"
        assert "[DRY-RUN]" in dry_export.stdout
        assert "aegis/guard-proxy:latest" in dry_export.stdout
        assert "SHA256SUMS.txt" in dry_export.stdout

        dry_load = subprocess.run(
            ["bash", str(sh_path), "load", "--dry-run"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert dry_load.returncode == 0, f"load --dry-run failed: {dry_load.stderr}"
        assert "[DRY-RUN]" in dry_load.stdout
        assert "docker load -i" in dry_load.stdout
        assert "--no-build --pull never" in dry_load.stdout


def test_ci_workflow_valid_yaml_and_wires_playwright_e2e_job() -> None:
    ci_path = ROOT / ".github" / "workflows" / "ci.yml"
    assert ci_path.is_file()
    data = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    jobs = data.get("jobs") or {}
    assert "docker-tests-and-benchmarks" in jobs
    assert "e2e-browser" in jobs

    e2e_job = jobs["e2e-browser"]
    assert e2e_job.get("runs-on") == "ubuntu-latest"
    steps = e2e_job.get("steps") or []
    step_runs = "\n".join(str(s.get("run", "")) for s in steps)
    assert "docker compose --profile e2e run --rm --build e2e-browser" in step_runs
    assert any(
        s.get("if") == "always()" and "down" in str(s.get("run", ""))
        for s in steps
    ), "e2e-browser job must tear down compose stack in if: always()"


def test_airgap_bundle_sh_load_verifies_crlf_binary_mode_tamper_and_traversal(
    tmp_path: Path,
) -> None:
    if not shutil.which("bash"):
        pytest.skip("bash not available")

    sh_path = ROOT / "scripts" / "airgap_bundle.sh"
    bundle_dir = tmp_path / "bundle"
    (bundle_dir / "deploy").mkdir(parents=True)

    archive = bundle_dir / "aegis-images.tar.gz"
    compose = bundle_dir / "docker-compose.prod.yml"
    caddy = bundle_dir / "deploy" / "Caddyfile"
    archive.write_bytes(b"fake-gzip-tar-bytes")
    compose.write_text("services: {}\n", encoding="utf-8")
    caddy.write_text(":80 {}\n", encoding="utf-8")

    # Mock `docker` CLI in PATH to record `docker load -i <archive>` without daemon access
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "docker_load_args.txt"
    fake_docker = fake_bin / "docker"
    fake_docker.write_text(
        f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" > '{marker}'\n",
        encoding="utf-8",
    )
    fake_docker.chmod(fake_docker.stat().st_mode | stat.S_IXUSR)

    env = dict(os.environ)
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"

    def _sha256(p: Path) -> str:
        return hashlib.sha256(p.read_bytes()).hexdigest()

    # 1. Valid CRLF + binary-mode `*` prefix (cross-platform Windows -> Linux)
    sums_crlf = (
        f"{_sha256(archive)}  *aegis-images.tar.gz\r\n"
        f"{_sha256(compose)}  docker-compose.prod.yml\r\n"
        f"{_sha256(caddy)}  deploy/Caddyfile\r\n"
    )
    (bundle_dir / "SHA256SUMS.txt").write_bytes(sums_crlf.encode("utf-8"))
    res_ok = subprocess.run(
        ["bash", str(sh_path), "load", "--input", str(bundle_dir)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_ok.returncode == 0, f"Expected load success, got stderr: {res_ok.stderr}"
    assert "OK  aegis-images.tar.gz" in res_ok.stdout
    assert marker.read_text(encoding="utf-8").strip() == f"load -i {archive}"

    # 2. Tampered file must fail SHA-256 verification
    archive.write_bytes(b"tampered-bytes")
    res_tamper = subprocess.run(
        ["bash", str(sh_path), "load", "--input", str(bundle_dir)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_tamper.returncode != 0
    assert "SHA-256 mismatch" in res_tamper.stderr

    # 3. Path traversal entry in SHA256SUMS.txt must be rejected
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    (bundle_dir / "SHA256SUMS.txt").write_text(
        f"{_sha256(outside)}  ../outside.txt\n",
        encoding="utf-8",
    )
    res_trav = subprocess.run(
        ["bash", str(sh_path), "load", "--input", str(bundle_dir)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_trav.returncode != 0
    assert "Unsafe relative path" in res_trav.stderr
