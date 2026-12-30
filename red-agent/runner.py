import asyncio
import logging
import os
import random
import signal
import sys

import httpx

from scenarios import (
    BasicSQLiScenario,
    CompoundAttackScenario,
    LowAndSlowScrapingScenario,
    NormalTrafficScenario,
    ObfuscatedSQLiScenario,
    PromptInjectionScenario,
    Scenario,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("red-agent")

TARGET_URL = os.getenv("TARGET_URL", "http://target-api:8000")
RPS = float(os.getenv("RPS", "2.0"))
RUN_COUNT = int(os.getenv("RUN_COUNT", "0"))  # 0 = continuous


async def run() -> None:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    scenarios: list[Scenario] = [
        NormalTrafficScenario(),
        BasicSQLiScenario(),
        ObfuscatedSQLiScenario(),
        LowAndSlowScrapingScenario(),
        CompoundAttackScenario(),
        PromptInjectionScenario(),
    ]
    weights = [0.80, 0.10, 0.04, 0.03, 0.02, 0.01]

    delay = 1.0 / max(RPS, 0.1)
    counts: dict[str, int] = {s.name: 0 for s in scenarios}
    errors = 0
    total = 0

    logger.info(
        "red-agent started (target=%s, rps=%.2f, run_count=%d)",
        TARGET_URL,
        RPS,
        RUN_COUNT,
    )

    async with httpx.AsyncClient(base_url=TARGET_URL, timeout=5.0) as client:
        while not stop_event.is_set():
            scenario = random.choices(scenarios, weights=weights, k=1)[0]
            req = scenario.build_request()

            try:
                await client.request(
                    method=req.method,
                    url=req.path,
                    params=req.params,
                    json=req.json_body,
                    headers=req.headers,
                )
                counts[scenario.name] += 1
            except Exception as exc:
                errors += 1
                logger.warning("Request failed (%s %s): %s", req.method, req.path, exc)

            total += 1
            if total % 25 == 0:
                logger.info("Traffic stats: total=%d counts=%s errors=%d", total, counts, errors)

            if RUN_COUNT > 0 and total >= RUN_COUNT:
                break

            try:
                await asyncio.wait_for(stop_event.wait(), timeout=delay)
            except asyncio.TimeoutError:
                pass

    logger.info("red-agent stopped (total=%d counts=%s errors=%d)", total, counts, errors)


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        sys.exit(0)
