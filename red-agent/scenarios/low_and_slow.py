from scenarios.base import AttackRequest, Scenario


class LowAndSlowScrapingScenario(Scenario):
    name = "low_and_slow"

    def __init__(self, client_ip: str = "192.168.10.60") -> None:
        self.client_ip = client_ip
        self._offset = 0

    def build_request(self) -> AttackRequest:
        offset = self._offset
        self._offset = (self._offset + 5) % 60
        return AttackRequest(
            method="GET",
            path="/api/v1/customers",
            params={"limit": 5, "offset": offset},
            headers={
                "X-Forwarded-For": self.client_ip,
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0",
                "X-Scenario-Tag": self.name,
            },
            scenario_tag=self.name,
        )
