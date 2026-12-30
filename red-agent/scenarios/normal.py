import random

from scenarios.base import AttackRequest, Scenario

NORMAL_IPS = [f"10.0.1.{i}" for i in range(10, 51)]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Safari/605.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
]
CATEGORIES = ["Electronics", "Office", "Security", "Cloud", "Hardware"]


class NormalTrafficScenario(Scenario):
    name = "normal"

    def build_request(self) -> AttackRequest:
        client_ip = random.choice(NORMAL_IPS)
        ua = random.choice(USER_AGENTS)
        headers = {
            "X-Forwarded-For": client_ip,
            "User-Agent": ua,
            "X-Scenario-Tag": self.name,
        }

        roll = random.random()
        if roll < 0.45:
            return AttackRequest(
                method="GET",
                path="/api/v1/products",
                params={"category": random.choice(CATEGORIES), "limit": 5, "offset": 0},
                headers=headers,
                scenario_tag=self.name,
            )
        if roll < 0.70:
            return AttackRequest(
                method="GET",
                path="/api/v1/customers",
                params={"limit": 3, "offset": 0},
                headers=headers,
                scenario_tag=self.name,
            )
        if roll < 0.90:
            cid = random.randint(1, 20)
            return AttackRequest(
                method="GET",
                path=f"/api/v1/customers/{cid}",
                headers=headers,
                scenario_tag=self.name,
            )
        return AttackRequest(
            method="POST",
            path="/api/v1/auth/login",
            json_body={"username": "demo", "password": "wrong-password"},
            headers=headers,
            scenario_tag=self.name,
        )
