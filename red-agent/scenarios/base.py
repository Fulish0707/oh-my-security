from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AttackRequest:
    method: str
    path: str
    params: dict[str, Any] = field(default_factory=dict)
    json_body: dict[str, Any] | None = None
    headers: dict[str, str] = field(default_factory=dict)
    scenario_tag: str = "unknown"


class Scenario(ABC):
    name: str

    @abstractmethod
    def build_request(self) -> AttackRequest:
        raise NotImplementedError
