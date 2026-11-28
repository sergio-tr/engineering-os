"""Run-scoped evidence retention with conservative Python allocation charges."""

from dataclasses import dataclass
import sys
from typing import Any


@dataclass(frozen=True)
class BrokerEvidenceBudget:
    # More than the fixed probe chain plus interleaved connections at the default
    # admission limit. Record totals also bound repeated short-lived requests.
    observations: int = 128
    tunnel_events: int = 512
    tunnel_stats: int = 64
    bytes: int = 512 * 1024


def _charge(value: Any) -> int:
    charge = sys.getsizeof(value) + 64
    if isinstance(value, dict):
        return charge + sum(_charge(k) + _charge(v) for k, v in value.items())
    if isinstance(value, list):
        return charge + sum(_charge(item) for item in value)
    return charge


class BrokerRecords:
    """Append-only snapshots; callers serialize access with the broker lock."""

    def __init__(self, budget: BrokerEvidenceBudget):
        self.budget = budget
        self.rows: dict[str, list[dict[str, Any]]] = {
            "observations": [], "tunnel_events": [], "tunnel_stats": [],
        }
        self.bytes = 0
        self.overflow: str | None = None

    def append(self, collection: str, row: dict[str, Any]) -> bool:
        if self.overflow:
            return False
        charge = _charge(row)
        if len(self.rows[collection]) >= getattr(self.budget, collection):
            self.overflow = "broker_evidence_count_limit"
        elif self.bytes + charge > self.budget.bytes:
            self.overflow = "broker_evidence_byte_limit"
        else:
            self.rows[collection].append(row)
            self.bytes += charge
            return True
        return False
