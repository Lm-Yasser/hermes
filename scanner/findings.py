"""Structure d'un résultat d'audit (« finding »)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class Finding:
    check_id: str          # ex. "H-03"
    title: str             # libellé court
    severity: Severity
    target: str            # NF concernée (ex. "UDM")
    spec_ref: str          # référence 3GPP/RFC
    detail: str            # ce qui a été observé
    remediation: str       # comment corriger
    evidence: dict = field(default_factory=dict)  # preuve technique (status, jeton…)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d
