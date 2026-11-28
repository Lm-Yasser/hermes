"""H-07 — SBI en clair (absence de TLS)."""
from __future__ import annotations

from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH07(Check):
    id = "H-07"
    title = "Interface SBI non chiffrée (pas de TLS)"
    severity = Severity.HIGH
    target = "UDM"
    spec_ref = "TS 33.501 §13.1"
    remediation = (
        "Imposer TLS (mutuel) sur toutes les interfaces SBI ; interdire le HTTP "
        "en clair."
    )
    concept = (
        "Sans TLS, la signalisation entre NF circule en clair : jetons, SUPI, "
        "données d'abonné sont interceptables par quiconque est sur le chemin "
        "réseau. TLS assure confidentialité et intégrité des échanges."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        # TLS ne peut pas être testé « pour de vrai » sur ce lab local : chaque NF
        # publie sa posture de transport sur /health (modélisation assumée).
        r = await ctx.client.get(f"{ctx.url('udm')}/health")
        transport = r.json().get("transport")
        if transport == "cleartext":
            return self._finding(
                detail="L'UDM expose son SBI en clair (transport=cleartext).",
                evidence={"transport": transport},
            )
        return None
