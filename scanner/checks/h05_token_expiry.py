"""H-05 — Expiration du jeton non contrôlée (rejeu)."""
from __future__ import annotations

from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH05(Check):
    id = "H-05"
    title = "Expiration de jeton non contrôlée"
    severity = Severity.HIGH
    target = "UDM"
    spec_ref = "TS 33.501 §13.4.1 ; RFC 6749"
    remediation = "Rejeter tout jeton dont le champ 'exp' est dépassé."
    concept = (
        "Un jeton a une durée de vie courte pour limiter le rejeu : s'il fuite, "
        "il n'est exploitable que brièvement. Une NF qui ignore l'expiration "
        "accepte un jeton volé indéfiniment."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        # Jeton signé par le NRF mais DÉJÀ expiré (ttl négatif, artifice de labo).
        token = await ctx.legit_token(
            target_nf_type="UDM", scope="nudm-sdm", ttl=-10
        )
        r = await ctx.client.get(
            f"{ctx.url('udm')}/nudm-sdm/v2/imsi-208930000000001/am-data",
            headers={"Authorization": f"Bearer {token}"},
        )
        if r.status_code == 200:
            return self._finding(
                detail="Jeton expiré accepté par l'UDM.",
                evidence={"status": 200, "token_ttl": -10},
            )
        return None
