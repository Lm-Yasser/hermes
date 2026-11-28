"""H-03 — Signature du jeton non vérifiée (« alg: none »)."""
from __future__ import annotations

from core.common.jwt_utils import forge_alg_none_token
from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH03(Check):
    id = "H-03"
    title = "Signature de jeton non vérifiée (alg:none)"
    severity = Severity.CRITICAL
    target = "UDM"
    spec_ref = "TS 33.501 §13.4.1 ; RFC 8725"
    remediation = (
        "Vérifier la signature RS256 avec la clé publique du NRF ; imposer une "
        "liste blanche d'algorithmes (jamais 'none')."
    )
    concept = (
        "Un jeton JWT est fiable UNIQUEMENT si sa signature est vérifiée. "
        "L'attaque classique consiste à forger un jeton avec « alg: none » (sans "
        "signature). Une NF qui ne vérifie pas la signature l'accepte tel quel : "
        "l'attaquant se fabrique alors les autorisations qu'il veut."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        forged = forge_alg_none_token(audience="UDM", scope="nudm-sdm")
        r = await ctx.client.get(
            f"{ctx.url('udm')}/nudm-sdm/v2/imsi-208930000000001/am-data",
            headers={"Authorization": f"Bearer {forged}"},
        )
        if r.status_code == 200:
            return self._finding(
                detail="Jeton forgé sans signature (alg:none) accepté par l'UDM.",
                evidence={"status": 200, "forged_alg": "none"},
            )
        return None
