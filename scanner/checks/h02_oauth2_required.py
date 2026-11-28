"""H-02 — Service producteur accessible sans jeton OAuth2."""
from __future__ import annotations

from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH02(Check):
    id = "H-02"
    title = "Service accessible sans jeton OAuth2"
    severity = Severity.CRITICAL
    target = "UDM"
    spec_ref = "TS 33.501 §13.4"
    remediation = (
        "Exiger un jeton d'accès OAuth2 valide (Authorization: Bearer) sur tous "
        "les services SBI ; refuser par défaut."
    )
    concept = (
        "En 5G, l'autorisation entre NF repose sur OAuth2 : chaque appel doit "
        "porter un jeton. Un service qui répond SANS jeton peut être appelé par "
        "n'importe quelle NF (ou n'importe quel attaquant ayant un accès réseau)."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        # Appel du service nudm-sdm SANS aucun en-tête d'autorisation.
        r = await ctx.client.get(
            f"{ctx.url('udm')}/nudm-sdm/v2/imsi-208930000000001/am-data"
        )
        if r.status_code == 200:
            return self._finding(
                detail="Données d'abonné servies par l'UDM sans aucun jeton.",
                evidence={"status": 200, "leaked": r.json()},
            )
        return None
