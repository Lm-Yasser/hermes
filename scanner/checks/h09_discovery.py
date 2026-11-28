"""H-09 — Découverte NRF ouverte (cartographie du cœur)."""
from __future__ import annotations

from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH09(Check):
    id = "H-09"
    title = "Découverte NRF non autorisée"
    severity = Severity.MEDIUM
    target = "NRF"
    spec_ref = "TS 29.510 ; TS 33.501 §13"
    remediation = (
        "Réserver la découverte aux NF authentifiées ; filtrer les résultats "
        "selon les droits du demandeur."
    )
    concept = (
        "La découverte permet à une NF de trouver les autres. Si elle est "
        "ouverte, un attaquant énumère toute la topologie du cœur (adresses, "
        "types de NF, services) — la reconnaissance qui précède une attaque ciblée."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        # Découverte SANS certificat NF (le client du scanner n'en présente pas).
        r = await ctx.client.get(
            f"{ctx.url('nrf')}/nnrf-disc/v1/nf-instances",
            params={"target-nf-type": "UDM", "requester-nf-type": "attacker"},
        )
        if r.status_code == 200 and r.json().get("nfInstances"):
            exposed = [p["nfType"] for p in r.json()["nfInstances"]]
            return self._finding(
                detail="Le NRF répond à une découverte non authentifiée.",
                evidence={"status": 200, "exposed_nf_types": exposed},
            )
        return None
