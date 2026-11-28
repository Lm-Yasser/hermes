"""H-01 — Enregistrement de NF non authentifié au NRF."""
from __future__ import annotations

from core.common.models import NFProfile
from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH01(Check):
    id = "H-01"
    title = "Enregistrement de NF non authentifié"
    severity = Severity.CRITICAL
    target = "NRF"
    spec_ref = "TS 33.501 §13 ; TS 29.510"
    remediation = (
        "Exiger l'authentification mutuelle TLS (certificat client) pour toute "
        "opération d'enregistrement sur le NRF."
    )
    concept = (
        "Le NRF est l'annuaire de confiance du cœur. S'il accepte d'enregistrer "
        "une NF sans vérifier son identité, un attaquant peut y publier une fausse "
        "NF (ex. un faux UDM) et détourner le trafic des autres fonctions."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        # On tente d'enregistrer une NF pirate SANS présenter le certificat NF.
        rogue = NFProfile(
            nfInstanceId="rogue-udm",
            nfType="UDM",
            baseUrl=ctx.url("udm"),
        )
        r = await ctx.client.put(
            f"{ctx.url('nrf')}/nnrf-nfm/v1/nf-instances/rogue-udm",
            json=rogue.model_dump(),
        )
        if r.status_code < 300:
            return self._finding(
                detail="Le NRF a enregistré une NF pirate sans authentification.",
                evidence={"status": r.status_code, "registered_nf": "rogue-udm"},
            )
        return None
