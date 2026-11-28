"""Classe de base d'un contrôle + contexte de scan partagé."""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from core.common.config import LabConfig
from scanner.findings import Finding, Severity


@dataclass
class ScanContext:
    """Tout ce dont un contrôle a besoin : la cible et un client HTTP « attaquant ».

    Le client ne présente AUCUN certificat NF : c'est justement ce qui permet de
    tester les contrôles d'authentification (H-01, H-09).
    """

    config: LabConfig
    client: httpx.AsyncClient

    def url(self, nf: str) -> str:
        return self.config.base_url(nf)

    async def legit_token(
        self, *, target_nf_type: str, scope: str, ttl: int = 300
    ) -> str:
        """Obtient un jeton RÉELLEMENT signé par le NRF.

        Sert aux contrôles qui testent la validation CÔTÉ PRODUCTEUR (scope,
        audience, expiration, SEPP) : on part d'un jeton authentique puis on
        l'utilise « de travers ».
        """
        r = await self.client.post(
            f"{self.url('nrf')}/oauth2/token",
            data={
                "grant_type": "client_credentials",
                "nfInstanceId": "hermes-scanner",
                "targetNfType": target_nf_type,
                "scope": scope,
                "ttl": str(ttl),
            },
        )
        r.raise_for_status()
        return r.json()["access_token"]


class Check:
    """Un contrôle de sécurité. Les sous-classes implémentent `run`.

    Les attributs de classe servent aussi à documenter le contrôle (rapport +
    schéma interactif).
    """

    id: str = ""
    title: str = ""
    severity: Severity = Severity.MEDIUM
    target: str = ""
    spec_ref: str = ""
    remediation: str = ""
    concept: str = ""  # explication pédagogique de la faille

    async def run(self, ctx: ScanContext) -> Finding | None:
        raise NotImplementedError

    def _finding(self, detail: str, evidence: dict) -> Finding:
        return Finding(
            check_id=self.id,
            title=self.title,
            severity=self.severity,
            target=self.target,
            spec_ref=self.spec_ref,
            detail=detail,
            remediation=self.remediation,
            evidence=evidence,
        )
