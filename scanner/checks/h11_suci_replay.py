"""H-11 — Rejeu de SUCI (fraîcheur non contrôlée)."""
from __future__ import annotations

from core.common.keystore import home_network_public_key
from core.common.suci import conceal
from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH11(Check):
    id = "H-11"
    title = "Rejeu de SUCI accepté"
    severity = Severity.MEDIUM
    target = "AUSF"
    spec_ref = "TS 33.501 Annexe C"
    remediation = (
        "Contrôler la fraîcheur du SUCI (clé éphémère unique) ; rejeter un SUCI "
        "déjà présenté."
    )
    concept = (
        "Chaque SUCI doit être « frais » : l'UE génère une clé éphémère unique à "
        "chaque fois, si bien que deux SUCI du même abonné sont différents et "
        "non corrélables. Accepter un SUCI rejoué (clé éphémère déjà vue) permet "
        "de corréler/traquer les tentatives d'un même abonné."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        token = await ctx.legit_token(
            target_nf_type="AUSF", scope="nausf-auth"
        )
        # Un SUCI figé, envoyé DEUX fois à l'identique = rejeu.
        suci = conceal(
            "imsi-208930000000002",
            home_network_public_key(),
            ctx.config.plmn.home,
        )
        headers = {"Authorization": f"Bearer {token}"}
        url = f"{ctx.url('ausf')}/nausf-auth/v1/ue-authentications"

        first = await ctx.client.post(url, json={"suci": suci}, headers=headers)
        replay = await ctx.client.post(url, json={"suci": suci}, headers=headers)

        # 1er accepté (normal), 2e accepté = rejeu non détecté.
        if first.status_code == 200 and replay.status_code == 200:
            return self._finding(
                detail="Un SUCI rejoué à l'identique est accepté par l'AUSF.",
                evidence={"first_status": 200, "replay_status": 200},
            )
        return None
