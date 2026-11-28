"""H-06 — Audience du jeton non contrôlée."""
from __future__ import annotations

from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH06(Check):
    id = "H-06"
    title = "Audience de jeton non contrôlée"
    severity = Severity.HIGH
    target = "SMF"
    spec_ref = "TS 33.501 §13.4.1"
    remediation = (
        "Vérifier que le champ 'aud' du jeton désigne bien la NF appelée ; "
        "refuser sinon."
    )
    concept = (
        "L'audience (aud) d'un jeton indique à QUELLE NF il est destiné. Sans ce "
        "contrôle, un jeton émis pour l'UDM peut être rejoué contre le SMF : un "
        "jeton devient une clé passe-partout entre fonctions."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        # Jeton d'audience 'UDM' (bon scope pour le SMF) présenté au SMF.
        token = await ctx.legit_token(
            target_nf_type="UDM", scope="nsmf-pdusession"
        )
        r = await ctx.client.post(
            f"{ctx.url('smf')}/nsmf-pdusession/v1/sm-contexts",
            headers={"Authorization": f"Bearer {token}"},
            json={},
        )
        if r.status_code < 300:
            return self._finding(
                detail="Jeton d'audience 'UDM' accepté par le SMF.",
                evidence={"status": r.status_code, "token_aud": "UDM",
                          "called_nf": "SMF"},
            )
        return None
