"""H-04 — Périmètre (scope) du jeton non contrôlé."""
from __future__ import annotations

from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH04(Check):
    id = "H-04"
    title = "Scope de jeton non contrôlé"
    severity = Severity.HIGH
    target = "UDM"
    spec_ref = "TS 33.501 §13.4.1.2"
    remediation = (
        "Vérifier que le scope du jeton couvre EXACTEMENT le service appelé ; "
        "refuser un jeton d'un autre service."
    )
    concept = (
        "Le scope d'un jeton borne ce qu'il autorise (ex. lire des données via "
        "nudm-sdm). Si le producteur ne vérifie pas le scope, un jeton obtenu "
        "pour un service anodin ouvre aussi des services sensibles : c'est une "
        "élévation de privilège."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        # Jeton légitime mais limité au scope 'nudm-sdm'…
        token = await ctx.legit_token(target_nf_type="UDM", scope="nudm-sdm")
        # …présenté au service 'nudm-uecm', qui exige le scope 'nudm-uecm'.
        r = await ctx.client.put(
            f"{ctx.url('udm')}/nudm-uecm/v1/imsi-208930000000001/registrations/amf-3gpp-access",
            headers={"Authorization": f"Bearer {token}"},
        )
        if r.status_code < 300:
            return self._finding(
                detail="Jeton scope 'nudm-sdm' accepté sur le service 'nudm-uecm'.",
                evidence={"status": r.status_code, "held_scope": "nudm-sdm",
                          "used_on": "nudm-uecm"},
            )
        return None
