"""H-08 — Fuite du SUPI (identité permanente de l'abonné)."""
from __future__ import annotations

from core.common.keystore import home_network_public_key
from core.common.suci import conceal
from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH08(Check):
    id = "H-08"
    title = "Fuite du SUPI dans une réponse"
    severity = Severity.CRITICAL
    target = "AMF"
    spec_ref = "TS 33.501 §6.12 & Annexe C"
    remediation = (
        "Ne jamais exposer le SUPI hors du cœur ; renvoyer une identité "
        "temporaire (5G-GUTI) à l'UE."
    )
    concept = (
        "Le SUPI est l'identité PERMANENTE de l'abonné (comme l'IMSI). Toute la "
        "protection de la vie privée en 5G (SUCI, 5G-GUTI) vise à ne jamais "
        "l'exposer. S'il fuite dans une réponse, on peut de nouveau tracer "
        "l'abonné — exactement ce que les IMSI-catchers exploitaient."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        # On simule un UE : on chiffre un SUPI en SUCI puis on lance l'enregistrement.
        suci = conceal(
            "imsi-208930000000001",
            home_network_public_key(),
            ctx.config.plmn.home,
        )
        r = await ctx.client.post(
            f"{ctx.url('amf')}/register-ue", json={"suci": suci}
        )
        data = r.json()
        if "supi" in data:
            return self._finding(
                detail="La réponse d'enregistrement de l'AMF contient le SUPI en clair.",
                evidence={"leaked_supi": data["supi"]},
            )
        return None
