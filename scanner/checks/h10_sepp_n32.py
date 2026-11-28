"""H-10 — Roaming sans SEPP (interface N32 non protégée)."""
from __future__ import annotations

from scanner.checks.base import Check, ScanContext
from scanner.findings import Finding, Severity


class CheckH10(Check):
    id = "H-10"
    title = "Roaming inter-PLMN sans SEPP"
    severity = Severity.HIGH
    target = "UDM"
    spec_ref = "TS 33.501 §13.2 (N32/SEPP)"
    remediation = (
        "Router tout le trafic de roaming via un SEPP ; refuser côté NF "
        "domestique toute requête inter-PLMN non médiée."
    )
    concept = (
        "Le roaming 5G passe par l'interface N32 entre les SEPP des deux "
        "opérateurs. Le SEPP protège cette signalisation (comme un pare-feu de "
        "bordure). Sans SEPP, un intermédiaire (IPX) peut lire/altérer les "
        "échanges : c'est l'équivalent 5G des attaques SS7 qui permettaient de "
        "localiser un abonné ou d'intercepter ses SMS."
    )

    async def run(self, ctx: ScanContext) -> Finding | None:
        # Jeton valide, mais appel direct depuis un réseau ÉTRANGER sans médiation N32.
        token = await ctx.legit_token(target_nf_type="UDM", scope="nudm-sdm")
        r = await ctx.client.get(
            f"{ctx.url('udm')}/nudm-sdm/v2/imsi-208930000000001/am-data",
            headers={
                "Authorization": f"Bearer {token}",
                "X-Requester-Plmn": ctx.config.plmn.visited.as_str(),
            },
        )
        if r.status_code == 200:
            return self._finding(
                detail="L'UDM répond à une requête de roaming directe (sans SEPP).",
                evidence={"status": 200,
                          "requester_plmn": ctx.config.plmn.visited.as_str()},
            )
        return None
