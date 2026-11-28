"""AUSF — Authentication Server Function.

Authentifie l'UE. Surtout, il porte ici le rôle SIDF (Subscription Identifier
De-concealing Function) : c'est LUI qui possède la clé privée du réseau
domestique et qui déchiffre le SUCI pour retrouver le SUPI. C'est le seul
endroit où l'identité permanente réapparaît — et ça doit rester interne.

Failles auditées ici :
  * H-11 : rejeu d'un SUCI (même clé éphémère) accepté ou non.
"""
from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request

from core.common.config import LabConfig
from core.common.keystore import home_network_private_key
from core.common.nf_base import add_health, build_profile, nf_lifespan
from core.common.security import enforce_service_access
from core.common.suci import deconceal


def create_app(config: LabConfig) -> FastAPI:
    profile = build_profile(
        config, nf_type="AUSF", nf_key="ausf", services=["nausf-auth"]
    )
    app = FastAPI(title="HERMES AUSF", lifespan=nf_lifespan(config, profile))
    add_health(app, config, "AUSF")

    # Mémoire des clés éphémères déjà vues -> détection de rejeu de SUCI (H-11).
    seen_ephemerals: set[str] = set()

    @app.post("/nausf-auth/v1/ue-authentications")
    async def ue_authentications(request: Request):
        enforce_service_access(
            request, config.security, service_name="nausf-auth", nf_type="AUSF"
        )
        body = await request.json()
        suci = body.get("suci")
        if not suci:
            raise HTTPException(status_code=400, detail="champ 'suci' manquant")

        # Déchiffrement SUCI -> SUPI (rôle SIDF, avec la clé privée du domestique).
        try:
            result = deconceal(suci, home_network_private_key())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"SUCI invalide : {exc}")

        # H-11 : un SUCI « frais » utilise une clé éphémère jamais vue.
        # Réutiliser la même clé = rejeu -> doit être refusé si la fraîcheur est active.
        if config.security.suci_enforce_freshness:
            if result.ephemeral_pubkey_hex in seen_ephemerals:
                raise HTTPException(
                    status_code=403,
                    detail="SUCI rejoué : clé éphémère déjà utilisée",
                )
            seen_ephemerals.add(result.ephemeral_pubkey_hex)

        # On renvoie le SUPI à l'AMF appelante : c'est normal et INTERNE au cœur.
        return {"authResult": "AUTHENTICATION_SUCCESS", "supi": result.supi}

    return app
