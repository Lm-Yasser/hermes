"""AMF — Access and Mobility Management Function.

C'est le point d'entrée de l'UE dans le cœur et le CHEF D'ORCHESTRE : quand un
abonné s'enregistre, l'AMF enchaîne les appels aux autres NF. C'est le meilleur
endroit pour voir toute la chaîne Service-Based fonctionner d'un coup.

Séquence de `POST /register-ue` (avec un SUCI en entrée) :
   1. découvrir un AUSF via le NRF ;
   2. demander au NRF un jeton OAuth2 pour l'AUSF ;
   3. appeler l'AUSF, qui déchiffre le SUCI et renvoie le SUPI ;
   4. allouer un 5G-GUTI temporaire (identité jetable) ;
   5. répondre à l'UE — SANS jamais divulguer le SUPI (sauf en mode vulnérable).

Faille auditée ici : H-08 (fuite du SUPI dans la réponse).
"""
from __future__ import annotations

import secrets

import httpx
from fastapi import FastAPI, HTTPException, Request

from core.common.config import LabConfig
from core.common.nf_base import build_profile, nf_lifespan, add_health
from core.common.registry_client import discover, get_token


def _allocate_guti(config: LabConfig) -> str:
    """Alloue un 5G-GUTI : identité TEMPORAIRE, sans lien calculable avec le SUPI."""
    plmn = config.plmn.home
    return f"5g-guti-{plmn.mcc}{plmn.mnc}-{secrets.token_hex(4)}"


def create_app(config: LabConfig) -> FastAPI:
    profile = build_profile(
        config, nf_type="AMF", nf_key="amf", services=["namf-comm"]
    )
    app = FastAPI(title="HERMES AMF", lifespan=nf_lifespan(config, profile))
    add_health(app, config, "AMF")

    @app.post("/register-ue")
    async def register_ue(request: Request):
        body = await request.json()
        suci = body.get("suci")
        if not suci:
            raise HTTPException(status_code=400, detail="champ 'suci' manquant")

        nrf = config.base_url("nrf")

        # 1. Découverte : quel AUSF puis-je appeler ?
        ausf_profiles = await discover(nrf, target_nf_type="AUSF", requester_nf_type="AMF")
        if not ausf_profiles:
            raise HTTPException(status_code=500, detail="aucun AUSF découvert")
        ausf = ausf_profiles[0]

        # 2. Jeton OAuth2 pour appeler le service nausf-auth de l'AUSF.
        token = await get_token(
            nrf,
            subject=profile.nfInstanceId,
            target_nf_type="AUSF",
            scope="nausf-auth",
        )

        # 3. Authentification : l'AUSF déchiffre le SUCI et nous renvoie le SUPI.
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.post(
                f"{ausf.baseUrl}/nausf-auth/v1/ue-authentications",
                json={"suci": suci, "servingNetwork": config.plmn.home.as_str()},
                headers={"Authorization": f"Bearer {token}"},
            )
            if r.status_code != 200:
                raise HTTPException(status_code=502, detail=f"AUSF: {r.text}")
            supi = r.json()["supi"]

        # 4. Identité temporaire.
        guti = _allocate_guti(config)

        # 5. Réponse à l'UE.
        response = {"result": "REGISTERED", "fivegGuti": guti}
        if not config.security.conceal_supi:
            # VULNÉRABLE (H-08) : on renvoie l'identité PERMANENTE de l'abonné,
            # que n'importe qui sur le chemin peut alors capturer et tracer.
            response["supi"] = supi
        return response

    return app
