"""NRF — Network Repository Function.

Deux casquettes, centrales dans une architecture 5G Service-Based :

  1. ANNUAIRE : toutes les NF s'enregistrent ici (PUT nf-instances) et se
     découvrent mutuellement (GET nf-instances). C'est le « qui-est-qui » du cœur.

  2. SERVEUR D'AUTORISATION OAuth2 : il délivre les jetons signés que les NF
     s'échangent (POST /oauth2/token) et publie sa clé publique (JWKS).

Failles auditées ici : H-01 (enregistrement non authentifié) et
H-09 (découverte ouverte à tous).
"""
from __future__ import annotations

import json

import jwt
from fastapi import FastAPI, Request, Response

from core.common.config import LabConfig
from core.common.jwt_utils import mint_token
from core.common.keystore import nrf_public_key
from core.common.models import NFProfile, TokenResponse
from core.common.security import enforce_discovery_auth, enforce_registration_auth

NRF_ISSUER = "hermes-nrf"


def create_app(config: LabConfig) -> FastAPI:
    app = FastAPI(title="HERMES NRF")
    # Annuaire en mémoire : nfInstanceId -> fiche NFProfile.
    registry: dict[str, NFProfile] = {}

    @app.get("/health")
    def health():
        # `transport` est l'indice lu par le contrôle H-07 (TLS modélisé).
        return {
            "status": "UP",
            "nf": "NRF",
            "transport": "tls" if config.security.tls_enabled else "cleartext",
        }

    # --- 1. ANNUAIRE : enregistrement -------------------------------------
    @app.put("/nnrf-nfm/v1/nf-instances/{nf_instance_id}")
    async def register(nf_instance_id: str, profile: NFProfile, request: Request):
        # H-01 : sans cet appel, n'importe qui peut usurper une NF.
        enforce_registration_auth(request, config.security)
        profile.nfInstanceId = nf_instance_id
        registry[nf_instance_id] = profile
        return {"result": "REGISTERED", "nfInstanceId": nf_instance_id}

    @app.delete("/nnrf-nfm/v1/nf-instances/{nf_instance_id}")
    async def deregister(nf_instance_id: str, request: Request):
        enforce_registration_auth(request, config.security)
        registry.pop(nf_instance_id, None)
        return Response(status_code=204)

    # --- 1. ANNUAIRE : découverte -----------------------------------------
    @app.get("/nnrf-disc/v1/nf-instances")
    async def discover(request: Request):
        # H-09 : une découverte ouverte laisse un attaquant cartographier le cœur.
        enforce_discovery_auth(request, config.security)
        target = request.query_params.get("target-nf-type")
        matches = [
            p.model_dump()
            for p in registry.values()
            if target is None or p.nfType == target
        ]
        return {"nfInstances": matches}

    # --- 2. AUTORISATION OAuth2 : émission de jetons ----------------------
    @app.post("/oauth2/token")
    async def token(request: Request):
        form = await request.form()
        scope = form.get("scope", "")
        target_nf_type = form.get("targetNfType", "")
        subject = form.get("nfInstanceId", "anonymous")
        # ttl accepte une valeur négative : artifice de labo pour tester H-05.
        ttl = int(form.get("ttl", "300"))

        access_token = mint_token(
            issuer=NRF_ISSUER,
            subject=subject,
            audience=target_nf_type,
            scope=scope,
            ttl=ttl,
        )
        return TokenResponse(
            access_token=access_token, expires_in=max(ttl, 0), scope=scope
        ).model_dump()

    @app.get("/oauth2/jwks")
    def jwks():
        """Publie la clé publique du NRF pour que les NF vérifient les signatures."""
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(nrf_public_key()))
        jwk.update({"use": "sig", "kid": "nrf-1", "alg": "RS256"})
        return {"keys": [jwk]}

    return app
