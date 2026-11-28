"""SEPP — Security Edge Protection Proxy.

Le SEPP garde la frontière entre deux opérateurs. Tout le trafic de signalisation
en roaming (interface N32) doit passer par lui : il protège les échanges et,
dans notre modèle, injecte la preuve de médiation `X-N32-Mediated` que les NF
domestiques exigent.

Sans SEPP, le roaming 5G retombe dans les travers du SS7 : un intermédiaire
(IPX) peut lire ou modifier la signalisation. C'est ce que détecte H-10.

Ici, le SEPP est un simple relais pédagogique : il reçoit une demande de
transfert et la ré-émet vers la NF domestique en y ajoutant la médiation N32.
"""
from __future__ import annotations

import httpx
from fastapi import FastAPI, Request

from core.common.config import LabConfig
from core.common.nf_base import add_health, build_profile, nf_lifespan
from core.common.security import N32_MEDIATION_SECRET


def create_app(config: LabConfig, *, nf_key: str = "sepp_home") -> FastAPI:
    profile = build_profile(config, nf_type="SEPP", nf_key=nf_key, services=["n32"])
    app = FastAPI(title=f"HERMES SEPP ({nf_key})", lifespan=nf_lifespan(config, profile))
    add_health(app, config, "SEPP")

    @app.post("/n32/forward")
    async def forward(request: Request):
        """Relaie un appel vers une NF domestique en y ajoutant la médiation N32."""
        body = await request.json()
        method = body.get("method", "GET").upper()
        url = body["url"]
        payload = body.get("json")
        token = body.get("token")
        requester_plmn = body.get("requesterPlmn")

        headers = {"X-N32-Mediated": N32_MEDIATION_SECRET}
        if requester_plmn:
            headers["X-Requester-Plmn"] = requester_plmn
        if token:
            headers["Authorization"] = f"Bearer {token}"

        async with httpx.AsyncClient(timeout=5.0) as client:
            upstream = await client.request(method, url, json=payload, headers=headers)

        try:
            data = upstream.json()
        except ValueError:
            data = {"raw": upstream.text}
        return {"status": upstream.status_code, "body": data}

    return app
