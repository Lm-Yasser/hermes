"""SMF — Session Management Function.

Gère les sessions de données (PDU sessions). Dans HERMES il sert surtout à
illustrer le contrôle d'AUDIENCE des jetons (H-06) : un jeton fabriqué pour
un autre destinataire (ex. audience « UDM ») ne doit pas être accepté par le SMF.
"""
from __future__ import annotations

from fastapi import FastAPI, Request

from core.common.config import LabConfig
from core.common.nf_base import add_health, build_profile, nf_lifespan
from core.common.security import enforce_service_access


def create_app(config: LabConfig) -> FastAPI:
    profile = build_profile(
        config, nf_type="SMF", nf_key="smf", services=["nsmf-pdusession"]
    )
    app = FastAPI(title="HERMES SMF", lifespan=nf_lifespan(config, profile))
    add_health(app, config, "SMF")

    @app.post("/nsmf-pdusession/v1/sm-contexts")
    async def create_sm_context(request: Request):
        # Audience attendue = SMF. Un jeton d'audience « UDM » doit être rejeté.
        enforce_service_access(
            request, config.security, service_name="nsmf-pdusession", nf_type="SMF"
        )
        return {"result": "CREATED", "smContextRef": "smf/sm-contexts/1"}

    return app
