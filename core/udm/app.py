"""UDM — Unified Data Management.

Le « coffre-fort » des données d'abonnés du cœur. Il expose deux services
distincts, ce qui permet d'illustrer le contrôle de PÉRIMÈTRE des jetons :

  * nudm-sdm  (Subscriber Data Management) — lecture des données d'abonné ;
  * nudm-uecm (UE Context Management)      — gestion du contexte d'enregistrement.

Un jeton autorisé pour `nudm-sdm` NE DOIT PAS ouvrir `nudm-uecm` : c'est
exactement ce que vérifie le contrôle H-04.
"""
from __future__ import annotations

from fastapi import FastAPI, Request

from core.common.config import LabConfig
from core.common.nf_base import add_health, build_profile, nf_lifespan
from core.common.security import enforce_sepp_mediation, enforce_service_access

# Mini base d'abonnés (SUPI -> données).
SUBSCRIBERS = {
    "imsi-208930000000001": {"subscribedUeAmbr": "1 Gbps", "nssai": ["eMBB"]},
    "imsi-208930000000002": {"subscribedUeAmbr": "500 Mbps", "nssai": ["URLLC"]},
}


def create_app(config: LabConfig) -> FastAPI:
    profile = build_profile(
        config, nf_type="UDM", nf_key="udm", services=["nudm-sdm", "nudm-uecm"]
    )
    app = FastAPI(title="HERMES UDM", lifespan=nf_lifespan(config, profile))
    add_health(app, config, "UDM")

    @app.get("/nudm-sdm/v2/{supi}/am-data")
    async def get_am_data(supi: str, request: Request):
        # Service « lecture données abonné » : scope attendu = nudm-sdm.
        enforce_service_access(
            request, config.security, service_name="nudm-sdm", nf_type="UDM"
        )
        # H-10 : si l'appel vient d'un autre réseau (roaming), il doit être médié
        # par un SEPP. Un abonné domestique n'est pas concerné.
        enforce_sepp_mediation(request, config.security, config.plmn.home)
        data = SUBSCRIBERS.get(supi, {"subscribedUeAmbr": "unknown"})
        return {"supi": supi, **data}

    @app.put("/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access")
    async def uecm_register(supi: str, request: Request):
        # Service « gestion de contexte » : scope attendu = nudm-uecm (différent !).
        enforce_service_access(
            request, config.security, service_name="nudm-uecm", nf_type="UDM"
        )
        enforce_sepp_mediation(request, config.security, config.plmn.home)
        return {"result": "REGISTERED", "supi": supi}

    return app
