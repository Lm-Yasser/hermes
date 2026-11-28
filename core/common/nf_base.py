"""Boilerplate commun à toutes les NF (hors NRF) : fiche d'identité,
auto-enregistrement au démarrage, et endpoint /health.
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from core.common.config import LabConfig
from core.common.models import NFProfile, NFService
from core.common.registry_client import register_with_retries


def build_profile(
    config: LabConfig, *, nf_type: str, nf_key: str, services: list[str]
) -> NFProfile:
    """Construit la fiche NFProfile publiée au NRF.

    Le `scheme` des services (http/https) reflète l'état de TLS : c'est l'indice
    observable qu'utilise le contrôle H-07.
    """
    scheme = "https" if config.security.tls_enabled else "http"
    return NFProfile(
        nfInstanceId=f"{nf_type.lower()}-1",
        nfType=nf_type,
        plmnId=config.plmn.home,
        ipv4Addresses=[config.host],
        baseUrl=config.base_url(nf_key),
        nfServices=[
            NFService(serviceInstanceId=f"{s}-1", serviceName=s, scheme=scheme)
            for s in services
        ],
    )


def nf_lifespan(config: LabConfig, profile: NFProfile):
    """Cycle de vie FastAPI : au démarrage, la NF s'enregistre auprès du NRF."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await register_with_retries(config.base_url("nrf"), profile)
        yield

    return lifespan


def add_health(app: FastAPI, config: LabConfig, nf_type: str) -> None:
    @app.get("/health")
    def health():
        return {
            "status": "UP",
            "nf": nf_type,
            "transport": "tls" if config.security.tls_enabled else "cleartext",
        }
