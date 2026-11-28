"""Client utilisé par les NF pour parler au NRF (le registre/annuaire du cœur).

C'est le côté « légitime » des échanges : ce client présente toujours le
certificat NF (`X-NF-Cert`), contrairement au scanner qui, lui, teste ce qui
se passe SANS ce certificat.
"""
from __future__ import annotations

import asyncio

import httpx

from core.common.models import NFProfile, TokenResponse
from core.common.security import NF_CERT

_HEADERS = {"X-NF-Cert": NF_CERT}


async def wait_until_healthy(url: str, timeout: float = 15.0) -> bool:
    """Attend qu'une NF réponde sur /health (utile au démarrage du lab)."""
    deadline = asyncio.get_event_loop().time() + timeout
    async with httpx.AsyncClient(timeout=2.0) as client:
        while asyncio.get_event_loop().time() < deadline:
            try:
                r = await client.get(f"{url}/health")
                if r.status_code == 200:
                    return True
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.2)
    return False


async def register_nf(nrf_url: str, profile: NFProfile) -> None:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.put(
            f"{nrf_url}/nnrf-nfm/v1/nf-instances/{profile.nfInstanceId}",
            json=profile.model_dump(),
            headers=_HEADERS,
        )
        r.raise_for_status()


async def register_with_retries(
    nrf_url: str, profile: NFProfile, attempts: int = 40, delay: float = 0.25
) -> None:
    """S'enregistre auprès du NRF en réessayant (le NRF peut démarrer après nous)."""
    for _ in range(attempts):
        try:
            await register_nf(nrf_url, profile)
            return
        except httpx.HTTPError:
            await asyncio.sleep(delay)
    raise RuntimeError(f"impossible d'enregistrer {profile.nfInstanceId} auprès du NRF")


async def discover(
    nrf_url: str, target_nf_type: str, requester_nf_type: str
) -> list[NFProfile]:
    """Demande au NRF la liste des NF d'un type donné (ex. « donne-moi les AUSF »)."""
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(
            f"{nrf_url}/nnrf-disc/v1/nf-instances",
            params={
                "target-nf-type": target_nf_type,
                "requester-nf-type": requester_nf_type,
            },
            headers=_HEADERS,
        )
        r.raise_for_status()
        return [NFProfile(**item) for item in r.json()["nfInstances"]]


async def get_token(
    nrf_url: str,
    *,
    subject: str,
    target_nf_type: str,
    scope: str,
    ttl: int = 300,
) -> str:
    """Obtient un jeton d'accès OAuth2 auprès du NRF (grant client_credentials)."""
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(
            f"{nrf_url}/oauth2/token",
            data={
                "grant_type": "client_credentials",
                "nfInstanceId": subject,
                "targetNfType": target_nf_type,
                "scope": scope,
                "ttl": str(ttl),
            },
        )
        r.raise_for_status()
        return TokenResponse(**r.json()).access_token
