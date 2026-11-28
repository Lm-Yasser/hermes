"""Gardes de sécurité réutilisables, appliquées par les NF productrices.

Ce sont les « contrôles aux frontières » d'une NF. Chacun est piloté par un
interrupteur de `Security` : si l'interrupteur est baissé, la garde laisse
tout passer -> c'est la version VULNÉRABLE que le scanner doit détecter.

Notes de modélisation (assumées et documentées, comme le fait AEGIS) :
  * `X-NF-Cert` modélise le certificat client (mTLS) qu'une NF légitime
    présente au NRF. Un attaquant ne le possède pas.
  * `X-Requester-Plmn` : le réseau (opérateur) dont le demandeur prétend venir.
  * `X-N32-Mediated` : preuve, injectée par un SEPP, qu'une requête de roaming
    a bien traversé l'interface N32 protégée.
"""
from __future__ import annotations

from fastapi import HTTPException, Request

from core.common.config import Security
from core.common.jwt_utils import TokenError, verify_token
from core.common.models import PlmnId

# « Certificat » partagé des NF légitimes du réseau (modélise le cert mTLS).
NF_CERT = "hermes-nf-client-cert"
# Secret injecté par un SEPP pour prouver la médiation N32.
N32_MEDIATION_SECRET = "n32-sepp-mediated"


def enforce_registration_auth(request: Request, security: Security) -> None:
    """H-01 — le NRF exige-t-il un certificat client pour enregistrer une NF ?"""
    if security.nrf_require_nf_authentication:
        if request.headers.get("X-NF-Cert") != NF_CERT:
            raise HTTPException(
                status_code=401,
                detail="NF non authentifiée : certificat client absent ou invalide",
            )


def enforce_discovery_auth(request: Request, security: Security) -> None:
    """H-09 — la découverte NRF est-elle réservée aux NF authentifiées ?"""
    if security.discovery_require_authorization:
        if request.headers.get("X-NF-Cert") != NF_CERT:
            raise HTTPException(
                status_code=401,
                detail="découverte refusée : NF demandeuse non authentifiée",
            )


def enforce_service_access(
    request: Request,
    security: Security,
    *,
    service_name: str,
    nf_type: str,
) -> dict | None:
    """H-02/H-03/H-04/H-05/H-06 — contrôle du jeton OAuth2 d'un service.

    `service_name` est le scope attendu (ex. "nudm-sdm") et `nf_type` est
    l'audience attendue (ex. "UDM").
    """
    if not security.oauth2_required:
        # VULNÉRABLE (H-02) : le service répond sans exiger le moindre jeton.
        return None

    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="jeton OAuth2 manquant")
    token = auth[len("Bearer "):]

    try:
        return verify_token(
            token,
            security=security,
            expected_audience=nf_type,
            expected_scope=service_name,
        )
    except TokenError as exc:
        raise HTTPException(status_code=403, detail=f"jeton refusé : {exc}")


def enforce_sepp_mediation(
    request: Request, security: Security, home_plmn: PlmnId
) -> None:
    """H-10 — une requête venant d'un AUTRE réseau (roaming) doit passer par un SEPP.

    On ne bride que les requêtes inter-PLMN : celles du réseau domestique lui-même
    ne sont pas concernées.
    """
    requester = request.headers.get("X-Requester-Plmn")
    if requester and requester != home_plmn.as_str():
        if security.sepp_enabled and request.headers.get("X-N32-Mediated") != N32_MEDIATION_SECRET:
            raise HTTPException(
                status_code=403,
                detail="requête inter-PLMN non médiée par un SEPP : interface N32 non protégée",
            )
