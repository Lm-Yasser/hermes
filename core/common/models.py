"""Modèles de données inspirés des specs 3GPP (TS 29.510 pour le NRF).

On reste volontairement simples : juste assez de champs pour que les échanges
entre NF soient réalistes et que le scanner ait de la matière à auditer.
"""
from __future__ import annotations

from pydantic import BaseModel, Field


class PlmnId(BaseModel):
    """Identifiant d'un réseau opérateur (Public Land Mobile Network).

    mcc = Mobile Country Code (ex. 208 = France), mnc = Mobile Network Code
    (ex. 93). Le couple (mcc, mnc) identifie l'opérateur de façon unique.
    """

    mcc: str
    mnc: str

    def as_str(self) -> str:
        return f"{self.mcc}-{self.mnc}"


class NFService(BaseModel):
    """Un service exposé par une NF (ex. le service « nudm-sdm » de l'UDM).

    En 5G, une NF ne rend pas *un* service mais une collection de services
    nommés. Le nom du service sert de « scope » OAuth2 : un jeton autorisé
    pour `nudm-sdm` ne doit pas ouvrir `nudm-uecm`.
    """

    serviceInstanceId: str
    serviceName: str
    versions: list[str] = Field(default_factory=lambda: ["v1"])
    # scheme = http (clair) ou https (TLS). C'est l'indice observable qu'utilise
    # le contrôle H-07 pour détecter un SBI non chiffré.
    scheme: str = "http"
    nfServiceStatus: str = "REGISTERED"


class NFProfile(BaseModel):
    """Fiche d'identité d'une NF, telle que stockée dans le NRF (TS 29.510).

    C'est ce qu'une NF « pousse » vers le NRF pour s'enregistrer, et ce que
    les autres NF récupèrent via la découverte pour savoir qui appeler.
    """

    nfInstanceId: str
    nfType: str  # AMF, SMF, UDM, AUSF, NRF, SEPP…
    nfStatus: str = "REGISTERED"
    plmnId: PlmnId | None = None
    ipv4Addresses: list[str] = Field(default_factory=list)
    nfServices: list[NFService] = Field(default_factory=list)
    # Champ pédagogique propre à HERMES : l'URL de base réellement atteignable
    # dans le lab (dans un vrai cœur ce serait dérivé de ipv4Addresses + port).
    baseUrl: str | None = None


class TokenResponse(BaseModel):
    """Réponse du NRF à une demande de jeton OAuth2 (RFC 6749)."""

    access_token: str
    token_type: str = "Bearer"
    expires_in: int = 300
    scope: str = ""
