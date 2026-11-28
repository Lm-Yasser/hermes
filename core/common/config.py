"""Chargement de la configuration du lab (fichier YAML).

Un même fichier de config décrit :
  1. les ports/PLMN (infos de connexion, utilisées par tout le monde) ;
  2. les 11 interrupteurs de sécurité (`security.*`), qui font basculer chaque
     NF entre un comportement CONFORME (secure) et VULNÉRABLE.

Le scanner HERMES ne lit QUE les infos de connexion — jamais `security.*` :
il doit deviner les failles par le comportement observable, pas en trichant.
"""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from core.common.models import PlmnId


class Plmn(BaseModel):
    home: PlmnId  # le réseau « domestique » (là où vivent UDM/AUSF)
    visited: PlmnId  # un réseau « visité » (roaming), utilisé pour tester le SEPP


class Ports(BaseModel):
    nrf: int = 8000
    amf: int = 8010
    smf: int = 8020
    udm: int = 8030
    ausf: int = 8040
    sepp_home: int = 8050
    sepp_visited: int = 8051


class Security(BaseModel):
    """Les 11 interrupteurs. `True` = conforme, `False`/faible = vulnérable.

    Chaque champ correspond à un contrôle du scanner (H-01 … H-11).
    """

    nrf_require_nf_authentication: bool = True   # H-01 : enregistrement NF authentifié ?
    oauth2_required: bool = True                 # H-02 : jeton exigé par les producteurs ?
    validate_token_signature: bool = True        # H-03 : signature du jeton vérifiée ?
    validate_token_scope: bool = True            # H-04 : scope du jeton vérifié ?
    validate_token_expiry: bool = True           # H-05 : expiration vérifiée ?
    validate_token_audience: bool = True         # H-06 : audience vérifiée ?
    tls_enabled: bool = True                     # H-07 : SBI protégé par TLS ?
    conceal_supi: bool = True                    # H-08 : SUPI jamais renvoyé en clair ?
    discovery_require_authorization: bool = True # H-09 : découverte NRF autorisée ?
    sepp_enabled: bool = True                    # H-10 : roaming médié par un SEPP ?
    suci_enforce_freshness: bool = True          # H-11 : anti-rejeu du SUCI ?


class LabConfig(BaseModel):
    host: str = "127.0.0.1"
    plmn: Plmn
    ports: Ports = Field(default_factory=Ports)
    security: Security = Field(default_factory=Security)

    # --- infos de connexion (autorisées pour le scanner) ---------------------
    def port_of(self, nf: str) -> int:
        return getattr(self.ports, nf)

    def base_url(self, nf: str) -> str:
        """URL de base d'une NF, ex. base_url('udm') -> http://127.0.0.1:8030."""
        return f"http://{self.host}:{self.port_of(nf)}"


def load_config(path: str | Path) -> LabConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return LabConfig(**data)
