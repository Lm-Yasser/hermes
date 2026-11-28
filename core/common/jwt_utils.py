"""Jetons d'accès OAuth2 au format JWT (le « CmToken » de la 5G).

En 5G Service-Based, avant qu'une NF consommatrice (ex. AMF) appelle une NF
productrice (ex. AUSF), elle demande un jeton au NRF (qui joue le rôle de
serveur d'autorisation OAuth2, cf. TS 33.501 §13.4.1). Le jeton est un JWT
signé par le NRF et contient :

    iss   = qui a émis le jeton (le NRF)
    sub   = l'identité du consommateur (nfInstanceId de l'AMF)
    aud   = à qui le jeton est destiné (le TYPE de NF productrice visée)
    scope = quels services précis sont autorisés (ex. "nausf-auth")
    exp   = date d'expiration (anti-rejeu)

La NF productrice re-vérifie tout ça à la réception. Les FAILLES auditées par
HERMES correspondent chacune à une de ces vérifications qu'on « oublie ».
"""
from __future__ import annotations

import secrets
import time

import jwt  # PyJWT

from core.common.config import Security
from core.common.keystore import nrf_private_key, nrf_public_key


def mint_token(
    *,
    issuer: str,
    subject: str,
    audience: str,
    scope: str,
    ttl: int = 300,
) -> str:
    """Fabrique un jeton signé par la clé privée du NRF (algorithme RS256).

    `ttl` peut être négatif : c'est un artifice de labo qui permet au scanner
    de demander un jeton DÉJÀ expiré pour tester le contrôle d'expiration H-05
    (un vrai NRF ne le permettrait pas).
    """
    now = int(time.time())
    payload = {
        "iss": issuer,
        "sub": subject,
        "aud": audience,
        "scope": scope,
        "iat": now,
        "exp": now + ttl,
        "jti": secrets.token_hex(8),  # identifiant unique (utile contre le rejeu)
    }
    return jwt.encode(payload, nrf_private_key(), algorithm="RS256")


def forge_alg_none_token(*, audience: str, scope: str) -> str:
    """Forge un jeton NON signé (« alg: none »), comme le ferait un attaquant.

    Une NF qui vérifie correctement la signature (algorithms=["RS256"]) DOIT
    rejeter ce jeton. C'est exactement ce que teste le contrôle H-03.
    """
    now = int(time.time())
    payload = {
        "iss": "attacker",
        "sub": "attacker",
        "aud": audience,
        "scope": scope,
        "iat": now,
        "exp": now + 300,
    }
    return jwt.encode(payload, key=None, algorithm="none")


class TokenError(Exception):
    """Levée quand un jeton est refusé (signature, scope, audience, expiration)."""


def verify_token(
    token: str,
    *,
    security: Security,
    expected_audience: str,
    expected_scope: str,
) -> dict:
    """Vérifie un jeton côté NF productrice, selon les interrupteurs `security`.

    Chaque interrupteur désactivé reproduit une vraie erreur de configuration :

      validate_token_signature=False -> on accepte n'importe quelle signature
                                         (voire « alg: none ») ............... H-03
      validate_token_expiry=False   -> on accepte un jeton périmé ........... H-05
      validate_token_audience=False -> on accepte un jeton d'un autre destinataire .. H-06
      validate_token_scope=False    -> on accepte un jeton hors de son périmètre ... H-04
    """
    if not security.validate_token_signature:
        # VULNÉRABLE : on décode sans vérifier la signature. Note : PyJWT
        # désactive alors aussi exp/aud (pas de signature = aucune confiance,
        # donc plus rien n'est contrôlé) — comportement réaliste d'un système cassé.
        claims = jwt.decode(token, options={"verify_signature": False})
        return claims

    options = {
        "verify_exp": security.validate_token_expiry,
        "verify_aud": security.validate_token_audience,
    }
    decode_kwargs: dict = {"algorithms": ["RS256"], "options": options}
    if security.validate_token_audience:
        decode_kwargs["audience"] = expected_audience

    try:
        claims = jwt.decode(token, nrf_public_key(), **decode_kwargs)
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("jeton expiré") from exc
    except jwt.InvalidAudienceError as exc:
        raise TokenError("audience invalide") from exc
    except jwt.InvalidTokenError as exc:
        # englobe alg:none, mauvaise signature, JWT malformé…
        raise TokenError(f"jeton invalide : {exc}") from exc

    # Le scope n'est pas géré nativement par PyJWT : on le vérifie à la main.
    if security.validate_token_scope:
        granted = claims.get("scope", "").split()
        if expected_scope not in granted:
            raise TokenError(
                f"scope insuffisant : '{expected_scope}' absent de {granted}"
            )
    return claims
