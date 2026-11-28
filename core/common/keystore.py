"""Trousseaux de clés partagés du lab.

Deux jeux de clés, deux usages distincts :

  * Clés RSA du NRF  -> signer/vérifier les jetons OAuth2 (JWT) entre NF.
    En 5G réel, chaque NF récupère la clé publique du NRF via son endpoint
    JWKS. Ici tout tourne dans le même processus, donc on partage l'objet clé
    directement : c'est fonctionnellement équivalent.

  * Clés X25519 du Home Network -> chiffrer/déchiffrer le SUPI (schéma SUCI).
    La clé PUBLIQUE est « connue » de l'UE (elle est dans la carte SIM/USIM) ;
    la clé PRIVÉE ne vit que dans le réseau domestique (fonction SIDF, portée
    par l'AUSF/UDM). C'est ce qui permet de cacher l'identité de l'abonné.
"""
from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

# --- Clés RSA du NRF (jetons OAuth2) -----------------------------------------
_nrf_private: rsa.RSAPrivateKey | None = None


def nrf_private_key() -> rsa.RSAPrivateKey:
    global _nrf_private
    if _nrf_private is None:
        _nrf_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _nrf_private


def nrf_public_key():
    return nrf_private_key().public_key()


# --- Clés X25519 du Home Network (dissimulation du SUPI) ----------------------
# La clé du réseau domestique est un secret PROVISIONNÉ à long terme (dans la
# vraie vie, sa partie publique est gravée dans la carte USIM). On la dérive
# donc d'une graine FIXE : ainsi le lab et le scanner (processus séparés)
# partagent la même clé, condition nécessaire pour que le SUCI se déchiffre.
# Une graine en dur est acceptable ici : c'est un lab, elle ne protège rien de réel.
_HN_SEED = bytes.fromhex(
    "5e3a1c00d9b74f26a1e8f0c3b25d4790ac6f1382e7b90d54f3a6c8b1e0d2f4a6"
)
_hn_private: X25519PrivateKey | None = None


def home_network_private_key() -> X25519PrivateKey:
    global _hn_private
    if _hn_private is None:
        _hn_private = X25519PrivateKey.from_private_bytes(_HN_SEED)
    return _hn_private


def home_network_public_key():
    return home_network_private_key().public_key()
