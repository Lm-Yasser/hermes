"""Dissimulation de l'identité de l'abonné : SUPI -> SUCI (TS 33.501 Annexe C).

Le problème historique (2G/3G/4G) : l'identité permanente de l'abonné (l'IMSI,
ici appelée SUPI en 5G) circulait parfois en clair, ce qui permettait de
tracer une personne avec un « IMSI-catcher ».

La solution 5G : l'UE ne présente jamais son SUPI en clair. Il le CHIFFRE avec
la clé publique de son réseau domestique -> ça donne le SUCI (Subscription
Concealed Identifier). Seul le réseau domestique (fonction SIDF, portée ici par
l'AUSF) possède la clé privée pour retrouver le SUPI.

On implémente le « Profil A » du standard :
    courbe X25519  +  dérivation de clé ANSI-X9.63/SHA-256  +  AES-128-CTR  +
    HMAC-SHA-256 (tag tronqué à 64 bits).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from hashlib import sha256

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.common.models import PlmnId

PROTECTION_SCHEME_ID = "1"  # 1 = ECIES Profil A


def _x963_kdf(shared_secret: bytes, shared_info: bytes, length: int) -> bytes:
    """Dérivation de clé ANSI-X9.63 avec SHA-256.

    À partir du secret partagé (issu de l'échange X25519), on « étire » de la
    matière de clé : autant de blocs SHA-256 que nécessaire, chacun haché avec
    un compteur croissant. C'est de là qu'on tire la clé AES, l'IV et la clé MAC.
    """
    out = b""
    counter = 1
    while len(out) < length:
        out += sha256(shared_secret + struct.pack(">I", counter) + shared_info).digest()
        counter += 1
    return out[:length]


def _derive_keys(shared_secret: bytes, eph_pub_bytes: bytes):
    keydata = _x963_kdf(shared_secret, eph_pub_bytes, 64)
    enc_key = keydata[0:16]   # clé AES-128
    icb = keydata[16:32]      # bloc compteur initial (IV du mode CTR)
    mac_key = keydata[32:64]  # clé HMAC
    return enc_key, icb, mac_key


def _aes_ctr(key: bytes, icb: bytes, data: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CTR(icb))
    enc = cipher.encryptor()
    return enc.update(data) + enc.finalize()


def _mac(mac_key: bytes, data: bytes) -> bytes:
    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(data)
    return h.finalize()[:8]  # tag tronqué à 64 bits (Profil A)


@dataclass
class DeconcealResult:
    supi: str                 # l'identité permanente retrouvée
    ephemeral_pubkey_hex: str  # clé éphémère utilisée (sert au contrôle anti-rejeu H-11)


def conceal(
    supi: str,
    home_public_key: X25519PublicKey,
    plmn: PlmnId,
    eph_private: X25519PrivateKey | None = None,
) -> str:
    """Chiffre un SUPI en SUCI avec la clé publique du réseau domestique.

    `eph_private` est normalement tirée au hasard à chaque appel (fraîcheur).
    On peut la forcer pour SIMULER un rejeu (contrôle H-11) : réutiliser la même
    clé éphémère produit exactement le même SUCI.
    """
    if eph_private is None:
        eph_private = X25519PrivateKey.generate()
    eph_pub_bytes = eph_private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    shared_secret = eph_private.exchange(home_public_key)
    enc_key, icb, mac_key = _derive_keys(shared_secret, eph_pub_bytes)

    # Par simplicité pédagogique on chiffre le SUPI entier (un vrai SUCI ne
    # chiffre que le MSIN et laisse MCC/MNC en clair pour le routage).
    ciphertext = _aes_ctr(enc_key, icb, supi.encode())
    tag = _mac(mac_key, ciphertext)
    scheme_output = eph_pub_bytes + ciphertext + tag

    # Format proche du vrai SUCI :
    # suci-<type>-<mcc>-<mnc>-<routingInd>-<schemeId>-<hnKeyId>-<schemeOutput>
    return (
        f"suci-0-{plmn.mcc}-{plmn.mnc}-0-{PROTECTION_SCHEME_ID}-1-"
        f"{scheme_output.hex()}"
    )


def deconceal(suci: str, home_private_key: X25519PrivateKey) -> DeconcealResult:
    """Retrouve le SUPI à partir d'un SUCI, avec la clé privée du domestique.

    Vérifie le tag HMAC (intégrité) avant de déchiffrer. Un SUCI trafiqué ou
    non destiné à ce réseau lève une erreur.
    """
    parts = suci.split("-")
    if len(parts) < 8 or parts[0] != "suci":
        raise ValueError("SUCI malformé")
    scheme_output = bytes.fromhex(parts[7])

    eph_pub_bytes, rest = scheme_output[:32], scheme_output[32:]
    ciphertext, tag = rest[:-8], rest[-8:]

    eph_public = X25519PublicKey.from_public_bytes(eph_pub_bytes)
    shared_secret = home_private_key.exchange(eph_public)
    enc_key, icb, mac_key = _derive_keys(shared_secret, eph_pub_bytes)

    if _mac(mac_key, ciphertext) != tag:
        raise ValueError("tag MAC invalide : SUCI corrompu ou clé erronée")

    supi = _aes_ctr(enc_key, icb, ciphertext).decode()
    return DeconcealResult(supi=supi, ephemeral_pubkey_hex=eph_pub_bytes.hex())
