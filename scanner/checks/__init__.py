"""Catalogue des 11 contrôles HERMES (H-01 … H-11)."""
from __future__ import annotations

from scanner.checks.h01_nf_registration import CheckH01
from scanner.checks.h02_oauth2_required import CheckH02
from scanner.checks.h03_token_signature import CheckH03
from scanner.checks.h04_token_scope import CheckH04
from scanner.checks.h05_token_expiry import CheckH05
from scanner.checks.h06_token_audience import CheckH06
from scanner.checks.h07_tls import CheckH07
from scanner.checks.h08_supi_leak import CheckH08
from scanner.checks.h09_discovery import CheckH09
from scanner.checks.h10_sepp_n32 import CheckH10
from scanner.checks.h11_suci_replay import CheckH11

# L'ordre définit l'ordre d'exécution et d'affichage.
ALL_CHECKS = [
    CheckH01(),
    CheckH02(),
    CheckH03(),
    CheckH04(),
    CheckH05(),
    CheckH06(),
    CheckH07(),
    CheckH08(),
    CheckH09(),
    CheckH10(),
    CheckH11(),
]
