"""Scénarios d'audit de bout en bout — le « 30/30 » de HERMES.

Pour CHAQUE contrôle H-xx, on démarre un vrai cœur 5G configuré « conforme
SAUF cette faille-là », puis on lance le scanner et on vérifie que :

    * la faille visée est bien détectée, ET
    * c'est la SEULE alerte (aucun faux positif : isolation prouvée).

On ajoute deux bornes : un cœur 100 % conforme (0 alerte) et un cœur 100 %
vulnérable (les 11 alertes). Chaque cœur tourne sur des ports décalés pour ne
jamais entrer en conflit avec le précédent.

Usage :  python tests/run_audit_scenarios.py
"""
from __future__ import annotations

import asyncio
import copy
import pathlib
import subprocess
import sys
import tempfile
import time

import httpx
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.common.config import LabConfig, load_config  # noqa: E402
from core.common.console import force_utf8  # noqa: E402
from scanner.checks import ALL_CHECKS  # noqa: E402
from scanner.engine import run_scan  # noqa: E402

# Quel interrupteur de sécurité correspond à quel contrôle.
FLAG_BY_CHECK = {
    "H-01": "nrf_require_nf_authentication",
    "H-02": "oauth2_required",
    "H-03": "validate_token_signature",
    "H-04": "validate_token_scope",
    "H-05": "validate_token_expiry",
    "H-06": "validate_token_audience",
    "H-07": "tls_enabled",
    "H-08": "conceal_supi",
    "H-09": "discovery_require_authorization",
    "H-10": "sepp_enabled",
    "H-11": "suci_enforce_freshness",
}

# Findings ATTENDUS quand on n'active qu'une seule faille.
# La plupart des contrôles sont indépendants -> une faille = une alerte.
# MAIS deux contrôles sont « amont » et en masquent d'autres (défense en
# profondeur) :
#   * H-02 (aucun jeton exigé) rend inutiles TOUS les contrôles de jeton
#     -> signature, scope, expiration, audience deviennent contournables.
#   * H-03 (signature non vérifiée) laisse forger n'importe quel scope /
#     audience / expiration -> H-04, H-05, H-06 tombent aussi.
EXPECTED = {check.id: {check.id} for check in ALL_CHECKS}
EXPECTED["H-02"] = {"H-02", "H-03", "H-04", "H-05", "H-06"}
EXPECTED["H-03"] = {"H-03", "H-04", "H-05", "H-06"}

NF_KEYS = ["nrf", "amf", "smf", "udm", "ausf", "sepp_home", "sepp_visited"]
SECURE_YAML = ROOT / "configs" / "secure.yaml"


def make_config(flips: dict[str, bool], port_offset: int) -> pathlib.Path:
    """Écrit un fichier de config temporaire = secure + `flips` + décalage de ports."""
    data = yaml.safe_load(SECURE_YAML.read_text(encoding="utf-8"))
    for key, value in flips.items():
        data["security"][key] = value
    for nf in list(data["ports"].keys()):
        data["ports"][nf] += port_offset
    tmp = tempfile.NamedTemporaryFile(
        "w", suffix=".yaml", delete=False, encoding="utf-8"
    )
    yaml.safe_dump(data, tmp)
    tmp.close()
    return pathlib.Path(tmp.name)


def wait_healthy(config: LabConfig, timeout: float = 25.0) -> bool:
    deadline = time.time() + timeout
    with httpx.Client(timeout=1.5) as client:
        while time.time() < deadline:
            try:
                if all(
                    client.get(f"{config.base_url(nf)}/health").status_code == 200
                    for nf in NF_KEYS
                ):
                    return True
            except httpx.HTTPError:
                pass
            time.sleep(0.25)
    return False


def scan_scenario(flips: dict[str, bool], port_offset: int) -> tuple[list[str], list]:
    """Démarre un cœur, le scanne, le tue. Renvoie (ids détectés, findings)."""
    cfg_path = make_config(flips, port_offset)
    config = load_config(cfg_path)
    log_path = ROOT / "reports" / f"lab-{port_offset}.log"
    log_path.parent.mkdir(exist_ok=True)

    with open(log_path, "w", encoding="utf-8") as log:
        proc = subprocess.Popen(
            [sys.executable, "scripts/run_lab.py", "--config", str(cfg_path)],
            cwd=str(ROOT),
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            if not wait_healthy(config):
                print(f"    [!] cœur non prêt — voir {log_path}")
                return (["<lab-not-ready>"], [])
            findings = asyncio.run(run_scan(config))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    cfg_path.unlink(missing_ok=True)
    return ([f.check_id for f in findings], findings)


def main() -> int:
    force_utf8()
    passed = 0
    failed = 0
    offset = 100

    print("=" * 68)
    print("  HERMES — scénarios d'audit")
    print("=" * 68)

    # Borne 1 : cœur 100 % conforme -> 0 alerte.
    print("\n[borne] cœur 100 % conforme -> attendu : 0 alerte")
    ids, _ = scan_scenario({}, offset)
    offset += 20
    if ids == []:
        print("    OK  aucune alerte"); passed += 1
    else:
        print(f"    FAIL alertes inattendues : {ids}"); failed += 1

    # Isolation : une faille à la fois -> exactement les alertes attendues
    # (le contrôle visé + les contrôles aval qu'il masque, cf. EXPECTED).
    print("\n[isolation] une faille activée à la fois :")
    for check in ALL_CHECKS:
        flag = FLAG_BY_CHECK[check.id]
        ids, _ = scan_scenario({flag: False}, offset)
        offset += 20
        expected = EXPECTED[check.id]
        if set(ids) == expected:
            extra = "" if expected == {check.id} else f"  (+ masque {sorted(expected - {check.id})})"
            print(f"    OK   {check.id}  détecté  ({check.title}){extra}")
            passed += 1
        else:
            print(f"    FAIL {check.id}  attendu {sorted(expected)}, obtenu {sorted(ids)}")
            failed += 1

    # Borne 2 : cœur 100 % vulnérable -> 11 alertes.
    print("\n[borne] cœur 100 % vulnérable -> attendu : 11 alertes")
    all_off = {flag: False for flag in FLAG_BY_CHECK.values()}
    ids, _ = scan_scenario(all_off, offset)
    if sorted(ids) == sorted(FLAG_BY_CHECK.keys()):
        print(f"    OK  les 11 failles détectées"); passed += 1
    else:
        print(f"    FAIL obtenu {sorted(ids)}"); failed += 1

    total = passed + failed
    print("\n" + "=" * 68)
    print(f"  RÉSULTAT : {passed}/{total} scénarios réussis")
    print("=" * 68)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
