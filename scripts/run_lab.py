"""Lance le cœur 5G complet : toutes les NF dans UN seul processus Python.

Chaque NF est un serveur uvicorn indépendant, sur son propre port, mais tous
tournent dans la même boucle asyncio. Avantage : démarrage rapide et arrêt net
(un seul processus à tuer), ce qui est pratique sur Windows sans Docker.

Usage :
    python scripts/run_lab.py --config configs/secure.yaml
    python scripts/run_lab.py --config configs/vulnerable.yaml

Le SBI réel de la 5G utilise HTTP/2 ; ici on reste en HTTP/1.1 (uvicorn) pour
la fiabilité — les contrats d'API (chemins, JSON, JWT) sont identiques.
"""
from __future__ import annotations

import argparse
import asyncio
import pathlib
import sys

# Permet « import core... » quel que soit le dossier d'où on lance le script.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import uvicorn  # noqa: E402

from core.amf.app import create_app as amf_app  # noqa: E402
from core.ausf.app import create_app as ausf_app  # noqa: E402
from core.common.config import LabConfig, load_config  # noqa: E402
from core.common.console import force_utf8  # noqa: E402
from core.nrf.app import create_app as nrf_app  # noqa: E402
from core.sepp.app import create_app as sepp_app  # noqa: E402
from core.smf.app import create_app as smf_app  # noqa: E402
from core.udm.app import create_app as udm_app  # noqa: E402


def build_servers(config: LabConfig) -> list[uvicorn.Server]:
    """Construit un serveur uvicorn par NF."""
    specs = [
        (nrf_app(config), config.ports.nrf),
        (udm_app(config), config.ports.udm),
        (ausf_app(config), config.ports.ausf),
        (smf_app(config), config.ports.smf),
        (amf_app(config), config.ports.amf),
        (sepp_app(config, nf_key="sepp_home"), config.ports.sepp_home),
        (sepp_app(config, nf_key="sepp_visited"), config.ports.sepp_visited),
    ]
    servers = []
    for app, port in specs:
        cfg = uvicorn.Config(app, host=config.host, port=port, log_level="warning")
        server = uvicorn.Server(cfg)
        # On désactive la gestion des signaux par serveur (7 serveurs dans la
        # même boucle) : c'est asyncio.run qui interceptera le Ctrl+C.
        server.install_signal_handlers = lambda: None
        servers.append(server)
    return servers


async def serve_all(config: LabConfig) -> None:
    servers = build_servers(config)
    await asyncio.gather(*(s.serve() for s in servers))


def main() -> None:
    parser = argparse.ArgumentParser(description="Lance le cœur 5G HERMES")
    parser.add_argument("--config", default="configs/secure.yaml")
    args = parser.parse_args()

    force_utf8()
    config = load_config(args.config)

    print("=" * 64)
    print("  HERMES — cœur 5G en cours de démarrage")
    print(f"  config : {args.config}")
    print("-" * 64)
    for nf in ["nrf", "amf", "smf", "udm", "ausf", "sepp_home", "sepp_visited"]:
        print(f"    {nf.upper():13} {config.base_url(nf)}")
    print("-" * 64)
    print("  Ctrl+C pour arrêter. Scanner : python -m scanner --config <cfg>")
    print("=" * 64)

    try:
        asyncio.run(serve_all(config))
    except KeyboardInterrupt:
        print("\nHERMES — arrêt.")


if __name__ == "__main__":
    main()
