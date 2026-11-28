"""Point d'entrée CLI du scanner.

Usage (le cœur doit tourner dans un autre terminal) :
    python -m scanner --config configs/vulnerable.yaml
    python -m scanner --config configs/secure.yaml

Code de sortie : 0 si aucune faille, sinon le nombre de failles (pratique en CI).
"""
from __future__ import annotations

import argparse
import asyncio
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core.common.config import load_config  # noqa: E402
from core.common.console import force_utf8  # noqa: E402
from scanner.engine import run_scan  # noqa: E402
from scanner.report import print_console, write_reports  # noqa: E402


def main() -> int:
    force_utf8()
    parser = argparse.ArgumentParser(description="Scanner de sécurité 5G HERMES")
    parser.add_argument("--config", default="configs/secure.yaml")
    parser.add_argument("--reports-dir", default="reports")
    parser.add_argument(
        "--no-files", action="store_true", help="ne pas écrire de rapport sur disque"
    )
    args = parser.parse_args()

    config = load_config(args.config)
    findings = asyncio.run(run_scan(config))

    print_console(findings, target=args.config)
    if not args.no_files:
        paths = write_reports(findings, target=args.config, out_dir=args.reports_dir)
        print(f"  Rapports écrits :\n    {paths['json']}\n    {paths['markdown']}")

    return len(findings)


if __name__ == "__main__":
    raise SystemExit(main())
