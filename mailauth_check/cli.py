"""Interface en ligne de commande."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from typing import Optional, Sequence

from .checks import COMMON_DKIM_SELECTORS, CheckResult, DnsLookupError, TxtLookup, analyze, dns_txt_lookup

LABELS = {"ok": "[OK]  ", "info": "[INFO]", "warning": "[WARN]", "critical": "[CRIT]"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailauth-check",
        description="Contrôle passif de SPF, DMARC et DKIM à partir des enregistrements DNS publics.",
    )
    parser.add_argument("domains", nargs="+", help="domaine(s) à analyser, par exemple example.com")
    parser.add_argument(
        "-s", "--selector", action="append", dest="selectors",
        help="sélecteur DKIM à tester en plus des sélecteurs courants (option répétable)",
    )
    parser.add_argument("--json", action="store_true", help="affiche le résultat au format JSON")
    return parser


def _print_text(domain: str, results: list[CheckResult]) -> None:
    print(f"== {domain} ==")
    for result in results:
        print(result.name)
        if result.record:
            print(f"  enregistrement : {result.record}")
        for finding in result.findings:
            print(f"  {LABELS[finding.severity]} {finding.message}")
    print()


def main(argv: Optional[Sequence[str]] = None, lookup: TxtLookup = dns_txt_lookup) -> int:
    """Code de sortie : 0 = aucun problème critique, 1 = au moins un, 2 = domaine invalide ou DNS injoignable."""
    args = build_parser().parse_args(argv)
    selectors = None
    if args.selectors:
        selectors = tuple(dict.fromkeys([*args.selectors, *COMMON_DKIM_SELECTORS]))

    report: dict[str, list[dict]] = {}
    exit_code = 0
    for raw in args.domains:
        try:
            results = analyze(raw, lookup, selectors)
        except ValueError as exc:
            print(f"Erreur : {exc}", file=sys.stderr)
            exit_code = 2
            continue
        except DnsLookupError as exc:
            # Pas de verdict plutôt qu'un faux « critique » : l'absence d'enregistrement n'est pas prouvée.
            print(f"Erreur DNS : {exc} (aucun verdict pour {raw})", file=sys.stderr)
            exit_code = 2
            continue
        report[raw] = [asdict(r) for r in results]
        if any(f.severity == "critical" for r in results for f in r.findings):
            exit_code = max(exit_code, 1)
        if not args.json:
            _print_text(raw, results)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return exit_code
