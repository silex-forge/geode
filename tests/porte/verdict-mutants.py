#!/usr/bin/env python3
"""Verdict d'une campagne de mutations (cargo mutants), sans complaisance.

Usage : verdict-mutants.py <dossier mutants.out>

Pourquoi (relecture d'Onyx, 2026-12-12) : `cargo mutants` range parmi les
« non viables » tout mutant dont la construction échoue, et parmi les
« tués » tout mutant dont les tests échouent. Une construction tuée par le
plafond de mémoire, un disque plein ou un délai ne prouve rien : ce n'est
ni une erreur du compilateur sur le code muté, ni un test qui voit la
mutation. Ce script refuse la campagne si :
  - un mutant a survécu (`missed`) ou dépassé son délai (`timeout`) ;
  - un « non viable » n'a pas de diagnostic de rustc situé dans le code
    de son paquet (`error[E…]` ou lint refusé, suivi de `--> crates/…`),
    ou porte une trace d'échec d'environnement ;
  - un « tué » n'a pas été construit, ou a été tué par un signal autre que
    SIGABRT (l'abandon sur allocation refusée par `ulimit -v`, qui est la
    détection voulue d'une borne retirée).
Il imprime le décompte et sort en 0 seulement si tout est justifié.
"""

import json
import os
import re
import sys

MAX_FILE = 64 << 20
# Diagnostic de rustc : la ligne d'erreur, puis son emplacement dans le
# code (`  --> crates/<paquet>/…`). Un « error: » de cargo (rustc qui ne
# démarre pas, processus tué) n'a pas d'emplacement : il ne compte pas.
RUSTC_ERROR = re.compile(r"^error(?:\[E\d{4}\])?: [^\n]*\n\s*--> (crates/[^:\n]+):", re.M)
ENVIRONMENT = re.compile(
    r"memory allocation of \d+ bytes failed|No space left on device|"
    r"signal: 9|SIGKILL|Killed|out of memory|timed out|Cannot allocate memory|"
    r"error while loading shared libraries|failed to map segment",
    re.I,
)
SIGABRT = 6


def ordinary(path):
    """Fichier ordinaire, pas un lien, de taille bornée."""
    if not os.path.isfile(path) or os.path.islink(path):
        raise SystemExit(f"fichier refusé (pas un fichier ordinaire) : {path}")
    if os.path.getsize(path) > MAX_FILE:
        raise SystemExit(f"fichier refusé (trop gros) : {path}")


def read(path):
    ordinary(path)
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def status(phase):
    """(« Success » | « Failure » | « Signal » | autre, valeur)."""
    s = phase["process_status"]
    if isinstance(s, dict):
        ((kind, value),) = s.items()
        return kind, value
    return s, None


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    out = sys.argv[1]
    data = json.loads(read(os.path.join(out, "outcomes.json")))
    problems = []
    counts = {}
    aborts = []
    for o in data["outcomes"]:
        summary = o["summary"]
        counts[summary] = counts.get(summary, 0) + 1
        if "Mutant" not in o["scenario"]:
            if summary != "Success":
                problems.append("la suite saine (baseline) échoue")
            continue
        m = o["scenario"]["Mutant"]
        name = f'{m["file"]}:{m["span"]["start"]["line"]} {m["replacement"]}'
        phases = {p["phase"]: status(p) for p in o["phase_results"]}
        log = read(os.path.join(out, o["log_path"]))
        if summary in ("MissedMutant", "Timeout"):
            problems.append(f"{summary} : {name}")
        elif summary == "Unviable":
            if phases.get("Build", (None,))[0] != "Failure":
                problems.append(f"non viable sans échec de construction : {name}")
            elif not any(
                path.startswith(f'crates/{m["package"]}/') for path in RUSTC_ERROR.findall(log)
            ) or ENVIRONMENT.search(log):
                problems.append(f"non viable sans erreur de rustc : {name}")
        elif summary == "CaughtMutant":
            if phases.get("Build", (None,))[0] != "Success":
                problems.append(f"tué sans construction réussie : {name}")
            kind, value = phases.get("Test", (None, None))
            if kind == "Signal" and value == SIGABRT:
                aborts.append(name)
            elif kind != "Failure":
                problems.append(f"tué par {kind} {value} : {name}")
        else:
            problems.append(f"issue inconnue {summary} : {name}")
    print(" ; ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    if aborts:
        print(f"dont {len(aborts)} tués par abandon (allocation refusée) :")
        for a in aborts:
            print(f"  {a}")
    if problems:
        print("campagne refusée :", file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        sys.exit(1)
    print("verdict : chaque mutant est tué par un test ou refusé par rustc")


if __name__ == "__main__":
    main()
