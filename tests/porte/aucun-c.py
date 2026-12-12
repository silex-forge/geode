#!/usr/bin/env python3
"""Contrôle « aucun code C » de la porte de qualité.

Usage : aucun-c.py <cible> [<cible>…]   (depuis la racine de l'espace de
travail)

Décision du 2026-12-11 : aucun code C ni liaison FFI, dépendances de
développement et de construction comprises. Le premier contrôle (0.5.1)
cherchait des noms (`*-sys`, `cc`…) dans `cargo tree` ; la relecture
d'Onyx (2026-12-12) a montré ses deux trous, reproduits ici :
  - un échec de `cargo tree` passait pour un arbre propre (`|| true`) ;
  - une crate locale (par chemin) dont le `build.rs` lance `gcc` sans la
    crate `cc` ne porte aucun nom suspect.
Désormais, pour chaque cible, `cargo metadata --locked` doit réussir, et
chaque paquet de l'arbre résolu :
  - ne porte pas de nom de la liste noire ;
  - ne déclare aucune bibliothèque native (`links`) ;
  - n'a de script de construction que s'il figure, nom ET version, dans
    `BUILD_SCRIPTS`, liste relue à la main : chaque `build.rs` admis ne
    lance que `rustc` (sonde de version ou de cible), jamais un
    compilateur de C. Une montée de version impose une nouvelle relecture.
"""

import json
import re
import subprocess
import sys

# Scripts de construction relus (2026-12-12) : ils n'appellent que rustc.
BUILD_SCRIPTS = {
    ("cpufeatures", "0.3.2"),  # sonde `rustc --print cfg`
    ("curve25519-dalek", "5.1.0"),  # choix du moteur, sans commande
    ("proc-macro2", "1.0.107"),  # sonde de version de rustc
    ("quote", "1.0.47"),  # sonde de version de rustc
}
DENIED = re.compile(r"-sys$|^(cc|cmake|bindgen|pkg-config|libc|vcpkg|openssl|autocfg-c)$")
MAX_METADATA = 64 << 20


def check(target):
    """Liste des refus pour `target` ; lève SystemExit si cargo échoue."""
    run = subprocess.run(
        [
            "cargo",
            "metadata",
            "--locked",
            "--all-features",
            "--format-version",
            "1",
            "--filter-platform",
            target,
        ],
        capture_output=True,
        check=False,
    )
    if run.returncode != 0:
        sys.stderr.write(run.stderr.decode(errors="replace")[-2000:])
        raise SystemExit(f"cargo metadata a échoué pour {target} : arbre inconnu, refusé")
    if len(run.stdout) > MAX_METADATA:
        raise SystemExit("sortie de cargo metadata trop grosse")
    data = json.loads(run.stdout)
    if not data.get("resolve") or not data["resolve"].get("nodes"):
        raise SystemExit(f"arbre résolu vide pour {target} : refusé")
    resolved = {node["id"] for node in data["resolve"]["nodes"]}
    refused = []
    for package in data["packages"]:
        if package["id"] not in resolved:
            continue
        name, version = package["name"], package["version"]
        where = "locale" if package["source"] is None else "registre"
        if DENIED.search(name):
            refused.append(f"{name} {version} : nom de crate C ou FFI")
        if package.get("links"):
            refused.append(f"{name} {version} : bibliothèque native « {package['links']} »")
        builds = any("custom-build" in t["kind"] for t in package["targets"])
        if builds and (name, version) not in BUILD_SCRIPTS:
            refused.append(f"{name} {version} ({where}) : build.rs non relu")
    return refused


def main():
    targets = sys.argv[1:]
    if not targets:
        raise SystemExit(__doc__)
    failed = False
    for target in targets:
        refused = check(target)
        for r in refused:
            print(f"aucun C, {target} : {r}", file=sys.stderr)
        failed = failed or bool(refused)
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
