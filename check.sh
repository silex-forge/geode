#!/usr/bin/env bash
# Porte de qualité de Géode : format, lints, tests, documentation, fuzzing
# court, Miri.
# Usage : ./check.sh              (tout)
#         ./check.sh --no-miri    (sans Miri, pour itérer vite)
#         ./check.sh --miri-only  (Miri seul)
# REQUIRE_MIRI=1 : échec si la chaîne de Miri manque (au lieu de sauter).
# Compilation bornée à 4 tâches par défaut (CARGO_BUILD_JOBS pour changer) ;
# Miri, 4 processus à la fois (MIRI_JOBS) ; fuzzing, FUZZ_SECONDS secondes
# par cible (60 par défaut, 0 pour sauter), FUZZ_JOBS cibles à la fois (4).
set -euo pipefail

cd "$(dirname "$0")"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-4}"

# Chaîne nocturne figée qui porte Miri (la chaîne stable vient de
# `rust-toolchain.toml`).
MIRI_TOOLCHAIN="${MIRI_TOOLCHAIN:-nightly-2026-12-06}"

step() { printf '\n== %s\n' "$*"; }

MODE="${1:-}"
case "$MODE" in
    "" | --no-miri | --miri-only) ;;
    *) echo "usage : $0 [--no-miri | --miri-only]" >&2; exit 2 ;;
esac

if [[ "$MODE" != "--miri-only" ]]; then
    step "cargo fmt --check"
    cargo fmt --all -- --check

    step "cargo clippy --all-targets -- -D warnings"
    cargo clippy --workspace --all-targets --all-features -- -D warnings

    step "cargo test"
    cargo test --workspace --all-features

    step "cargo doc (avertissements refusés)"
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --quiet

    # Dans l'espace de travail, geode-fuzz active `std` de geode-format :
    # seule une construction pour une cible sans `std` prouve que les
    # bibliothèques restent `no_std` + `alloc`.
    step "construction no_std (x86_64-unknown-none)"
    # curve25519-dalek choisit seul son dorsal : sur cette cible sans SSE
    # (flottants logiciels), le dorsal vectoriel fait tomber rustc (SIGILL,
    # 2026-12-11). Le dorsal portable `serial` est imposé pour cette cible
    # seulement ; le choix pour Silex se fera avec sa cible réelle.
    for lib in geode-format geode-manifest geode-trust; do
        CARGO_TARGET_X86_64_UNKNOWN_NONE_RUSTFLAGS='--cfg curve25519_dalek_backend="serial"' \
            cargo build --quiet -p "$lib" --target x86_64-unknown-none
    done

    # Aucun code C (décision du 2026-12-11, comme Obsidienne et Onyx) : ni
    # crate C ou FFI, ni bibliothèque native (`links`), ni script de
    # construction non relu, dépendances de développement et de
    # construction comprises, pour l'hôte et pour la cible sans `std`. Un
    # échec de cargo refuse (tests/porte/aucun-c.py, essais de 0.5.5).
    step "aucun code C dans l'arbre de dépendances"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    python3 -I tests/porte/aucun-c.py "$host" x86_64-unknown-none

    # Repli des fils (constat M-2) : sous une limite de processus à peine
    # au-dessus de ceux déjà lancés, le système refuse des fils ; le
    # hachage doit finir sans panique, au même identifiant.
    if command -v prlimit >/dev/null; then
        step "hachage parallèle sous une limite de fils (prlimit)"
        bin="$(cargo test --release -p geode-fuzz --test fils_refuses --no-run \
            --message-format=json 2>/dev/null \
            | python3 -I -c 'import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("executable") and m["target"]["name"] == "fils_refuses":
        print(m["executable"])')"
        running="$(ps -L -u "$(id -u)" --no-headers | wc -l)"
        prlimit --nproc="$((running + 8))" "$bin" --ignored --quiet --test-threads=1
    fi

    # Vérification croisée : une implantation Python indépendante (hashlib,
    # arbre reconstruit de haut en bas) recalcule les empreintes et les
    # branches que geode-format imprime.
    step "vérification croisée en Python (tests/vecteurs/independant.py)"
    cargo run --quiet --release -p geode-fuzz --bin geode-vecteurs \
        | python3 -I tests/vecteurs/independant.py

    # Fuzzing maison : chaque cible tourne FUZZ_SECONDS secondes, toutes en
    # même temps ; un échec affiche la graine du cas et la commande qui le
    # rejoue.
    if [[ "${FUZZ_SECONDS:-60}" != "0" ]]; then
        step "fuzzing : ${FUZZ_SECONDS:-60} s par cible"
        cargo build --release --quiet -p geode-fuzz --bin geode-fuzz
        # Au plus FUZZ_JOBS cibles à la fois (4 par défaut) ; un échec
        # arrête la porte après la vague en cours.
        targets=(canon_decode merkle_verify_block manifest_parse card_decode package_read icon_validate
            metadata_decode client_session)
        jobs_max="${FUZZ_JOBS:-4}"
        failed=0
        for ((i = 0; i < ${#targets[@]}; i += jobs_max)); do
            pids=()
            for target in "${targets[@]:i:jobs_max}"; do
                target/release/geode-fuzz "$target" --seconds "${FUZZ_SECONDS:-60}" &
                pids+=("$!")
            done
            for pid in "${pids[@]}"; do
                wait "$pid" || failed=1
            done
        done
        ((failed == 0))
    fi
fi

# Fichier de travail relu par la porte : fichier ordinaire, pas un lien, de
# taille bornée. Un lien vers un périphérique (`/dev/full`, `/dev/zero`) se
# lit sans fin : le 2026-12-11, un `sort` sur un tel lien a lu 26 Gio et
# fait tomber deux fois le terminal. Toute relecture passe par ici.
ordinary() {
    local f="$1" max="${2:-1048576}" size
    if [[ ! -f "$f" || -L "$f" ]]; then
        echo "fichier de travail refusé (pas un fichier ordinaire) : $f" >&2
        return 1
    fi
    size="$(stat -c %s -- "$f")"
    if ((size > max)); then
        echo "fichier de travail refusé ($size octets > $max) : $f" >&2
        return 1
    fi
}

# Miri interprète sur un seul fil : chaque test passe dans son propre
# processus, MIRI_JOBS à la fois, après une compilation commune.
miri() {
    export MIRIFLAGS="${MIRIFLAGS:-}"
    local cargo=(cargo "+${MIRI_TOOLCHAIN}" miri test --quiet --all-features)
    local jobs="${MIRI_JOBS:-4}" dir pkg t name target
    # Journaux sous target/ (et non sous /tmp) : ils restent lisibles après
    # la fin, jusqu'au passage suivant, même après un redémarrage.
    local work="target/miri-check"
    rm -rf "$work"
    mkdir -p "$work"
    : >"$work/list"
    : >"$work/times"
    "${cargo[@]}" --workspace --no-run
    # Liste des tests : paquet, cible, nom (vide pour les tests de doc).
    # MIRI_PACKAGES : liste de paquets (tous par défaut), pour les essais.
    for dir in crates/*/; do
        pkg="$(basename "$dir")"
        if [[ -n "${MIRI_PACKAGES:-}" && " $MIRI_PACKAGES " != *" $pkg "* ]]; then
            continue
        fi
        local targets=()
        [[ -f "${dir}src/lib.rs" ]] && targets+=("--lib")
        for t in "${dir}"tests/*.rs; do
            [[ -f "$t" ]] && targets+=("--test=$(basename "$t" .rs)")
        done
        for target in "${targets[@]}"; do
            "${cargo[@]}" -p "$pkg" "$target" -- --list --format terse 2>/dev/null \
                | sed -n 's/: test$//p' \
                | while IFS= read -r name; do
                    printf '%s\t%s\t%s\n' "$pkg" "$target" "$name"
                done >>"$work/list"
        done
    done
    run_one() {
        local start=$SECONDS log
        log="$work/$(printf '%s' "$1$2$3" | tr -c 'A-Za-z0-9_' '_').log"
        "${cargo[@]}" -p "$1" "$2" -- --exact "$3" >"$log" 2>&1 || {
            echo "$1 $2 $3" >>"$work/failed"
            return
        }
        # Un test ignoré sort en 0 comme un test vert : il est compté à
        # part, et un test qui n'a rien exécuté est un échec.
        ordinary "$log" 67108864 || {
            echo "$1 $2 $3" >>"$work/failed"
            return
        }
        if grep -q '^test result: ok\. 1 passed; 0 failed; 0 ignored' "$log"; then
            echo "$((SECONDS - start)) s  $1 $2 $3" >>"$work/times"
        elif grep -q '^test result: ok\. 0 passed; 0 failed; 1 ignored' "$log"; then
            echo "$1 $2 $3" >>"$work/ignored"
        else
            echo "$1 $2 $3" >>"$work/failed"
        fi
    }
    ordinary "$work/list"
    echo "$(wc -l <"$work/list") tests sous Miri, $jobs à la fois"
    while IFS=$'\t' read -r pkg target name; do
        while (($(jobs -rp | wc -l) >= jobs)); do
            wait -n || true
        done
        run_one "$pkg" "$target" "$name" &
    done <"$work/list"
    wait
    # Chaque test doit avoir laissé une trace (temps ou échec) : si une
    # écriture a échoué (disque plein, constat du 2026-12-11), le compte ne
    # tombe pas juste et la porte refuse au lieu de se dire verte.
    local listed done_ failed_n=0 ignored_n=0 expected
    ordinary "$work/list"
    ordinary "$work/times"
    listed=$(wc -l <"$work/list")
    if [[ -e "$work/failed" || -L "$work/failed" ]]; then
        ordinary "$work/failed"
        failed_n=$(wc -l <"$work/failed")
    fi
    if [[ -e "$work/ignored" || -L "$work/ignored" ]]; then
        ordinary "$work/ignored"
        ignored_n=$(wc -l <"$work/ignored")
    fi
    done_=$(($(wc -l <"$work/times") + failed_n + ignored_n))
    if ((done_ != listed)); then
        echo "Miri : $done_ résultats pour $listed tests (écriture perdue ?)" >&2
        return 1
    fi
    # Seuls les tests marqués dans les sources peuvent être ignorés, et tous
    # le sont : ni plus, ni moins. Marques : `cfg_attr(miri, ignore = …)`,
    # ou `#[ignore = "raison"]` pour un test lancé ailleurs par la porte
    # (`fils_refuses`, sous prlimit) ; un `#[ignore]` sans raison ne compte
    # pas et fait échouer le décompte.
    expected="$(python3 -I -c 'import pathlib, re, sys
pattern = re.compile(r"cfg_attr\(\s*miri,\s*ignore|#\[ignore = \"")
total = 0
for pkg in sys.argv[1:]:
    for f in sorted(pathlib.Path("crates", pkg).rglob("*.rs")):
        if f.is_file() and not f.is_symlink() and f.stat().st_size < (1 << 22):
            total += len(pattern.findall(f.read_text(encoding="utf-8")))
print(total)' $(cut -f1 "$work/list" | sort -u))"
    echo "Miri : $((listed - failed_n - ignored_n)) verts, $ignored_n ignorés (marqués : $expected), $failed_n en échec"
    if ((ignored_n != expected)); then
        echo "Miri : $ignored_n tests ignorés pour $expected marqués dans les sources" >&2
        return 1
    fi
    echo "Les plus lents :"
    # sed lit toute l'entrée : avec head, sort pourrait mourir de SIGPIPE et
    # pipefail ferait échouer le script alors que tout est vert.
    sort -rn "$work/times" | sed -n 1,8p
    if [[ -s "$work/failed" ]]; then
        echo "Échecs sous Miri :" >&2
        while IFS= read -r f; do
            echo "--- $f" >&2
            log="$work/$(printf '%s' "${f// /}" | tr -c 'A-Za-z0-9_' '_').log"
            if ordinary "$log" 67108864; then
                tail -n 40 "$log" >&2
            fi
        done <"$work/failed"
        return 1
    fi
}

if [[ "$MODE" == "--no-miri" ]]; then
    step "Miri sauté (--no-miri)"
elif cargo "+${MIRI_TOOLCHAIN}" miri --version >/dev/null 2>&1; then
    step "cargo +${MIRI_TOOLCHAIN} miri test (un processus par test)"
    miri
elif [[ "${REQUIRE_MIRI:-0}" == "1" || "$MODE" == "--miri-only" ]]; then
    echo "Miri absent pour ${MIRI_TOOLCHAIN} alors qu'il est exigé" >&2
    exit 1
else
    step "Miri absent pour ${MIRI_TOOLCHAIN} : étape sautée"
fi

step "check.sh : tout est vert"
