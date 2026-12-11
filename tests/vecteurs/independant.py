#!/usr/bin/env python3
"""Vérification croisée indépendante de geode-format (versée depuis la
relecture de G.1) : SHA-256 de hashlib, arbre de Merkle reconstruit **de
haut en bas** (récursion sur la profondeur, et non niveau par niveau comme
generer.py ou geode-format), identifiant, branches complètes et branches
« entre deux niveaux » (lecture sous un nœud établi), empreintes de nœuds.

Usage (depuis la racine, ./check.sh le fait) :
    cargo run --release -p geode-fuzz --bin geode-vecteurs \
        | python3 -I tests/vecteurs/independant.py

Lignes lues :
    sha <motif> <longueur> <hex>
    id <longueur> <racine> <identifiant>
    proof <longueur> <index> <hex des sœurs concaténées>
    between <longueur> <niveau> <index> <niveau d'arrivée> <hex des sœurs>
    node <longueur> <niveau> <index> <hex>
Code de sortie 1 à la moindre divergence, ou si rien n'a été comparé.
"""

import hashlib
import sys

B = 4096
A = 128


def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


_SEQ = {}


def seq(n):
    if n not in _SEQ:
        pattern = bytes(((i * 7 + 3) % 253) for i in range(253))
        _SEQ.clear()
        _SEQ[n] = (pattern * (n // 253 + 1))[:n]
    return _SEQ[n]


def blocks_of(content):
    return -(-len(content) // B)


def depth_of(nblocks):
    d = 0
    while A ** d < nblocks:
        d += 1
    return d


def sub(content, first_block, nblocks, d):
    """Sous-arbre de profondeur d couvrant nblocks blocs depuis first_block."""
    if d == 0:
        assert nblocks == 1
        blk = content[first_block * B:(first_block + 1) * B]
        return H(b"\x00", blk, b"\x00" * (B - len(blk)))
    span = A ** (d - 1)
    kids = []
    i = 0
    while i < nblocks:
        k = min(span, nblocks - i)
        kids.append(sub(content, first_block + i, k, d - 1))
        i += span
    assert 1 <= len(kids) <= A
    return H(b"\x01", *kids)


_ROOT = {}


def root(content):
    key = len(content)
    if key not in _ROOT:
        _ROOT.clear()
        n = blocks_of(content)
        _ROOT[key] = b"\x00" * 32 if n == 0 else sub(content, 0, n, depth_of(n))
    return _ROOT[key]


def node(content, level, index):
    """Empreinte du nœud `index` du niveau `level` (0 : feuilles)."""
    n = blocks_of(content)
    first = index * A ** level
    assert first < n
    return sub(content, first, min(A ** level, n - first), level)


def ident(content):
    return H(b"\x02", len(content).to_bytes(8, "little"), root(content))


def climb(content, level, index, h, proof, top):
    """Remonte de `h` (place `index` du niveau `level`) jusqu'au niveau `top`."""
    count = -(-blocks_of(content) // A ** level)
    pos, rest = index, proof
    for _ in range(level, top):
        first = pos - pos % A
        kids = min(A, count - first)
        sib, rest = rest[:kids - 1], rest[kids - 1:]
        assert len(sib) == kids - 1, "branche trop courte"
        off = pos % A
        h = H(b"\x01", *sib[:off], h, *sib[off:])
        pos //= A
        count = -(-count // A)
    assert not rest, "branche trop longue"
    return h


def digests(hexa):
    raw = bytes.fromhex(hexa)
    return [raw[i:i + 32] for i in range(0, len(raw), 32)]


ok = bad = 0
for line in sys.stdin:
    f = line.split()
    if not f:
        continue
    if f[0] == "sha":
        n = int(f[2])
        if f[1] == "seq":
            exp = hashlib.sha256(seq(n)).hexdigest()
        else:
            h = hashlib.sha256()
            chunk = bytes(i % 256 for i in range(65536))
            done = 0
            while done < n:
                k = min(n - done, len(chunk))
                h.update(chunk[:k])
                done += k
            exp = h.hexdigest()
        good = exp == f[3]
    elif f[0] == "id":
        c = seq(int(f[1]))
        good = root(c).hex() == f[2] and ident(c).hex() == f[3]
    elif f[0] == "proof":
        c = seq(int(f[1]))
        idx = int(f[2])
        n = blocks_of(c)
        leaf = node(c, 0, idx)
        proof = digests(f[3] if len(f) > 3 else "")
        good = climb(c, 0, idx, leaf, proof, depth_of(n)) == root(c)
    elif f[0] == "between":
        c = seq(int(f[1]))
        level, idx, top = int(f[2]), int(f[3]), int(f[4])
        proof = digests(f[5] if len(f) > 5 else "")
        start = node(c, level, idx)
        good = climb(c, level, idx, start, proof, top) == node(c, top, idx // A ** (top - level))
    elif f[0] == "node":
        c = seq(int(f[1]))
        good = node(c, int(f[2]), int(f[3])).hex() == f[4]
    else:
        continue
    if good:
        ok += 1
    else:
        bad += 1
        print("DIVERGENCE", " ".join(f[:4]))
print(f"{ok} concordances, {bad} divergences")
sys.exit(1 if bad or ok == 0 else 0)
