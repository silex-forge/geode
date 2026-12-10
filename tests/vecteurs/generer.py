#!/usr/bin/env python3
"""Implantation indépendante de l'arbre de Merkle de Géode (D1), en Python
avec `hashlib`, pour calculer les valeurs attendues des tests de
`geode-format` sans passer par son code.

Usage : python3 tests/vecteurs/generer.py
"""

import hashlib

BLOCK = 4096


def h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf(block: bytes) -> bytes:
    assert len(block) <= BLOCK
    return h(b"\x00" + block + b"\x00" * (BLOCK - len(block)))


def node(children: list) -> bytes:
    assert 1 <= len(children) <= 128
    return h(b"\x01" + b"".join(children))


def root(content: bytes) -> bytes:
    if not content:
        return b"\x00" * 32
    level = [leaf(content[i : i + BLOCK]) for i in range(0, len(content), BLOCK)]
    while len(level) > 1:
        level = [node(level[i : i + 128]) for i in range(0, len(level), 128)]
    return level[0]


def crystal_id(content: bytes) -> bytes:
    return h(b"\x02" + len(content).to_bytes(8, "little") + root(content))


def pattern(name: str, length: int) -> bytes:
    if name == "seq":
        # Octet i = i mod 251 : ni périodique sur un bloc, ni nul.
        return bytes(i % 251 for i in range(length))
    if name == "zero":
        return b"\x00" * length
    if name == "abc0":
        # « abc » suivi de zéros : même racine que « abc », autre longueur.
        return b"abc" + b"\x00" * (length - 3)
    raise ValueError(name)


VECTORS = [
    ("seq", 0),
    ("seq", 1),
    ("seq", 4095),
    ("seq", BLOCK),
    ("seq", BLOCK + 1),
    ("zero", BLOCK),
    ("abc0", 3),
    ("abc0", 4),
    ("abc0", BLOCK),
    ("seq", 128 * BLOCK),
    ("seq", 128 * BLOCK + 1),
    ("seq", 129 * BLOCK),
    ("seq", 128 * 128 * BLOCK),
    ("seq", 128 * 128 * BLOCK + 1),
]


def main() -> None:
    zero = leaf(b"\x00" * BLOCK)
    ff = leaf(b"\xff" * BLOCK)
    print("# leaf(0x00 * 4096)", zero.hex())
    print("# leaf(0xff * 4096)", ff.hex())
    print("# leaf(b'abc')     ", leaf(b"abc").hex())
    print("# node([zero, ff]) ", node([zero, ff]).hex())
    print("# node([zero])     ", node([zero]).hex())
    print("# Vecteurs de l'arbre de Merkle de Géode (D1), produits par")
    print("# tests/vecteurs/generer.py (hashlib), indépendamment de geode-format.")
    print("# motif longueur racine identifiant")
    for name, length in VECTORS:
        content = pattern(name, length)
        print(name, length, root(content).hex(), crystal_id(content).hex())


if __name__ == "__main__":
    main()
