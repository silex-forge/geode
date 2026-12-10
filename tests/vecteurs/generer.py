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


def main() -> None:
    zero = leaf(b"\x00" * BLOCK)
    ff = leaf(b"\xff" * BLOCK)
    print("leaf(0x00 * 4096)", zero.hex())
    print("leaf(0xff * 4096)", ff.hex())
    print("leaf(b'abc')     ", leaf(b"abc").hex())
    print("node([zero, ff]) ", node([zero, ff]).hex())
    print("node([zero])     ", node([zero]).hex())


if __name__ == "__main__":
    main()
