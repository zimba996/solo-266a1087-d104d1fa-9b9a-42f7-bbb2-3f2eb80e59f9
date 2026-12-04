#!/usr/bin/env python3
"""Offline verification of a single-block Merkle proof.

Given the *expected* volume root (saved before a migration) and a block
address, recompute the Merkle path from a proof JSON returned by
``GET /blocks/{lba}/proof`` and check that it reproduces the expected root.
Only the Python standard library is used, so the script runs anywhere.

Usage:
    python3 scripts/verify_proof.py --root <hex> --lba <n> --proof proof.json
    curl -s ".../blocks/3/proof?expected_root=$ROOT" | \
        python3 scripts/verify_proof.py --root "$ROOT" --lba 3

Exit code 0 means the proof matches the expected root and block address;
1 means verification failed; 2 means bad arguments/input.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import struct
import sys

ALGORITHM = "sha256-merkle-v1"
_DIGEST_DOMAIN = b"volume-digest-v1"

HOLE_LEAF_HASH = hashlib.sha256(b"\x00").digest()


class VerifyError(Exception):
    """The proof object is invalid or does not match the expectation."""


def _hash_data_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + data).digest()


def _hash_interior(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x02" + left + right).digest()


def _volume_digest(volume_blocks: int, block_size: int, merkle_root: bytes) -> bytes:
    return hashlib.sha256(
        _DIGEST_DOMAIN + struct.pack(">QQ", volume_blocks, block_size) + merkle_root
    ).digest()


def _tree_height(leaf_count: int) -> int:
    if leaf_count <= 1:
        return 0
    return (leaf_count - 1).bit_length()


def _hex(value, field: str) -> bytes:
    if not isinstance(value, str):
        raise VerifyError(f"{field} must be a hex string")
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise VerifyError(f"{field} is not valid hex") from None


def verify_proof(proof: dict, expected_root: str, expected_lba: int) -> dict:
    """Verify ``proof`` against ``expected_root``/``expected_lba``.

    Returns a summary dict on success, raises :class:`VerifyError` otherwise.
    """
    if not isinstance(proof, dict):
        raise VerifyError("proof document must be a JSON object")

    if proof.get("algorithm") != ALGORITHM:
        raise VerifyError(f"unsupported algorithm: {proof.get('algorithm')!r}")

    lba = proof.get("lba")
    if lba != expected_lba:
        raise VerifyError(f"proof is for lba {lba!r}, expected {expected_lba}")

    volume_blocks = proof.get("volume_blocks")
    block_size = proof.get("block_size")
    if not isinstance(volume_blocks, int) or volume_blocks <= 0:
        raise VerifyError("volume_blocks must be a positive integer")
    if not isinstance(block_size, int) or block_size <= 0:
        raise VerifyError("block_size must be a positive integer")
    if not 0 <= lba < volume_blocks:
        raise VerifyError(f"lba {lba} is outside the volume ({volume_blocks} blocks)")

    steps = proof.get("proof")
    if not isinstance(steps, list):
        raise VerifyError("proof path must be a list")
    height = _tree_height(volume_blocks)
    if len(steps) != height:
        raise VerifyError(
            f"proof path has {len(steps)} steps, expected {height} "
            f"for {volume_blocks} blocks"
        )
    if "tree_height" in proof and proof["tree_height"] != height:
        raise VerifyError("tree_height does not match volume_blocks")

    # Leaf: hole marker or the hash of the returned block body.
    state = proof.get("state")
    if state == "hole":
        if "data_base64" in proof:
            raise VerifyError("hole proof must not carry block data")
        node = HOLE_LEAF_HASH
    elif state == "allocated":
        try:
            data = base64.b64decode(proof.get("data_base64", ""), validate=True)
        except (binascii.Error, ValueError):
            raise VerifyError("data_base64 is not valid base64") from None
        if len(data) != block_size:
            raise VerifyError(
                f"block body is {len(data)} bytes, expected {block_size}"
            )
        node = _hash_data_leaf(data)
    else:
        raise VerifyError(f"unknown block state: {state!r}")

    if "leaf_hash" in proof and _hex(proof["leaf_hash"], "leaf_hash") != node:
        raise VerifyError("leaf_hash does not match the returned block content")

    # Walk the sibling path from the leaf to the Merkle root.
    for i, step in enumerate(steps):
        if not isinstance(step, dict):
            raise VerifyError(f"proof step {i} must be an object")
        sibling = _hex(step.get("hash"), f"proof[{i}].hash")
        if len(sibling) != 32:
            raise VerifyError(f"proof[{i}].hash must be 32 bytes")
        position = step.get("position")
        if position == "left":
            node = _hash_interior(sibling, node)
        elif position == "right":
            node = _hash_interior(node, sibling)
        else:
            raise VerifyError(f"proof[{i}].position must be 'left' or 'right'")

    digest = _volume_digest(volume_blocks, block_size, node).hex()

    if "merkle_root" in proof and _hex(proof["merkle_root"], "merkle_root").hex() != node.hex():
        raise VerifyError("merkle_root does not match the recomputed path")
    if "root" in proof and proof["root"].lower() != digest:
        raise VerifyError("root in the proof does not match the recomputed digest")
    if digest != expected_root.lower():
        raise VerifyError(
            f"recomputed digest {digest} != expected root {expected_root.lower()}"
        )

    return {"lba": lba, "state": state, "root": digest, "tree_height": height}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a single-block Merkle proof offline against an "
        "expected volume root and block address."
    )
    parser.add_argument("--root", required=True, help="expected volume digest (hex)")
    parser.add_argument("--lba", required=True, type=int, help="block address")
    parser.add_argument(
        "--proof",
        default="-",
        help="proof JSON file from GET /blocks/{lba}/proof (default: stdin)",
    )
    args = parser.parse_args(argv)

    if len(args.root) != 64:
        print("error: --root must be 64 hex characters", file=sys.stderr)
        return 2
    try:
        bytes.fromhex(args.root)
    except ValueError:
        print("error: --root is not valid hex", file=sys.stderr)
        return 2

    try:
        if args.proof == "-":
            proof = json.load(sys.stdin)
        else:
            with open(args.proof, "r", encoding="utf-8") as fh:
                proof = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read proof JSON: {exc}", file=sys.stderr)
        return 2

    try:
        summary = verify_proof(proof, args.root, args.lba)
    except VerifyError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(
        "OK: lba={lba} state={state} root={root} (tree height {tree_height})".format(
            **summary
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
