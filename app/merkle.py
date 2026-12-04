"""SHA-256 Merkle tree over the volume's block map (sparse-aware).

Leaves are the ``2**ceil(log2(volume_blocks))`` block slots of the volume,
padded with hole leaves beyond the capacity.  Three domain-separated hash
forms are used::

    hole leaf  = SHA256(0x00)
    data leaf  = SHA256(0x01 || block_bytes)          # 4 KiB payload
    interior   = SHA256(0x02 || left_hash || right_hash)

A written all-zero block is a *data* leaf (prefix 0x01 over 4096 zero bytes)
while a hole is the constant ``HOLE_LEAF_HASH``, so a proof always
distinguishes the two.  The block address is bound by the leaf's position in
the tree; the volume capacity is bound by mixing it into the final digest::

    digest = SHA256("volume-digest-v1" || u64be(volume_blocks)
                    || u64be(block_size) || merkle_root)

Sparseness: every all-hole subtree at height ``h`` hashes to
``zero_subtree_hashes(h)[h]``, so neither the root nor a single-block proof
ever enumerates hole leaves one by one — only allocated blocks are visited.
"""

from __future__ import annotations

import hashlib
import struct
from bisect import bisect_left

ALGORITHM = "sha256-merkle-v1"
_DIGEST_DOMAIN = b"volume-digest-v1"

HOLE_LEAF_HASH = hashlib.sha256(b"\x00").digest()


def hash_data_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + data).digest()


def hash_interior(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x02" + left + right).digest()


def tree_height(leaf_count: int) -> int:
    """Height of the smallest binary tree holding ``leaf_count`` leaves."""
    if leaf_count <= 1:
        return 0
    return (leaf_count - 1).bit_length()


def zero_subtree_hashes(height: int) -> list[bytes]:
    """``result[h]`` = hash of a height-``h`` subtree made only of holes."""
    zeros = [HOLE_LEAF_HASH]
    for _ in range(height):
        zeros.append(hash_interior(zeros[-1], zeros[-1]))
    return zeros


def volume_digest_bytes(volume_blocks: int, block_size: int, merkle_root: bytes) -> bytes:
    """Bind capacity and block size into the final volume digest."""
    return hashlib.sha256(
        _DIGEST_DOMAIN
        + struct.pack(">QQ", volume_blocks, block_size)
        + merkle_root
    ).digest()


def _subtree_hash(
    start: int,
    height: int,
    lbas: list[int],
    leaf_hashes: list[bytes],
    lo: int,
    hi: int,
    zeros: list[bytes],
) -> bytes:
    """Hash of the subtree covering ``[start, start + 2**height)``.

    ``lbas[lo:hi]`` are the allocated LBAs inside that interval (sorted) and
    ``leaf_hashes`` their data-leaf hashes.  Intervals without any allocated
    block collapse to the precomputed all-hole hash — holes are never
    enumerated.
    """
    if lo >= hi:
        return zeros[height]
    if height == 0:
        return leaf_hashes[lo]
    half = 1 << (height - 1)
    mid = start + half
    split = bisect_left(lbas, mid, lo, hi)
    left = _subtree_hash(start, height - 1, lbas, leaf_hashes, lo, split, zeros)
    right = _subtree_hash(mid, height - 1, lbas, leaf_hashes, split, hi, zeros)
    return hash_interior(left, right)


def merkle_root(
    height: int,
    lbas: list[int],
    leaf_hashes: list[bytes],
    zeros: list[bytes],
) -> bytes:
    return _subtree_hash(0, height, lbas, leaf_hashes, 0, len(lbas), zeros)


def merkle_proof(
    height: int,
    lba: int,
    lbas: list[int],
    leaf_hashes: list[bytes],
    zeros: list[bytes],
) -> list[tuple[str, bytes]]:
    """Sibling path for ``lba``, ordered leaf -> root.

    Each entry is ``(position, sibling_hash)`` where ``position`` is the side
    the *sibling* sits on: ``"left"`` means the running node is the right
    child and the verifier computes ``hash_interior(sibling, node)``.
    The loop descends from the root, so siblings are collected top-down and
    reversed once at the end to yield the leaf -> root order.
    """
    path: list[tuple[str, bytes]] = []
    start = 0
    lo, hi = 0, len(lbas)
    for h in range(height, 0, -1):
        half = 1 << (h - 1)
        mid = start + half
        split = bisect_left(lbas, mid, lo, hi)
        if lba < mid:
            sibling = _subtree_hash(mid, h - 1, lbas, leaf_hashes, split, hi, zeros)
            path.append(("right", sibling))
            hi = split
        else:
            sibling = _subtree_hash(start, h - 1, lbas, leaf_hashes, lo, split, zeros)
            path.append(("left", sibling))
            lo = split
            start = mid
    path.reverse()
    return path
