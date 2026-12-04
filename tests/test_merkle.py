"""Merkle digest / single-block proof tests.

Covers: sparse root vs naive per-block enumeration, hole vs written all-zero
blocks, capacity and LBA binding, root-mismatch rejection, rollback safety,
no per-hole enumeration, and forensics interleaved with live writes/moves.
"""

import importlib.util
import random
import threading
from pathlib import Path

import pytest

from app import merkle
from app.storage import (
    BLOCK_SIZE,
    DestinationOccupiedError,
    InvalidRootFormatError,
    OutOfRangeError,
    RootMismatchError,
    VolumeStorage,
)

# The offline verifier is a standalone script; load it as a module so the
# tests exercise exactly what an auditor would run.
_VERIFY_PATH = Path(__file__).resolve().parent.parent / "scripts" / "verify_proof.py"
_spec = importlib.util.spec_from_file_location("verify_proof", _VERIFY_PATH)
verifier = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verifier)


def blk(seed: int) -> bytes:
    return bytes([seed & 0xFF]) * BLOCK_SIZE


@pytest.fixture()
def store(tmp_path):
    s = VolumeStorage(str(tmp_path / "m.db"), volume_blocks=32)
    yield s
    s.close()


def naive_digest(store: VolumeStorage) -> str:
    """Reference digest: enumerate every slot, holes included, one by one."""
    n = store.volume_blocks
    height = merkle.tree_height(n)
    level = []
    for lba in range(1 << height):
        data = store.read_block(lba) if lba < n else None
        level.append(merkle.HOLE_LEAF_HASH if data is None else merkle.hash_data_leaf(data))
    while len(level) > 1:
        level = [
            merkle.hash_interior(level[i], level[i + 1])
            for i in range(0, len(level), 2)
        ]
    return merkle.volume_digest_bytes(n, BLOCK_SIZE, level[0]).hex()


# ------------------------------------------------------------------ digest
def test_digest_is_deterministic_and_matches_naive(store):
    assert store.volume_digest()["root"] == store.volume_digest()["root"]
    assert store.volume_digest()["root"] == naive_digest(store)


def test_digest_matches_naive_on_random_patterns(store):
    rng = random.Random(20261204)
    for _ in range(8):
        # random reconfiguration: free everything, write a random pattern
        for lba in range(32):
            store.free_block(lba)
        for lba in range(32):
            roll = rng.random()
            if roll < 0.35:
                store.write_block(lba, blk(rng.randrange(1, 256)))
            elif roll < 0.45:
                store.write_block(lba, b"\x00" * BLOCK_SIZE)  # written zeros
        assert store.volume_digest()["root"] == naive_digest(store)


def test_digest_binds_capacity(tmp_path):
    a = VolumeStorage(str(tmp_path / "a.db"), volume_blocks=31)
    b = VolumeStorage(str(tmp_path / "b.db"), volume_blocks=32)
    try:
        for s in (a, b):
            s.write_block(0, blk(7))
        # same content, different capacity -> different digest
        assert a.volume_digest()["root"] != b.volume_digest()["root"]
    finally:
        a.close()
        b.close()


def test_digest_binds_block_address(store):
    store.write_block(1, blk(9))
    root_at_1 = store.volume_digest()["root"]
    store.free_block(1)
    store.write_block(2, blk(9))  # same payload, different LBA
    assert store.volume_digest()["root"] != root_at_1


def test_free_restores_hole_digest(store):
    empty = store.volume_digest()["root"]
    store.write_block(5, blk(5))
    assert store.volume_digest()["root"] != empty
    store.free_block(5)
    assert store.volume_digest()["root"] == empty


def test_failed_move_does_not_change_digest(store):
    store.write_block(0, blk(1))
    store.write_block(9, blk(99))  # blocks the move below
    before = store.volume_digest()["root"]
    with pytest.raises(DestinationOccupiedError):
        store.move_blocks(0, 8, 3)  # rolls back
    assert store.volume_digest()["root"] == before


def test_successful_move_updates_digest_consistently(store):
    for lba, seed in ((0, 1), (1, 2), (3, 4)):
        store.write_block(lba, blk(seed))
    store.move_blocks(0, 2, 4)
    # digest after the move equals the naive digest of the new state
    assert store.volume_digest()["root"] == naive_digest(store)


# ------------------------------------------------------------------ proofs
def test_proof_verifies_offline_for_data_hole_and_zero_block(store):
    store.write_block(0, blk(0xAA))
    store.write_block(3, b"\x00" * BLOCK_SIZE)  # written all-zero block
    root = store.volume_digest()["root"]
    for lba, state in ((0, "allocated"), (2, "hole"), (3, "allocated")):
        proof = store.block_proof(lba, root)
        assert proof["state"] == state
        summary = verifier.verify_proof(proof, root, lba)
        assert summary["root"] == root


def test_hole_and_written_zero_block_are_distinguishable(store):
    store.write_block(3, b"\x00" * BLOCK_SIZE)
    root = store.volume_digest()["root"]
    hole_proof = store.block_proof(2, root)
    zero_proof = store.block_proof(3, root)
    assert hole_proof["state"] == "hole"
    assert "data_base64" not in hole_proof
    assert zero_proof["state"] == "allocated"
    assert zero_proof["leaf_hash"] != hole_proof["leaf_hash"]
    # a hole digest differs from a volume where the same slot holds zeros
    store.free_block(3)
    assert store.volume_digest()["root"] != root


def test_proof_binds_lba(store):
    store.write_block(4, blk(4))
    root = store.volume_digest()["root"]
    proof = store.block_proof(4, root)
    with pytest.raises(verifier.VerifyError):
        verifier.verify_proof(proof, root, 5)  # right proof, wrong address


def test_proof_with_wrong_expected_root_rejected(store):
    store.write_block(0, blk(1))
    with pytest.raises(RootMismatchError) as exc:
        store.block_proof(0, "ab" * 32)
    assert exc.value.status_code == 409
    assert exc.value.detail["expected_root"] == "ab" * 32
    assert exc.value.detail["current_root"] == store.volume_digest()["root"]


def test_proof_with_malformed_root_rejected(store):
    with pytest.raises(InvalidRootFormatError):
        store.block_proof(0, "not-hex")
    with pytest.raises(InvalidRootFormatError):
        store.block_proof(0, "ab" * 16)  # too short


def test_proof_out_of_range_lba_rejected(store):
    with pytest.raises(OutOfRangeError):
        store.block_proof(32, store.volume_digest()["root"])


def test_old_root_rejected_after_state_changes(store):
    store.write_block(0, blk(1))
    old_root = store.volume_digest()["root"]
    assert store.block_proof(0, old_root)["root"] == old_root

    store.write_block(1, blk(2))  # any committed change moves the root
    with pytest.raises(RootMismatchError):
        store.block_proof(0, old_root)

    new_root = store.volume_digest()["root"]
    proof = store.block_proof(0, new_root)
    assert verifier.verify_proof(proof, new_root, 0)["root"] == new_root


def test_rolled_back_move_keeps_proof_valid(store):
    store.write_block(0, blk(1))
    store.write_block(9, blk(99))
    root = store.volume_digest()["root"]
    with pytest.raises(DestinationOccupiedError):
        store.move_blocks(0, 8, 3)  # rolls back, must not affect the digest
    # the pre-move root is still the committed root and proofs still pass
    proof = store.block_proof(0, root)
    assert verifier.verify_proof(proof, root, 0)["root"] == root


# ------------------------------------------------------------------ sparseness
def test_digest_and_proof_do_not_enumerate_holes(tmp_path, monkeypatch):
    n = 1 << 20  # 1M blocks (4 GiB); per-hole enumeration would be ~1M hashes
    s = VolumeStorage(str(tmp_path / "big.db"), volume_blocks=n)
    try:
        s.write_block(7, blk(7))
        s.write_block(123456, blk(8))
        s.write_block(n - 1, b"\x00" * BLOCK_SIZE)

        calls = 0
        real = merkle.hash_interior

        def counting(left, right):
            nonlocal calls
            calls += 1
            return real(left, right)

        monkeypatch.setattr(merkle, "hash_interior", counting)
        height = merkle.tree_height(n)
        allocated = 3

        calls = 0
        s.volume_digest()
        digest_calls = calls

        root = s.volume_digest()["root"]
        calls = 0
        s.block_proof(123456, root)
        proof_calls = calls

        # zero-subtree precomputation costs `height`; the sparse walk visits
        # only nodes that contain an allocated block (<= allocated * height).
        # block_proof additionally recomputes the root for the root check,
        # so its budget is roughly two digest walks.  Everything stays in the
        # low hundreds vs ~1M interior hashes for per-hole enumeration.
        digest_bound = allocated * height + height
        proof_bound = 2 * allocated * height + height
        assert 0 < digest_calls <= digest_bound
        assert 0 < proof_calls <= proof_bound
        assert proof_bound < 1000  # vs ~1M for per-hole enumeration
    finally:
        s.close()


# ------------------------------------------------------------------ interleaving
def test_forensics_interleaved_with_writes_frees_and_moves(tmp_path):
    n = 64
    s = VolumeStorage(str(tmp_path / "live.db"), volume_blocks=n)
    try:
        for lba in range(0, n, 3):
            s.write_block(lba, blk(lba + 1))

        stop = threading.Event()
        errors: list[Exception] = []
        verified = 0
        mismatches = 0

        def writer(seed: int) -> None:
            rng = random.Random(seed)
            while not stop.is_set():
                op = rng.randrange(3)
                try:
                    if op == 0:
                        store_lba = rng.randrange(n)
                        s.write_block(store_lba, blk(rng.randrange(256)))
                    elif op == 1:
                        s.free_block(rng.randrange(n))
                    else:
                        src = rng.randrange(0, n - 4)
                        count = rng.randrange(1, 5)
                        dst = src + rng.randrange(-3, 4)
                        if 0 <= dst and dst + count <= n:
                            s.move_blocks(src, dst, count)
                except DestinationOccupiedError:
                    pass  # legitimate rejection; rolled back, digest untouched
                except Exception as exc:  # pragma: no cover - fails the test
                    errors.append(exc)
                    stop.set()
                    return

        def forensic(seed: int) -> None:
            nonlocal verified, mismatches
            rng = random.Random(seed)
            attempts = 0
            while verified < 40 and attempts < 4000 and not stop.is_set():
                attempts += 1
                digest = s.volume_digest()["root"]
                lba = rng.randrange(n)
                try:
                    proof = s.block_proof(lba, digest)
                except RootMismatchError:
                    mismatches += 1  # state moved on between the two calls
                    continue
                # root check and proof came from one committed snapshot
                assert proof["root"] == digest
                verifier.verify_proof(proof, digest, lba)  # raises on failure
                verified += 1

        writers = [threading.Thread(target=writer, args=(i,)) for i in range(3)]
        readers = [threading.Thread(target=forensic, args=(100 + i,)) for i in range(2)]
        for t in writers + readers:
            t.start()
        for t in readers:
            t.join(timeout=60)
        stop.set()
        for t in writers:
            t.join(timeout=60)

        assert not errors, errors
        assert all(not t.is_alive() for t in writers + readers), "a worker hung"
        assert verified >= 40  # many proofs verified against live roots
    finally:
        s.close()
