"""Single-volume block storage backed by SQLite.

The virtual volume is a flat array of fixed-size blocks (4 KiB) addressed by a
logical block address (LBA, zero based).  A block is *allocated* when a row for
its LBA exists in the ``blocks`` table; a missing row is a *hole*.  An
explicitly written all-zero block keeps its row and therefore counts as
allocated, not as a hole.
"""

from __future__ import annotations

import base64
import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass

from .merkle import (
    ALGORITHM,
    HOLE_LEAF_HASH,
    hash_data_leaf,
    merkle_proof,
    merkle_root,
    tree_height,
    volume_digest_bytes,
    zero_subtree_hashes,
)

BLOCK_SIZE = 4096
DEFAULT_VOLUME_BLOCKS = 1024

_ROOT_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class VolumeError(Exception):
    """Base class for storage level errors."""

    status_code = 400

    def __init__(self, message: str, detail: dict | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail or {}


class OutOfRangeError(VolumeError):
    status_code = 422


class DestinationOccupiedError(VolumeError):
    status_code = 409


class InvalidBlockSizeError(VolumeError):
    status_code = 422


class InvalidRootFormatError(VolumeError):
    status_code = 422


class RootMismatchError(VolumeError):
    """The expected root does not match the committed volume state."""

    status_code = 409


@dataclass(frozen=True)
class MoveResult:
    moved_blocks: int
    rewritten_blocks: int
    source: int
    destination: int


def _extents(lbas: list[int]) -> list[dict[str, int]]:
    """Compress a sorted list of LBAs into inclusive ``[start, end]`` extents."""
    out: list[dict[str, int]] = []
    if not lbas:
        return out
    start = prev = lbas[0]
    for lba in lbas[1:]:
        if lba == prev + 1:
            prev = lba
            continue
        out.append({"start": start, "end": prev})
        start = prev = lba
    out.append({"start": start, "end": prev})
    return out


class VolumeStorage:
    """Thread-safe SQLite implementation of the single-volume block store."""

    def __init__(self, db_path: str, volume_blocks: int = DEFAULT_VOLUME_BLOCKS) -> None:
        if volume_blocks <= 0:
            raise ValueError("volume_blocks must be positive")
        self.db_path = db_path
        self.volume_blocks = volume_blocks
        # Writers are serialized so each move/write takes one coherent
        # snapshot of the volume. WAL lets readers run concurrently with that.
        self._lock = threading.RLock()
        directory = os.path.dirname(os.path.abspath(db_path))
        os.makedirs(directory, exist_ok=True)
        self._conn = sqlite3.connect(
            db_path,
            check_same_thread=False,
            isolation_level=None,  # explicit transaction control
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=30000")
        self._conn.execute("PRAGMA temp_store=MEMORY")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS blocks (
                lba  INTEGER PRIMARY KEY,
                data BLOB NOT NULL
            )
            """
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ helpers
    def _check_lba(self, lba: int) -> None:
        if not isinstance(lba, int) or lba < 0 or lba >= self.volume_blocks:
            raise OutOfRangeError(
                f"lba {lba!r} is outside the volume",
                {"lba": lba, "volume_blocks": self.volume_blocks},
            )

    def _check_range(self, start: int, count: int) -> None:
        if not isinstance(start, int) or not isinstance(count, int):
            raise OutOfRangeError("start and count must be integers")
        if start < 0 or count <= 0:
            raise OutOfRangeError(
                "start must be >= 0 and count must be > 0",
                {"start": start, "count": count},
            )
        if start + count > self.volume_blocks:
            raise OutOfRangeError(
                "range extends beyond the volume",
                {
                    "start": start,
                    "count": count,
                    "end_exclusive": start + count,
                    "volume_blocks": self.volume_blocks,
                },
            )

    # ------------------------------------------------------------------ block I/O
    def write_block(self, lba: int, data: bytes) -> None:
        self._check_lba(lba)
        if not isinstance(data, (bytes, bytearray)) or len(data) != BLOCK_SIZE:
            raise InvalidBlockSizeError(
                f"block payload must be exactly {BLOCK_SIZE} bytes",
                {"received_bytes": len(data) if data is not None else None,
                 "expected_bytes": BLOCK_SIZE},
            )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO blocks(lba, data) VALUES (?, ?)
                ON CONFLICT(lba) DO UPDATE SET data = excluded.data
                """,
                (lba, bytes(data)),
            )

    def read_block(self, lba: int) -> bytes | None:
        self._check_lba(lba)
        row = self._conn.execute(
            "SELECT data FROM blocks WHERE lba = ?", (lba,)
        ).fetchone()
        return None if row is None else bytes(row["data"])

    def free_block(self, lba: int) -> bool:
        self._check_lba(lba)
        with self._lock:
            cur = self._conn.execute("DELETE FROM blocks WHERE lba = ?", (lba,))
            return cur.rowcount > 0

    def is_allocated(self, lba: int) -> bool:
        self._check_lba(lba)
        row = self._conn.execute(
            "SELECT 1 FROM blocks WHERE lba = ? LIMIT 1", (lba,)
        ).fetchone()
        return row is not None

    # ------------------------------------------------------------------ inspection
    def range_info(self, start: int, count: int) -> dict:
        self._check_range(start, count)
        end_exclusive = start + count
        rows = self._conn.execute(
            "SELECT lba FROM blocks WHERE lba >= ? AND lba < ? ORDER BY lba",
            (start, end_exclusive),
        ).fetchall()
        allocated = [row["lba"] for row in rows]
        allocated_set = set(allocated)
        holes = [lba for lba in range(start, end_exclusive) if lba not in allocated_set]
        return {
            "start": start,
            "count": count,
            "end_exclusive": end_exclusive,
            "allocated_blocks": allocated,
            "hole_blocks": holes,
            "allocated_extents": _extents(allocated),
            "hole_extents": _extents(holes),
        }

    def stats(self) -> dict:
        allocated = self._conn.execute(
            "SELECT COUNT(*) AS n FROM blocks"
        ).fetchone()["n"]
        return {
            "block_size": BLOCK_SIZE,
            "volume_blocks": self.volume_blocks,
            "capacity_bytes": self.volume_blocks * BLOCK_SIZE,
            "allocated_blocks": allocated,
            "hole_blocks": self.volume_blocks - allocated,
        }

    # ------------------------------------------------------------------ forensics
    @contextmanager
    def _snapshot_conn(self):
        """A fresh connection reading one committed snapshot of the volume.

        The database runs in WAL mode, so this read transaction observes a
        single committed state and never blocks — nor is blocked by — the
        serialized writer on the main connection.  Writes, frees and moves
        (including ones later rolled back) on the main connection therefore
        cannot leak into a digest or proof: only committed rows are visible.
        """
        conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            isolation_level=None,
            timeout=30.0,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        try:
            conn.execute("BEGIN")  # deferred: snapshot starts at first read
            try:
                yield conn
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()

    @staticmethod
    def _snapshot_leaves(conn: sqlite3.Connection) -> tuple[list[int], list[bytes]]:
        """Sorted allocated LBAs and their data-leaf hashes within ``conn``.

        Only allocated blocks are visited; holes contribute through the
        precomputed all-hole subtree hashes instead of per-block enumeration.
        """
        lbas: list[int] = []
        leaf_hashes: list[bytes] = []
        for row in conn.execute("SELECT lba, data FROM blocks ORDER BY lba"):
            lbas.append(row["lba"])
            leaf_hashes.append(hash_data_leaf(bytes(row["data"])))
        return lbas, leaf_hashes

    def volume_digest(self) -> dict:
        """Merkle root digest over the currently committed volume state."""
        height = tree_height(self.volume_blocks)
        zeros = zero_subtree_hashes(height)
        with self._snapshot_conn() as conn:
            lbas, leaf_hashes = self._snapshot_leaves(conn)
            root = merkle_root(height, lbas, leaf_hashes, zeros)
            allocated = len(lbas)
        digest = volume_digest_bytes(self.volume_blocks, BLOCK_SIZE, root)
        return {
            "algorithm": ALGORITHM,
            "root": digest.hex(),
            "merkle_root": root.hex(),
            "volume_blocks": self.volume_blocks,
            "block_size": BLOCK_SIZE,
            "tree_height": height,
            "padded_leaves": 1 << height,
            "allocated_blocks": allocated,
            "hole_blocks": self.volume_blocks - allocated,
        }

    def block_proof(self, lba: int, expected_root: str) -> dict:
        """Single-block Merkle proof, gated on the expected volume root.

        The root check and the proof are produced inside one read
        transaction, so both describe the same committed volume state.  If
        the committed digest differs from ``expected_root`` the call fails
        with :class:`RootMismatchError` and no proof is returned.
        """
        self._check_lba(lba)
        if not isinstance(expected_root, str) or not _ROOT_HEX_RE.match(expected_root):
            raise InvalidRootFormatError(
                "expected_root must be 64 hexadecimal characters",
                {"expected_root": expected_root},
            )
        expected = expected_root.lower()
        height = tree_height(self.volume_blocks)
        zeros = zero_subtree_hashes(height)
        with self._snapshot_conn() as conn:
            lbas, leaf_hashes = self._snapshot_leaves(conn)
            root = merkle_root(height, lbas, leaf_hashes, zeros)
            digest = volume_digest_bytes(self.volume_blocks, BLOCK_SIZE, root).hex()
            if digest != expected:
                raise RootMismatchError(
                    "expected root does not match the committed volume state",
                    {"expected_root": expected, "current_root": digest},
                )
            row = conn.execute(
                "SELECT data FROM blocks WHERE lba = ?", (lba,)
            ).fetchone()
            if row is None:
                state = "hole"
                payload = None
                leaf = HOLE_LEAF_HASH
            else:
                state = "allocated"
                payload = bytes(row["data"])
                leaf = hash_data_leaf(payload)
            path = merkle_proof(height, lba, lbas, leaf_hashes, zeros)

        result = {
            "algorithm": ALGORITHM,
            "lba": lba,
            "state": state,
            "leaf_hash": leaf.hex(),
            "proof": [
                {"position": position, "hash": sibling.hex()}
                for position, sibling in path
            ],
            "merkle_root": root.hex(),
            "root": digest,
            "volume_blocks": self.volume_blocks,
            "block_size": BLOCK_SIZE,
            "tree_height": height,
        }
        if payload is not None:
            result["data_base64"] = base64.b64encode(payload).decode("ascii")
        return result

    # ------------------------------------------------------------------ the move
    def move_blocks(self, source: int, destination: int, count: int) -> MoveResult:
        """Move ``count`` blocks from ``source`` to ``destination``.

        The two ranges may overlap. Every destination LBA that is not part of
        the source range must currently be a hole, otherwise the move is
        rejected and nothing changes. On success the destination range holds
        the pre-move source contents (including holes) and the part of the
        source range outside the destination range becomes holes.

        ``rewritten_blocks`` counts payloads that had to be physically written
        to an already allocated destination LBA (possible only inside the
        overlap). Blocks relocated purely by changing their address mapping
        (row key) are not counted.
        """
        self._check_range(source, count)
        self._check_range(destination, count)

        src_end = source + count
        dst_end = destination + count
        src_lbas = set(range(source, src_end))
        dst_lbas = set(range(destination, dst_end))
        source_only = sorted(src_lbas - dst_lbas)

        with self._lock:
            conn = self._conn
            conn.execute("BEGIN IMMEDIATE")
            try:
                # One coherent snapshot of every LBA the operation can touch.
                lo = min(source, destination)
                hi = max(src_end, dst_end)
                snapshot = {
                    row["lba"]: bytes(row["data"])
                    for row in conn.execute(
                        "SELECT lba, data FROM blocks WHERE lba >= ? AND lba < ?",
                        (lo, hi),
                    ).fetchall()
                }

                # Precondition: destination outside source must be holes.
                occupied_outside = sorted(
                    lba for lba in dst_lbas - src_lbas if lba in snapshot
                )
                if occupied_outside:
                    raise DestinationOccupiedError(
                        "destination range is occupied outside the source range",
                        {
                            "occupied_lbas": occupied_outside,
                            "allocated_extents": _extents(occupied_outside),
                        },
                    )

                # Classify every source LBA against the snapshot.
                relocations: list[tuple[int, int]] = []
                rewrites: list[tuple[int, int]] = []
                hole_targets: list[int] = []
                for i in range(count):
                    s = source + i
                    d = destination + i
                    if s not in snapshot:
                        hole_targets.append(d)          # hole travels with the data
                    elif d not in snapshot:
                        relocations.append((s, d))      # mapping change only
                    else:
                        rewrites.append((s, d))         # payload must be copied

                # Phase 1: pure address-map relocations. Proven disjoint, so no
                # PRIMARY KEY collision can occur.
                for s, d in relocations:
                    conn.execute(
                        "UPDATE blocks SET lba = ? WHERE lba = ?", (d, s)
                    )

                # Phase 2: overlap blocks whose destination already held data
                # get the source payload physically written.
                for s, d in rewrites:
                    conn.execute(
                        """
                        INSERT INTO blocks(lba, data) VALUES (?, ?)
                        ON CONFLICT(lba) DO UPDATE SET data = excluded.data
                        """,
                        (d, snapshot[s]),
                    )

                # Phase 3: destinations that correspond to source holes must
                # end up as holes (they can hold rows after phase 1 chains).
                for d in hole_targets:
                    conn.execute("DELETE FROM blocks WHERE lba = ?", (d,))

                # Phase 4: release the part of the source range not covered by
                # the destination range.
                for lba in source_only:
                    conn.execute("DELETE FROM blocks WHERE lba = ?", (lba,))

                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        return MoveResult(
            moved_blocks=count,
            rewritten_blocks=len(rewrites),
            source=source,
            destination=destination,
        )
