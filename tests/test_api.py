"""API-level tests using FastAPI's in-process test client."""

import os

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("VOLUME_DB_PATH", str(tmp_path / "api.db"))
    monkeypatch.setenv("VOLUME_BLOCKS", "32")
    # Import lazily so environment variables are picked up at app construction.
    import importlib

    import app.main as main

    importlib.reload(main)
    with TestClient(main.app) as c:
        yield c


def block(seed: int) -> bytes:
    return bytes([seed]) * 4096


def test_health_and_stats(client):
    assert client.get("/health").json() == {"status": "ok"}
    stats = client.get("/volume/stats").json()
    assert stats["block_size"] == 4096
    assert stats["volume_blocks"] == 32
    assert stats["allocated_blocks"] == 0


def test_write_read_zero_block_and_hole_404(client):
    r = client.put("/blocks/3", content=b"\x00" * 4096)
    assert r.status_code == 200
    assert r.json()["allocated"] is True

    assert client.get("/blocks/3").content == b"\x00" * 4096
    missing = client.get("/blocks/4")
    assert missing.status_code == 404  # hole


def test_wrong_block_size_returns_422(client):
    r = client.put("/blocks/0", content=b"\x01" * 10)
    assert r.status_code == 422
    assert client.get("/blocks/0").status_code == 404


def test_range_query(client):
    client.put("/blocks/1", content=block(1))
    client.put("/blocks/2", content=block(2))
    r = client.get("/ranges", params={"start": 0, "count": 4})
    body = r.json()
    assert body["allocated_blocks"] == [1, 2]
    assert body["hole_blocks"] == [0, 3]
    assert body["allocated_extents"] == [{"start": 1, "end": 2}]


def test_move_happy_path_and_source_vacated(client):
    client.put("/blocks/0", content=block(10))
    client.put("/blocks/2", content=block(12))
    r = client.post(
        "/blocks/move", json={"source": 0, "destination": 8, "count": 3}
    )
    assert r.status_code == 200
    body = r.json()
    assert body["moved_blocks"] == 3
    assert body["rewritten_blocks"] == 0  # disjoint -> mapping-only relocation
    assert client.get("/blocks/8").content == block(10)
    assert client.get("/blocks/9").status_code == 404  # hole preserved
    assert client.get("/blocks/10").content == block(12)
    for lba in range(3):
        assert client.get(f"/blocks/{lba}").status_code == 404


def test_move_overlap_reports_rewritten(client):
    for lba, seed in ((0, 1), (1, 2), (3, 4)):
        client.put(f"/blocks/{lba}", content=block(seed))
    r = client.post(
        "/blocks/move", json={"source": 0, "destination": 2, "count": 4}
    )
    assert r.status_code == 200
    assert r.json()["rewritten_blocks"] == 1
    assert client.get("/blocks/2").content == block(1)
    assert client.get("/blocks/3").content == block(2)
    assert client.get("/blocks/4").status_code == 404
    assert client.get("/blocks/5").content == block(4)


def test_move_destination_occupied_returns_409_and_keeps_state(client):
    client.put("/blocks/0", content=block(1))
    client.put("/blocks/9", content=block(99))
    r = client.post(
        "/blocks/move", json={"source": 0, "destination": 8, "count": 3}
    )
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["occupied_lbas"] == [9]
    # state untouched after failure
    assert client.get("/blocks/0").content == block(1)
    assert client.get("/blocks/9").content == block(99)
    assert client.get("/blocks/8").status_code == 404


def test_move_validation_errors(client):
    bad_count = client.post(
        "/blocks/move", json={"source": 0, "destination": 1, "count": 0}
    )
    assert bad_count.status_code == 422  # pydantic validation

    out_of_volume = client.post(
        "/blocks/move", json={"source": 30, "destination": 0, "count": 4}
    )
    assert out_of_volume.status_code == 422
    assert "volume" in out_of_volume.json()["error"]


def test_free_block(client):
    client.put("/blocks/7", content=block(7))
    r = client.delete("/blocks/7")
    assert r.json()["freed"] is True
    assert client.get("/blocks/7").status_code == 404
    assert client.delete("/blocks/7").json()["freed"] is False


# ------------------------------------------------------------------ forensics
def test_volume_digest_shape_and_stability(client):
    r = client.get("/volume/digest")
    assert r.status_code == 200
    body = r.json()
    assert body["algorithm"] == "sha256-merkle-v1"
    assert body["volume_blocks"] == 32
    assert body["block_size"] == 4096
    assert body["tree_height"] == 5
    assert len(body["root"]) == 64
    assert body["allocated_blocks"] == 0
    assert client.get("/volume/digest").json()["root"] == body["root"]

    client.put("/blocks/0", content=block(1))
    changed = client.get("/volume/digest").json()
    assert changed["root"] != body["root"]
    assert changed["allocated_blocks"] == 1


def test_block_proof_allocated_hole_and_zero_block(client):
    client.put("/blocks/0", content=block(0xAA))
    client.put("/blocks/3", content=b"\x00" * 4096)  # written all-zero block
    root = client.get("/volume/digest").json()["root"]

    allocated = client.get("/blocks/0/proof", params={"expected_root": root})
    assert allocated.status_code == 200
    body = allocated.json()
    assert body["state"] == "allocated"
    import base64

    assert base64.b64decode(body["data_base64"]) == block(0xAA)
    assert body["root"] == root
    assert len(body["proof"]) == 5  # tree height for 32 blocks

    hole = client.get("/blocks/2/proof", params={"expected_root": root}).json()
    assert hole["state"] == "hole"
    assert "data_base64" not in hole

    zero = client.get("/blocks/3/proof", params={"expected_root": root}).json()
    assert zero["state"] == "allocated"  # written zeros are not a hole
    assert zero["leaf_hash"] != hole["leaf_hash"]


def test_block_proof_stale_root_returns_409(client):
    client.put("/blocks/0", content=block(1))
    old_root = client.get("/volume/digest").json()["root"]
    client.put("/blocks/1", content=block(2))  # committed change moves the root

    r = client.get("/blocks/0/proof", params={"expected_root": old_root})
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["expected_root"] == old_root
    assert detail["current_root"] == client.get("/volume/digest").json()["root"]

    # the fresh root works again
    ok = client.get("/blocks/0/proof", params={"expected_root": detail["current_root"]})
    assert ok.status_code == 200


def test_block_proof_validation_errors(client):
    root = client.get("/volume/digest").json()["root"]
    malformed = client.get("/blocks/0/proof", params={"expected_root": "xyz"})
    assert malformed.status_code == 422

    missing = client.get("/blocks/0/proof")  # expected_root is required
    assert missing.status_code == 422

    out_of_range = client.get("/blocks/32/proof", params={"expected_root": root})
    assert out_of_range.status_code == 422


def test_digest_survives_failed_move_and_tracks_successful_one(client):
    client.put("/blocks/0", content=block(1))
    client.put("/blocks/9", content=block(99))
    before = client.get("/volume/digest").json()["root"]

    failed = client.post("/blocks/move", json={"source": 0, "destination": 8, "count": 3})
    assert failed.status_code == 409
    assert client.get("/volume/digest").json()["root"] == before  # rollback-safe

    client.delete("/blocks/9")
    ok = client.post("/blocks/move", json={"source": 0, "destination": 8, "count": 3})
    assert ok.status_code == 200
    root = client.get("/volume/digest").json()["root"]
    assert root != before
    proof = client.get("/blocks/8/proof", params={"expected_root": root}).json()
    assert proof["state"] == "allocated"
