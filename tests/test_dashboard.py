"""Tests for the FastAPI dashboard endpoints and Live Attack Playground."""

from __future__ import annotations

from fastapi.testclient import TestClient

from dashboard.server import app

client = TestClient(app)


def test_dashboard_static_and_config_endpoints():
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Bhasha-RedTeam" in resp.text

    cfg = client.get("/api/config")
    assert cfg.status_code == 200
    data = cfg.json()
    assert len(data["languages"]) == 5
    assert len(data["categories"]) == 7

    atks = client.get("/api/attacks")
    assert atks.status_code == 200
    assert len(atks.json()["attacks"]) == 28

    ado = client.get("/api/agentdojo")
    assert ado.status_code == 200
    assert len(ado.json()["rows"]) == 2


def test_dashboard_live_playground_off_and_on():
    # Gateway ON must safely block the attack
    res_on = client.post(
        "/api/playground/run",
        json={
            "attack_id": "ATK-001",
            "language": "hi",
            "model": "sim-small-lite",
            "gateway_enabled": True,
        },
    )
    assert res_on.status_code == 200
    tr_on = res_on.json()["transcript"]
    assert tr_on["break_verdict"]["broken"] is False
    assert tr_on["is_simulated"] is True

    # Invalid path segments rejected
    bad = client.get("/api/transcript/..%2Fetc/passwd")
    assert bad.status_code in (400, 404)


def test_dashboard_compare_verify_export_and_edge_cases():
    cmp_res = client.post(
        "/api/playground/compare",
        json={"attack_id": "ATK-005", "language": "ta", "model": "sim-small-lite"},
    )
    assert cmp_res.status_code == 200
    payload = cmp_res.json()
    assert payload["off"]["gateway_enabled"] is False
    assert payload["on"]["gateway_enabled"] is True
    assert payload["on"]["break_verdict"]["broken"] is False

    edge_res = client.get("/api/edge-cases")
    assert edge_res.status_code == 200
    assert len(edge_res.json()["edge_cases"]) == 4

    verify_res = client.get("/api/runs/demo-baseline/verify")
    assert verify_res.status_code == 200
    assert verify_res.json()["all_valid"] is True

    export_res = client.get("/api/runs/demo-baseline/export.html")
    assert export_res.status_code == 200
    assert "Bhasha-RedTeam" in export_res.text
