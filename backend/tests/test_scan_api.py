from pathlib import Path

from fastapi.testclient import TestClient

from arxai.api import create_app


MODEL = Path(__file__).resolve().parents[1] / "artifacts" / "phishguard.joblib"


def test_shipped_model_handles_real_http_requests(tmp_path):
    headers = {"Content-Type": "message/rfc822"}
    with TestClient(create_app(MODEL, tmp_path / "ledger.sqlite3")) as api:
        assert api.get("/health/ready").status_code == 200
        result = api.post("/v1/scan", headers=headers, content=b"Subject: Meeting\r\n\r\nMinutes are attached below.")
        assert result.status_code == 200
        data = result.json()
        assert data["action"] in {"review", "flag", "below_threshold"}
        assert {"text", "structure", "fusion"}.issubset(data["scores"])
        assert data["model_id"] == api.get("/health/ready").json()["model_id"]
        assert api.post("/v1/scan", headers=headers, content=b"Subject: Empty\r\n\r\n").json()["action"] == "review"
        assert api.post("/v1/scan", headers=headers, content=b" ").status_code == 422
        assert api.post("/v1/scan", json={}).status_code == 415
        assert api.post("/v1/scan", headers=headers, content=b"x" * 2_000_001).status_code == 413

def test_persistent_review_permissions_and_retry(tmp_path, monkeypatch):
    monkeypatch.setenv("ARXAI_SCAN_TOKEN", "scanner-for-testing")
    monkeypatch.setenv("ARXAI_ANALYST_TOKEN", "analyst-for-testing")
    db = tmp_path / "state.sqlite3"
    scanner = {"Authorization": "Bearer scanner-for-testing", "Content-Type": "message/rfc822"}
    analyst = {"Authorization": "Bearer analyst-for-testing"}
    mail = b"Subject: No readable body\r\n\r\n"
    with TestClient(create_app(MODEL, db)) as api:
        assert api.post("/v1/scan", content=mail).status_code == 401
        first = api.post("/v1/scan", content=mail, headers=scanner).json()
        second = api.post("/v1/scan", content=mail, headers=scanner).json()
        assert first["scan_id"] == second["scan_id"]
        assert api.get("/v1/scans", headers=scanner).status_code == 401
        assert len(api.get("/v1/scans?pending=true", headers=analyst).json()) == 1
        url = f"/v1/scans/{first['scan_id']}/review"
        for _ in range(2):
            assert api.put(url, json={"verdict":"benign"}, headers=analyst).status_code == 200
        assert api.put(url, json={"verdict":"phishing"}, headers=analyst).status_code == 409
        assert api.get("/v1/scans?pending=true", headers=analyst).json() == []
    with TestClient(create_app(MODEL, db)) as api:
        assert api.get("/v1/stats", headers=analyst).json() == {"awaiting_review":0,"by_action":{"review":1}}
        channel_counts = api.get("/v1/stats/channels", headers=analyst).json()
        assert channel_counts == {"by_channel": {"email": 1}}
        assert api.get("/v1/stats?include_channels=true", headers=analyst).json() == {
            "awaiting_review": 0,
            "by_action": {"review": 1},
            **channel_counts,
        }
        record = api.get(f"/v1/scans/{first['scan_id']}", headers=analyst).json()
        assert record["analyst_verdict"] == "benign"
        assert "No readable body" not in str(record)
        assert api.get("/v1/model", headers=scanner).json()["model_id"] == first["model_id"]
