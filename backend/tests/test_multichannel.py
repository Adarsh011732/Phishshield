from email.message import EmailMessage
from io import BytesIO
from pathlib import Path

import numpy as np
from fastapi.testclient import TestClient
from PIL import Image

from arxai.api import create_app
from arxai.inspection import digest, zxingcpp


def test_mixed_case_queue(tmp_path):
    url = "https://listed.example/login"
    model = Path(__file__).resolve().parents[1] / "artifacts/phishguard.joblib"
    with TestClient(create_app(model, tmp_path / "cases.db")) as client:
        client.app.state.feed = ({digest(url.encode())}, "fixture")
        def submit(kind, value):
            response = client.post("/v1/inspect/" + kind, content=value)
            response.raise_for_status()
            return response.json()
        listed = submit("url", url)
        assert listed["action"] == "flag"
        assert submit("url", url)["scan_id"] == listed["scan_id"]
        assert submit("qr", url)["scan_id"] != listed["scan_id"]
        assert submit("page", '<form><input type="password"></form>')["action"] == "review"
        msg = EmailMessage()
        msg.set_content("See the attached QR code")
        qr = zxingcpp.create_barcode(url, zxingcpp.BarcodeFormat.QRCode)
        pixels = np.asarray(zxingcpp.write_barcode_to_image(qr, scale=4))
        stream = BytesIO()
        Image.fromarray(pixels).save(stream, format="PNG")
        msg.add_attachment(stream.getvalue(), maintype="image", subtype="png", filename="scan.png")
        response = client.post("/v1/scan", content=msg.as_bytes(), headers={"Content-Type":"message/rfc822"})
        assert response.json()["evidence"]["image_findings"][0]["reputation"] == "listed"
        assert response.json()["action"] == "flag"
        rows = client.get("/v1/scans?pending=true").json()
        assert len(rows) == 4 and url not in str(rows)
        assert client.put(f"/v1/scans/{listed['scan_id']}/review", json={"verdict":"phishing"}).is_success
        assert client.post("/v1/inspect/url", content="invalid").status_code == 422

def test_root_independent_startup_link_and_export(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ARXAI_DATABASE", str(tmp_path / "ledger.db"))
    url = "https://listed.example/link"
    with TestClient(create_app()) as client:
        assert client.get("/").is_success
        client.app.state.feed = ({digest(url.encode())}, "fixture")
        result = client.post("/v1/scan",content=f"Subject: Example\n\n{url}",
                             headers={"Content-Type":"message/rfc822"}).json()
        assert result["evidence"]["url_reputation"]["listed"] == 1
        assert result["action"] == "flag"
        report = client.get(f"/v1/scans/{result['scan_id']}/report")
        assert report.json()["case"]["scan_id"] == result["scan_id"]
        assert "attachment" in report.headers["Content-Disposition"]
        assert url not in report.text
