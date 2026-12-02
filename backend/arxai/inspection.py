"""Offline URL, QR attachment and saved-page evidence + Track B ML classifier."""
import hashlib
import ipaddress
import json
import os
import re
import site
from email import policy
from email.parser import BytesParser
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit

import joblib
from bs4 import BeautifulSoup
from PIL import Image

from arxai.models.track_b_url import extract_open_redirect_target, extract_page_features, score_url_ml

try:
    import zxingcpp
except ModuleNotFoundError:
    site.addsitedir(str(Path(__file__).resolve().parents[1] / ".qr-runtime"))
    import zxingcpp


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_feed():
    location = Path(os.getenv("ARXAI_URL_FEED", Path(__file__).resolve().parents[1] / "artifacts/url_reputation.json"))
    if location.exists():
        snapshot = json.loads(location.read_text(encoding="utf-8"))
        return frozenset(snapshot["hashes"]), snapshot["retrieved_utc"]
    return frozenset(), None


def load_track_b():
    location = Path(os.getenv("ARXAI_TRACK_B", Path(__file__).resolve().parents[1] / "artifacts/track_b_url.joblib"))
    if location.exists():
        try:
            return joblib.load(location)
        except Exception:
            return None
    return None


def inspect_url(value, feed, track_b=None):
    value = (value or "").strip()
    if not re.match(r"^https?://", value, re.I) or re.search(r"[\s\\\x00-\x1f]", value):
        raise ValueError("Enter a complete HTTP or HTTPS URL without whitespace.")
    parsed = urlsplit(value)
    host = parsed.hostname
    if not host:
        raise ValueError("A hostname is required.")
    indicators = []
    if parsed.username is not None:
        indicators.append("Embedded user information")
    if parsed.scheme == "http":
        indicators.append("Unencrypted HTTP")
    try:
        ipaddress.ip_address(host)
        indicators.append("IP address destination")
    except ValueError:
        pass
    try:
        idna_parts = host.encode("idna").decode().split(".")
    except Exception:
        idna_parts = host.split(".")
        indicators.append("Malformed internationalized hostname")
    if any(part.startswith("xn--") for part in idna_parts):
        indicators.append("Internationalized hostname")
    if parsed.port is not None and parsed.port != (443 if parsed.scheme == "https" else 80):
        indicators.append("Non-default port")
    redir_target = extract_open_redirect_target(value)
    hashes, date = feed
    matched = digest(value.partition("#")[0].encode()) in hashes
    out = {
        "indicators": indicators,
        "reputation": "listed" if matched else ("no exact match" if date else "unavailable"),
        "feed_retrieved_utc": date,
    }
    if redir_target:
        out["open_redirect_target"] = redir_target
    if track_b is not None:
        ml = score_url_ml(track_b, value)
        if redir_target:
            redir_ml = score_url_ml(track_b, redir_target)
            out["redirect_target_ml"] = redir_ml["ml_score"]
            if redir_ml["ml_score"] >= redir_ml.get("review_threshold", 0.5):
                indicators.append("Suspicious open redirect destination")
                if redir_ml["ml_score"] > ml["ml_score"]:
                    ml = {
                        **ml,
                        "ml_score": redir_ml["ml_score"],
                        "ml_reasons": sorted(set(ml.get("ml_reasons", []) + ["Malicious open-redirect destination"] + redir_ml.get("ml_reasons", []))),
                    }
        out["ml_assessment"] = ml
    elif redir_target:
        indicators.append("Open redirect target parameter")
    return out


def inspect_payload(kind, raw, feed, track_b=None):
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        text = raw.decode("cp1252", errors="replace").strip()
    if kind == "page":
        soup = BeautifulSoup(text, "html.parser")
        feats = extract_page_features(text)
        evidence = {
            "forms": int(feats["forms"]),
            "password_fields": int(feats["password_fields"]),
            "iframes": int(feats["iframes"]),
            "scripts": int(feats["scripts"]),
            "hidden_inputs": int(feats["hidden_inputs"]),
            "external_form_actions": int(feats["external_form_actions"]),
            "login_keywords": int(feats["login_keywords"]),
        }
        # Score any external form actions via Track B URL model if available
        action_urls = [
            f.get("action", "").strip()
            for f in soup.find_all("form")
            if (f.get("action") or "").strip().lower().startswith(("http://", "https://"))
        ]
        max_action_score = 0.0
        if track_b is not None and action_urls:
            scores_list = [score_url_ml(track_b, u)["ml_score"] for u in action_urls[:5]]
            max_action_score = max(scores_list)
            evidence["form_action_ml_max"] = max_action_score

        if evidence["password_fields"] and (evidence["external_form_actions"] or max_action_score >= 0.7):
            action = "flag"
        elif evidence["password_fields"] or evidence["iframes"] or max_action_score >= 0.5:
            action = "review"
        else:
            action = "below_threshold"
    elif kind == "qr" and not re.match(r"^https?://", text, re.I):
        evidence, action = {"payload_type": "non-web content"}, "review"
    else:
        evidence = inspect_url(text, feed, track_b=track_b)
        ml = evidence.get("ml_assessment")
        if evidence["reputation"] == "listed":
            action = "flag"
        elif ml and ml["ml_score"] >= ml["threshold"]:
            action = "flag"
        elif evidence["indicators"] or (ml and ml["ml_score"] >= ml.get("review_threshold", max(0.48, ml["threshold"] * 0.65))):
            action = "review"
        else:
            action = "below_threshold"
    return {
        "kind": kind,
        "action": action,
        "evidence": evidence,
        "model_id": "inspection-v2-" + (feed[1] or "offline"),
        "message_id": digest(kind.encode() + b"\0" + raw),
    }


def qr_attachments(raw, feed, track_b=None):
    findings = []
    images = 0
    for part in BytesParser(policy=policy.default).parsebytes(raw).walk():
        if part.get_content_type() not in {"image/png", "image/jpeg", "image/webp"}:
            continue
        images += 1
        if images > 4:
            continue
        try:
            with Image.open(BytesIO(part.get_payload(decode=True) or b""), formats=["PNG", "JPEG", "WEBP"]) as image:
                if image.width * image.height > 4000000:
                    raise ValueError("pixel limit")
                for code in zxingcpp.read_barcodes(image.convert("L"), formats=zxingcpp.BarcodeFormat.QRCode)[:8]:
                    data = inspect_payload("qr", code.text.encode(), feed, track_b=track_b)
                    findings.append({"action": data["action"], **data["evidence"]})
        except (ValueError, UnicodeError, OSError, Image.DecompressionBombError, RuntimeError):
            findings.append({"action": "review", "status": "image or payload unreadable"})
    if images > 4:
        findings.append({"action": "review", "status": "additional images exceed scan limit"})
    return findings
