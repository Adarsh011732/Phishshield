"""Raw RFC822 / MIME parser producing the full v4.0 evidence object (Layer 2).

Implements ticket ARXAI-102, v4.0 §21.2 / Appendix B.1, and ARXAI-103/615:
- header extraction with authentication trust boundaries;
- plain/HTML body split with hidden-CSS extraction (display:none, visibility:hidden,
  font-size:0, opacity:0, same fg/bg color, off-screen positioning);
- structural segment partitioning (body, quote, signature, footer, hidden) for
  ADR & occlusion baselines;
- link text/href pairs with domain-mismatch flags;
- attachment metadata + optional PDF/Image OCR & QR text extraction.
"""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime
from io import BytesIO

from arxai import PARSER_VERSION
from arxai.netutils import host_of, registrable_domain, same_site
from arxai.normalizer import analyze

EVIDENCE_SCHEMA_VERSION = "e-1.0"
DEFAULT_MAX_BYTES = 2_000_000

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


def extract_clean_urls(text: str) -> list[str]:
    """Extract HTTP/HTTPS URLs while stripping trailing sentence punctuation."""
    out: list[str] = []
    for raw_url in URL_RE.findall(text or ""):
        cleaned = raw_url.rstrip(".,;:!?")
        if cleaned.lower().startswith(("http://", "https://")) and len(cleaned) > 8:
            out.append(cleaned)
    return out
DOMAIN_RE = re.compile(r"\b[a-z0-9][a-z0-9.-]*\.[a-z]{2,}\b", re.IGNORECASE)

_HIDDEN_STYLE_RE = re.compile(
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(\.0+)?(px|pt|em|rem)?\s*[;\"']?"
    r"|opacity\s*:\s*0(\.0+)?\s*[;\"']?"
    r"|text-indent\s*:\s*-\d{3,}"
    r"|left\s*:\s*-\d{3,}",
    re.IGNORECASE,
)
_FG_COLOR_RE = re.compile(r"(?:^|;)\s*color\s*:\s*([^;\"']+)", re.IGNORECASE)
_BG_COLOR_RE = re.compile(r"(?:^|;)\s*background(?:-color)?\s*:\s*([^;\"']+)", re.IGNORECASE)

_AUTH_SPF_RE = re.compile(r"\bspf\s*=\s*(pass|fail|softfail|neutral|none)", re.IGNORECASE)
_AUTH_DKIM_RE = re.compile(r"\bdkim\s*=\s*(pass|fail|none)", re.IGNORECASE)
_AUTH_DMARC_RE = re.compile(r"\bdmarc\s*=\s*(pass|fail|none)", re.IGNORECASE)

_QUOTE_LINE_RE = re.compile(r"^\s*>|^on\s+.+\bwrote:\s*$|^-{3,}\s*original message\s*-{3,}", re.IGNORECASE)
_SIG_LINE_RE = re.compile(r"^--\s*$|^(best regards|kind regards|sincerely|warm regards|sent from my (iphone|ipad|android))[,!.\s]*$", re.IGNORECASE)
_FOOTER_RE = re.compile(
    r"(confidential|intended solely|privileged|unauthorized (forwarding|review|disclosure)"
    r"|unsubscribe|manage preferences|privacy policy|legal notice|all rights reserved|copyright\s+(©|\d{4}))",
    re.IGNORECASE,
)


def _is_hidden_style(style: str) -> bool:
    if not style:
        return False
    if _HIDDEN_STYLE_RE.search(style):
        return True
    fg = _FG_COLOR_RE.search(style)
    bg = _BG_COLOR_RE.search(style)
    if fg and bg:
        fg_val = fg.group(1).strip().lower().replace(" ", "")
        bg_val = bg.group(1).strip().lower().replace(" ", "")
        if fg_val and fg_val == bg_val:
            return True
    return False


def segment_text(visible_text: str, hidden_text: str = "") -> dict[str, str]:
    """Partition email text into structural roles: body, quote, signature, footer, hidden.

    Also supports ADR S_low (footer | signature | quote | hidden | trailing).
    """
    body_lines: list[str] = []
    quote_lines: list[str] = []
    sig_lines: list[str] = []
    footer_lines: list[str] = []

    blocks = [b.strip() for b in re.split(r"\n{2,}", visible_text or "") if b.strip()]
    if len(blocks) <= 1 and visible_text:
        blocks = [ln.strip() for ln in visible_text.splitlines() if ln.strip()]

    in_quote = False
    in_sig = False
    for idx, block in enumerate(blocks):
        if _QUOTE_LINE_RE.search(block):
            in_quote = True
        if _SIG_LINE_RE.search(block):
            in_sig = True
        if _FOOTER_RE.search(block) and (idx > 0 or len(blocks) == 1):
            # Only move to footer if it isn't the sole sentence containing a link
            if not (len(blocks) == 1 and URL_RE.search(block)):
                footer_lines.append(block)
                continue
        if in_quote:
            quote_lines.append(block)
        elif in_sig:
            sig_lines.append(block)
        else:
            body_lines.append(block)

    # Fallback: if everything ended up in footer/sig, keep first block in body
    if not body_lines and (footer_lines or sig_lines or quote_lines):
        if blocks:
            body_lines.append(blocks[0])

    return {
        "body": "\n\n".join(body_lines).strip(),
        "quote": "\n\n".join(quote_lines).strip(),
        "signature": "\n\n".join(sig_lines).strip(),
        "footer": "\n\n".join(footer_lines).strip(),
        "hidden": (hidden_text or "").strip(),
    }


def _empty_evidence(status: str, sha256: str, size: int, note: str = "") -> dict:
    return {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "parser": {"name": "arxai", "version": PARSER_VERSION, "status": status, "note": note},
        "meta": {"raw_sha256": sha256, "size": size},
        "headers": {
            "from": "", "from_domain": "", "reply_to": "", "reply_to_domain": "",
            "return_path": "", "return_path_domain": "", "date": None, "subject": "",
            "auth_results": {"spf": "none", "dkim": "none", "dmarc": "none", "raw": "", "trusted_source": False},
        },
        "text": {"visible": "", "plain": "", "hidden": "", "html_present": False, "hidden_chars": 0},
        "segments": {"body": "", "quote": "", "signature": "", "footer": "", "hidden": ""},
        "links": [],
        "urls": [],
        "attachments": [],
        "ocr_text": "",
        "unicode": analyze("").as_dict(),
    }


_OCR_ENGINE = None


def _get_ocr():
    global _OCR_ENGINE
    if _OCR_ENGINE is None:
        try:
            from rapidocr_onnxruntime import RapidOCR
            _OCR_ENGINE = RapidOCR()
        except Exception:
            _OCR_ENGINE = False
    return _OCR_ENGINE if _OCR_ENGINE is not False else None


def extract_visual_evidence(msg, max_images: int = 4) -> dict:
    """Extract text from image attachments (OCR) and PDF attachments (pypdf, ARXAI-103/615)."""
    ocr_chunks: list[str] = []
    pdf_chunks: list[str] = []
    pdf_images_scanned = 0
    images_scanned = 0

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = (part.get_content_type() or "").lower()
        filename = (part.get_filename() or "").lower()

        if ctype in {"image/png", "image/jpeg", "image/webp"} and images_scanned < max_images:
            images_scanned += 1
            payload = part.get_payload(decode=True) or b""
            if 0 < len(payload) <= 2_500_000:
                ocr = _get_ocr()
                if ocr is not None:
                    try:
                        from PIL import Image
                        import numpy as np
                        with Image.open(BytesIO(payload)) as im:
                            if im.width * im.height <= 4_000_000:
                                arr = np.asarray(im.convert("RGB"))
                                res, _ = ocr(arr)
                                if res:
                                    text = " ".join(str(line[1]) for line in res if len(line) >= 2)
                                    if text.strip():
                                        ocr_chunks.append(text.strip())
                    except Exception:
                        pass

        elif (ctype == "application/pdf" or filename.endswith(".pdf")) and pdf_images_scanned < 2:
            pdf_images_scanned += 1
            payload = part.get_payload(decode=True) or b""
            if 0 < len(payload) <= 3_000_000:
                try:
                    import pypdf
                    reader = pypdf.PdfReader(BytesIO(payload))
                    for page in reader.pages[:5]:
                        txt = (page.extract_text() or "").strip()
                        if txt:
                            pdf_chunks.append(txt[:2000])
                except Exception:
                    pass

    return {
        "ocr_text": "\n".join(ocr_chunks).strip(),
        "pdf_text": "\n".join(pdf_chunks).strip(),
        "images_scanned": images_scanned,
        "pdfs_scanned": pdf_images_scanned,
    }


def parse_raw_email(raw: bytes, max_bytes: int = DEFAULT_MAX_BYTES, extract_ocr: bool = False) -> dict:
    """Parse raw email bytes into the versioned evidence object."""
    sha256 = hashlib.sha256(raw).hexdigest()
    size = len(raw)

    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as exc:
        return _empty_evidence("error", sha256, size, note=str(exc)[:200])

    defects = list(getattr(msg, "defects", []) or [])
    status = "partial" if defects else "ok"

    from_raw = msg.get("From") or ""
    reply_tos = msg.get_all("Reply-To") or []
    reply_to = ", ".join(reply_tos)
    return_path = msg.get("Return-Path") or ""

    date = None
    raw_date = msg.get("Date")
    if raw_date:
        try:
            date = parsedate_to_datetime(raw_date).isoformat()
        except (TypeError, ValueError):
            status = "partial"

    auth_raw = " ".join(msg.get_all("Authentication-Results") or [])
    auth = {
        "spf": (_AUTH_SPF_RE.search(auth_raw).group(1).lower() if _AUTH_SPF_RE.search(auth_raw) else "none"),
        "dkim": (_AUTH_DKIM_RE.search(auth_raw).group(1).lower() if _AUTH_DKIM_RE.search(auth_raw) else "none"),
        "dmarc": (_AUTH_DMARC_RE.search(auth_raw).group(1).lower() if _AUTH_DMARC_RE.search(auth_raw) else "none"),
        "raw": auth_raw,
        "trusted_source": False,
    }

    body_plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename() or ""

        if disposition == "attachment" or filename:
            content = part.get_payload(decode=True) or b""
            attachments.append({
                "name": filename, "mime": ctype,
                "sha256": hashlib.sha256(content).hexdigest(),
                "bytes": len(content),
            })
            continue

        charset = (part.get_content_charset() or "").strip().lower()
        try:
            if not charset or charset in ("us-ascii", "ascii"):
                raw_payload = part.get_payload(decode=True) or b""
                try:
                    payload = raw_payload.decode("utf-8")
                except UnicodeDecodeError:
                    payload = raw_payload.decode("latin-1", errors="replace")
            else:
                payload = part.get_content()
        except Exception:
            try:
                raw_payload = part.get_payload(decode=True) or b""
                payload = raw_payload.decode(charset or "utf-8", errors="replace")
            except Exception:
                status = "partial"
                continue
        if not isinstance(payload, str):
            payload = str(payload)

        if ctype == "text/plain":
            body_plain_parts.append(payload)
        elif ctype == "text/html":
            html_parts.append(payload)

    body_plain = "\n".join(body_plain_parts).strip()
    html = "\n".join(html_parts).strip()

    visible_text = body_plain
    hidden_pieces: list[str] = []
    links: list[dict] = []
    hidden_chars = 0

    if html:
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, "lxml")
            for tag in soup(["script", "style", "template"]):
                tag.decompose()

            for el in list(soup.find_all(True)):
                if el.parent is None:
                    continue
                if el.has_attr("hidden") or _is_hidden_style(el.get("style") or ""):
                    htext = el.get_text(" ").strip()
                    hidden_chars += len(htext)
                    if htext:
                        hidden_pieces.append(htext)
                    el.decompose()

            visible_text = re.sub(r"[ \t]+", " ", soup.get_text("\n")).strip()
            visible_text = re.sub(r"\n{3,}", "\n\n", visible_text)

            for a in soup.find_all("a", href=True):
                link_text = re.sub(r"\s+", " ", a.get_text(" ")).strip()
                href = a.get("href") or ""
                links.append({
                    "text": link_text,
                    "href": href,
                    "href_registrable": registrable_domain(href),
                    "mismatch": _link_mismatch(link_text, href),
                })
        except Exception:
            status = "partial"

    hidden_text = "\n".join(hidden_pieces).strip()
    visual = extract_visual_evidence(msg) if extract_ocr else {"ocr_text": "", "pdf_text": "", "images_scanned": 0, "pdfs_scanned": 0}
    ocr_combined = "\n".join(p for p in (visual["ocr_text"], visual["pdf_text"]) if p).strip()

    segments = segment_text(visible_text, hidden_text)
    urls = sorted(set(extract_clean_urls(body_plain + " " + html + " " + ocr_combined)))

    return {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "parser": {"name": "arxai", "version": PARSER_VERSION, "status": status, "defects": len(defects)},
        "meta": {"raw_sha256": sha256, "size": size, "oversize": size > max_bytes},
        "headers": {
            "from": from_raw,
            "from_domain": registrable_domain(parseaddr(from_raw)[1]),
            "reply_to": reply_to,
            "reply_to_domain": (registrable_domain(parseaddr(reply_tos[0])[1]) if reply_tos else ""),
            "return_path": return_path,
            "return_path_domain": registrable_domain(return_path.strip("<>").split("@")[-1]) if return_path else "",
            "date": date,
            "subject": str(msg.get("Subject") or ""),
            "auth_results": auth,
        },
        "text": {
            "visible": visible_text,
            "plain": body_plain,
            "hidden": hidden_text,
            "html_present": bool(html),
            "hidden_chars": hidden_chars,
        },
        "segments": segments,
        "links": links,
        "urls": urls,
        "attachments": attachments,
        "ocr_text": ocr_combined,
        "visual": visual,
        "unicode": analyze(visible_text + ("\n" + hidden_text if hidden_text else "")).as_dict(),
    }


def _link_mismatch(link_text: str, href: str) -> bool:
    """True when the visible link text names a different site than href."""
    text_domains = DOMAIN_RE.findall(link_text or "")
    if not text_domains or not href:
        return False
    href_host = host_of(href)
    if not href_host:
        return False
    return any(not same_site(d, href_host) for d in text_domains)
