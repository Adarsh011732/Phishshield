"""Structural & PhishSigma++-style typed entity-relation feature extraction (ARXAI-101 / 610).

Mechanical, versioned features derived from parse_email's evidence object.
Missing values are encoded as MISSING (-1) plus an explicit missing-indicator,
never as imputed fake evidence (v4.0 section 23.3).
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit

from arxai import FEATURES_VERSION
from arxai.netutils import host_of, registrable_domain

MISSING = -1.0

_URGENCY_RE = re.compile(
    r"\b(?:urgent|immediately|immediate|suspended|suspend|verify your|verify now|"
    r"confirm your account|confirm your identity|confirm your password|confirm details|"
    r"reset your password|verify your password|password expired|password will expire|"
    r"action required|expires|expired|unpaid|overdue|breach|final notice|"
    r"deactivate|deactivated|credentials|unauthorized|locked)\b",
    re.IGNORECASE,
)

_DEFENSIVE_ADVISORY_RE = re.compile(
    r"\b(?:if this was you|if you did not initiate|if you didn't (?:make|add|request|recognize)|"
    r"no action is (?:needed|required)|safely ignore|can ignore this message|"
    r"security audit log|active sessions|two-factor authentication|passkeys? associated|"
    r"in user settings|social identity was (?:just )?linked)\b",
    re.IGNORECASE,
)

_FINANCIAL_CTA_RE = re.compile(
    r"\b(?:wire transfer|gift cards?|routing number|bank details|bank account|"
    r"direct[- ]deposit|settle the outstanding|overdue balance|customs fee|"
    r"restore access|prevent (?:permanent )?suspension|release the (?:funds|deposit)|"
    r"claim your (?:prize|reward|voucher|bonus)|selected to (?:claim|receive|win)|"
    r"free .{0,20}(?:voucher|gift|prize)|before midnight|avoid late fees|call our fraud)\b",
    re.IGNORECASE,
)

SUSPICIOUS_TLDS = {
    "xyz", "top", "support", "site", "online", "link", "tk", "ml",
    "ga", "cf", "gq", "buzz", "work", "click", "cfd", "rest",
}

# Brand-claim -> canonical official registrable domains (PhishSigma++ entity-relation check)
BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "aws.amazon.com"),
    "google": ("google.com", "gmail.com", "accounts.google.com"),
    "github": ("github.com", "githubusercontent.com"),
    "discord": ("discord.com", "discordapp.com"),
    "slack": ("slack.com",),
    "cloudflare": ("cloudflare.com",),
    "atlassian": ("atlassian.com", "atlassian.net"),
    "docusign": ("docusign.com", "docusign.net"),
    "netflix": ("netflix.com",),
    "chase": ("chase.com",),
    "wells fargo": ("wellsfargo.com",),
    "bank of america": ("bankofamerica.com",),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "dropbox": ("dropbox.com",),
    "linkedin": ("linkedin.com",),
    "stripe": ("stripe.com",),
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "tiny.cc", "rb.gy", "cutt.ly", "shorturl.at",
}

_AUTH_CODE = {"pass": 1.0, "fail": 0.0, "softfail": 0.0, "neutral": 0.0,
              "none": 0.0, "": 0.0}

_EXEC_EXT = re.compile(r"\.(exe|scr|js|vbs|bat|cmd|msi|hta|jar|lnk|iso|ps1)$",
                       re.IGNORECASE)

_BEC_SOCIAL_RE = re.compile(
    r"(gift cards?|pin codes?|scratch the back|same-?day wire|wire transfer|"
    r"beneficiary iban|swift:|routing number|direct deposit|strictly confidential|"
    r"keep this confidential|stuck in (?:a|an) (?:\w+\s+)?(?:meeting|briefing)|"
    r"sent from iphone|payroll cutoff|updated treasury|remittance portal)",
    re.IGNORECASE,
)

_OPEN_REDIR_RE = re.compile(
    r"[?&](?:url|u|q|next|redirect|redirect_uri|target|dest|destination|continue)=(https?(?:%3A|:)(?:%2F|/){2}[^&\s]+)",
    re.IGNORECASE,
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _auth(auth: dict, key: str) -> tuple[float, float]:
    """(value, missing_indicator) for an authentication result."""
    raw = str(auth.get(key, "") or "").lower()
    if raw not in _AUTH_CODE:
        return MISSING, 1.0
    known = raw in ("pass", "fail", "softfail", "neutral")
    return (_AUTH_CODE[raw] if known else MISSING), (0.0 if known else 1.0)


def structural_features(evidence: dict) -> dict[str, float]:
    headers = evidence.get("headers", {})
    text = evidence.get("text", {})
    segments = evidence.get("segments", {})
    uni = evidence.get("unicode", {})
    links = evidence.get("links", [])
    urls = evidence.get("urls", [])
    attachments = evidence.get("attachments", [])

    body = text.get("visible", "") or ""
    subject = headers.get("subject", "") or ""
    from_raw = headers.get("from", "") or ""
    combined = (subject + "\n" + body).lower()
    urgency_hits = len(_URGENCY_RE.findall(combined))
    financial_cta_hits = len(_FINANCIAL_CTA_RE.findall(combined))
    defensive_advisory_hits = len(_DEFENSIVE_ADVISORY_RE.findall(combined))
    bec_social_hits = len(_BEC_SOCIAL_RE.findall(combined))

    spf, spf_missing = _auth(headers.get("auth_results", {}), "spf")
    dkim, dkim_missing = _auth(headers.get("auth_results", {}), "dkim")
    dmarc, dmarc_missing = _auth(headers.get("auth_results", {}), "dmarc")

    from_domain = (headers.get("from_domain", "") or "").lower()
    reply_domain = (headers.get("reply_to_domain", "") or "").lower()
    rp_domain = (headers.get("return_path_domain", "") or "").lower()

    # Collect all URLs + link hrefs for structural & typed entity-relation analysis
    all_urls = list(urls)
    for lnk in links:
        href = lnk.get("href") or ""
        if href.lower().startswith(("http://", "https://")) and href not in all_urls:
            all_urls.append(href)

    url_domains: set[str] = set()
    url_entropies: list[float] = []
    max_subdomains = 0
    has_ip = 0.0
    has_punycode = 0.0
    has_shortener = 0.0
    has_nonstd_port = 0.0
    has_suspicious_tld = 0.0
    http_count = 0

    for u in all_urls:
        try:
            sp = urlsplit(u)
            h = (sp.hostname or host_of(u) or "").lower()
            dom = registrable_domain(h)
            if dom:
                url_domains.add(dom)
                tld = dom.rsplit(".", 1)[-1]
                if tld in SUSPICIOUS_TLDS:
                    has_suspicious_tld = 1.0
            if h:
                url_entropies.append(_shannon_entropy(h))
                max_subdomains = max(max_subdomains, max(0, len(h.split(".")) - 2))
                if _is_ip(h):
                    has_ip = 1.0
                if "xn--" in h:
                    has_punycode = 1.0
            if dom in URL_SHORTENERS:
                has_shortener = 1.0
            if sp.scheme == "http":
                http_count += 1
            if sp.port is not None and sp.port not in (80, 443):
                has_nonstd_port = 1.0
        except Exception:
            continue

    # PhishSigma++ Typed Entity Relations:
    # 1) sender_url_domain_match: whether sender domain aligns with embedded URLs
    sender_missing = 1.0 if not from_domain else 0.0
    if from_domain and url_domains:
        sender_url_match = 1.0 if from_domain in url_domains else 0.0
    elif not url_domains:
        sender_url_match = MISSING
    else:
        sender_url_match = MISSING

    # 2) brand_claim_mismatch: brand mentioned in text/subject/From display but NONE match sender/URL domains
    claim_text = (from_raw + "\n" + subject + "\n" + body[:1500]).lower()
    claimed_brands = [
        brand for brand in BRAND_DOMAINS
        if re.search(rf"\b{re.escape(brand)}\b", claim_text)
    ]
    brand_claimed = 1.0 if claimed_brands else 0.0
    brand_mismatch = 0.0
    if claimed_brands:
        domains_to_check = url_domains | ({from_domain} if from_domain else set())
        if domains_to_check:
            any_matched = any(
                d in BRAND_DOMAINS[brand]
                for brand in claimed_brands
                for d in domains_to_check
            )
            if not any_matched:
                brand_mismatch = 1.0

    # Segment proportions (supporting B1 & structural density)
    total_chars = max(1, len(body) + len(text.get("hidden", "") or ""))
    footer_ratio = len(segments.get("footer", "") or "") / total_chars
    quote_ratio = len(segments.get("quote", "") or "") / total_chars
    hidden_ratio = float(text.get("hidden_chars", 0)) / total_chars

    from urllib.parse import unquote as _unquote
    has_open_redirect = 0.0
    for u_item in all_urls:
        rm = _OPEN_REDIR_RE.search(u_item)
        if rm:
            target_dom = registrable_domain(host_of(_unquote(rm.group(1))))
            wrap_dom = registrable_domain(host_of(u_item))
            if target_dom and target_dom != wrap_dom:
                has_open_redirect = 1.0
                break

    return {
        "features_version": FEATURES_VERSION,
        # body / structure (keep counts clean and bounded)
        "body_len": float(min(len(body), 50000)),
        "subject_len": float(min(len(subject), 500)),
        "has_html": 1.0 if text.get("html_present") else 0.0,
        "hidden_chars": float(text.get("hidden_chars", 0)),
        "n_urls": float(len(all_urls)),
        "n_links": float(len(links)),
        "n_href_mismatch": float(sum(1 for l in links if l.get("mismatch"))),
        "n_attachments": float(len(attachments)),
        "executable_attachment": float(any(
            _EXEC_EXT.search(a.get("name", "") or "") for a in attachments)),
        # URL lexical + typed entity relations
        "n_distinct_url_domains": float(len(url_domains)),
        "url_domain_entropy": float(sum(url_entropies) / len(url_entropies)) if url_entropies else MISSING,
        "url_max_subdomains": float(max_subdomains),
        "url_has_ip": has_ip,
        "url_has_punycode": has_punycode,
        "url_has_shortener": has_shortener,
        "url_has_nonstd_port": has_nonstd_port,
        "url_has_suspicious_tld": has_suspicious_tld,
        "url_http_ratio": float(http_count / len(all_urls)) if all_urls else 0.0,
        "sender_missing": sender_missing,
        "sender_url_domain_match": sender_url_match,
        "brand_claimed": brand_claimed,
        "brand_claim_mismatch": brand_mismatch,
        # segment ratios
        "footer_ratio": float(footer_ratio),
        "quote_ratio": float(quote_ratio),
        "hidden_ratio": float(hidden_ratio),
        # unicode & prompt-injection attack classes
        "u_zero_width": float(uni.get("zero_width", 0)),
        "u_bidi": float(uni.get("bidi_controls", 0)),
        "u_soft_hyphen": float(uni.get("soft_hyphens", 0)),
        "u_homoglyph": float(uni.get("homoglyph_hits", 0)),
        "u_mixed_script_tokens": float(uni.get("mixed_script_tokens", 0)),
        "u_unicode_tags": float(uni.get("unicode_tags", 0)),
        "prompt_injection_hits": float(uni.get("prompt_injection_hits", 0)),
        # lexical (mechanical)
        "urgency_hits": float(urgency_hits),
        "urgency_density": float(urgency_hits) / max(1.6, len(body.split()) / 50.0),
        "financial_credential_cta": float(financial_cta_hits),
        "benign_security_advisory": float(defensive_advisory_hits),
        "bec_giftcard_wire_cta": float(bec_social_hits),
        "url_open_redirect": has_open_redirect,
        # authentication (missing -> MISSING + indicator)
        "auth_spf": spf, "auth_spf_missing": spf_missing,
        "auth_dkim": dkim, "auth_dkim_missing": dkim_missing,
        "auth_dmarc": dmarc, "auth_dmarc_missing": dmarc_missing,
        # identity consistency
        "reply_to_missing": 1.0 if not reply_domain else 0.0,
        "reply_vs_from_mismatch": float(
            bool(from_domain and reply_domain and from_domain != reply_domain)),
        "returnpath_vs_from_mismatch": float(
            bool(from_domain and rp_domain and from_domain != rp_domain)),
        # parse status
        "parse_status_partial": float(
            evidence.get("parser", {}).get("status") == "partial"),
        "parse_status_error": float(
            evidence.get("parser", {}).get("status") == "error"),
    }


FEATURE_NAMES: tuple[str, ...] = tuple(
    k for k in structural_features({
        "headers": {"auth_results": {}}, "text": {}, "segments": {}, "unicode": {},
        "links": [], "urls": [], "attachments": [],
    })
    if k != "features_version"
)
