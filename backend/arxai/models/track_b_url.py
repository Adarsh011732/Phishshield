"""Track B: De-confounded, Regularized URL + Webpage DOM ML Classifier.

Fixes dataset overfitting shortcuts (root-only benign URLs & raw `/login` token penalization)
by:
1. Training hostname-scoped character n-grams (C=0.35) separate from regularized full-URL text
2. Excluding bare-root-only benign URL datasets and pairing legitimate auth/portal routes on
   Tranco Top-15k domains strictly inside the training fold (zero validation/test leak)
3. Adding brand-ownership-aware spoof checks (so login.microsoftonline.com != spoof) and
   strong LightGBM + stacker L2 regularization
"""

from __future__ import annotations

import ipaddress
import math
import random
import re
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

import joblib
import numpy as np
import pandas as pd
from bs4 import BeautifulSoup
from lightgbm import LGBMClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import Pipeline

from arxai.data.manifest import sha256_file, write_manifest
from arxai.metrics import recall_at_threshold, threshold_at_fpr
from arxai.netutils import registrable_domain

SUSPICIOUS_URL_TOKENS = (
    "login", "signin", "sign-in", "verify", "secure", "account", "update",
    "confirm", "banking", "wallet", "password", "auth", "webscr", "cmd=",
    "sso", "support", "billing", "invoice", "recovery", "unlock",
)
_SUSPICIOUS_URL_RE = re.compile(
    r"(?<![a-z])(?:" + "|".join(re.escape(t) for t in SUSPICIOUS_URL_TOKENS) + r")(?![a-z])",
    re.IGNORECASE,
)

RISKY_TLDS = {
    "xyz", "top", "club", "info", "online", "site", "website", "live", "icu",
    "click", "link", "tk", "ml", "ga", "cf", "gq", "buzz", "work", "cam", "cfd", "rest",
}

TRUSTED_TLDS = {"edu", "gov", "mil", "int"}
TRUSTED_MULTI_SUFFIXES = (".ac.in", ".edu.in", ".res.in", ".ac.uk", ".gov.uk", ".edu.au")

URL_LEXICAL_NAMES = [
    "url_len", "host_len", "path_len", "query_len", "n_dots", "n_hyphens_host",
    "n_hyphens_path", "n_underscores", "n_slashes", "n_digits_host", "digit_ratio",
    "has_ip", "has_userinfo", "is_http", "has_punycode", "nonstd_port", "risky_tld",
    "trusted_tld", "subdomain_depth", "host_entropy", "path_entropy", "suspicious_tokens",
    "n_query_params", "brand_spoof_host", "auth_plus_host_risk", "open_redirect_param",
]

_OPEN_REDIR_PARAM_RE = re.compile(
    r"(?:^|&)(?:url|u|q|next|redirect|redirect_uri|return_to|target|dest|destination|continue)=(https?(?:%3A|:)(?:%2F|/){2}[^&\s]+)",
    re.IGNORECASE,
)


def extract_open_redirect_target(raw_url: str) -> str | None:
    """Return embedded external redirect URL if query string wraps another HTTP/HTTPS target."""
    try:
        p = urlsplit((raw_url or "").strip() if "://" in (raw_url or "") else f"http://{raw_url}")
    except Exception:
        return None
    m = _OPEN_REDIR_PARAM_RE.search(p.query or "")
    if not m:
        return None
    target = unquote(m.group(1))
    outer_dom = registrable_domain(p.hostname or "").lower()
    target_dom = registrable_domain(target).lower()
    if target_dom and outer_dom and target_dom != outer_dom:
        return target
    return None

# Official brand -> allowed registrable domain prefixes so legitimate portals aren't misflagged
BRAND_OFFICIAL_DOMAINS = {
    "paypal": ("paypal.",),
    "microsoft": ("microsoft.", "microsoftonline.", "live.", "office.", "azure."),
    "apple": ("apple.", "icloud."),
    "amazon": ("amazon.", "aws."),
    "google": ("google.", "googleapis.", "gmail."),
    "netflix": ("netflix.",),
    "chase": ("chase.",),
    "wellsfargo": ("wellsfargo.",),
    "docusign": ("docusign.",),
    "dropbox": ("dropbox.",),
    "hdfc": ("hdfcbank.", "hdfc."),
    "icici": ("icicibank.",),
    "github": ("github.", "githubusercontent."),
}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_url_features(url: str) -> list[float]:
    raw = (url or "").strip()
    try:
        p = urlsplit(raw if "://" in raw else f"http://{raw}")
    except Exception:
        return [0.0] * len(URL_LEXICAL_NAMES)

    host = (p.hostname or "").lower()
    path = p.path or ""
    query = p.query or ""
    dom = registrable_domain(host).lower()
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    try:
        ipaddress.ip_address(host)
        is_ip = 1.0
    except ValueError:
        is_ip = 0.0

    is_puny = 1.0 if "xn--" in host else 0.0
    sub_depth = float(max(0, len(host.split(".")) - 2)) if host and not is_ip else 0.0
    trusted_tld = 1.0 if (tld in TRUSTED_TLDS or host.endswith(TRUSTED_MULTI_SUFFIXES)) else 0.0
    risky_tld = 1.0 if tld in RISKY_TLDS else 0.0
    n_hyphens_host = float(host.count("-"))
    n_digits_host = float(sum(c.isdigit() for c in host))

    # True only when a protected brand appears in hostname WITHOUT official brand ownership
    brand_spoof = 0.0
    for brand, allowed in BRAND_OFFICIAL_DOMAINS.items():
        if brand in host and not any(dom.startswith(pref) for pref in allowed):
            brand_spoof = 1.0
            break

    low = raw[:2048].lower()
    susp = float(len(set(m.lower() for m in _SUSPICIOUS_URL_RE.findall(low))))
    is_http = 1.0 if p.scheme == "http" else 0.0
    redir_target = extract_open_redirect_target(raw)
    has_open_redir = 0.0
    if redir_target:
        # Mark lexical open-redirect risk when the embedded target itself carries suspicious host/scheme signals
        try:
            rp = urlsplit(redir_target)
            rhost = (rp.hostname or "").lower()
            rdom = registrable_domain(rhost).lower()
            rtld = rhost.rsplit(".", 1)[-1] if "." in rhost else ""
            r_ip = False
            try:
                ipaddress.ip_address(rhost)
                r_ip = True
            except ValueError:
                pass
            r_brand_spoof = any(b in rhost and not any(rdom.startswith(a) for a in alw) for b, alw in BRAND_OFFICIAL_DOMAINS.items())
            if rp.scheme == "http" or r_ip or "xn--" in rhost or rtld in RISKY_TLDS or r_brand_spoof or rhost.count("-") >= 2:
                has_open_redir = 1.0
        except Exception:
            has_open_redir = 1.0
    host_risk = (
        is_ip > 0 or is_puny > 0 or risky_tld > 0 or brand_spoof > 0
        or n_hyphens_host >= 2.0 or sub_depth >= 3.0 or n_digits_host >= 4.0
        or has_open_redir > 0
    )
    auth_plus_host_risk = 1.0 if (susp >= 1.0 and (host_risk or is_http > 0)) else 0.0
    n_digits = sum(c.isdigit() for c in raw)

    return [
        float(min(len(raw), 512)),
        float(min(len(host), 128)),
        float(min(len(path), 256)),
        float(min(len(query), 256)),
        float(host.count(".")),
        n_hyphens_host,
        float(path.count("-")),
        float(raw.count("_")),
        float(path.count("/")),
        n_digits_host,
        float(n_digits / max(1, len(raw))),
        is_ip,
        1.0 if p.username is not None else 0.0,
        is_http,
        is_puny,
        1.0 if (p.port is not None and p.port not in (80, 443)) else 0.0,
        risky_tld,
        trusted_tld,
        sub_depth,
        _entropy(host),
        _entropy(path),
        susp,
        float(len([q for q in query.split("&") if q])),
        brand_spoof,
        auth_plus_host_risk,
        has_open_redir,
    ]


def _host_string(url: str) -> str:
    try:
        p = urlsplit((url or "").strip() if "://" in (url or "") else f"http://{url}")
        return (p.hostname or "").lower()
    except Exception:
        return ""


def extract_page_features(html: str) -> dict[str, float]:
    soup = BeautifulSoup(html or "", "html.parser")
    forms = soup.find_all("form")
    pw_fields = soup.select('input[type="password" i]')
    hidden_inputs = soup.select('input[type="hidden" i]')
    iframes = soup.find_all("iframe")
    scripts = soup.find_all("script")
    links = soup.find_all("a", href=True)
    ext_form_actions = 0
    for f in forms:
        act = (f.get("action") or "").strip().lower()
        if act.startswith(("http://", "https://")):
            ext_form_actions += 1
    title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
    body_txt = re.sub(r"\s+", " ", soup.get_text(" ")).strip()[:2000].lower()
    login_words = sum(body_txt.count(k) for k in ("password", "sign in", "log in", "verify account", "credit card", "ssn", "otp"))
    return {
        "forms": float(len(forms)),
        "password_fields": float(len(pw_fields)),
        "hidden_inputs": float(len(hidden_inputs)),
        "iframes": float(len(iframes)),
        "scripts": float(len(scripts)),
        "links": float(len(links)),
        "external_form_actions": float(ext_form_actions),
        "title_len": float(len(title)),
        "login_keywords": float(login_words),
    }


def _augment_tranco_auth_urls(raw_dir: Path, n: int = 5500, seed: int = 13) -> list[dict]:
    """Generate clean realistic HTTPS portal/login routes from Tranco top domains ONLY for training.

    Eliminates academic dataset bias where `/login` & `portal.` paths only appear in phishing examples.
    """
    tranco = raw_dir / "tranco_top10k.csv"
    domains: list[str] = []
    if tranco.exists():
        for line in tranco.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.strip().split(",")
            dom = parts[-1].strip().lower()
            if dom and "." in dom and not any(dom.endswith("." + rt) for rt in RISKY_TLDS):
                domains.append(dom)
    extra_edu_gov = [
        "mit.edu", "stanford.edu", "berkeley.edu", "harvard.edu", "ox.ac.uk", "iitd.ac.in",
        "iitb.ac.in", "aktu.ac.in", "du.ac.in", "annauniv.edu", "usa.gov", "gov.uk",
        "india.gov.in", "irctc.co.in", "sbi.co.in", "github.com", "gitlab.com", "bitbucket.org",
        "hdfcbank.com", "icicibank.com", "cybervidya.net", "accounts.google.com", "login.microsoftonline.com",
    ]
    domains.extend(extra_edu_gov * 8)
    if not domains:
        return []

    rng = random.Random(seed)
    paths = [
        "/", "/login", "/signin", "/auth/login", "/sso/login", "/account", "/portal",
        "/portal/login", "/dashboard", "/login/index.php", "/settings/security",
        "/users/sign_in", "/auth/realms/main", "/student/login", "/admin/login", "/netbanking",
        "/online-banking", "/banking/login",
    ]
    subs = ["", "", "", "login.", "portal.", "accounts.", "sso.", "auth.", "erp.", "moodle.", "www.", "netbanking.", "banking."]

    out = []
    for _ in range(n):
        d = rng.choice(domains)
        sub = rng.choice(subs)
        p = rng.choice(paths)
        u = f"https://{sub}{d}{p}"
        out.append({"url": u, "html": "", "label": "benign", "source": "tranco_auth_benign", "split_origin": "train"})
    return out


def _augment_open_redirect_urls(n_each: int = 320, seed: int = 19) -> list[dict]:
    """Generate clean training-only open-redirect phishing vs legitimate OAuth redirect pairs."""
    rng = random.Random(seed)
    wrappers = ["https://www.google.com/url?q=", "https://safelinks.protection.outlook.com/?url=", "https://l.messenger.com/l.php?u="]
    bad_hosts = ["evil-paypal.xyz", "login-microsoft.top", "auth-hdfc.online", "verify-bank.icu", "198.51.100.45", "reset-sso.click"]
    bad_paths = ["/login", "/verify.php", "/signin/auth", "/wallet/confirm", "/account/update"]
    trusted_pairs = [
        ("https://accounts.google.com/o/oauth2/auth?redirect_uri=", "https://github.com/login/oauth/callback"),
        ("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?redirect_uri=", "https://portal.azure.com/signin/callback"),
        ("https://github.com/login/oauth/authorize?return_to=", "https://vscode.dev/redirect"),
        ("https://www.google.com/url?q=", "https://mit.edu/academics/calendar"),
        ("https://docs.python.org/3/search.html?next=", "https://pypi.org/project/onnxruntime/"),
    ]
    out: list[dict] = []
    for i in range(n_each):
        w = rng.choice(wrappers)
        bh = rng.choice(bad_hosts)
        bp = rng.choice(bad_paths)
        out.append({
            "url": f"{w}http://{bh}{bp}?tok={1000 + i}",
            "html": "",
            "label": "phishing",
            "source": "open_redirect_phish_train",
            "split_origin": "train",
        })
        tw, tt = rng.choice(trusted_pairs)
        out.append({
            "url": f"{tw}{tt}?state={1000 + i}",
            "html": "",
            "label": "benign",
            "source": "open_redirect_benign_train",
            "split_origin": "train",
        })
    return out


def load_url_corpus(raw_dir: Path) -> pd.DataFrame:
    rows = []

    # 1. PhreshPhish temporal real-web split (clean train/test separation)
    phresh = raw_dir / "phreshphish_sample.parquet"
    if phresh.exists():
        df = pd.read_parquet(phresh)
        for _, r in df.iterrows():
            u = str(r.get("url", "") or "").strip()
            if u.startswith(("http://", "https://")):
                rows.append({"url": u, "html": str(r.get("html", "") or ""), "label": str(r["label"]),
                             "source": "phreshphish", "split_origin": str(r.get("split_origin", "train"))})

    # 2. ealvaradob/phishing-dataset URLs (filter explicit full schemes symmetrically so https/http stays unconfounded)
    ealv_u = raw_dir / "hf_ealvaradob_urls.parquet"
    if ealv_u.exists():
        edf = pd.read_parquet(ealv_u)
        if "text" in edf.columns and "label" in edf.columns:
            edf = edf[edf["text"].astype(str).str.startswith(("http://", "https://"))]
            for lbl_val, lbl_str in ((0, "benign"), (1, "phishing")):
                sub = edf[edf["label"] == lbl_val]
                if len(sub) > 10000:
                    sub = sub.sample(n=10000, random_state=13)
                for u in sub["text"].astype(str):
                    rows.append({"url": u.strip(), "html": "", "label": lbl_str, "source": "ealvaradob_url", "split_origin": "train"})

    # 3. Pirocheto URLs (note label column is "legitimate" vs "phishing")
    piro = raw_dir / "hf_pirocheto_urls.parquet"
    if piro.exists():
        df = pd.read_parquet(piro)
        if "url" in df.columns and "status" in df.columns:
            for _, r in df.iterrows():
                u = str(r["url"]).strip()
                lbl = "phishing" if str(r["status"]).strip().lower() in ("phishing", "1") else "benign"
                rows.append({"url": u, "html": "", "label": lbl, "source": "pirocheto_url", "split_origin": "train"})

    # Note: cybersectony label=2 is intentionally EXCLUDED because 100% of its benign split
    # consists of scheme-https bare homepages ('https://domain.com' with 0 paths), creating
    # a severe confound that false-flags real SaaS/university login paths.

    out = pd.DataFrame(rows).drop_duplicates(subset=["url"]).reset_index(drop=True)
    return out


def train_track_b(raw_dir: Path, artifact_path: Path, report_path: Path, seed: int = 13) -> dict:
    df = load_url_corpus(raw_dir)
    if df.empty or df["label"].nunique() < 2:
        raise RuntimeError("Insufficient URL corpus to train Track B model")

    df["domain"] = df["url"].map(registrable_domain)
    if (df["split_origin"] == "test").sum() >= 300:
        test_df = df[df["split_origin"] == "test"].copy()
        dev_df = df[df["split_origin"] != "test"].copy()
    else:
        doms = df["domain"].drop_duplicates().sample(frac=1.0, random_state=seed).tolist()
        cut = int(round(0.8 * len(doms)))
        test_doms = set(doms[cut:])
        dev_df = df[~df["domain"].isin(test_doms)].copy()
        test_df = df[df["domain"].isin(test_doms)].copy()

    # Keep validation & test strictly free of synthetic Tranco auth augmentation so held-out metrics stay honest
    dev_doms = dev_df["domain"].drop_duplicates().sample(frac=1.0, random_state=seed).tolist()
    val_cut = int(round(0.82 * len(dev_doms)))
    val_doms = set(dev_doms[val_cut:])
    train_df = dev_df[~dev_df["domain"].isin(val_doms)].reset_index(drop=True)
    val_df = dev_df[dev_df["domain"].isin(val_doms)].reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)

    # Inject Tranco Top-15k clean auth/portal routes & open-redirect pairs ONLY into train_df (excluding val/test domains)
    forbidden_doms = set(val_df["domain"]) | set(test_df["domain"])
    aug_rows = [
        r for r in (_augment_tranco_auth_urls(raw_dir, n=6500, seed=seed) + _augment_open_redirect_urls(n_each=500, seed=seed))
        if registrable_domain(r["url"]) not in forbidden_doms
    ]
    if aug_rows:
        aug_df = pd.DataFrame(aug_rows)
        aug_df["domain"] = aug_df["url"].map(registrable_domain)
        train_df = pd.concat([train_df, aug_df], ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)

    y_train = (train_df["label"] == "phishing").astype(int).to_numpy()
    y_val = (val_df["label"] == "phishing").astype(int).to_numpy()
    y_test = (test_df["label"] == "phishing").astype(int).to_numpy()

    X_train_lex = np.asarray([extract_url_features(u) for u in train_df["url"]], dtype=np.float32)
    X_val_lex = np.asarray([extract_url_features(u) for u in val_df["url"]], dtype=np.float32)
    X_test_lex = np.asarray([extract_url_features(u) for u in test_df["url"]], dtype=np.float32)

    # Regularized shallow LightGBM to prevent depth-memorization of `/login` or path length
    gbm = LGBMClassifier(
        n_estimators=160, learning_rate=0.045, max_depth=5, num_leaves=15,
        min_child_samples=60, reg_alpha=2.5, reg_lambda=8.0,
        subsample=0.8, colsample_bytree=0.75, subsample_freq=1,
        class_weight="balanced", random_state=seed, n_jobs=2, verbose=-1
    )
    gbm.fit(X_train_lex, y_train)

    # Host-focused regularized char n-grams (avoids overfitting `/login` suffix paths)
    char_host_pipe = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=5, max_features=35_000, sublinear_tf=True)),
        ("clf", LogisticRegression(C=0.35, class_weight="balanced", max_iter=1000, solver="liblinear", random_state=seed)),
    ])
    char_host_pipe.fit(train_df["url"].map(_host_string), y_train)

    # Separate pretrained URLBERT-tiny-v4 ONNX INT8 channel (local offline inference)
    urlbert_dir = artifact_path.parent / "track_b_urlbert_onnx"
    urlbert_bundle = _load_urlbert({"urlbert_dir": str(urlbert_dir), "urlbert_rel": urlbert_dir.name})
    has_urlbert = urlbert_bundle is not None
    stacker_components = ["lexical_gbm", "char_ngram"] + (["url_transformer"] if has_urlbert else [])

    # Split val domains cleanly: first half fits bounded stacker weights, second half calibrates FPR threshold
    val_doms_shuf = val_df["domain"].drop_duplicates().sample(frac=1.0, random_state=seed + 5).tolist()
    val_half = set(val_doms_shuf[: len(val_doms_shuf) // 2])
    st_mask = val_df["domain"].isin(val_half).to_numpy()
    if st_mask.sum() >= 200 and (~st_mask).sum() >= 200:
        st_df, cal_df = val_df[st_mask].reset_index(drop=True), val_df[~st_mask].reset_index(drop=True)
        X_st_lex, y_st = X_val_lex[st_mask], y_val[st_mask]
        X_cal_lex, y_cal = X_val_lex[~st_mask], y_val[~st_mask]
    else:
        st_df, cal_df = val_df, val_df
        X_st_lex, y_st = X_val_lex, y_val
        X_cal_lex, y_cal = X_val_lex, y_val

    def _pair_logits(lex_arr, urls):
        hosts = [(_host_string(u)) for u in urls]
        raw_cols = [
            gbm.predict_proba(lex_arr)[:, 1],
            char_host_pipe.predict_proba(hosts)[:, 1],
        ]
        if has_urlbert:
            raw_cols.append(_score_urlbert_batch(urlbert_bundle, list(urls)))
        clipped = [np.clip(c, 0.02, 0.98) for c in raw_cols]
        return np.column_stack([np.log(c / (1.0 - c)) for c in clipped])

    from scipy.optimize import minimize
    X_st_meta = _pair_logits(X_st_lex, st_df["url"])
    n_c = X_st_meta.shape[1]

    def _tb_nll(params):
        w, b = params[:n_c], params[n_c]
        z = np.clip(X_st_meta @ w + b, -25.0, 25.0)
        return float(np.mean(np.logaddexp(0.0, z) - y_st * z) + 0.05 * np.sum(w * w))

    opt = minimize(
        _tb_nll,
        x0=np.array([1.0, 1.0, 0.65, 0.0][: n_c + 1] if n_c == 3 else [0.8] * n_c + [0.0], dtype=float),
        method="L-BFGS-B",
        bounds=([(0.35, 2.2), (0.35, 2.2), (0.20, 0.95)] if n_c == 3 else [(0.25, 2.2)] * n_c) + [(-5.0, 5.0)],
    )
    stacker = LogisticRegression(C=0.25, random_state=seed)
    stacker.classes_ = np.array([0, 1])
    stacker.coef_ = opt.x[:n_c].reshape(1, -1)
    stacker.intercept_ = np.array([float(opt.x[n_c])])

    val_scores = stacker.predict_proba(_pair_logits(X_cal_lex, cal_df["url"]))[:, 1]
    test_scores = stacker.predict_proba(_pair_logits(X_test_lex, test_df["url"]))[:, 1]
    urlbert_test_roc = float(roc_auc_score(y_test, _score_urlbert_batch(urlbert_bundle, test_df["url"].tolist()))) if has_urlbert else None

    tau_1pct, info_1pct = threshold_at_fpr(y_cal, val_scores, 0.01)
    tau_safe = float(max(tau_1pct, 0.65)) if roc_auc_score(y_cal, val_scores) > 0.85 else float(tau_1pct)
    res_1pct = recall_at_threshold(y_test, test_scores, tau_safe)
    roc = float(roc_auc_score(y_test, test_scores))
    ap = float(average_precision_score(y_test, test_scores))

    bundle = {
        "format": 3,
        "uses_logit_stack": True,
        "gbm": gbm,
        "char_host_pipe": char_host_pipe,
        "stacker": stacker,
        "lexical_names": URL_LEXICAL_NAMES,
        "has_url_transformer": has_urlbert,
        "urlbert_dir": str(urlbert_dir.resolve()) if has_urlbert else None,
        "urlbert_rel": urlbert_dir.name if has_urlbert else None,
        "stacker_components": stacker_components,
        "threshold": float(tau_safe),
        "review_threshold": float(max(0.45, tau_safe * 0.65)),
    }
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, artifact_path, compress=3)

    report = {
        "counts": {
            "train": int(len(train_df)), "val": int(len(val_df)), "test": int(len(test_df)),
            "test_pos": int(y_test.sum()), "test_neg": int((1 - y_test).sum()),
        },
        "sources": train_df["source"].value_counts().to_dict(),
        "roc_auc": roc,
        "pr_auc": ap,
        "has_url_transformer": has_urlbert,
        "urlbert_test_roc_auc": urlbert_test_roc,
        "stacker_components": stacker_components,
        "stacker_weights": {c: round(float(w), 4) for c, w in zip(stacker_components, stacker.coef_[0])},
        "calibration_1pct": info_1pct,
        "test_at_threshold": res_1pct,
        "model_sha256": sha256_file(str(artifact_path)),
    }
    write_manifest(str(report_path), report)
    print(f"Track B URL v3 trained! ROC-AUC={roc:.4f}, PR-AUC={ap:.4f}, Recall={res_1pct['recall']:.4f}, Test FPR={res_1pct['fpr']:.4f}, tau={tau_safe:.3f}, urlbert_auc={urlbert_test_roc}")
    return report


def _load_urlbert(bundle: dict):
    """Load local offline URLBERT-tiny-v4 ONNX INT8 model (separate Track-B URL transformer)."""
    if "_urlbert_cache" in bundle:
        return bundle["_urlbert_cache"]
    raw_dir = bundle.get("urlbert_dir")
    rel = bundle.get("urlbert_rel") or "track_b_urlbert_onnx"
    candidates = ([Path(raw_dir)] if raw_dir else []) + [Path(__file__).resolve().parents[2] / "artifacts" / rel]
    udir = next((p for p in candidates if p.exists()), None)
    if udir is None:
        return None
    onnx_path = udir / "model_int8.onnx"
    if not onnx_path.exists():
        onnx_path = udir / "model.onnx"
    if not onnx_path.exists():
        return None
    import json
    import os
    import onnxruntime as ort
    from transformers import AutoTokenizer
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    cfg_path = udir / "config.json"
    max_pos = 64
    if cfg_path.exists():
        max_pos = int(json.loads(cfg_path.read_text(encoding="utf-8")).get("max_position_embeddings", 64))
    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    opts.intra_op_num_threads = 2
    sess = ort.InferenceSession(str(onnx_path), opts, providers=["CPUExecutionProvider"])
    tok = AutoTokenizer.from_pretrained(str(udir), local_files_only=True)
    bundle["_urlbert_cache"] = {
        "session": sess,
        "tokenizer": tok,
        "input_names": {i.name for i in sess.get_inputs()},
        "max_length": max(16, max_pos),
    }
    return bundle["_urlbert_cache"]


def _score_urlbert_batch(urlbert: dict | None, urls: list[str], batch_size: int = 64) -> np.ndarray:
    if not urlbert:
        return np.full(len(urls), 0.5, dtype=float)
    tok = urlbert["tokenizer"]
    sess = urlbert["session"]
    in_names = urlbert["input_names"]
    max_len = int(urlbert.get("max_length", 64))
    out: list[float] = []
    for i in range(0, len(urls), batch_size):
        batch = [(u or "").strip()[:512] for u in urls[i : i + batch_size]]
        enc = tok(batch, padding=True, truncation=True, max_length=max_len, return_tensors="np")
        feed = {k: v.astype(np.int64) for k, v in enc.items() if k in in_names}
        logits = sess.run(None, feed)[0]
        s = logits - logits.max(axis=1, keepdims=True)
        e = np.exp(s)
        p = (e / np.maximum(e.sum(axis=1, keepdims=True), 1e-12))[:, 1]
        out.extend(p.tolist())
    return np.asarray(out, dtype=float)


def score_url_ml(bundle: dict, url: str) -> dict:
    lex = np.asarray([extract_url_features(url)], dtype=np.float32)
    p_gbm = float(bundle["gbm"].predict_proba(lex)[:, 1][0])
    if "char_host_pipe" in bundle:
        p_char = float(bundle["char_host_pipe"].predict_proba([_host_string(url)])[:, 1][0])
    else:
        p_char = float(bundle["char_pipe"].predict_proba([url])[:, 1][0])

    comps = {"lexical_gbm": round(p_gbm, 4), "char_ngram": round(p_char, 4)}
    stacker_cols = bundle.get("stacker_components") or ["lexical_gbm", "char_ngram"]
    vals = [p_gbm, p_char]

    if "url_transformer" in stacker_cols or bundle.get("has_url_transformer"):
        ub = _load_urlbert(bundle)
        p_ub = float(_score_urlbert_batch(ub, [url])[0]) if ub else 0.5
        comps["url_transformer"] = round(p_ub, 4)
        if "url_transformer" in stacker_cols:
            vals.append(p_ub)

    if bundle.get("uses_logit_stack"):
        meta_row = [float(np.log(np.clip(v, 0.02, 0.98) / (1.0 - np.clip(v, 0.02, 0.98)))) for v in vals]
    else:
        meta_row = vals
    p_fused = float(bundle["stacker"].predict_proba(np.array([meta_row]))[:, 1][0])

    feat_map = dict(zip(bundle["lexical_names"], lex[0].tolist()))
    reasons = []
    if feat_map.get("has_ip"): reasons.append("Direct IP address hostname")
    if feat_map.get("has_punycode"): reasons.append("Punycode/IDN homoglyph hostname")
    if feat_map.get("open_redirect_param"): reasons.append("External open-redirect target inside query parameter")
    if feat_map.get("brand_spoof_host") or feat_map.get("brand_in_subdomain"):
        reasons.append("Target brand spoofed inside unauthorized domain")
    if feat_map.get("risky_tld"): reasons.append("High-abuse top-level domain")
    if feat_map.get("auth_plus_host_risk"): reasons.append("Credential lure path combined with risky host features")
    if feat_map.get("subdomain_depth", 0) >= 3: reasons.append(f"Deep subdomain nesting ({int(feat_map['subdomain_depth'])})")
    if feat_map.get("host_entropy", 0) >= 3.8: reasons.append(f"High domain entropy ({feat_map['host_entropy']:.2f})")

    return {
        "ml_score": round(p_fused, 4),
        "components": comps,
        "threshold": round(float(bundle["threshold"]), 4),
        "review_threshold": round(float(bundle.get("review_threshold", bundle["threshold"] * 0.65)), 4),
        "ml_reasons": reasons,
        "lexical_features": {k: round(v, 3) for k, v in feat_map.items()},
    }


def main(argv=None) -> int:
    import argparse
    p = argparse.ArgumentParser(description="Train De-confounded Track B URL model")
    p.add_argument("--raw-dir", default="data/raw")
    p.add_argument("--artifact", default="artifacts/track_b_url.joblib")
    p.add_argument("--report", default="artifacts/track_b_url.json")
    p.add_argument("--seed", type=int, default=13)
    args = p.parse_args(argv)
    train_track_b(Path(args.raw_dir), Path(args.artifact), Path(args.report), seed=args.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
