"""URL-only feature extraction and conservative phishing inference.

Important: URL text alone cannot establish that a site is trustworthy or malicious.
The model returns SAFE / REVIEW / HIGH RISK bands; REVIEW is intentional.
"""
import os
import re
import math
import ipaddress
from collections import Counter
from urllib.parse import urlparse, unquote

import joblib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "models", "phishing_url_model.joblib")
MODEL = None
MODEL_ERROR = None

# Suspicious terms are counted separately for host and path/query. Their mere
# presence is weak evidence and is never enough to label a URL HIGH RISK.
SUSPICIOUS_TERMS = {
    "login", "verify", "verification", "secure", "account", "update",
    "password", "wallet", "confirm", "support", "billing", "signin",
    "banking", "authenticate", "recover", "unlock", "gift", "prize",
    "free", "claim", "reset", "webscr", "password-reset",
}

FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "query_length",
    "fragment_length", "dot_count", "hyphen_count", "at_count",
    "digit_count", "letter_count", "special_count", "subdomain_count",
    "https_flag", "ip_host_flag", "punycode_flag", "percent_encoded_count",
    "double_slash_path_flag", "suspicious_token_count", "suspicious_token_flag",
    "hostname_entropy", "path_depth", "port_flag", "numeric_ratio",
    "domain_label_count", "suspicious_host_token_count",
    "suspicious_path_token_count", "host_digit_ratio", "has_userinfo_flag",
    "encoded_slash_flag", "multiple_at_flag",
]


def _entropy(value):
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((count / n) * math.log2(count / n) for count in counts.values())


def _safe_parse(raw):
    candidate = raw if "://" in raw else "http://" + raw
    try:
        parsed = urlparse(candidate)
        # Accessing .port can raise ValueError for malformed ports.
        port = parsed.port
        host = (parsed.hostname or "").lower().rstrip(".")
        return parsed, host, port
    except (ValueError, UnicodeError):
        return urlparse("http://invalid.invalid"), "", None


def extract_features(url):
    raw = str(url or "").strip()
    parsed, host, port = _safe_parse(raw)
    path = unquote(parsed.path or "")
    query = unquote(parsed.query or "")
    host_tokens = re.findall(r"[a-z0-9]+", host)
    path_tokens = re.findall(r"[a-z0-9]+", path + " " + query)
    all_tokens = re.findall(r"[a-z0-9]+", raw.lower())
    suspicious_host = sum(token in SUSPICIOUS_TERMS for token in host_tokens)
    suspicious_path = sum(token in SUSPICIOUS_TERMS for token in path_tokens)
    suspicious_total = sum(token in SUSPICIOUS_TERMS for token in all_tokens)

    try:
        ip_flag = int(bool(host) and ipaddress.ip_address(host) is not None)
    except ValueError:
        ip_flag = 0

    labels = [part for part in host.split(".") if part]
    digits = sum(char.isdigit() for char in raw)
    letters = sum(char.isalpha() for char in raw)
    special = sum(not char.isalnum() for char in raw)
    host_digits = sum(char.isdigit() for char in host)
    userinfo_flag = int(bool(parsed.username or parsed.password))
    at_count = raw.count("@")

    return {
        "url_length": len(raw),
        "hostname_length": len(host),
        "path_length": len(path),
        "query_length": len(parsed.query),
        "fragment_length": len(parsed.fragment),
        "dot_count": raw.count("."),
        "hyphen_count": raw.count("-"),
        "at_count": at_count,
        "digit_count": digits,
        "letter_count": letters,
        "special_count": special,
        "subdomain_count": max(0, len(labels) - 2),
        "https_flag": int(parsed.scheme.lower() == "https"),
        "ip_host_flag": ip_flag,
        "punycode_flag": int("xn--" in host),
        "percent_encoded_count": raw.count("%"),
        "double_slash_path_flag": int("//" in path),
        "suspicious_token_count": suspicious_total,
        "suspicious_token_flag": int(suspicious_total > 0),
        "hostname_entropy": round(_entropy(host), 5),
        "path_depth": len([part for part in path.split("/") if part]),
        "port_flag": int(port is not None and port not in (80, 443)),
        "numeric_ratio": round(digits / max(1, len(raw)), 5),
        "domain_label_count": len(labels),
        "suspicious_host_token_count": suspicious_host,
        "suspicious_path_token_count": suspicious_path,
        "host_digit_ratio": round(host_digits / max(1, len(host)), 5),
        "has_userinfo_flag": userinfo_flag,
        "encoded_slash_flag": int(bool(re.search(r"%2f|%5c", raw, re.I))),
        "multiple_at_flag": int(at_count > 1),
    }


def heuristic_analysis(url):
    """Only strong URL-structure signals contribute; HTTPS absence/keywords do not."""
    features = extract_features(url)
    score = 0
    reasons = []

    rules = [
        (features["ip_host_flag"] == 1, 35, "The hostname is a raw IP address."),
        (features["has_userinfo_flag"] == 1, 35, "The URL contains embedded user information."),
        (features["multiple_at_flag"] == 1, 30, "The URL contains multiple @ characters."),
        (features["punycode_flag"] == 1, 20, "The hostname uses punycode encoding; inspect for lookalike characters."),
        (features["port_flag"] == 1, 15, "The URL uses a non-standard port."),
        (features["subdomain_count"] >= 4, 15, "The hostname has an unusually deep subdomain chain."),
        (features["hostname_length"] > 55, 15, "The hostname is unusually long."),
        (features["encoded_slash_flag"] == 1, 10, "The URL contains encoded path separators."),
    ]
    for active, points, reason in rules:
        if active:
            score += points
            reasons.append(reason)

    score = min(100, score)
    if not reasons:
        reasons = ["No strong URL-structure warning was detected; this does not prove the site is safe."]
    return {"score": score, "reasons": reasons, "features": features}


def _load_model():
    global MODEL, MODEL_ERROR
    if MODEL is not None:
        return MODEL
    if not os.path.exists(MODEL_PATH):
        MODEL_ERROR = "Model artifact not found. Run: python train_model.py --fetch-uci"
        return None
    try:
        artifact = joblib.load(MODEL_PATH)
        if isinstance(artifact, dict) and "model" in artifact:
            MODEL = artifact
        else:
            # Legacy model compatibility is intentionally limited: feature count
            # mismatch is caught by predict_phishing and returns unavailable.
            MODEL = {"model": artifact, "feature_names": FEATURE_NAMES,
                     "version": "legacy", "thresholds": {"safe_max": 0.15, "high_risk_min": 0.80}}
        MODEL_ERROR = None
        return MODEL
    except Exception as exc:
        MODEL_ERROR = f"Model could not be loaded: {type(exc).__name__}"
        return None


def predict_phishing(url):
    artifact = _load_model()
    if not artifact:
        return {"available": False, "reason": MODEL_ERROR}

    try:
        import pandas as pd
        features = extract_features(url)
        expected = artifact.get("feature_names", FEATURE_NAMES)
        row = pd.DataFrame([[features[name] for name in expected]], columns=expected)
        model = artifact["model"]
        probabilities = model.predict_proba(row)[0]
        classes = list(model.classes_)
        if 1 not in classes:
            raise ValueError("The loaded model has no phishing class (1).")
        probability = float(probabilities[classes.index(1)])

        thresholds = artifact.get("thresholds", {})
        safe_max = float(thresholds.get("safe_max", 0.15))
        high_min = float(thresholds.get("high_risk_min", 0.80))
        if probability >= high_min:
            verdict = "HIGH RISK"
        elif probability <= safe_max:
            verdict = "LOWER RISK"
        else:
            verdict = "REVIEW"

        return {
            "available": True,
            "probability": probability,
            "verdict": verdict,
            "model_version": artifact.get("version", "trained-model"),
            "note": "URL-only estimate; not a guarantee of safety. Verify the domain independently.",
        }
    except Exception as exc:
        return {"available": False, "reason": f"Inference unavailable: {type(exc).__name__}"}
