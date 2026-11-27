"""SafeLink server-side heuristic phishing & URL anatomy engine.

Replicates the 12-point zero-click heuristic checks from ``analyzer.js`` on
the backend with strict input validation and zero outbound network activity.
All verdicts are explicitly marked as heuristic-based estimates rather than
verified phishing intelligence.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048

MULTI_PART_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "co.in", "net.in", "org.in", "ac.in", "gov.in",
    "com.au", "net.au", "org.au", "edu.au",
    "co.jp", "ne.jp", "or.jp",
    "com.br", "com.mx", "co.za", "com.sg", "co.nz",
})

HIGH_RISK_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link",
    "work", "zip", "mov", "country", "kim", "cricket", "science",
    "party", "review", "bid", "stream", "download", "racing", "loan",
    "win", "vip", "icu", "buzz", "rest", "cam",
})

URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly",
    "s.id", "t.ly", "v.gd", "clck.ru",
})

PROTECTED_BRANDS: list[dict[str, Any]] = [
    {"name": "PayPal", "domains": ["paypal.com", "paypal.me"], "tokens": ["paypal"]},
    {"name": "Google", "domains": ["google.com", "accounts.google.com", "googleapis.com"], "tokens": ["google", "gmail", "youtube"]},
    {"name": "Microsoft", "domains": ["microsoft.com", "live.com", "outlook.com", "microsoftonline.com", "office.com"], "tokens": ["microsoft", "microsoftonline", "office365", "outlook", "onedrive"]},
    {"name": "Apple", "domains": ["apple.com", "icloud.com"], "tokens": ["apple", "icloud", "appleid"]},
    {"name": "Amazon", "domains": ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"], "tokens": ["amazon", "aws"]},
    {"name": "Netflix", "domains": ["netflix.com"], "tokens": ["netflix"]},
    {"name": "Meta", "domains": ["facebook.com", "instagram.com", "whatsapp.com", "meta.com"], "tokens": ["facebook", "instagram", "whatsapp"]},
    {"name": "GitHub", "domains": ["github.com", "githubusercontent.com"], "tokens": ["github"]},
    {"name": "Binance", "domains": ["binance.com"], "tokens": ["binance"]},
    {"name": "Coinbase", "domains": ["coinbase.com"], "tokens": ["coinbase"]},
    {"name": "Chase", "domains": ["chase.com"], "tokens": ["chase"]},
    {"name": "State Bank of India", "domains": ["onlinesbi.sbi", "sbi.co.in"], "tokens": ["onlinesbi", "sbi"]},
    {"name": "HDFC Bank", "domains": ["hdfcbank.com"], "tokens": ["hdfcbank", "hdfc"]},
    {"name": "Dropbox", "domains": ["dropbox.com"], "tokens": ["dropbox"]},
    {"name": "LinkedIn", "domains": ["linkedin.com"], "tokens": ["linkedin"]},
    {"name": "Cloudflare", "domains": ["cloudflare.com"], "tokens": ["cloudflare"]},
]

PHISHING_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "account",
    "update", "billing", "payment", "confirm", "suspend", "suspended",
    "urgent", "security", "alert", "wallet", "kyc", "otp", "password",
    "unlock", "recover", "webscr", "auth", "credential", "invoice",
]

DANGEROUS_SCHEMES = ("javascript:", "data:", "vbscript:")
EXPLICIT_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
PERCENT_ENCODED_RE = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)
HEX_IP_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
INT_IP_RE = re.compile(r"^\d{8,12}$")

ANALYSIS_METADATA: dict[str, Any] = {
    "engine": "SafeLink Heuristic Engine v1.0",
    "analysisType": "heuristic",
    "verifiedIntelligence": False,
    "threatFeedChecked": False,
    "activeUrlFetch": False,
    "classificationLabel": "Heuristic Risk Estimate (Unverified)",
    "disclaimer": (
        "Heuristic-based risk analysis only (lexical, structural, and brand-similarity rules). "
        "This result is NOT verified against external phishing blocklists or live threat intelligence feeds."
    ),
}


def levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    m, n = len(a), len(b)
    if m == 0:
        return n
    if n == 0:
        return m
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m + 1):
        dp[i][0] = i
    for j in range(n + 1):
        dp[0][j] = j
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
    return dp[m][n]


def normalize_lookalike(value: str) -> str:
    """Normalize common leetspeak/character substitutions for brand comparison."""
    return (
        value.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    entropy = 0.0
    length = len(value)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def is_ipv4(host: str) -> bool:
    """Return True if host is a dotted-quad IPv4 address."""
    parts = host.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            return False
        if not (0 <= int(part) <= 255):
            return False
    return True


def is_ip_like_host(host: str) -> bool:
    """Return True for IPv4, IPv6, hex, or integer IP host representations."""
    if not host:
        return False
    clean = host.strip("[]")
    if is_ipv4(clean):
        return True
    if HEX_IP_RE.match(clean) or INT_IP_RE.match(clean):
        return True
    if ":" in clean:
        return True
    return False


def split_domain_parts(hostname: str) -> tuple[str, str, str]:
    """Split a hostname into (subdomain, registered_domain, tld)."""
    if not hostname or is_ip_like_host(hostname):
        return "", hostname or "", ""
    labels = [lbl for lbl in hostname.lower().split(".") if lbl]
    if len(labels) <= 1:
        return "", hostname, labels[0] if labels else ""
    last_two = ".".join(labels[-2:])
    if len(labels) >= 3 and last_two in MULTI_PART_SUFFIXES:
        return ".".join(labels[:-3]), ".".join(labels[-3:]), last_two
    return ".".join(labels[:-2]), last_two, labels[-1]


def has_non_ascii(value: str) -> bool:
    """Return True if any character has code point > 127."""
    return any(ord(ch) > 127 for ch in value)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def parse_input_url(raw_input: Any) -> dict[str, Any]:
    """Validate and parse a submitted URL strictly without any network calls."""
    if not isinstance(raw_input, str):
        return {"error": "URL must be a string."}

    trimmed = raw_input.strip()
    if not trimmed:
        return {"error": "Please enter a URL to scan."}
    if len(trimmed) > MAX_URL_LENGTH:
        return {"error": f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."}
    if _has_control_chars(trimmed):
        return {"error": "URL contains invalid control characters."}
    if any(ch.isspace() for ch in trimmed):
        return {"error": "URLs cannot contain spaces. Remove whitespace and try again."}

    lower = trimmed.lower()
    for scheme_prefix in DANGEROUS_SCHEMES:
        if lower.startswith(scheme_prefix):
            return {
                "dangerous_scheme": scheme_prefix.rstrip(":"),
                "raw": trimmed,
            }

    has_explicit_scheme = bool(EXPLICIT_SCHEME_RE.match(trimmed))
    candidate = trimmed if has_explicit_scheme else f"https://{trimmed}"

    try:
        parsed = urlsplit(candidate)
        hostname = (parsed.hostname or "").lower()
        port = parsed.port  # Validates integer range 0..65535
    except ValueError:
        return {"error": "Invalid URL format. Check syntax and try again."}

    if not parsed.scheme or not hostname:
        return {"error": "Please enter a valid domain or full URL (e.g., https://example.com)."}

    if "." not in hostname and not is_ip_like_host(hostname) and hostname != "localhost":
        return {"error": "Please enter a valid domain or full URL (e.g., https://example.com)."}

    # Reject malformed consecutive dots like example..com
    if not is_ip_like_host(hostname) and any(lbl == "" for lbl in hostname.split(".")):
        return {"error": "Invalid URL format. Check domain syntax and try again."}

    path = parsed.path or "/"
    normalized = urlunsplit((parsed.scheme.lower(), parsed.netloc, path, parsed.query, parsed.fragment))

    return {
        "raw": trimmed,
        "normalized": normalized,
        "has_explicit_scheme": has_explicit_scheme,
        "parsed": parsed,
        "hostname": hostname,
        "port": port,
        "path": path,
    }


def detect_brand_spoofing(
    hostname: str,
    registered_domain: str,
    subdomain: str,
    full_path_and_query: str,
    username: str | None,
) -> dict[str, Any]:
    """Check for official brand match, decoy prefixes, combo domains, or typosquatting."""
    host_lower = hostname.lower()
    reg_lower = registered_domain.lower()
    reg_root = reg_lower.split(".")[0] if reg_lower else ""
    reg_normalized = normalize_lookalike(reg_root)
    decoy_text = f"{subdomain} {username or ''}".lower()

    for brand in PROTECTED_BRANDS:
        is_official = any(
            host_lower == d or host_lower.endswith(f".{d}") or reg_lower == d
            for d in brand["domains"]
        )
        if is_official:
            return {"matched": False, "officialBrand": brand["name"]}

        for token in brand["tokens"]:
            if token in decoy_text:
                return {
                    "matched": True,
                    "brand": brand["name"],
                    "reason": f'Uses "{token}" as a decoy prefix while actual registered domain is "{registered_domain}".',
                    "severity": "fail",
                    "points": 30,
                }

            if token in reg_root or token in reg_normalized:
                return {
                    "matched": True,
                    "brand": brand["name"],
                    "reason": f'Domain "{registered_domain}" embeds "{brand["name"]}" keyword outside official domains.',
                    "severity": "fail",
                    "points": 28,
                }

            segments = [s for s in reg_root.split("-") if len(s) >= 3]
            for seg in [reg_root, reg_normalized, *segments]:
                if len(token) >= 5 and len(seg) >= 4:
                    dist = levenshtein(seg, token)
                    if 0 < dist <= 2:
                        return {
                            "matched": True,
                            "brand": brand["name"],
                            "reason": f'Lookalike typosquatting detected: "{seg}" closely resembles "{token}".',
                            "severity": "fail",
                            "points": 28,
                        }

        lower_path_query = full_path_and_query.lower()
        for token in brand["tokens"]:
            if len(token) >= 5 and token in lower_path_query:
                return {
                    "matched": True,
                    "brand": brand["name"],
                    "reason": f'Mentions "{brand["name"]}" in URL path/query while hosted on unrelated domain "{registered_domain}".',
                    "severity": "warn",
                    "points": 14,
                }

    return {"matched": False}


def _build_metadata() -> dict[str, Any]:
    return dict(ANALYSIS_METADATA)


def analyze_url(raw_input: Any) -> dict[str, Any]:
    """Run zero-click 12-point heuristic URL analysis without fetching the target."""
    parsed_result = parse_input_url(raw_input)
    if "error" in parsed_result:
        return {"ok": False, "error": parsed_result["error"]}

    analyzed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    if "dangerous_scheme" in parsed_result:
        scheme_name = parsed_result["dangerous_scheme"]
        raw = parsed_result["raw"]
        return {
            "ok": True,
            "url": raw,
            "normalizedUrl": raw,
            "score": 98,
            "verdict": "Phishing / Malicious",
            "verdictLevel": "danger",
            "summary": (
                f'Executable "{scheme_name}:" URI detected. Never open links that execute inline scripts or payloads.'
            ),
            "recommendation": (
                "Block immediately. Executable URI schemes are commonly used for XSS, payload injection, and credential theft."
            ),
            "analyzedAt": analyzed_at,
            "analysisType": "heuristic",
            "verifiedIntelligence": False,
            "analysisMetadata": _build_metadata(),
            "anatomy": {
                "scheme": f"{scheme_name}:",
                "userinfo": "None",
                "subdomain": "N/A",
                "registeredDomain": "Inline Payload",
                "tld": "N/A",
                "port": "N/A",
                "path": raw[:80],
                "query": "None",
            },
            "checks": [
                {
                    "name": "Executable URI Scheme",
                    "status": "fail",
                    "detail": f'Uses dangerous "{scheme_name}:" scheme instead of HTTP/HTTPS.',
                }
            ],
        }

    parsed = parsed_result["parsed"]
    raw = parsed_result["raw"]
    normalized = parsed_result["normalized"]
    has_explicit_scheme = parsed_result["has_explicit_scheme"]
    hostname = parsed_result["hostname"]
    port = parsed_result["port"]
    path = parsed_result["path"]

    scheme = parsed.scheme.lower()
    subdomain, registered_domain, tld = split_domain_parts(hostname)
    search = f"?{parsed.query}" if parsed.query else ""
    hash_part = f"#{parsed.fragment}" if parsed.fragment else ""
    full_path_and_query = f"{path}{search}{hash_part}"

    checks: list[dict[str, str]] = []
    score = 0

    # 1. Transport Security
    if not has_explicit_scheme:
        score += 4
        checks.append({
            "name": "Transport Protocol",
            "status": "warn",
            "detail": "No protocol specified; defaulted to HTTPS for inspection. Verify the original link uses HTTPS.",
        })
    elif scheme != "https":
        score += 18
        checks.append({
            "name": "Transport Protocol",
            "status": "fail",
            "detail": f'Insecure "{scheme.upper()}" protocol detected. Traffic is unencrypted and prone to interception.',
        })
    else:
        checks.append({
            "name": "Transport Protocol",
            "status": "pass",
            "detail": "Uses HTTPS encryption (note: attackers can still obtain SSL certs, so check other signals).",
        })

    # 2. IP Address Hostname Check
    if is_ip_like_host(hostname):
        score += 32
        checks.append({
            "name": "IP Address Host",
            "status": "fail",
            "detail": f"Uses raw or obfuscated IP address ({hostname}) instead of a registered domain name.",
        })
    else:
        checks.append({
            "name": "IP Address Host",
            "status": "pass",
            "detail": "Uses a standard domain name rather than a raw IP literal.",
        })

    # 3. Homograph / Punycode & Unicode Confusables
    username = parsed.username or ""
    has_punycode = any(lbl.startswith("xn--") for lbl in hostname.split(".")) or (
        bool(username) and any(lbl.startswith("xn--") for lbl in username.lower().split("."))
    )
    has_raw_unicode = has_non_ascii(raw)
    if has_punycode or has_raw_unicode:
        score += 34
        checks.append({
            "name": "IDN / Homograph Guard",
            "status": "fail",
            "detail": (
                'Punycode label ("xn--") detected — frequent vector for lookalike homograph spoofing.'
                if has_punycode
                else "Non-ASCII / confusable Unicode characters detected in URL."
            ),
        })
    else:
        checks.append({
            "name": "IDN / Homograph Guard",
            "status": "pass",
            "detail": "Pure ASCII hostname with no Punycode or mixed-script homoglyph anomalies.",
        })

    # 4. Userinfo '@' Credential Masking
    if parsed.username or parsed.password or "@" in raw:
        score += 30
        checks.append({
            "name": '"@" Credential Trap',
            "status": "fail",
            "detail": f'Contains "@" userinfo ({parsed.username or "prefix"}) which masks the true destination host "{hostname}".',
        })
    else:
        checks.append({
            "name": '"@" Credential Trap',
            "status": "pass",
            "detail": 'No "@" authority obfuscation present.',
        })

    # 5. Brand Impersonation & Typosquatting
    brand_result = detect_brand_spoofing(
        hostname, registered_domain, subdomain, full_path_and_query, parsed.username
    )
    if brand_result.get("matched"):
        score += brand_result["points"]
        checks.append({
            "name": "Brand Impersonation",
            "status": brand_result["severity"],
            "detail": brand_result["reason"],
        })
    else:
        official_brand = brand_result.get("officialBrand")
        checks.append({
            "name": "Brand Impersonation",
            "status": "pass",
            "detail": (
                f"Matches official {official_brand} domain."
                if official_brand
                else "No impersonation or typosquatting of monitored brands detected."
            ),
        })

    # 6. High-Risk TLD Intelligence
    if tld and tld in HIGH_RISK_TLDS:
        score += 20
        checks.append({
            "name": "TLD Reputation",
            "status": "fail",
            "detail": f'Top-level domain ".{tld}" is heavily abused in disposable phishing campaigns.',
        })
    else:
        checks.append({
            "name": "TLD Reputation",
            "status": "pass",
            "detail": f'Standard TLD ".{tld}" without elevated abuse classification.' if tld else "IP-based host (no TLD).",
        })

    # 7. URL Shortener / Obfuscated Redirector
    if registered_domain in URL_SHORTENERS:
        score += 24
        checks.append({
            "name": "URL Shortener",
            "status": "warn",
            "detail": f'Uses link shortener "{registered_domain}", hiding the final destination from pre-click inspection.',
        })
    else:
        checks.append({
            "name": "URL Shortener",
            "status": "pass",
            "detail": "Direct destination URL (not masked behind a public link shortener).",
        })

    # 8. Subdomain Nesting & Hyphen Anomaly
    sub_labels = [lbl for lbl in subdomain.split(".") if lbl] if subdomain else []
    hyphen_count = hostname.count("-")
    if len(sub_labels) >= 3 or hyphen_count >= 3:
        score += 16
        checks.append({
            "name": "Subdomain & Hyphen Depth",
            "status": "warn",
            "detail": (
                f"Unusual host complexity ({len(sub_labels)} subdomain levels, {hyphen_count} hyphens) "
                "often used to mimic legit URLs."
            ),
        })
    else:
        plural = "" if len(sub_labels) == 1 else "s"
        checks.append({
            "name": "Subdomain & Hyphen Depth",
            "status": "pass",
            "detail": f"Clean hostname structure ({len(sub_labels)} subdomain level{plural}).",
        })

    # 9. Phishing Urgency & Credential Keywords
    lower_url_body = f"{hostname}{full_path_and_query}".lower()
    matched_keywords = [kw for kw in PHISHING_KEYWORDS if kw in lower_url_body]
    official_brand = brand_result.get("officialBrand")
    if len(matched_keywords) >= 2 and not official_brand:
        score += 16
        checks.append({
            "name": "Phishing Lure Keywords",
            "status": "warn",
            "detail": f"Multiple sensitive lure tokens found: {', '.join(matched_keywords[:4])}.",
        })
    elif len(matched_keywords) == 1 and not official_brand and score >= 15:
        score += 8
        checks.append({
            "name": "Phishing Lure Keywords",
            "status": "warn",
            "detail": f'Contains credential/action keyword "{matched_keywords[0]}" alongside other risk signals.',
        })
    else:
        checks.append({
            "name": "Phishing Lure Keywords",
            "status": "pass",
            "detail": "No suspicious combination of credential-harvesting urgency keywords.",
        })

    # 10. Non-Standard Port Check
    if port is not None and str(port) not in ("443", "80"):
        score += 18
        checks.append({
            "name": "Network Port Check",
            "status": "fail",
            "detail": f'Specifies non-standard port ":{port}" — unusual for legitimate consumer web portals.',
        })
    else:
        checks.append({
            "name": "Network Port Check",
            "status": "pass",
            "detail": "Uses standard default web port.",
        })

    # 11. Shannon Entropy (Random / DGA Host Detection)
    domain_root = registered_domain.split(".")[0] if registered_domain else hostname
    entropy = shannon_entropy(domain_root)
    if len(domain_root) >= 12 and entropy >= 3.7:
        score += 14
        checks.append({
            "name": "Domain Entropy Analysis",
            "status": "warn",
            "detail": f"High character randomness (entropy {entropy:.2f}) consistent with auto-generated domains.",
        })
    else:
        checks.append({
            "name": "Domain Entropy Analysis",
            "status": "pass",
            "detail": f'Normal lexical entropy ({entropy:.2f}) for domain root "{domain_root}".',
        })

    # 12. Length & Percent-Encoding Obfuscation
    encoded_matches = len(PERCENT_ENCODED_RE.findall(full_path_and_query))
    if len(normalized) > 115 or encoded_matches >= 5:
        score += 12
        checks.append({
            "name": "Length & Encoding Check",
            "status": "warn",
            "detail": (
                f"Long or heavily encoded URL ({len(normalized)} chars, {encoded_matches} %xx tokens) "
                "may conceal redirect payloads."
            ),
        })
    else:
        checks.append({
            "name": "Length & Encoding Check",
            "status": "pass",
            "detail": f"Concise URL length ({len(normalized)} chars) with minimal percent encoding.",
        })

    clamped_score = max(0, min(100, round(score)))
    verdict = "Likely Safe"
    verdict_level = "safe"
    summary = "No major phishing indicators were detected in this link’s structure or domain."
    recommendation = "Still verify the sender context before entering passwords or sensitive personal information."

    if clamped_score >= 65:
        verdict = "High Risk Phishing"
        verdict_level = "danger"
        summary = "Strong phishing or deception signals detected. Do not open this link or submit credentials."
        recommendation = "Do NOT click or sign in. Close the message, report the sender, and navigate directly via an official bookmark."
    elif clamped_score >= 28:
        verdict = "Suspicious / Caution"
        verdict_level = "warn"
        summary = "This link contains structural anomalies, obfuscation, or unverified elements that warrant caution."
        recommendation = "Avoid clicking directly. Expand shortened links or verify the destination independently through an official app."

    userinfo_display = "None"
    if parsed.username:
        userinfo_display = f"{parsed.username}{':••••' if parsed.password else ''}"

    port_display = str(port) if port is not None else ("443 (default)" if scheme == "https" else "80 (default)")

    return {
        "ok": True,
        "url": raw,
        "normalizedUrl": normalized,
        "score": clamped_score,
        "verdict": verdict,
        "verdictLevel": verdict_level,
        "summary": summary,
        "recommendation": recommendation,
        "analyzedAt": analyzed_at,
        "analysisType": "heuristic",
        "verifiedIntelligence": False,
        "analysisMetadata": _build_metadata(),
        "anatomy": {
            "scheme": scheme.upper(),
            "userinfo": userinfo_display,
            "subdomain": subdomain or "None",
            "registeredDomain": registered_domain or hostname,
            "tld": f".{tld}" if tld else "None",
            "port": port_display,
            "path": path,
            "query": search or "None",
        },
        "checks": checks,
    }
