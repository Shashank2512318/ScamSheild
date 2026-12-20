
import re
from datetime import datetime
from urllib.parse import urlparse, parse_qs, unquote

import cv2
import numpy as np
from rapidfuzz import fuzz


# ============================================================
# CONFIGURATION
# ============================================================

OFFICIAL_DOMAINS = {
    "hdfc": "hdfcbank.com",
    "sbi": "onlinesbi.sbi",
    "icici": "icicibank.com",
    "axis": "axisbank.com",
    "kotak": "kotak.com",
    "paytm": "paytm.com",
    "phonepe": "phonepe.com",
    "npci": "npci.org.in",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".loan",
    ".buzz", ".work", ".vip"
}

URGENT_KEYWORDS = [
    "kyc", "verify", "refund", "cashback",
    "prize", "reward", "lottery", "blocked",
    "update", "secure", "login", "account",
    "password", "urgent", "claim"
]

UPI_TRAP_WORDS = [
    "refund", "cashback", "prize",
    "reward", "lottery", "kyc", "claim"
]


# ============================================================
# QR CODE DECODER
# ============================================================

def decode_qr_image(image_bytes: bytes) -> str:
    """Decode QR code locally using OpenCV."""

    np_arr = np.frombuffer(image_bytes, np.uint8)
    img = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)

    if img is None:
        return ""

    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(img)

    return data.strip() if data else ""


# ============================================================
# DOMAIN HELPERS
# ============================================================

def _get_root_domain(host: str) -> str:
    """
    Extract registrable-looking domain.

    Note: This uses a simplified extraction method.
    It does not replace a Public Suffix List implementation.
    """

    host = host.lower().strip().split(":")[0]

    if host.startswith("www."):
        host = host[4:]

    parts = host.split(".")

    if len(parts) >= 2:
        return ".".join(parts[-2:])

    return host


def _is_ip_address(host: str) -> bool:
    """Check whether hostname is an IPv4 address."""

    return bool(
        re.fullmatch(
            r"(?:\d{1,3}\.){3}\d{1,3}",
            host
        )
    )


# ============================================================
# URL ANALYZER
# ============================================================

def analyze_url(url: str) -> dict:
    """Analyze URL structure, domain, keywords and impersonation."""

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url_to_parse = "http://" + url
    else:
        url_to_parse = url

    parsed = urlparse(url_to_parse)

    host = (parsed.hostname or "").lower()
    root_domain = _get_root_domain(host)
    full_lower = url.lower()

    score = 0
    flags = []
    comparison = None

    # --------------------------------------------------------
    # 1. Official domain detection
    # --------------------------------------------------------

    if (
        root_domain in OFFICIAL_DOMAINS.values()
        and parsed.scheme == "https"
    ):
        return {
            "input_type": "URL",
            "raw_payload": url,
            "risk_score": 5,
            "risk_level": "LOW",
            "scam_type": "Known Official Domain",
            "flags": [
                f"Root domain '{root_domain}' matches a known "
                "official public domain over HTTPS."
            ],
            "comparison": {
                "suspicious": root_domain,
                "official": root_domain
            },
            "safe_actions": [
                "Domain matches a known official public domain.",
                "Always verify the complete URL before entering "
                "passwords, OTPs or banking information."
            ]
        }

    # --------------------------------------------------------
    # 2. HTTP connection
    # --------------------------------------------------------

    if parsed.scheme == "http":
        score += 20

        flags.append(
            "Uses unencrypted HTTP instead of HTTPS."
        )

    # --------------------------------------------------------
    # 3. Raw IP address
    # --------------------------------------------------------

    if _is_ip_address(host):
        score += 45

        flags.append(
            f"Uses raw IP address '{host}' instead of "
            "a registered domain name."
        )

    # --------------------------------------------------------
    # 4. Suspicious TLD
    # --------------------------------------------------------

    for tld in SUSPICIOUS_TLDS:

        if host.endswith(tld):
            score += 30

            flags.append(
                f"Uses potentially risky domain extension "
                f"'{tld}'."
            )

            break

    # --------------------------------------------------------
    # 5. Brand impersonation
    # --------------------------------------------------------

    for brand, official in OFFICIAL_DOMAINS.items():

        if brand in full_lower and root_domain != official:

            score += 40

            flags.append(
                f"Mentions '{brand.upper()}' but root domain "
                f"is '{root_domain}', not '{official}'."
            )

            comparison = {
                "suspicious": root_domain,
                "official": official
            }

            break

        similarity = fuzz.ratio(root_domain, official)

        if (
            70 <= similarity < 100
            and root_domain != official
        ):

            score += 35

            flags.append(
                f"Possible lookalike domain: '{root_domain}' "
                f"is {similarity:.0f}% similar to '{official}'."
            )

            comparison = {
                "suspicious": root_domain,
                "official": official
            }

            break

    # --------------------------------------------------------
    # 6. Suspicious keywords
    # --------------------------------------------------------

    matched_kw = [
        kw for kw in URGENT_KEYWORDS
        if kw in full_lower
    ]

    if matched_kw:

        score += min(25, len(matched_kw) * 10)

        flags.append(
            "Contains suspicious keywords: "
            + ", ".join(matched_kw)
            + "."
        )

    # --------------------------------------------------------
    # 7. Suspicious hostname combinations
    # --------------------------------------------------------

    hostname_keywords = [
        kw for kw in URGENT_KEYWORDS
        if kw in host
    ]

    if len(hostname_keywords) >= 2:

        score += 30

        flags.append(
            "Hostname contains multiple suspicious terms: "
            + ", ".join(hostname_keywords)
            + "."
        )

    # --------------------------------------------------------
    # 8. Excessive subdomains
    # --------------------------------------------------------

    subdomain_count = max(0, len(host.split(".")) - 2)

    if subdomain_count >= 3:

        score += 15

        flags.append(
            f"Contains an unusually large number of "
            f"subdomains ({subdomain_count})."
        )

    # --------------------------------------------------------
    # FINAL SCORE
    # --------------------------------------------------------

    score = min(100, score)

    if score >= 66:
        risk_level = "HIGH"
        scam_type = "Potential Phishing / Fake KYC Link"

    elif score >= 31:
        risk_level = "MEDIUM"
        scam_type = "Suspicious Link"

    else:
        risk_level = "LOW"
        scam_type = "Low-Risk / Unknown Link"

    # --------------------------------------------------------
    # SAFE ACTIONS
    # --------------------------------------------------------

    if score >= 31:

        safe_actions = [
            "Do NOT click this link or enter bank details, PIN or OTP.",
            "Open the bank's official app or manually type its "
            "official website address.",
            "Report suspected financial cybercrime through "
            "1930 or cybercrime.gov.in."
        ]

    else:

        safe_actions = [
            "No major suspicious patterns were detected.",
            "This does not guarantee that the URL is safe.",
            "Avoid sharing sensitive information through "
            "unexpected links."
        ]

    return {
        "input_type": "URL",
        "raw_payload": url,
        "risk_score": score,
        "risk_level": risk_level,
        "scam_type": scam_type,
        "flags": flags or [
            "No strong suspicious patterns found."
        ],
        "comparison": comparison,
        "safe_actions": safe_actions
    }


# ============================================================
# UPI PAYLOAD ANALYZER
# ============================================================

def analyze_upi_payload(payload: str) -> dict:
    """Analyze UPI payment QR payload."""

    parsed = urlparse(payload)
    params = parse_qs(parsed.query)

    pa = unquote(params.get("pa", [""])[0])
    pn = unquote(params.get("pn", [""])[0])
    am = unquote(params.get("am", [""])[0])
    tn = unquote(params.get("tn", [""])[0])

    score = 0
    flags = []

    combined_text = f"{pn} {tn} {pa}".lower()

    # --------------------------------------------------------
    # 1. Refund / KYC trap wording
    # --------------------------------------------------------

    matched_traps = [
        word for word in UPI_TRAP_WORDS
        if word in combined_text
    ]

    if matched_traps:

        score += 55

        flags.append(
            "UPI payment request contains suspicious wording: "
            + ", ".join(matched_traps)
            + ". QR payment requests generally send money "
            "rather than receive refunds."
        )

    # --------------------------------------------------------
    # 2. Brand impersonation
    # --------------------------------------------------------

    for brand in OFFICIAL_DOMAINS:

        if brand in pn.lower():

            score += 30

            flags.append(
                f"Payee name '{pn}' mentions '{brand.upper()}'. "
                f"Verify that the UPI ID '{pa}' genuinely "
                "belongs to the claimed organisation."
            )

            break

    # --------------------------------------------------------
    # 3. Pre-filled amount
    # --------------------------------------------------------

    if am:

        score += 15

        flags.append(
            f"Pre-filled amount detected: ₹{am}. "
            "Verify the amount before authorising payment."
        )

    # --------------------------------------------------------
    # FINAL SCORE
    # --------------------------------------------------------

    score = min(100, score)

    if score >= 66:

        risk_level = "HIGH"
        scam_type = "Potential Fake Refund / UPI Scam"

    elif score >= 31:

        risk_level = "MEDIUM"
        scam_type = "UPI Payment Request - Verify"

    else:

        risk_level = "LOW"
        scam_type = "Standard Payment QR - Not Verified"

    # --------------------------------------------------------
    # SAFE ACTIONS
    # --------------------------------------------------------

    if score >= 66:

        safe_actions = [
            "Do not approve an unexpected payment request.",
            "You generally do not need to enter your UPI PIN "
            "to receive money.",
            "Report suspected financial cybercrime through "
            "1930 or cybercrime.gov.in."
        ]

    else:

        safe_actions = [
            f"Verify that the payee '{pn or pa}' is the "
            "person or merchant you intend to pay.",
            "Confirm the amount before entering your UPI PIN.",
            "A low score does not prove that the payment "
            "request is legitimate."
        ]

    return {
        "input_type": "UPI QR Code",
        "raw_payload": payload,

        "upi_details": {
            "Payee ID (pa)": pa,
            "Payee Name (pn)": pn,
            "Amount (am)": f"₹{am}" if am else "Not pre-filled",
            "Note (tn)": tn or "None"
        },

        "risk_score": score,
        "risk_level": risk_level,
        "scam_type": scam_type,
        "flags": flags or [
            "No refund/KYC trap wording or pre-filled "
            "amount detected."
        ],

        "comparison": None,
        "safe_actions": safe_actions
    }


# ============================================================
# MAIN ANALYZER
# ============================================================

def analyze_input(raw_text: str) -> dict:
    """Route UPI payloads and URLs to the correct analyzer."""

    cleaned = raw_text.strip()

    if cleaned.lower().startswith("upi://pay"):
        return analyze_upi_payload(cleaned)

    return analyze_url(cleaned)


# ============================================================
# REPORT GENERATOR
# ============================================================

def build_report_text(result: dict) -> str:
    """Generate a summary for cybercrime reporting."""

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        f"SCAM REPORT SUMMARY ({ts})",
        f"Detected Type: {result['scam_type']}",
        f"Risk Score: {result['risk_score']}/100 "
        f"({result['risk_level']})",
        f"Extracted Payload: {result['raw_payload']}",
        "Triggered Red Flags:"
    ]

    for flag in result["flags"]:
        lines.append(f"- {flag}")

    lines.append(
        "Reporting Channels: Helpline 1930 | "
        "cybercrime.gov.in | sancharsaathi.gov.in (Chakshu)"
    )

    return "\n".join(lines)