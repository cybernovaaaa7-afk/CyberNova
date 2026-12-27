"""
CYBER NOVA — Deterministic local threat-analysis engine.

Implements rule-based checks for:
- Feature 01: Fake QR Code Detection (UPI, URLs, SMS/Tel/WiFi payloads)
- Feature 02: Malicious Link Detection (shorteners, redirects, suspicious TLDs)
- Feature 03: APK Shield (strictly static ZIP + manifest string/permission check; NEVER executes)
- Feature 04: AI Message Scam Detection (urgency, OTP traps, impersonation, Indian scam patterns)
- Feature 05: Fake Website Detection (brand lookalikes, IP hosts, insecure HTTP, punycode)

Always uses honest risk categories: Safe | Suspicious | High Risk | Unknown.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "shorturl.at",
    "cutt.ly",
    "is.gd",
    "tiny.cc",
    "ow.ly",
    "goo.gl",
    "buff.ly",
    "rebrand.ly",
    "lnkd.in",
    "s.id",
    "v.gd",
}

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".zip",
    ".mov",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".vip",
    ".loan",
    ".support",
    ".work",
    ".rest",
    ".monster",
    ".shop",
    ".online",
    ".buzz",
    ".icu",
    ".cam",
    ".quest",
    ".cfd",
    ".sbs",
}

TRUSTED_BRAND_DOMAINS = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "bank.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "kotak": ("kotak.com",),
    "pnb": ("pnbindia.in",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "gpay": ("pay.google.com", "google.com"),
    "amazon": ("amazon.in", "amazon.com"),
    "flipkart": ("flipkart.com",),
    "irctc": ("irctc.co.in",),
    "uidai": ("uidai.gov.in", "myaadhaar.uidai.gov.in"),
    "incometax": ("incometax.gov.in",),
    "indiapost": ("indiapost.gov.in",),
    "whatsapp": ("whatsapp.com", "web.whatsapp.com", "wa.me"),
    "netflix": ("netflix.com",),
    "google": ("google.com", "accounts.google.com", "google.co.in"),
    "microsoft": ("microsoft.com", "login.microsoftonline.com"),
    "airtel": ("airtel.in",),
    "jio": ("jio.com",),
    "zomato": ("zomato.com",),
    "swiggy": ("swiggy.com",),
    "meesho": ("meesho.com",),
    "canara": ("canarabank.com",),
    "unionbank": ("unionbankofindia.co.in",),
    "bajaj": ("bajajfinserv.in",),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com", "fb.com"),
}

SUSPICIOUS_URL_KEYWORDS = [
    "login",
    "verify",
    "verification",
    "kyc",
    "otp",
    "update",
    "suspend",
    "blocked",
    "reward",
    "prize",
    "lottery",
    "cashback",
    "refund",
    "winner",
    "gift",
    "claim",
    "wedding",
    "invitation",
    "invite",
    "challan",
    "parivahan",
    "electricity",
    "pan-card",
    "aadhaar",
    "apk",
    "bonus",
    "free-recharge",
    "secure-bank",
]

REDIRECT_PARAMS = {"url", "redirect", "redirect_uri", "next", "to", "dest", "destination", "goto", "return", "r"}

MESSAGE_PATTERNS = [
    (
        "OTP / PIN / Password Request",
        38,
        re.compile(r"\b(otp|one[\s-]?time[\s-]?password|upi[\s-]?pin|cvv|atm[\s-]?pin|mpin|password|secret code)\b", re.I),
        "Asks for or refers to sensitive verification codes (OTP/PIN/CVV/password).",
    ),
    (
        "Account Threat / Suspension",
        28,
        re.compile(r"\b(suspend(ed)?|block(ed)?|deactivat(ed|ion)|freez(e|ed)|expir(e|es|ed|ing)|disconnected|terminated|penalty|legal action|arrest|warrant|digital arrest)\b", re.I),
        "Uses fear or threat language (blocked account, disconnection, arrest, or penalty).",
    ),
    (
        "KYC / Bank / Tax Lure",
        26,
        re.compile(r"\b(kyc|pan[\s-]?card|aadhaar|bank account|net[\s-]?banking|electricity bill|power cut|income tax|customs|parcel held|fedex|traffic challan|e-challan)\b", re.I),
        "Impersonates KYC, banking, utility billing, customs, or traffic-challan notices.",
    ),
    (
        "Urgency / Time Pressure",
        20,
        re.compile(r"\b(urgent(ly)?|immediately|right now|within \d+\s*(min|minute|minutes|hr|hrs|hour|hours)|last chance|act fast|hurry|final warning|today only|expires tonight)\b", re.I),
        "Creates strong urgency to rush you into acting before verifying.",
    ),
    (
        "Prize / Lottery / Job / Cashback Lure",
        24,
        re.compile(r"\b(won|winner|lottery|prize|jackpot|cashback|free gift|claim your|guaranteed return|work from home|part[\s-]?time job|earn ₹?\d+|daily income|telegram task|bonus credited)\b", re.I),
        "Promises unrealistic money, prizes, cashback, or easy job earnings.",
    ),
    (
        "Suspicious Invite / APK Download",
        32,
        re.compile(r"(wedding\s*(card|invite|invitation)|\.apk\b|download\s+(this|the)\s+app|install\s+(this|the)\s+(app|file)|click here to view)", re.I),
        "Lures users into downloading an APK or opening a disguised invitation file.",
    ),
    (
        "UPI Collect / Refund Trick",
        28,
        re.compile(r"\b(enter\s+(your\s+)?(upi\s+)?pin\s+to\s+receive|approve\s+collect|accept\s+request\s+to\s+get|refund\s+link|receive\s+₹?\d+)\b", re.I),
        "Suggests approving a request or entering a PIN to receive money (you never need a PIN to receive money).",
    ),
    (
        "Remote Access / Screen Share Request",
        35,
        re.compile(r"\b(anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|install\s+support\s+app)\b", re.I),
        "Asks to install remote-control or screen-sharing tools often abused in banking scams.",
    ),
    (
        "Digital Arrest / Law-Enforcement Impersonation",
        40,
        re.compile(r"\b(cbi|ed\s+notice|narcotics|ncb|supreme\s+court|cyber\s+cell|mumbai\s+police|trai|sim\s+(block|disconnect)|aadhaar\s+misuse|illegal\s+parcel|money\s+laundering)\b", re.I),
        "Impersonates police, CBI, TRAI, or courts — real agencies never demand money or video-call 'digital arrests'.",
    ),
    (
        "Fake Loan / FASTag / Utility Fee Lure",
        24,
        re.compile(r"\b(instant\s+loan|zero\s+interest|processing\s+fee|fastag|gas\s+connection|voter\s+id|passport\s+verify|pm\s+yojana|free\s+laptop|recharge\s+free)\b", re.I),
        "Matches common fee-advance, fake subsidy, or utility-disconnection lures.",
    ),
]

DANGEROUS_APK_PERMISSIONS = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "Critical",
        35,
        "Can read everything on your screen and tap buttons automatically (common in banking malware).",
    ),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": (
        "Critical",
        32,
        "Can read every notification silently, including OTPs and banking alerts, even without SMS permission.",
    ),
    "android.permission.BIND_DEVICE_ADMIN": (
        "Critical",
        30,
        "Can lock settings and resist being uninstalled from your phone.",
    ),
    "android.permission.READ_SMS": (
        "High",
        25,
        "Can read your SMS messages, including bank alerts and OTP codes.",
    ),
    "android.permission.RECEIVE_SMS": (
        "High",
        25,
        "Can intercept incoming SMS OTPs silently.",
    ),
    "android.permission.SEND_SMS": (
        "High",
        22,
        "Can send SMS messages without your awareness (premium charges or spreading scam links).",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "High",
        20,
        "Can draw fake login overlays on top of banking or UPI apps.",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "High",
        20,
        "Can request installation of additional hidden APK apps (dropper behavior).",
    ),
    "android.permission.READ_CALL_LOG": (
        "Medium",
        14,
        "Can read your call history.",
    ),
    "android.permission.READ_CONTACTS": (
        "Medium",
        12,
        "Can read your contact list (often used to forward scams to family/friends).",
    ),
    "android.permission.CALL_PHONE": (
        "Medium",
        12,
        "Can place phone calls directly.",
    ),
    "android.permission.RECORD_AUDIO": (
        "Medium",
        12,
        "Can record microphone audio.",
    ),
    "android.permission.CAMERA": (
        "Medium",
        8,
        "Can access your device camera.",
    ),
    "android.permission.READ_PHONE_STATE": (
        "Medium",
        10,
        "Can read phone identity, SIM details, and call status.",
    ),
    "android.permission.RECEIVE_BOOT_COMPLETED": (
        "Low",
        6,
        "Starts automatically every time the phone reboots.",
    ),
    "android.permission.ACCESS_FINE_LOCATION": (
        "Low",
        6,
        "Can access precise GPS location.",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "Medium",
        10,
        "Can list every app installed on your phone (e.g., to detect banking apps).",
    ),
}

URL_REGEX = re.compile(r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+)", re.I)
IP_HOST_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
SAFE_DOMAIN_HINT = re.compile(r"\.(gov\.in|nic\.in|ac\.in|edu\.in|edu)$", re.I)


def extract_urls(text: str) -> list[str]:
    urls = URL_REGEX.findall(text or "")
    cleaned = []
    for u in urls:
        u = u.rstrip(".,);!?'\"")
        if u.lower().startswith("www."):
            u = "http://" + u
        if u not in cleaned:
            cleaned.append(u)
    return cleaned


def normalize_url_key(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    if raw.lower().startswith("upi://"):
        return raw.lower().split("?")[0] + "?" + "&".join(sorted(parse_qs(urlparse(raw).query).keys()))
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urlparse(candidate)
        if parsed.netloc:
            host = parsed.netloc.lower().split("@")[-1].split(":")[0]
            if host.startswith("www."):
                host = host[4:]
            path = (parsed.path or "").rstrip("/").lower()
            return f"{host}{path}"
    except ValueError:
        pass
    return raw.lower()


def _risk_label_from_score(score: int, has_evidence: bool) -> str:
    if not has_evidence:
        return "Unknown"
    if score >= 55:
        return "High Risk"
    if score >= 22:
        return "Suspicious"
    return "Safe"


def _default_steps(risk_level: str, scan_type: str) -> list[str]:
    if risk_level == "High Risk":
        steps = [
            "Do NOT click the link, scan to pay, share any OTP/PIN, or install any APK.",
            "Close the message/page immediately and warn the sender via a separate trusted call if it came from a friend or family member.",
            "If you already shared money or bank details, call India's National Cyber Crime Helpline 1930 immediately and report at cybercrime.gov.in.",
        ]
        if scan_type == "apk":
            steps.insert(1, "If you already installed this APK, switch to Airplane Mode, uninstall it from Settings > Apps, and run a trusted antivirus scan.")
        return steps
    if risk_level == "Suspicious":
        return [
            "Pause before acting — verify through the official app or website typed manually in your browser.",
            "Do not enter passwords, OTPs, UPI PINs, or card details on pages opened from forwarded messages or QR codes.",
            "Consider reporting the suspicious item to the CYBER NOVA Scam Link Database so others stay alerted.",
        ]
    if risk_level == "Unknown":
        return [
            "Limited evidence was found — do not assume this item is safe solely because no red flags triggered.",
            "Paste the full URL (starting with https://), complete message text, or decoded QR payload for a deeper check.",
            "Verify directly with the sender using a known, trusted phone number before clicking or paying.",
        ]
    return [
        "No strong threat indicators were detected, but remember: Safe does not guarantee harmless.",
        "Always check the website address bar and payee name before entering passwords or completing UPI payments.",
        "Never share OTPs or UPI PINs — no legitimate bank or support staff asks for them.",
    ]


def _build_explanation(risk_level: str, flags: list[dict[str, str]], scan_type: str) -> str:
    label_map = {
        "url": "link",
        "website": "website",
        "qr": "QR code destination",
        "message": "message",
        "apk": "APK file",
    }
    subject = label_map.get(scan_type, "submission")
    if risk_level == "Unknown":
        return f"We do not have enough information to confidently assess this {subject}. Treat it cautiously until you verify it manually."
    if not flags:
        return f"No obvious scam or phishing indicators were found in this {subject}. Still double-check the source before acting."
    top = "; ".join(f["title"] for f in flags[:3])
    if risk_level == "High Risk":
        return f"This {subject} shows multiple strong warning signs ({top}). Avoid interacting with it."
    if risk_level == "Suspicious":
        return f"This {subject} has warning signs that deserve caution ({top}). Verify through an official source first."
    return f"Only minor notes were seen for this {subject} ({top}), with no strong threat pattern detected."


def _domain_matches_trusted(host: str, trusted_domains: tuple[str, ...]) -> bool:
    for d in trusted_domains:
        if host == d or host.endswith("." + d):
            return True
    return False


def analyze_url(raw_url: str, scan_type: str = "url") -> dict[str, Any]:
    text = (raw_url or "").strip()
    if not text or len(text) < 4:
        return {
            "risk_level": "Unknown",
            "score": 0,
            "summary": "No valid URL or website address was provided.",
            "flags": [],
            "extracted": {},
            "next_steps": _default_steps("Unknown", scan_type),
        }

    if text.lower().startswith("upi://"):
        return analyze_qr_payload(text)

    candidate = text if "://" in text else f"https://{text}"
    if " " in text and not extract_urls(text):
        return {
            "risk_level": "Unknown",
            "score": 0,
            "summary": "Input does not look like a URL. Try the Message Scam Detector tab for full text.",
            "flags": [],
            "extracted": {"raw": text[:160]},
            "next_steps": _default_steps("Unknown", scan_type),
        }

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return {
            "risk_level": "Unknown",
            "score": 0,
            "summary": "Could not parse this address cleanly.",
            "flags": [],
            "extracted": {"raw": text[:160]},
            "next_steps": _default_steps("Unknown", scan_type),
        }

    netloc = parsed.netloc
    if not netloc or ("." not in netloc and not netloc.startswith("localhost")):
        return {
            "risk_level": "Unknown",
            "score": 0,
            "summary": "The text is missing a recognizable domain name (like example.com).",
            "flags": [],
            "extracted": {"raw": text[:160]},
            "next_steps": _default_steps("Unknown", scan_type),
        }

    score = 0
    flags: list[dict[str, str]] = []

    has_explicit_http = text.lower().startswith("http://")
    host = netloc.lower().split("@")[-1].split(":")[0]
    host_no_www = host[4:] if host.startswith("www.") else host
    path_lower = unquote(parsed.path or "").lower()
    query_lower = unquote(parsed.query or "").lower()
    full_lower = f"{host}{path_lower}?{query_lower}"

    if "@" in netloc:
        score += 45
        flags.append({
            "severity": "High",
            "title": "Hidden redirect using '@' symbol",
            "detail": f"Everything before '@' tries to disguise the real host ({host}).",
        })

    if IP_HOST_REGEX.match(host):
        score += 42
        flags.append({
            "severity": "High",
            "title": "Raw IP address instead of domain name",
            "detail": f"Legitimate services rarely ask users to log in via a numeric IP ({host}).",
        })

    if host_no_www in URL_SHORTENERS or any(host_no_www.endswith("." + s) for s in URL_SHORTENERS):
        score += 28
        flags.append({
            "severity": "Medium",
            "title": "Shortened link hides real destination",
            "detail": f"'{host_no_www}' masks the final website address, which scammers often abuse in WhatsApp/SMS links.",
        })

    if "xn--" in host or any(ord(ch) > 127 for ch in host):
        score += 38
        flags.append({
            "severity": "High",
            "title": "Non-ASCII / Punycode lookalike characters detected",
            "detail": "Internationalized or mixed-script domains are frequently used to visually imitate trusted brands.",
        })

    # Character-substitution homograph cues (e.g., arnazon, g00gle, pay0tm)
    homograph_checks = [
        ("rn", "m", ("amazon", "paytm", "instagram", "microsoft")),
        ("0", "o", ("google", "amazon", "kotak", "zomato", "facebook")),
    ]
    for fake_sub, real_sub, targets in homograph_checks:
        if fake_sub in host_no_www:
            normalized = host_no_www.replace(fake_sub, real_sub)
            for t in targets:
                if t in normalized and t not in host_no_www:
                    score += 38
                    flags.append({
                        "severity": "High",
                        "title": f"Visual spoof / typosquat of {t.upper()}",
                        "detail": f"'{host_no_www}' substitutes '{fake_sub}' for '{real_sub}' to mimic {t.upper()}.",
                    })
                    break

    if has_explicit_http:
        score += 18
        flags.append({
            "severity": "Medium",
            "title": "Unencrypted HTTP connection",
            "detail": "Uses http:// instead of https:// — avoid entering personal or banking details.",
        })

    parts = host_no_www.split(".")
    if len(parts) >= 4:
        score += 22
        flags.append({
            "severity": "Medium",
            "title": "Deeply nested subdomains",
            "detail": f"Contains {len(parts)} domain levels ({host_no_www}), often used to mimic trusted sites.",
        })

    for tld in SUSPICIOUS_TLDS:
        if host_no_www.endswith(tld):
            score += 24
            flags.append({
                "severity": "Medium",
                "title": f"High-abuse domain ending ({tld})",
                "detail": f"Cheap or temporary TLDs like '{tld}' appear frequently in phishing campaigns.",
            })
            break

    if host_no_www.count("-") >= 3:
        score += 16
        flags.append({
            "severity": "Medium",
            "title": "Excessive hyphens in domain",
            "detail": "Phishing domains often stack hyphens (e.g., sbi-kyc-verify-now.xyz).",
        })

    if any(path_lower.endswith(ext) for ext in (".apk", ".exe", ".scr", ".bat", ".msi", ".vbs", ".ps1")) or ".apk?" in full_lower:
        score += 45
        flags.append({
            "severity": "High",
            "title": "Direct executable / APK download link",
            "detail": "Downloads an installable app or script directly from a link instead of an official app store.",
        })

    # Brand impersonation check
    for brand, trusted_domains in TRUSTED_BRAND_DOMAINS.items():
        if brand in host_no_www and not _domain_matches_trusted(host_no_www, trusted_domains):
            score += 36
            flags.append({
                "severity": "High",
                "title": f"Possible {brand.upper()} brand impersonation",
                "detail": f"Mentions '{brand}' in '{host_no_www}', which is not an official {brand.upper()} domain ({', '.join(trusted_domains)}).",
            })
            break

    # Suspicious keyword cues
    matched_kw = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in full_lower]
    if matched_kw:
        pts = min(30, 10 * len(matched_kw))
        score += pts
        flags.append({
            "severity": "Medium" if len(matched_kw) == 1 else "High",
            "title": "Urgent or sensitive lure keywords in URL",
            "detail": f"Contains words commonly seen in scams: {', '.join(matched_kw[:5])}.",
        })

    # Open redirect parameters
    qs = parse_qs(parsed.query)
    redir_keys = [k for k in qs if k.lower() in REDIRECT_PARAMS]
    if redir_keys:
        score += 18
        flags.append({
            "severity": "Medium",
            "title": "Redirect parameter in link",
            "detail": f"Contains redirect parameter(s) ({', '.join(redir_keys[:3])}) that can forward you elsewhere.",
        })

    if len(text) > 140:
        score += 10
        flags.append({
            "severity": "Low",
            "title": "Unusually long URL",
            "detail": "Long obfuscated links can hide suspicious destinations on small phone screens.",
        })

    # Official gov/edu reassurance note (only if no high-risk flags)
    if SAFE_DOMAIN_HINT.search(host_no_www) and score < 25:
        flags.append({
            "severity": "Info",
            "title": "Official Indian/academic domain ending",
            "detail": f"'{host_no_www}' ends with an institutional TLD. Still verify exact spelling.",
        })

    risk_level = _risk_label_from_score(score, has_evidence=True)
    return {
        "risk_level": risk_level,
        "score": min(100, score),
        "summary": _build_explanation(risk_level, [f for f in flags if f["severity"] != "Info"], scan_type),
        "flags": flags,
        "extracted": {
            "scheme": parsed.scheme.lower() if "://" in text else "https (assumed)",
            "host": host_no_www,
            "path": parsed.path or "/",
            "subdomain_count": max(0, len(parts) - 2),
        },
        "next_steps": _default_steps(risk_level, scan_type),
    }


def analyze_qr_payload(raw_payload: str) -> dict[str, Any]:
    text = (raw_payload or "").strip()
    if not text:
        return {
            "risk_level": "Unknown",
            "score": 0,
            "summary": "No QR content was decoded or provided.",
            "flags": [],
            "extracted": {},
            "next_steps": _default_steps("Unknown", "qr"),
        }

    lower = text.lower()
    if lower.startswith("upi://"):
        parsed = urlparse(text)
        qs = parse_qs(parsed.query)
        pa = (qs.get("pa") or [""])[0]
        pn = unquote((qs.get("pn") or [""])[0])
        am = (qs.get("am") or [""])[0]
        tn = unquote((qs.get("tn") or [""])[0])
        mode = (qs.get("mode") or [""])[0]

        score = 12  # Any unknown payment QR merits care
        flags: list[dict[str, str]] = [{
            "severity": "Info",
            "title": "UPI Payment QR Detected",
            "detail": "Scanning a QR code can ONLY initiate sending money — you never need to scan a QR or enter a PIN to RECEIVE money.",
        }]

        if am:
            try:
                amount_val = float(am)
                if amount_val >= 5000:
                    score += 30
                    flags.append({
                        "severity": "High",
                        "title": f"Pre-filled high payment amount (₹{amount_val:,.0f})",
                        "detail": "Scammers pre-fill large amounts into payment QRs and claim it is a refund or prize.",
                    })
                elif amount_val > 0:
                    score += 14
                    flags.append({
                        "severity": "Medium",
                        "title": f"Pre-filled payment amount (₹{amount_val:,.0f})",
                        "detail": "Confirm this exact amount matches what you intend to pay.",
                    })
            except ValueError:
                pass

        if tn and re.search(r"(refund|cashback|prize|won|lottery|receive|kyc|urgent|verify|wedding|challan)", tn, re.I):
            score += 42
            flags.append({
                "severity": "High",
                "title": "Deceptive payment note ('tn' field)",
                "detail": f"Note says '{tn}'. Refund/prize/KYC claims inside a payment QR are a classic UPI scam.",
            })

        if pa and re.search(r"(refund|cashback|lottery|kyc|support|helpdesk|winner|verify|sbi|hdfc|paytm|police)", pa, re.I):
            score += 35
            flags.append({
                "severity": "High",
                "title": "Suspicious UPI ID handle",
                "detail": f"Payee address '{pa}' uses impersonation or lure keywords.",
            })

        if not pa:
            score += 20
            flags.append({
                "severity": "Medium",
                "title": "Missing payee UPI ID",
                "detail": "Malformed UPI QR without a clear payee address ('pa').",
            })

        risk_level = _risk_label_from_score(score, has_evidence=True)
        return {
            "risk_level": risk_level,
            "score": min(100, score),
            "summary": _build_explanation(risk_level, [f for f in flags if f["severity"] != "Info"], "qr"),
            "flags": flags,
            "extracted": {
                "payload_type": "UPI Payment",
                "payee_id": pa or "Unknown",
                "payee_name": pn or "Not specified",
                "amount": f"₹{am}" if am else "User-entered",
                "note": tn or "None",
                "mode": mode or "Standard",
            },
            "next_steps": _default_steps(risk_level, "qr"),
        }

    if lower.startswith("http://") or lower.startswith("https://") or lower.startswith("www."):
        res = analyze_url(text, scan_type="qr")
        res["extracted"]["payload_type"] = "Website URL"
        return res

    if lower.startswith(("smsto:", "sms:", "tel:")):
        return {
            "risk_level": "Suspicious",
            "score": 32,
            "summary": "This QR code tries to open your phone dialer or SMS app automatically.",
            "flags": [{
                "severity": "Medium",
                "title": "Automatic call/SMS action QR",
                "detail": "Confirm the phone number and message text before pressing Send or Call.",
            }],
            "extracted": {"payload_type": "SMS / Phone Action", "raw": text[:200]},
            "next_steps": _default_steps("Suspicious", "qr"),
        }

    if lower.startswith("wifi:"):
        return {
            "risk_level": "Suspicious",
            "score": 25,
            "summary": "This QR code prompts your phone to join a Wi-Fi network.",
            "flags": [{
                "severity": "Medium",
                "title": "Public/unknown Wi-Fi auto-join",
                "detail": "Avoid banking or entering passwords on untrusted public Wi-Fi networks.",
            }],
            "extracted": {"payload_type": "Wi-Fi Config", "raw": text[:200]},
            "next_steps": _default_steps("Suspicious", "qr"),
        }

    return {
        "risk_level": "Unknown",
        "score": 0,
        "summary": "Decoded QR contains plain text rather than a recognized URL or UPI payment link.",
        "flags": [],
        "extracted": {"payload_type": "Plain Text", "raw": text[:240]},
        "next_steps": _default_steps("Unknown", "qr"),
    }


def analyze_message(raw_text: str) -> dict[str, Any]:
    text = (raw_text or "").strip()
    if len(text) < 8:
        return {
            "risk_level": "Unknown",
            "score": 0,
            "summary": "The message is too short to evaluate reliably. Paste the full message text for a better check.",
            "flags": [],
            "extracted": {"length": len(text), "urls_found": []},
            "next_steps": _default_steps("Unknown", "message"),
        }

    score = 0
    flags: list[dict[str, str]] = []

    for title, pts, pattern, detail in MESSAGE_PATTERNS:
        if pattern.search(text):
            score += pts
            flags.append({
                "severity": "High" if pts >= 28 else "Medium",
                "title": title,
                "detail": detail,
            })

    # Inspect embedded URLs inside the message
    urls = extract_urls(text)
    worst_url_score = 0
    for u in urls[:5]:
        u_res = analyze_url(u, scan_type="url")
        if u_res["score"] > worst_url_score:
            worst_url_score = u_res["score"]
        if u_res["risk_level"] in ("Suspicious", "High Risk"):
            flags.append({
                "severity": "High" if u_res["risk_level"] == "High Risk" else "Medium",
                "title": f"Embedded {u_res['risk_level']} link",
                "detail": f"{u} — {u_res['summary']}",
            })

    if urls:
        score = max(score, worst_url_score) + (15 if worst_url_score >= 22 else 6)

    # Check excessive shouting / punctuation pressure
    if text.count("!") >= 3 or (len(text) > 25 and sum(1 for c in text if c.isupper()) / len(text) > 0.45):
        score += 10
        flags.append({
            "severity": "Low",
            "title": "Aggressive capitalization / exclamation pressure",
            "detail": "Scam messages often shout urgent warnings with ALL CAPS or repeated '!!!'.",
        })

    risk_level = _risk_label_from_score(score, has_evidence=True)
    return {
        "risk_level": risk_level,
        "score": min(100, score),
        "summary": _build_explanation(risk_level, flags, "message"),
        "flags": flags,
        "extracted": {
            "character_count": len(text),
            "urls_found": urls[:5],
            "pattern_hits": len(flags),
        },
        "next_steps": _default_steps(risk_level, "message"),
    }


def _extract_printable_strings(data: bytes) -> set[str]:
    """Extract ASCII and UTF-16LE strings from Android binary XML without executing anything."""
    found: set[str] = set()
    for m in re.finditer(rb"[ -~]{4,180}", data):
        found.add(m.group(0).decode("ascii", errors="ignore"))
    # Binary AXML frequently stores strings in UTF-16LE
    for m in re.finditer(rb"(?:[ -~]\x00){4,180}", data):
        try:
            found.add(m.group(0).decode("utf-16le", errors="ignore"))
        except UnicodeDecodeError:
            pass
    return found


def analyze_apk_bytes(filename: str, data: bytes) -> dict[str, Any]:
    """Strictly static APK metadata & permission check — never saves or executes the file."""
    sha256 = hashlib.sha256(data).hexdigest()
    size_kb = round(len(data) / 1024, 1)

    if not data:
        return {
            "risk_level": "Unknown",
            "score": 0,
            "summary": "The uploaded file is empty.",
            "flags": [],
            "extracted": {"filename": filename, "size_kb": 0, "sha256": sha256},
            "next_steps": _default_steps("Unknown", "apk"),
        }

    score = 0
    flags: list[dict[str, str]] = []

    if not filename.lower().endswith(".apk"):
        score += 15
        flags.append({
            "severity": "Medium",
            "title": "Non-standard file extension",
            "detail": f"Expected an .apk file, received '{filename}'.",
        })

    if not zipfile.is_zipfile(io.BytesIO(data)):
        return {
            "risk_level": "Suspicious",
            "score": 40,
            "summary": "File is not a valid APK/ZIP archive — it may be corrupted or disguised.",
            "flags": [{
                "severity": "High",
                "title": "Invalid APK archive signature",
                "detail": "Genuine Android APKs are valid ZIP archives containing AndroidManifest.xml.",
            }],
            "extracted": {"filename": filename, "size_kb": size_kb, "sha256": sha256},
            "next_steps": _default_steps("Suspicious", "apk"),
        }

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            if len(infos) > 5000:
                return {
                    "risk_level": "High Risk",
                    "score": 78,
                    "summary": "APK archive contains an abnormally huge number of entries (possible zip-bomb or obfuscation).",
                    "flags": [{
                        "severity": "High",
                        "title": f"Excessive archive entries ({len(infos)})",
                        "detail": "Archive inspection stopped safely to protect device memory.",
                    }],
                    "extracted": {"filename": filename, "size_kb": size_kb, "sha256": sha256},
                    "next_steps": _default_steps("High Risk", "apk"),
                }
            names = [i.filename for i in infos]
            has_manifest = "AndroidManifest.xml" in names
            dex_files = [n for n in names if n.endswith(".dex")]
            nested_apks = [n for n in names if n.lower().endswith(".apk")]
            so_files = [n for n in names if n.endswith(".so")]
            has_meta_inf = any(n.startswith("META-INF/") for n in names)

            permissions_found: list[dict[str, str]] = []
            embedded_urls: list[str] = []

            if not has_manifest:
                score += 32
                flags.append({
                    "severity": "High",
                    "title": "Missing AndroidManifest.xml",
                    "detail": "Every valid Android app includes AndroidManifest.xml.",
                })
            else:
                manifest_info = zf.getinfo("AndroidManifest.xml")
                if manifest_info.file_size <= 5 * 1024 * 1024:
                    manifest_bytes = zf.read("AndroidManifest.xml")
                    strings = _extract_printable_strings(manifest_bytes)
                    joined_strings = "\n".join(strings)

                    for perm, (sev, pts, desc) in DANGEROUS_APK_PERMISSIONS.items():
                        short_perm = perm.split(".")[-1]
                        if perm in joined_strings or short_perm in strings:
                            permissions_found.append({
                                "permission": perm,
                                "short_name": short_perm,
                                "severity": sev,
                                "description": desc,
                            })
                            score += pts

                    embedded_urls = extract_urls(joined_strings)[:6]

            if nested_apks:
                score += 38
                flags.append({
                    "severity": "High",
                    "title": "Embedded APK inside APK (dropper indicator)",
                    "detail": f"Contains nested package(s): {', '.join(nested_apks[:3])}. Often used to hide malware payloads.",
                })

            if not has_meta_inf:
                score += 20
                flags.append({
                    "severity": "Medium",
                    "title": "Missing META-INF signing folder",
                    "detail": "App appears unsigned or improperly packaged.",
                })

            if re.search(r"(wedding|invite|challan|kyc|sbi|hdfc|paytm|update|reward|loan)", filename, re.I):
                score += 24
                flags.append({
                    "severity": "High",
                    "title": "Social-engineering filename lure",
                    "detail": f"Filename '{filename}' matches common fake APK lures distributed on WhatsApp.",
                })

            perm_names = {p["short_name"] for p in permissions_found}
            if ("READ_SMS" in perm_names or "RECEIVE_SMS" in perm_names) and (
                "BIND_ACCESSIBILITY_SERVICE" in perm_names or "SYSTEM_ALERT_WINDOW" in perm_names
            ):
                score += 30
                flags.append({
                    "severity": "High",
                    "title": "Dangerous malware permission combo",
                    "detail": "Combines SMS/OTP access with Accessibility or Overlay rights — strongly associated with banking Trojans.",
                })

            for p in sorted(permissions_found, key=lambda x: {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}.get(x["severity"], 4))[:8]:
                flags.append({
                    "severity": "High" if p["severity"] in ("Critical", "High") else p["severity"],
                    "title": f"Permission: {p['short_name']}",
                    "detail": p["description"],
                })

            # Always remind users static inspection is not a guarantee
            has_evidence = has_manifest or len(names) > 0
            risk_level = _risk_label_from_score(score, has_evidence=has_evidence)
            if not flags and has_evidence:
                risk_level = "Unknown"
                summary = (
                    "No dangerous permissions were readable in the static manifest scan, "
                    "but obfuscated APKs can hide behavior. Only install apps from Google Play."
                )
            else:
                summary = _build_explanation(risk_level, flags, "apk")

            return {
                "risk_level": risk_level,
                "score": min(100, score),
                "summary": summary,
                "flags": flags,
                "extracted": {
                    "filename": filename,
                    "size_kb": size_kb,
                    "sha256": sha256,
                    "entry_count": len(names),
                    "dex_count": len(dex_files),
                    "native_libs": len(so_files),
                    "nested_apks": nested_apks[:5],
                    "has_manifest": has_manifest,
                    "permissions_detected": [p["short_name"] for p in permissions_found],
                    "embedded_urls": embedded_urls,
                    "inspection_mode": "Static only (never executed)",
                },
                "next_steps": _default_steps(risk_level, "apk"),
            }
    except zipfile.BadZipFile:
        return {
            "risk_level": "Suspicious",
            "score": 40,
            "summary": "Corrupted APK archive — do not install this file.",
            "flags": [{
                "severity": "High",
                "title": "Malformed ZIP structure",
                "detail": "The file failed static archive verification.",
            }],
            "extracted": {"filename": filename, "size_kb": size_kb, "sha256": sha256},
            "next_steps": _default_steps("Suspicious", "apk"),
        }
