"""
CYBER NOVA — Gemini API integration.

Supports BOTH:
1. Official `google-genai>=3.8.0` SDK (on Python 3.11+), AND
2. Direct Gemini REST API via stdlib `urllib.request` (on Python 3.9 / 3.10 where the SDK
   cannot be installed), calling the exact same endpoints:
   - Decisions API: `POST /v1beta/decisions` (`gemini-decision-2`, 0 output tokens)
   - Interactions API: `POST /v1beta/interactions` (`gemini-helium`, `store=False`, JSON schema)

Privacy safeguard:
- Sets `store=False` so user-submitted content is not retained server-side.
- Redacts long card/Aadhaar-like digit strings and explicit OTP codes before calling Gemini.
"""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from typing import Any

EXPLANATION_SCHEMA = {
    "type": "object",
    "properties": {
        "risk_level": {
            "type": "string",
            "enum": ["Safe", "Suspicious", "High Risk", "Unknown"],
            "description": "Overall risk rating for an everyday non-technical user.",
        },
        "threat_type": {
            "type": "string",
            "description": "Short 2-4 word label such as 'UPI Collect Trap', 'Fake Bank KYC', 'Digital Arrest Scam', 'Lookalike Brand Site', 'Malicious APK', 'Job/Task Scam', 'Fake Delivery Fee', or 'Ordinary Content'.",
        },
        "plain_summary": {
            "type": "string",
            "description": "1-2 short, calm, plain-language sentences explaining what was observed and why it is rated this way.",
        },
        "red_flags": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Up to 5 concise warning signs or reasons observed (empty if none).",
        },
        "next_steps": {
            "type": "array",
            "items": {"type": "string"},
            "description": "2-4 practical safety steps for an everyday user in India (mention helpline 1930 / cybercrime.gov.in if High Risk).",
        },
    },
    "required": ["risk_level", "threat_type", "plain_summary", "red_flags", "next_steps"],
}

RISK_ORDER = {"Unknown": 0, "Safe": 1, "Suspicious": 2, "High Risk": 3}

SYSTEM_PROMPT = (
    "You are CYBER NOVA, an expert yet calm, beginner-friendly cybersecurity analyst for everyday users in India. "
    "Carefully observe ALL clues: brand lookalikes (rn/m, 0/o, extra hyphens, cheap TLDs), shortened URLs, "
    "UPI collect/refund/QR traps, OTP/PIN/CVV/KYC theft, Digital Arrest / fake CBI / TRAI / police / customs threats, "
    "WhatsApp wedding/challan/reward APK lures, Telegram task/job/investment scams, fake courier fees, and social pressure. "
    "Never claim a scan guarantees 100% safety. Use 'Unknown' if evidence is genuinely insufficient. "
    "Keep every sentence short, clear, and jargon-free. "
    "For High Risk threats, always include calling India's National Cyber Crime Helpline 1930 and reporting at cybercrime.gov.in."
)

IMAGE_SYSTEM_PROMPT = (
    "You are CYBER NOVA's multimodal visual scam detector for everyday users in India. "
    "Carefully inspect the uploaded screenshot or image: read all visible text, phone numbers, URLs, sender IDs, "
    "brand logos, payment amounts, QR codes, UI mismatches, spelling/grammar mistakes, fake 'payment successful' receipts, "
    "WhatsApp/SMS impersonation, fake KYC/electricity/challan alerts, Digital Arrest threats, fake job offers, or urgent popups. "
    "Never repeat full real OTPs, PINs, CVVs, card numbers, Aadhaar, PAN, or private phone numbers verbatim in your output — mask them. "
    "Never claim an image guarantees safety. For High Risk threats, advise calling 1930 and reporting at cybercrime.gov.in."
)

DECISION_QUESTIONS = {
    "is_scam": {
        "type": "noul",
        "instructions": (
            "Is this submission likely a phishing attempt, scam, payment trap, "
            "malware lure, or deceptive cyber threat targeting everyday users?"
        ),
    },
    "impersonation_detected": {
        "type": "noul",
        "instructions": (
            "Does this submission impersonate a trusted bank, government agency (RBI, TRAI, CBI, police, customs, India Post), "
            "popular brand, payment app, employer, or known contact?"
        ),
    },
    "urgency_pressure": {
        "type": "noul",
        "instructions": (
            "Does this submission use fear, threats (account block, arrest, penalty, power cut), countdown deadlines, "
            "or artificial urgency/reward pressure to push the user to act quickly?"
        ),
    },
    "threat_category": {
        "type": "choice",
        "instructions": "Which threat category best describes this submission?",
        "criteria": {
            "phishing": "Fake login, banking, KYC, OTP, or brand impersonation attempt.",
            "payment_scam": "Deceptive UPI collect request, fake cashback, fake receipt, refund, or QR payment trap.",
            "malware_apk": "Untrusted APK, remote-access app, or risky file download lure.",
            "social_engineering": "Urgency, Digital Arrest, impersonation, wedding invite, job/task/investment, or lottery lure.",
            "safe_content": "Ordinary legitimate communication or clearly benign link/image.",
            "insufficient_info": "Too little context or ambiguous input to classify reliably.",
        },
    },
    "risk_score": {
        "type": "score",
        "instructions": "Rate the cyber-safety risk severity for a non-technical user.",
        "criteria": [
            "Low risk: benign everyday content with no warning signs.",
            "Suspicious: unverified link, urgency, or minor red flags.",
            "High risk: strong phishing, payment trap, malware, impersonation, or OTP/credential theft signals.",
        ],
    },
}


def redact_sensitive_numbers(text: str) -> str:
    """Mask OTPs, PINs, CVVs, Aadhaar/card numbers, PAN IDs, emails, and Indian phone numbers before AI calls."""
    redacted = re.sub(
        r"(?i)\b(otp|pin|cvv|passcode|mpin|code)\s*(?:is|:|-)?\s*(\d{4,8})\b",
        r"\1 [REDACTED]",
        text,
    )
    redacted = re.sub(r"\b(?:\d[ -]?){12,16}\b", "[REDACTED_NUMBER]", redacted)
    redacted = re.sub(r"\b[A-Z]{5}\d{4}[A-Z]\b", "[REDACTED_PAN]", redacted)
    redacted = re.sub(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)", "[REDACTED_PHONE]", redacted)
    redacted = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]", redacted)
    return redacted


def _api_key() -> str:
    return os.getenv("GEMINI_API_KEY", "").strip()


def is_gemini_configured() -> bool:
    key = _api_key()
    return bool(key) and key != "your_gemini_api_key_here"


def _has_genai_sdk() -> bool:
    try:
        from google import genai  # noqa: F401
        return True
    except ImportError:
        return False


def get_gemini_status() -> dict[str, Any]:
    configured = is_gemini_configured()
    sdk_installed = _has_genai_sdk()
    return {
        "configured": configured,
        "api_key_present": configured,
        "sdk_installed": sdk_installed,
        "transport": "google-genai SDK" if sdk_installed else "REST API (Python 3.9 compatible)",
        "explanation_model": "gemini-3.5-flash-lite",
        "fallback_model": "gemini-helium",
        "decision_model": "gemini-decision-2",
        "thinking_level": "minimal",
        "multimodal_image_scan": True,
        "context_aware_chat": True,
    }


def _merge_risk(local_level: str, ai_level: str | None) -> str:
    if not ai_level or ai_level not in RISK_ORDER:
        return local_level
    if RISK_ORDER[local_level] >= RISK_ORDER[ai_level]:
        return local_level
    return ai_level


def _post_json(
    url: str,
    payload: dict[str, Any],
    extra_headers: dict[str, str] | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    headers = {
        "x-goog-api-key": _api_key(),
        "Content-Type": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _extract_decision_payload(answers: dict[str, Any]) -> dict[str, Any]:
    decision_payload: dict[str, Any] = {}

    is_scam = answers.get("is_scam")
    if is_scam is not None:
        noul = is_scam["noul"] if isinstance(is_scam, dict) else is_scam.noul
        conf = is_scam["confidence"] if isinstance(is_scam, dict) else is_scam.confidence
        decision_payload["scam_probability"] = round(float(noul), 3)
        decision_payload["scam_confidence"] = round(float(conf), 3)

    imp = answers.get("impersonation_detected")
    if imp is not None:
        noul = imp["noul"] if isinstance(imp, dict) else imp.noul
        decision_payload["impersonation_probability"] = round(float(noul), 3)

    urg = answers.get("urgency_pressure")
    if urg is not None:
        noul = urg["noul"] if isinstance(urg, dict) else urg.noul
        decision_payload["urgency_probability"] = round(float(noul), 3)

    cat = answers.get("threat_category")
    if cat is not None:
        choice = cat["choice"] if isinstance(cat, dict) else cat.choice
        conf = cat["confidence"] if isinstance(cat, dict) else cat.confidence
        decision_payload["threat_category"] = choice
        decision_payload["category_confidence"] = round(float(conf), 3)

    score_ans = answers.get("risk_score")
    if score_ans is not None:
        score = score_ans["score"] if isinstance(score_ans, dict) else score_ans.score
        conf = score_ans["confidence"] if isinstance(score_ans, dict) else score_ans.confidence
        probs = dict((score_ans["probabilities"] if isinstance(score_ans, dict) else score_ans.probabilities) or {})
        top_prob = max(probs.values()) if probs else 0.0
        decision_payload["severity_score"] = round(float(score), 2)
        decision_payload["severity_max"] = 2
        decision_payload["severity_confidence"] = round(float(conf), 3)
        decision_payload["severity_top_probability"] = round(float(top_prob), 3)

    return decision_payload


def _extract_rest_interaction_text(resp: dict[str, Any]) -> str:
    texts: list[str] = []
    for step in resp.get("steps") or []:
        if step.get("type") == "model_output":
            for item in step.get("content") or []:
                if item.get("type") == "text" and item.get("text"):
                    texts.append(item["text"])
    return "\n".join(texts).strip()


LANG_NAMES = {
    "en": "English",
    "hi": "Hindi (Devanagari script, clear everyday wording)",
    "te": "Telugu (Telugu script, clear everyday wording)",
}


FAST_EXPLANATION_MODELS: tuple[tuple[str, float], ...] = (
    ("gemini-3.5-flash-lite", 7.0),
    ("gemini-helium", 6.0),
)

FAST_CHAT_MODELS: tuple[tuple[str, float], ...] = (
    ("gemini-3.5-flash-lite", 8.0),
    ("gemini-helium", 6.5),
)


def _call_interaction_text(
    *,
    model: str,
    prompt: Any,
    system_instruction: str,
    timeout_s: float,
    use_sdk: bool,
    response_format: dict[str, Any] | None = None,
) -> str:
    """Call Gemini Interactions API with minimal thinking for fast everyday responses."""
    gen_config = {"thinking_level": "minimal"}
    if use_sdk:
        from google import genai

        client = genai.Client(http_options={"timeout": int(timeout_s * 1000), "retry_options": {"attempts": 1}})
        kwargs: dict[str, Any] = {
            "model": model,
            "store": False,
            "system_instruction": system_instruction,
            "input": prompt,
            "generation_config": gen_config,
            "timeout": timeout_s,
            "automatic_continuation": False,
        }
        if response_format is not None:
            kwargs["response_format"] = response_format
        interaction = client.interactions.create(**kwargs)
        return (interaction.output_text or "").strip()

    body: dict[str, Any] = {
        "model": model,
        "store": False,
        "system_instruction": system_instruction,
        "input": prompt,
        "generation_config": gen_config,
    }
    if response_format is not None:
        body["response_format"] = response_format
    inter_resp = _post_json(
        "https://generativelanguage.googleapis.com/v1beta/interactions",
        body,
        extra_headers={"Api-Revision": "2026-05-20"},
        timeout=timeout_s,
    )
    return _extract_rest_interaction_text(inter_resp)


def _run_explanation_with_fallback(
    context_summary: str,
    system_instruction: str,
    use_sdk: bool,
) -> tuple[dict[str, Any], str, list[str]]:
    errors: list[str] = []
    rf = {
        "type": "text",
        "mime_type": "application/json",
        "schema": EXPLANATION_SCHEMA,
    }
    for model_name, t_s in FAST_EXPLANATION_MODELS:
        try:
            raw_json = _call_interaction_text(
                model=model_name,
                prompt=context_summary,
                system_instruction=system_instruction,
                timeout_s=t_s,
                use_sdk=use_sdk,
                response_format=rf,
            )
            if not raw_json:
                errors.append(f"{model_name}: Empty response")
                continue
            return json.loads(raw_json), model_name, errors
        except Exception as exc:
            errors.append(f"{model_name}: {type(exc).__name__}: {str(exc)[:140]}")
    raise RuntimeError("; ".join(errors) or "All explanation models failed")


def _normalize_lang(lang: str | None) -> str:
    code = str(lang or "en").strip().lower()[:2]
    return code if code in LANG_NAMES else "en"


def enhance_with_gemini(
    scan_type: str,
    user_input: str,
    local_result: dict[str, Any],
    db_match: dict[str, Any] | None = None,
    lang: str = "en",
) -> dict[str, Any]:
    """
    Optionally enrich a local rule-based analysis with Gemini Decision 2 + Gemini Helium.
    Returns a metadata dict (never raises) so the app stays reliable offline or without a key.
    """
    lang_code = _normalize_lang(lang)
    lang_instruction = (
        f" Respond in {LANG_NAMES[lang_code]}. Keep JSON keys and risk_level enum strictly in English."
        if lang_code != "en"
        else ""
    )
    if not is_gemini_configured():
        return {
            "ai_used": False,
            "mode": "rules_only",
            "note": "Running local rule-based checks. Add GEMINI_API_KEY to .env for Gemini AI analysis.",
        }

    sanitized_input = redact_sensitive_numbers((user_input or "")[:2500])
    local_flags = [f"{f['severity']}: {f['title']}" for f in local_result.get("flags", [])[:8]]

    context_summary = (
        f"Scan type: {scan_type}\n"
        f"Local rule rating: {local_result.get('risk_level')} (score {local_result.get('score')}/100)\n"
        f"Local flags: {', '.join(local_flags) if local_flags else 'None'}\n"
        f"Known Scam DB match: {'YES — ' + str(db_match.get('reason')) if db_match else 'No'}\n"
        f"Extracted details: {json.dumps(local_result.get('extracted', {}), ensure_ascii=False)[:800]}\n"
        f"User submission (privacy-redacted):\n{sanitized_input}"
    )

    ai_info: dict[str, Any] = {
        "ai_used": False,
        "mode": "rules_only",
        "models": [],
        "decisions": None,
        "explanation": None,
    }

    use_sdk = _has_genai_sdk()

    def _run_decision() -> dict[str, Any]:
        if use_sdk:
            from google import genai

            beta_client = genai.Client(http_options={"api_version": "v1beta", "timeout": 8_000, "retry_options": {"attempts": 1}})
            dec = beta_client.decisions.create(
                model="gemini-decision-2",
                input=context_summary,
                questions=DECISION_QUESTIONS,
            )
            answers = dec.answers or {}
        else:
            dec_resp = _post_json(
                "https://generativelanguage.googleapis.com/v1beta/decisions",
                {
                    "model": "gemini-decision-2",
                    "input": context_summary,
                    "questions": DECISION_QUESTIONS,
                },
            )
            answers = dec_resp.get("answers") or {}
        return _extract_decision_payload(answers)

    def _run_explanation() -> tuple[dict[str, Any], str, list[str]]:
        return _run_explanation_with_fallback(
            context_summary=context_summary,
            system_instruction=SYSTEM_PROMPT + lang_instruction,
            use_sdk=use_sdk,
        )

    # Run both Gemini models in parallel with strict wall-clock timeouts so Gunicorn never stalls
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_dec = pool.submit(_run_decision)
        f_exp = pool.submit(_run_explanation)

        try:
            decision_payload = f_dec.result(timeout=9.5)
            if decision_payload:
                ai_info["decisions"] = decision_payload
                ai_info["models"].append("gemini-decision-2")
                ai_info["ai_used"] = True
        except FuturesTimeout:
            ai_info["decision_error"] = "Timed out"
        except Exception as exc:
            ai_info["decision_error"] = str(exc)[:180]

        try:
            parsed, used_model, fallback_errors = f_exp.result(timeout=12.5)
            ai_info["explanation"] = parsed
            ai_info["models"].append(used_model)
            if fallback_errors:
                ai_info["explanation_fallback_from"] = fallback_errors
            ai_info["ai_used"] = True

            merged = _merge_risk(local_result["risk_level"], parsed.get("risk_level"))
            if db_match and RISK_ORDER[merged] < RISK_ORDER["High Risk"]:
                merged = "High Risk"
            local_result["risk_level"] = merged
            if parsed.get("threat_type"):
                local_result.setdefault("extracted", {})["threat_type"] = str(parsed["threat_type"])[:60]
            if parsed.get("plain_summary"):
                local_result["summary"] = parsed["plain_summary"]
            if parsed.get("next_steps"):
                local_result["next_steps"] = parsed["next_steps"][:4]
            for rf in parsed.get("red_flags", [])[:4]:
                local_result.setdefault("flags", []).append({
                    "severity": "AI",
                    "title": "Gemini AI Insight",
                    "detail": rf,
                })
        except FuturesTimeout:
            ai_info["explanation_error"] = "Timed out"
        except Exception as exc:
            ai_info["explanation_error"] = str(exc)[:180]

    dec_prob = (ai_info.get("decisions") or {}).get("scam_probability")
    if dec_prob is not None:
        ai_score = int(round(dec_prob * 100))
        local_result["score"] = max(local_result.get("score", 0), ai_score)
        if dec_prob >= 0.78 and not db_match:
            local_result["risk_level"] = _merge_risk(local_result["risk_level"], "High Risk")
        elif dec_prob >= 0.45 and not db_match:
            local_result["risk_level"] = _merge_risk(local_result["risk_level"], "Suspicious")

    if ai_info["ai_used"]:
        ai_info["mode"] = "gemini_plus_rules"
        via = "SDK" if use_sdk else "REST"
        ai_info["note"] = f"Enhanced with {', '.join(ai_info['models'])} ({via}, store=False)."
    else:
        ai_info["note"] = "Gemini API call failed; fell back to local rule-based analysis."

    return ai_info


ASSISTANT_SYSTEM_PROMPT = (
    "You are the CYBER NOVA AI Safety Assistant — a calm, concise, everyday cybersecurity helper. "
    "Answer questions about suspicious links, QR codes, OTP/UPI scams, fake APKs, phishing, account safety, "
    "and fraud recovery in clear plain language (short paragraphs or brief bullet points). "
    "Never ask users to share real passwords, OTPs, PINs, or card numbers. "
    "When someone suspects active financial fraud in India, advise calling Helpline 1930 and reporting at cybercrime.gov.in. "
    "Be honest: never claim a check can guarantee 100% safety."
)


def _offline_assistant_reply(user_message: str, lang: str = "en") -> str:
    lang_code = _normalize_lang(lang)
    m = user_message.lower()
    if lang_code == "hi":
        if any(k in m for k in ("1930", "money", "lost", "scammed", "fraud", "paid", "debited", "पैसे", "ठगी", "धोखा")):
            return (
                "यदि आपके साथ ऑनलाइन धोखाधड़ी हुई है:\n"
                "1. तुरंत राष्ट्रीय साइबर क्राइम हेल्पलाइन **1930** पर कॉल करें।\n"
                "2. अपने बैंक ऐप में कार्ड, UPI या नेट बैंकिंग ब्लॉक करें।\n"
                "3. चैट, लिंक और UTR ट्रांज़ैक्शन नंबर का स्क्रीनशॉट सुरक्षित रखें।\n"
                "4. cybercrime.gov.in पर आधिकारिक शिकायत दर्ज करें।"
            )
        if any(k in m for k in ("apk", "install", "app", "wedding", "फाइल", "ऐप")):
            return "व्हाट्सऐप या SMS से आई APK फाइल कभी इंस्टॉल न करें। अगर इंस्टॉल हो गई है तो Airplane Mode चालू करें, उसे अनइंस्टॉल करें और बैंकिंग ऐप न खोलें।"
        return "अभी लाइव AI सर्वर से कनेक्शन नहीं हो सका। किसी भी संदिग्ध लिंक, QR कोड, संदेश या APK को ऊपर Scanner टूल में जांचें। OTP या PIN किसी को न दें — धोखाधड़ी पर **1930** पर कॉल करें।"

    if lang_code == "te":
        if any(k in m for k in ("1930", "money", "lost", "scammed", "fraud", "paid", "debited", "డబ్బు", "మోసం")):
            return (
                "మీరు ఆన్‌లైన్ మోసానికి గురైతే వెంటనే చేయవలసినవి:\n"
                "1. వెంటనే నేషనల్ సైబర్ క్రైమ్ హెల్ప్‌లైన్ **1930** కు కాల్ చేయండి.\n"
                "2. మీ బ్యాంక్ యాప్‌లో కార్డ్, UPI లేదా నెట్ బ్యాంకింగ్‌ను బ్లాక్ చేయండి.\n"
                "3. చాట్‌లు, లింకులు మరియు UTR నంబర్ స్క్రీన్‌షాట్‌లను భద్రపరచండి.\n"
                "4. cybercrime.gov.in లో ఫిర్యాదు చేయండి."
            )
        if any(k in m for k in ("apk", "install", "app", "wedding", "యాప్", "ఫైల్")):
            return "వాట్సాప్ లేదా SMS ద్వారా వచ్చిన APK ఫైళ్లను ఎప్పుడూ ఇన్‌స్టాల్ చేయవద్దు. ఇప్పటికే ఇన్‌స్టాల్ చేసి ఉంటే Airplane Mode ఆన్ చేసి, యాప్‌ను అన్‌ఇన్‌స్టాల్ చేయండి."
        return "ప్రస్తుతం లైవ్ AI సర్వర్ అందుబాటులో లేదు. అనుమానాస్పద లింక్, QR కోడ్, మెసేజ్ లేదా APKని పైన Scanner టూల్స్‌లో చెక్ చేయండి. OTP/PIN ఎవరికీ చెప్పకండి — మోసం జరిగితే **1930** కు కాల్ చేయండి."

    if any(k in m for k in ("1930", "money", "lost", "scammed", "fraud", "paid", "debited", "stolen")):
        return (
            "If you suspect financial fraud or unauthorized payment:\n"
            "1. Call India's National Cyber Crime Helpline **1930** right away.\n"
            "2. Block your card, UPI ID, or net banking in your bank app.\n"
            "3. Save screenshots, URLs, phone numbers, and transaction UTR IDs.\n"
            "4. File an official complaint at cybercrime.gov.in."
        )
    if any(k in m for k in ("apk", "install", "app", "wedding", "file")):
        return (
            "Do not install APK files sent over WhatsApp, SMS, or Telegram.\n"
            "If already installed: turn on **Airplane Mode**, disable unfamiliar Accessibility / Device Admin settings, "
            "uninstall the app, and avoid banking apps until your phone is scanned."
        )
    if any(k in m for k in ("qr", "upi", "pin", "refund", "cashback")):
        return (
            "Remember the golden rule: scanning a QR code or entering your UPI PIN can only **send** money — "
            "you never need to scan a QR or enter a PIN to receive money or a refund."
        )
    if any(k in m for k in ("otp", "password", "kyc", "block", "suspend")):
        return (
            "No legitimate bank or government agency asks for your OTP, PIN, or password over calls, SMS, or links. "
            "Always verify directly inside the official bank app or website typed manually."
        )
    return (
        "The live AI service is temporarily unavailable, so I'm giving quick offline guidance. "
        "You can paste any suspicious link, QR code, message, or APK in the Scanner tools above, "
        "and remember: never share OTPs/PINs or install unknown APKs. For active fraud in India, call **1930**."
    )


def analyze_image_with_gemini(
    image_bytes: bytes,
    mime_type: str,
    filename: str = "screenshot.png",
    user_note: str = "",
    lang: str = "en",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Multimodal scam inspection for screenshots/images using gemini-decision-2 + gemini-3.5-flash-lite (fallback gemini-helium).
    Zero server-side disk retention; store=False on Interactions API.
    """
    lang_code = _normalize_lang(lang)
    lang_instruction = (
        f" Respond in {LANG_NAMES[lang_code]}. Keep JSON keys and risk_level enum strictly in English."
        if lang_code != "en"
        else ""
    )
    size_kb = round(len(image_bytes) / 1024, 1)
    safe_note = redact_sensitive_numbers((user_note or "").strip()[:600])

    base_result: dict[str, Any] = {
        "risk_level": "Unknown",
        "score": 0,
        "summary": "Screenshot received. Configure GEMINI_API_KEY on the server to enable visual AI scam inspection.",
        "flags": [],
        "next_steps": [
            "Never enter OTPs, PINs, or passwords from links shown in screenshots.",
            "Verify payment claims directly inside your official bank or UPI app — never trust screenshots alone.",
            "For urgent fraud in India, call Helpline 1930 and report at cybercrime.gov.in.",
        ],
        "extracted": {
            "filename": filename[:120],
            "mime_type": mime_type,
            "size_kb": size_kb,
            "mode": "Multimodal AI Screenshot Analysis",
        },
    }
    ai_info: dict[str, Any] = {
        "ai_used": False,
        "mode": "offline",
        "models": [],
        "decisions": None,
        "explanation": None,
        "note": "Live visual AI unavailable; please double-check manually in your official app.",
    }

    if not is_gemini_configured():
        return base_result, ai_info

    b64 = base64.b64encode(image_bytes).decode("utf-8")
    prompt_text = (
        "Inspect this screenshot/image carefully for cyber scams, phishing, fake UPI/bank receipts, "
        "impersonation, fake KYC/challan/delivery alerts, Digital Arrest threats, fake job offers, "
        "or suspicious QR codes/links. Mask any private OTP/PIN/phone/card numbers in your output."
    )
    if safe_note:
        prompt_text += f"\nUser context: {safe_note}"

    multimodal_input = [
        {"type": "text", "text": prompt_text},
        {"type": "image", "data": b64, "mime_type": mime_type},
    ]
    use_sdk = _has_genai_sdk()

    def _run_img_decision() -> dict[str, Any]:
        if use_sdk:
            from google import genai

            beta_client = genai.Client(http_options={"api_version": "v1beta", "timeout": 10_000, "retry_options": {"attempts": 1}})
            dec = beta_client.decisions.create(
                model="gemini-decision-2",
                input=[
                    {"type": "text", "text": prompt_text},
                    {"type": "image", "data": b64, "mime_type": mime_type, "resolution": "high"},
                ],
                questions=DECISION_QUESTIONS,
            )
            answers = dec.answers or {}
        else:
            dec_resp = _post_json(
                "https://generativelanguage.googleapis.com/v1beta/decisions",
                {
                    "model": "gemini-decision-2",
                    "input": [
                        {"type": "text", "text": prompt_text},
                        {"type": "image", "data": b64, "mime_type": mime_type, "resolution": "high"},
                    ],
                    "questions": DECISION_QUESTIONS,
                },
                timeout=10.0,
            )
            answers = dec_resp.get("answers") or {}
        return _extract_decision_payload(answers)

    def _run_img_explanation() -> tuple[dict[str, Any], str, list[str]]:
        return _run_explanation_with_fallback(
            context_summary=multimodal_input,
            system_instruction=IMAGE_SYSTEM_PROMPT + lang_instruction,
            use_sdk=use_sdk,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_dec = pool.submit(_run_img_decision)
        f_exp = pool.submit(_run_img_explanation)

        try:
            decision_payload = f_dec.result(timeout=11.5)
            if decision_payload:
                ai_info["decisions"] = decision_payload
                ai_info["models"].append("gemini-decision-2")
                ai_info["ai_used"] = True
        except FuturesTimeout:
            ai_info["decision_error"] = "Timed out"
        except Exception as exc:
            ai_info["decision_error"] = str(exc)[:180]

        try:
            parsed, used_model, fallback_errors = f_exp.result(timeout=14.0)
            ai_info["explanation"] = parsed
            ai_info["models"].append(used_model)
            if fallback_errors:
                ai_info["explanation_fallback_from"] = fallback_errors
            ai_info["ai_used"] = True
            base_result["risk_level"] = _merge_risk(base_result["risk_level"], parsed.get("risk_level"))
            if parsed.get("threat_type"):
                base_result["extracted"]["threat_type"] = str(parsed["threat_type"])[:60]
            if parsed.get("plain_summary"):
                base_result["summary"] = redact_sensitive_numbers(str(parsed["plain_summary"]))
            if parsed.get("next_steps"):
                base_result["next_steps"] = [redact_sensitive_numbers(str(s)) for s in parsed["next_steps"][:4]]
            for rf in (parsed.get("red_flags") or [])[:5]:
                base_result["flags"].append({
                    "severity": "AI",
                    "title": "Visual AI Observation",
                    "detail": redact_sensitive_numbers(str(rf)),
                })
        except FuturesTimeout:
            ai_info["explanation_error"] = "Timed out"
        except Exception as exc:
            ai_info["explanation_error"] = str(exc)[:180]

    dec_prob = (ai_info.get("decisions") or {}).get("scam_probability")
    if dec_prob is not None:
        base_result["score"] = max(base_result["score"], int(round(dec_prob * 100)))
        if dec_prob >= 0.78:
            base_result["risk_level"] = _merge_risk(base_result["risk_level"], "High Risk")
        elif dec_prob >= 0.45:
            base_result["risk_level"] = _merge_risk(base_result["risk_level"], "Suspicious")
        elif base_result["risk_level"] == "Unknown":
            base_result["risk_level"] = "Safe"
    elif base_result["risk_level"] == "High Risk":
        base_result["score"] = 85
    elif base_result["risk_level"] == "Suspicious":
        base_result["score"] = 52
    elif base_result["risk_level"] == "Safe":
        base_result["score"] = 10

    if ai_info["ai_used"]:
        ai_info["mode"] = "gemini_vision"
        via = "SDK" if use_sdk else "REST"
        ai_info["note"] = f"Visual scan by {', '.join(ai_info['models'])} ({via}, store=False, not saved)."

    return base_result, ai_info


def chat_with_assistant(
    message: str,
    history: list[dict[str, str]] | None = None,
    lang: str = "en",
    last_scan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Single/multi-turn cyber-safety chat with optional recent-scan awareness, PII redaction, and EN/HI/TE support."""
    lang_code = _normalize_lang(lang)
    lang_instruction = (
        f" Always reply clearly in {LANG_NAMES[lang_code]}."
        if lang_code != "en"
        else ""
    )
    clean_msg = redact_sensitive_numbers((message or "").strip()[:2000])
    if not clean_msg:
        return {"reply": _offline_assistant_reply("", lang_code), "ai_used": False, "model": "offline", "lang": lang_code}

    if not is_gemini_configured():
        return {"reply": _offline_assistant_reply(clean_msg, lang_code), "ai_used": False, "model": "offline", "lang": lang_code}

    convo_lines: list[str] = []
    if isinstance(last_scan, dict) and last_scan.get("risk_level"):
        scan_ctx = (
            f"[User's latest CYBER NOVA scan — type: {str(last_scan.get('scan_type', 'unknown'))[:20]}, "
            f"risk: {str(last_scan.get('risk_level', ''))[:20]}, score: {str(last_scan.get('score', ''))[:5]}/100, "
            f"threat_type: {redact_sensitive_numbers(str(last_scan.get('threat_type', ''))[:60])}, "
            f"summary: {redact_sensitive_numbers(str(last_scan.get('summary', ''))[:320])}]"
        )
        convo_lines.append(scan_ctx)
    for item in (history or [])[-8:]:
        role = "User" if item.get("role") == "user" else "Assistant"
        txt = redact_sensitive_numbers(str(item.get("content", "")).strip()[:800])
        if txt:
            convo_lines.append(f"{role}: {txt}")
    convo_lines.append(f"User: {clean_msg}")
    prompt = "\n".join(convo_lines)

    use_sdk = _has_genai_sdk()
    errors: list[str] = []
    for model_name, t_s in FAST_CHAT_MODELS:
        try:
            reply = _call_interaction_text(
                model=model_name,
                prompt=prompt,
                system_instruction=ASSISTANT_SYSTEM_PROMPT + lang_instruction,
                timeout_s=t_s,
                use_sdk=use_sdk,
            )
            if reply:
                out: dict[str, Any] = {
                    "reply": reply,
                    "ai_used": True,
                    "model": model_name,
                    "lang": lang_code,
                }
                if errors:
                    out["fallback_from"] = errors
                return out
            errors.append(f"{model_name}: Empty response")
        except Exception as exc:
            errors.append(f"{model_name}: {type(exc).__name__}: {str(exc)[:140]}")

    return {
        "reply": _offline_assistant_reply(clean_msg, lang_code),
        "ai_used": False,
        "model": "offline",
        "lang": lang_code,
        "error_detail": "; ".join(errors) or "All AI models failed",
    }
