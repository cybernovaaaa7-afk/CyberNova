# CYBER NOVA — AI Cyber Threat Awareness & Detection

**"A Smarter Way to Stay Safe."**
KLU Design Thinking for Innovation & Entrepreneurship (2026–2027 Tri Semester – II · Section S9 · Batch A)

A full-stack MVP covering all **8 CYBER NOVA features** using your planned stack (**HTML/CSS/JS + Python Flask + SQLite + Gemini API**).

## Features (1 per Team Member)

| # | Feature | Owner | How it works |
|---|---|---|---|
| 01 | **Fake QR Code Detection** | Kuppa Anirudh (Lead) | Local QR image decoding (`BarcodeDetector`) + UPI payment & URL inspection |
| 02 | **Malicious Link Detection** | B. Sri Harika | Checks URL shorteners, redirect params, IP hosts, suspicious TLDs & direct APKs |
| 03 | **APK Shield** | Mounika | Strictly **static** ZIP/manifest permission inspection in memory — never executes files |
| 04 | **AI Message Scam Detection** | L. Jyothi Yeseswi | Indian scam pattern detection + optional **Gemini API** analysis |
| 05 | **Fake Website Detection** | Sai Likith Kumar | Brand impersonation, punycode lookalikes, deep subdomains & HTTP warnings |
| 06 | **Scam Link Database** | K. Venu Gopal | SQLite database of reported suspicious URLs/domains/QRs for instant repeat matching |
| 07 | **Risk Alerts** | Venkata Prasad | Honest 4-tier labels: `Safe`, `Suspicious`, `High Risk`, `Unknown` + plain explanations |
| 08 | **Emergency Fraud Assistance** | Ujjawal Kumar | Recovery checklists, India Helpline **1930**, and **cybercrime.gov.in** reporting |

## Gemini API Integration (Current `google-genai` SDK >= 3.8.0)

When `GEMINI_API_KEY` is configured in `.env`, CYBER NOVA enhances local rule checks with two models:

1. **`gemini-decision-2` (Decisions API, `v1beta`)** — Calibrated yes/no scam probability (`noul`), threat category (`choice`), and severity (`score`), with 0 output tokens.
2. **`gemini-helium` (Interactions API, `store=False`)** — Plain-language summary, concise red flags, and India-specific next-step safety guidance via strict JSON structured output (`response_format`).

**Privacy safeguards:** `store=False` is set on Interactions API calls so user-submitted content is not retained server-side, and OTP-like codes / 12–16 digit numbers are redacted before leaving your machine.

If `GEMINI_API_KEY` is **not** set, CYBER NOVA automatically runs its local deterministic rule-based engine with zero crashes.

## Quick Start (Full Flask + SQLite + Gemini AI Mode)

1. Install **Python 3.10+** from [python.org](https://www.python.org/downloads/) (check **"Add Python to PATH"** on Windows).
2. Open PowerShell inside this folder:
   ```powershell
   pip install -r requirements.txt
   copy .env.example .env
   ```
3. *(Optional, for AI analysis)* Edit `.env` and set your key from [Google AI Studio](https://aistudio.google.com/apikey):
   ```env
   GEMINI_API_KEY=your_real_key_here
   ```
4. Run the app:
   ```powershell
   python app.py
   ```
5. Open **http://localhost:5000** in your browser.

## Instant Browser Preview (No Python Required)

You can also double-click `static/index.html` to preview the dashboard immediately. Every scanner, the Scam Link Database, Scan History (`localStorage`), Emergency 1930 guide, and basic static APK inspection work in preview mode. Start `app.py` for full SQLite persistence, deep `AndroidManifest.xml` binary string scanning, and Gemini API analysis.

## Honest Limitations

CYBER NOVA is an educational **decision-support tool** — not a replacement for antivirus software, banks, or law enforcement. **Safe ≠ guaranteed harmless.**
