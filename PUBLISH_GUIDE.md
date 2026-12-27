# CYBER NOVA — Phone Install, Public Server & Store Publishing Guide

## 1. Open on Your Phone Today (Fastest)

### Option A — Android APK (from Android Studio or built APK)
1. Copy `downloads/cyber-nova.apk` onto your Android phone (USB cable, WhatsApp to yourself, or Google Drive).
2. Tap `cyber-nova.apk` → allow **Install unknown apps** if prompted → tap **Install**.
3. Open **CYBER NOVA**. Basic QR, link, message, Scam Link DB, History, and Emergency `1930` checks work **immediately offline**.

### Option B — iPhone & Android via Browser (PWA, no install file needed)
1. Deploy the public HTTPS server (Section 2 below) to get a URL like `https://cyber-nova.onrender.com`.
2. **iPhone (Safari):** Open the URL → tap **Share** → **Add to Home Screen**.
3. **Android (Chrome):** Open the URL → tap **⋮** → **Install app**.

---

## 2. Deploy the Public HTTPS Server (Free Tier — Render)

This gives you a public HTTPS URL (`https://your-app.onrender.com`) so your phone app, teammates, and faculty can use **CYBER NOVA**, keep `GEMINI_API_KEY` secret, and share the **Scam Link Database**.

1. Push this `cyber-nova` folder to a **GitHub** repository (make sure `.env` is **NOT** uploaded!).
2. Go to [render.com](https://render.com) → sign in → **New + → Blueprint** (or **Web Service**).
3. Select your GitHub repo — Render automatically detects `render.yaml` (`pip install -r requirements.txt` and `gunicorn app:app`).
4. In Render **Environment Variables**, add `GEMINI_API_KEY` (paste your Google AI Studio key).
5. Wait ~2 minutes for deploy → copy your live HTTPS URL (e.g. `https://cyber-nova.onrender.com`).
6. Open **CYBER NOVA → Download → Server & Mobile API Connection** on your phone, paste that URL, and tap **Save & Test**.

> **Note:** On Render's free tier, SQLite resets if the service restarts/redeploys and sleeps after inactivity. For permanent production history, connect a managed PostgreSQL database later.

---

## 3. Publish to Google Play Store (Android)

**Prerequisites (done by your team/account owner):**
- Google Play Developer account (**\$25 one-time fee**) at [play.google.com/console](https://play.google.com/console)
- A hosted **Privacy Policy URL** (required — explain that scans are user-submitted, static APK only, and optional Gemini AI uses `store=False`)

**Build a signed `.aab` (Android App Bundle):**
1. Open `mobile/android` in **Android Studio** (or double-click `mobile\open-android-studio.bat`).
2. Click **Build → Generate Signed Bundle / APK... → Android App Bundle (.aab)**.
3. Create a **release keystore** and **back it up safely** (losing it prevents future app updates).
4. Upload the signed `.aab` to **Google Play Console → Internal testing** first, complete the Store Listing, Data Safety form, and screenshots, then roll out to Production.

---

## 4. Publish to Apple App Store (iOS)

**Prerequisites:**
- Apple Developer Program membership (**\$99/year**) at [developer.apple.com](https://developer.apple.com/programs/)
- **macOS with Xcode** (or a cloud macOS CI service such as **Codemagic**, **GitHub Actions macOS**, or **Ionic Appflow**) — Windows cannot compile `.ipa` files directly.

**Steps on a Mac:**
1. Copy the `cyber-nova/mobile` folder to a Mac and run:
   ```bash
   npm install
   node sync-www.js
   npx cap sync ios
   npx cap open ios
   ```
2. In **Xcode**, set your **Team** (Signing & Capabilities), bundle ID (`com.cybernova.safety`), and app icons.
3. Run on a test iPhone, then **Product → Archive → Distribute App → App Store Connect**.
4. **App Review Tip (Guideline 4.2):** Apple often rejects apps that feel like a simple website wrapper. Before submitting to the App Store, consider adding native plugins (camera QR scanner via `@capacitor/camera` / ML Kit, native Share Sheet extension to scan links directly from WhatsApp, and haptic feedback).
