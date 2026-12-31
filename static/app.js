/* CYBER NOVA — Unified Frontend Controller */

const TITLES = {
  dashboard: "Home",
  scanner: "Scanner",
  assistant: "AI Assistant",
  scamdb: "Scam Database",
  history: "History",
  emergency: "Helpline 1930",
  download: "Download",
  about: "About",
};

const LS_HIST_PREFIX = "cyber_nova_history_v2:";
const LS_CHAT_PREFIX = "cyber_nova_chat_v1:";
const LS_DB = "cyber_nova_scamdb_v1";
const LS_THEME = "cyber_nova_theme_v1";
const LS_THEME_NY = "cyber_nova_theme_ny2027_seen_v1";
const LS_NY_BANNER_DISMISSED = "cyber_nova_ny2027_banner_hidden";
const LS_LANG = "cyber_nova_lang_v1";
const LS_API = "cyber_nova_api_base_v1";
const LS_TOKEN = "cyber_nova_auth_token_v1";
const LS_USER = "cyber_nova_auth_user_v1";
const LS_USERS = "cyber_nova_local_users_v1";

const I18N = {
  en: {
    greetMorning: "Good morning",
    greetAfternoon: "Good afternoon",
    greetEvening: "Good evening",
    heroSub: "Check any link, QR code, message, or APK before you act.",
    quickPlaceholder: "Paste a link, UPI QR code, or suspicious message...",
    checkBtn: "Check",
    scanQrBtn: "Scan QR",
    helplineTitle: "National Cyber Crime Helpline · 1930",
    helplineSub: "Already clicked a suspicious link, shared an OTP, or paid a scammer? Act immediately.",
    chatPlaceholder: "Ask CYBER NOVA AI anything about online safety...",
    chatSend: "Send",
    chatClear: "Clear chat",
    chatWelcome: "Hi {name}! I'm your CYBER NOVA AI Safety Assistant. Ask me about suspicious links, QR payments, fake APKs, OTP scams, or what to do after a scam.",
    chatPrivacy: "OTPs, phone numbers, emails, PAN, and card digits are masked before calling AI.",
    risk: { Safe: "Safe", Suspicious: "Suspicious", "High Risk": "High Risk", Unknown: "Unknown" },
    nav: { dashboard: "Home", qr: "QR Code Scanner", url: "Link & Website", message: "AI Message Scam", apk: "APK Shield", assistant: "AI Assistant", scamdb: "Scam DB", history: "History", emergency: "Helpline 1930", download: "Download", about: "About" },
  },
  hi: {
    greetMorning: "सुप्रभात",
    greetAfternoon: "नमस्ते",
    greetEvening: "शुभ संध्या",
    heroSub: "क्लिक या भुगतान करने से पहले किसी भी लिंक, QR कोड, संदेश या APK की जांच करें।",
    quickPlaceholder: "लिंक, UPI QR कोड या संदिग्ध संदेश यहाँ पेस्ट करें...",
    checkBtn: "जांचें",
    scanQrBtn: "QR स्कैन",
    helplineTitle: "राष्ट्रीय साइबर क्राइम हेल्पलाइन · 1930",
    helplineSub: "किसी संदिग्ध लिंक पर क्लिक किया, OTP दिया या पैसे कट गए? तुरंत कार्रवाई करें।",
    chatPlaceholder: "ऑनलाइन सुरक्षा के बारे में CYBER NOVA AI से कुछ भी पूछें...",
    chatSend: "भेजें",
    chatClear: "चैट साफ करें",
    chatWelcome: "नमस्ते {name}! मैं आपका CYBER NOVA AI सुरक्षा सहायक हूँ। संदिग्ध लिंक, QR भुगतान, फर्जी APK या OTP ठगी के बारे में पूछें।",
    chatPrivacy: "AI को भेजने से पहले OTP, फोन नंबर, ईमेल, PAN और कार्ड नंबर छुपा दिए जाते हैं।",
    risk: { Safe: "सुरक्षित", Suspicious: "संदिग्ध", "High Risk": "उच्च जोखिम", Unknown: "अज्ञात" },
    nav: { dashboard: "होम", qr: "QR स्कैनर", url: "लिंक और वेबसाइट", message: "AI संदेश स्कैन", apk: "APK शील्ड", assistant: "AI सहायक", scamdb: "स्कैम डेटाबेस", history: "इतिहास", emergency: "हेल्पलाइन 1930", download: "डाउनलोड", about: "परिचय" },
  },
  te: {
    greetMorning: "శుభోదయం",
    greetAfternoon: "నమస్కారం",
    greetEvening: "శుభ సాయంత్రం",
    heroSub: "క్లిక్ లేదా పేమెంట్ చేసే ముందు ఏ లింక్, QR కోడ్, మెసేజ్ లేదా APKనైనా చెక్ చేయండి.",
    quickPlaceholder: "లింక్, UPI QR కోడ్ లేదా అనుమానాస్పద మెసేజ్ పేస్ట్ చేయండి...",
    checkBtn: "చెక్",
    scanQrBtn: "QR స్కాన్",
    helplineTitle: "నేషనల్ సైబర్ క్రైమ్ హెల్ప్‌లైన్ · 1930",
    helplineSub: "అనుమానాస్పద లింక్ క్లిక్ చేశారా, OTP ఇచ్చారా లేదా డబ్బు పోయిందా? వెంటనే చర్య తీసుకోండి.",
    chatPlaceholder: "ఆన్‌లైన్ భద్రత గురించి CYBER NOVA AI ని ఏదైనా అడగండి...",
    chatSend: "పంపండి",
    chatClear: "చాట్ క్లియర్",
    chatWelcome: "నమస్కారం {name}! నేను మీ CYBER NOVA AI భద్రతా సహాయకుడిని. అనుమానాస్పద లింకులు, QR పేమెంట్స్, నకిలీ APKలు లేదా OTP మోసాల గురించి అడగండి.",
    chatPrivacy: "AIకి పంపే ముందు OTPలు, ఫోన్ నంబర్లు, ఈమెయిళ్లు, PAN మరియు కార్డు నంబర్లు దాచబడతాయి.",
    risk: { Safe: "సురక్షితం", Suspicious: "అనుమానాస్పదం", "High Risk": "అధిక ప్రమాదం", Unknown: "తెలియదు" },
    nav: { dashboard: "హోమ్", qr: "QR స్కానర్", url: "లింక్ & వెబ్‌సైట్", message: "AI మెసేజ్ స్కాన్", apk: "APK షీల్డ్", assistant: "AI సహాయకుడు", scamdb: "స్కామ్ డేటాబేస్", history: "చరిత్ర", emergency: "హెల్ప్‌లైన్ 1930", download: "డౌన్‌లోడ్", about: "గురించి" },
  },
};

const SEED_DB = [
  { id: 1, indicator: "wedding-invite-apk.xyz", category: "url", risk_level: "High Risk", reason: "Sample demo entry: Fake wedding-invite APK domain.", source: "Demo", reports_count: 1 },
  { id: 2, indicator: "sbi-kyc-verify-now.top", category: "url", risk_level: "High Risk", reason: "Sample demo entry: Lookalike banking KYC phishing page.", source: "Demo", reports_count: 1 },
  { id: 3, indicator: "upi-refund-claim.click", category: "qr", risk_level: "High Risk", reason: "Sample demo entry: Deceptive UPI refund QR link.", source: "Demo", reports_count: 1 },
];

const state = {
  online: false,
  aiReady: false,
  user: null,
  authMode: "local",
  lang: localStorage.getItem(LS_LANG) || "en",
  scanMode: "qr",
  apkFile: null,
  stream: null,
  track: null,
  raf: null,
  torch: false,
  pwaPrompt: null,
};

function t() { return I18N[state.lang] || I18N.en; }
function riskLabel(lvl) { return (t().risk && t().risk[lvl]) || lvl; }

function applyLang(lang) {
  const code = I18N[lang] ? lang : "en";
  state.lang = code;
  localStorage.setItem(LS_LANG, code);
  document.documentElement.lang = code;
  $$("[data-lang-set]").forEach((b) => b.classList.toggle("active", b.dataset.langSet === code));
  const d = t();
  const qInp = $("#quickScanInput"); if (qInp) qInp.placeholder = d.quickPlaceholder;
  const qBtn = $("#quickScanBtn"); if (qBtn) qBtn.textContent = d.checkBtn;
  const heroSub = $(".hero-greeting p"); if (heroSub) heroSub.textContent = d.heroSub;
  const hlTitle = $(".helpline-card h3"); if (hlTitle) hlTitle.textContent = d.helplineTitle;
  const hlSub = $(".helpline-card p"); if (hlSub) hlSub.textContent = d.helplineSub;
  const cInp = $("#chatInput"); if (cInp) cInp.placeholder = d.chatPlaceholder;
  const cSend = $("#chatSendBtn"); if (cSend) cSend.textContent = d.chatSend;
  const cClr = $("#chatClearBtn"); if (cClr) cClr.textContent = d.chatClear;
  const cPriv = $(".chat-privacy"); if (cPriv) cPriv.textContent = d.chatPrivacy;

  // Update sidebar labels cleanly keeping each SVG icon intact
  Object.entries(d.nav).forEach(([key, label]) => {
    const btn = document.querySelector(`.nav-btn[data-tab="${key}"], .nav-btn[data-open-scan="${key}"]`);
    if (btn) {
      const svg = btn.querySelector("svg");
      btn.innerHTML = "";
      if (svg) btn.appendChild(svg);
      btn.appendChild(document.createTextNode(" " + label));
    }
  });
  if (state.user) $("#greetingTitle").textContent = `${greeting()}, ${firstName(state.user.full_name)}`;
  if ($("#tab-assistant")?.classList.contains("active")) renderChat();
}

const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const slug = (l) => String(l || "Unknown").toLowerCase().replace(/\s+/g, "-");

function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.remove("show"), 2500);
}

const DEFAULT_REMOTE_API = "https://cybernova-37el.onrender.com";

function apiBase() {
  const saved = (localStorage.getItem(LS_API) || "").trim().replace(/\/+$/, "");
  if (saved) return saved;
  // Native Capacitor Android/iOS app automatically connects to the live Render server
  if (window.Capacitor?.isNativePlatform?.() || location.protocol === "file:" || location.protocol === "capacitor:") {
    return DEFAULT_REMOTE_API;
  }
  return "";
}
function apiUrl(path) {
  const b = apiBase();
  return b ? `${b}${path}` : path;
}
function authHeaders(extra = {}) {
  const tok = localStorage.getItem(LS_TOKEN) || "";
  if (tok && !tok.startsWith("local:")) {
    return { Authorization: `Bearer ${tok}`, ...extra };
  }
  return { ...extra };
}

// ---------- Theme (Auto / Light / Dark / New Year 2027) ----------
let nyEngine = null;

function isNewYearWindow() {
  const now = Date.now();
  const start = new Date("2026-12-30T00:00:00+05:30").getTime();
  const end = new Date("2027-01-07T00:00:00+05:30").getTime();
  return now >= start && now <= end;
}

function resolveInitialTheme() {
  // Show the New Year 2027 surprise automatically once during the celebration window
  if (isNewYearWindow() && !localStorage.getItem(LS_THEME_NY)) {
    localStorage.setItem(LS_THEME_NY, "1");
    return "newyear";
  }
  const saved = localStorage.getItem(LS_THEME);
  if (["auto", "light", "dark", "newyear"].includes(saved)) return saved;
  return isNewYearWindow() ? "newyear" : "auto";
}

function applyTheme(mode) {
  const v = ["auto", "light", "dark", "newyear"].includes(mode) ? mode : "auto";
  document.documentElement.setAttribute("data-theme", v);
  localStorage.setItem(LS_THEME, v);
  $$("[data-theme-set]").forEach((b) => b.classList.toggle("active", b.dataset.themeSet === v));
  if (nyEngine) {
    if (v === "newyear") nyEngine.start();
    else nyEngine.stop();
  }
}

// ---------- New Year 2027 Fireworks, Starfield & Countdown ----------
function initNewYear2027() {
  const canvas = $("#nyCanvas");
  const banner = $("#nyBanner");
  const cdWrap = $("#nyCountdown");
  const bTitle = $("#nyBannerTitle");
  const bSub = $("#nyBannerSub");
  const elH = $("#nyHours");
  const elM = $("#nyMins");
  const elS = $("#nySecs");
  const celebrateBtn = $("#nyCelebrateBtn");
  const dismissBtn = $("#nyDismissBtn");
  const splashTag = $("#splashNyTag");
  const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;

  const targetMs = new Date(2027, 0, 1, 0, 0, 0).getTime();
  let firedMidnightSalvo = false;

  function pad2(n) { return String(Math.max(0, Math.floor(n))).padStart(2, "0"); }

  function updateCountdown() {
    const diff = targetMs - Date.now();
    if (diff <= 0) {
      if (bTitle) bTitle.textContent = "Happy New Year 2027!";
      if (bSub) bSub.textContent = "Here's to a bright, safe & scam-free year ahead";
      if (splashTag) splashTag.textContent = "HAPPY NEW YEAR · 2027";
      if (cdWrap) cdWrap.classList.add("hidden");
      if (!firedMidnightSalvo && document.documentElement.getAttribute("data-theme") === "newyear") {
        firedMidnightSalvo = true;
        launchSalvo(7);
      }
      return;
    }
    const hrs = Math.floor(diff / 3600000);
    const mins = Math.floor((diff % 3600000) / 60000);
    const secs = Math.floor((diff % 60000) / 1000);
    if (elH) elH.textContent = pad2(hrs);
    if (elM) elM.textContent = pad2(mins);
    if (elS) elS.textContent = pad2(secs);
    if (bTitle) bTitle.textContent = hrs >= 24 ? "New Year 2027 Edition" : "Counting down to 2027";
  }

  let cdTimer = null;

  // Canvas Fireworks & Starfield Engine (zero external dependencies, HiDPI crisp)
  const ctx = canvas ? canvas.getContext("2d") : null;
  let w = 0, h = 0, dpr = 1;
  let running = false, rafId = 0, autoTimer = 0;
  let stars = [], dust = [], rockets = [], sparks = [];

  const PALETTES = [
    ["#fff6d6", "#f5c96b", "#e39f2c"], // Champagne Gold
    ["#ffffff", "#ffe6b3", "#f472b6"], // Rose Gold
    ["#f0f9ff", "#93c5fd", "#60a5fa"], // Midnight Sapphire
    ["#faf5ff", "#e9d5ff", "#c084fc"], // Aurora Violet
    ["#fffbeb", "#fde68a", "#fb923c"], // Amber Starlight
  ];

  function resize() {
    if (!canvas || !ctx) return;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = Math.floor(w * dpr);
    canvas.height = Math.floor(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const starCount = Math.min(95, Math.max(40, Math.floor((w * h) / 14000)));
    stars = Array.from({ length: starCount }, () => ({
      x: Math.random() * w,
      y: Math.random() * h,
      r: 0.6 + Math.random() * 1.4,
      phase: Math.random() * Math.PI * 2,
      speed: 0.012 + Math.random() * 0.025,
      gold: Math.random() < 0.35,
    }));
    const dustCount = Math.min(28, Math.max(12, Math.floor(w / 48)));
    dust = Array.from({ length: dustCount }, () => ({
      x: Math.random() * w,
      y: Math.random() * h,
      r: 0.9 + Math.random() * 1.6,
      vx: (Math.random() - 0.5) * 0.18,
      vy: -0.15 - Math.random() * 0.25,
      a: 0.15 + Math.random() * 0.28,
    }));
  }

  function spawnRocket(targetX, targetY) {
    if (!w || !h || reduceMotion) return;
    const x = typeof targetX === "number" ? targetX + (Math.random() - 0.5) * 40 : w * (0.12 + Math.random() * 0.76);
    const ty = typeof targetY === "number" ? targetY : h * (0.12 + Math.random() * 0.34);
    const pal = PALETTES[Math.floor(Math.random() * PALETTES.length)];
    rockets.push({
      x,
      y: h + 12,
      tx: x + (Math.random() - 0.5) * 60,
      ty,
      vx: ((typeof targetX === "number" ? targetX : x) - x) * 0.02 + (Math.random() - 0.5) * 1.1,
      vy: -Math.max(7.5, Math.min(13.5, (h - ty) * 0.018 + 3.2)),
      pal,
      trail: [],
    });
  }

  function burst(x, y, pal) {
    const isRing = Math.random() < 0.28;
    const count = isRing ? 44 : 58 + Math.floor(Math.random() * 26);
    for (let i = 0; i < count; i++) {
      const ang = isRing ? (i / count) * Math.PI * 2 : Math.random() * Math.PI * 2;
      const spd = isRing ? 2.8 + Math.random() * 0.6 : 1.0 + Math.random() * 4.4;
      sparks.push({
        x, y,
        vx: Math.cos(ang) * spd,
        vy: Math.sin(ang) * spd,
        color: pal[Math.floor(Math.random() * pal.length)],
        life: 1,
        decay: 0.011 + Math.random() * 0.012,
        r: 1.1 + Math.random() * 1.7,
        twinkle: Math.random() < 0.45,
      });
    }
    // Inner glowing core flash
    for (let i = 0; i < 10; i++) {
      const ang = Math.random() * Math.PI * 2;
      const spd = 0.3 + Math.random() * 1.2;
      sparks.push({
        x, y,
        vx: Math.cos(ang) * spd,
        vy: Math.sin(ang) * spd,
        color: "#ffffff",
        life: 0.85,
        decay: 0.032,
        r: 1.8,
        twinkle: false,
      });
    }
  }

  function launchSalvo(count = 6) {
    if (!running) return;
    for (let i = 0; i < count; i++) {
      setTimeout(() => {
        if (!running) return;
        spawnRocket(w * (0.12 + (i / Math.max(1, count - 1)) * 0.76), h * (0.14 + Math.random() * 0.28));
      }, i * 190);
    }
  }

  function tick() {
    if (!running || !ctx) return;
    rafId = requestAnimationFrame(tick);
    if (document.hidden) return;

    ctx.clearRect(0, 0, w, h);

    // Twinkling stars
    for (const s of stars) {
      s.phase += s.speed;
      const a = 0.22 + 0.55 * (0.5 + 0.5 * Math.sin(s.phase));
      ctx.fillStyle = s.gold ? `rgba(255, 224, 140, ${a.toFixed(3)})` : `rgba(255, 255, 255, ${a.toFixed(3)})`;
      ctx.beginPath();
      ctx.arc(s.x, s.y, s.r, 0, Math.PI * 2);
      ctx.fill();
    }

    // Floating champagne dust motes
    for (const d of dust) {
      d.x += d.vx;
      d.y += d.vy;
      if (d.y < -6) { d.y = h + 6; d.x = Math.random() * w; }
      if (d.x < -6) d.x = w + 6;
      if (d.x > w + 6) d.x = -6;
      ctx.fillStyle = `rgba(245, 208, 122, ${d.a})`;
      ctx.beginPath();
      ctx.arc(d.x, d.y, d.r, 0, Math.PI * 2);
      ctx.fill();
    }

    // Rockets
    for (let i = rockets.length - 1; i >= 0; i--) {
      const r = rockets[i];
      r.trail.push({ x: r.x, y: r.y });
      if (r.trail.length > 9) r.trail.shift();
      r.x += r.vx;
      r.y += r.vy;
      r.vy += 0.08;

      for (let t = 0; t < r.trail.length; t++) {
        const pt = r.trail[t];
        const a = (t / r.trail.length) * 0.65;
        ctx.fillStyle = `rgba(255, 232, 163, ${a.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 1.0 + (t / r.trail.length) * 1.4, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.fillStyle = "#fff8dc";
      ctx.beginPath();
      ctx.arc(r.x, r.y, 2.2, 0, Math.PI * 2);
      ctx.fill();

      if (r.y <= r.ty || r.vy >= -0.8) {
        burst(r.x, r.y, r.pal);
        rockets.splice(i, 1);
      }
    }

    // Sparks
    ctx.globalCompositeOperation = "lighter";
    for (let i = sparks.length - 1; i >= 0; i--) {
      const sp = sparks[i];
      sp.x += sp.vx;
      sp.y += sp.vy;
      sp.vx *= 0.972;
      sp.vy = sp.vy * 0.972 + 0.045;
      sp.life -= sp.decay;
      if (sp.life <= 0) {
        sparks.splice(i, 1);
        continue;
      }
      const flicker = sp.twinkle && Math.random() < 0.25 ? 0.35 : 1;
      ctx.globalAlpha = Math.max(0, sp.life * flicker);
      ctx.fillStyle = sp.color;
      ctx.beginPath();
      ctx.arc(sp.x, sp.y, sp.r * Math.max(0.35, sp.life), 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = 1;
    ctx.globalCompositeOperation = "source-over";
  }

  function start() {
    if (banner && sessionStorage.getItem(LS_NY_BANNER_DISMISSED) !== "1") {
      banner.classList.remove("hidden");
    }
    updateCountdown();
    if (!cdTimer) cdTimer = setInterval(updateCountdown, 1000);
    if (!ctx || reduceMotion || running) return;
    running = true;
    resize();
    // Welcome salvo right on entry!
    setTimeout(() => launchSalvo(3), 500);
    autoTimer = setInterval(() => {
      if (!document.hidden && rockets.length < 3 && sparks.length < 260) {
        spawnRocket();
      }
    }, 3200);
    rafId = requestAnimationFrame(tick);
  }

  function stop() {
    running = false;
    cancelAnimationFrame(rafId);
    clearInterval(autoTimer);
    clearInterval(cdTimer);
    cdTimer = null;
    rockets = [];
    sparks = [];
    if (ctx) ctx.clearRect(0, 0, w, h);
  }

  window.addEventListener("resize", () => { if (running) resize(); });

  // Tap / click anywhere on empty space to launch a firework right there!
  document.addEventListener("pointerdown", (e) => {
    if (!running || e.target.closest("button, a, input, textarea, select, label, .card, .hero-scan-card, .auth-card")) return;
    spawnRocket(e.clientX, Math.min(e.clientY, h * 0.58));
  });

  celebrateBtn?.addEventListener("click", () => {
    launchSalvo(7);
    toast("Happy New Year 2027! Stay safe online.");
  });
  dismissBtn?.addEventListener("click", () => {
    sessionStorage.setItem(LS_NY_BANNER_DISMISSED, "1");
    banner?.classList.add("hidden");
  });

  nyEngine = { start, stop, launchSalvo };
}

// ---------- Navigation ----------
function closeDrawer() {
  $("#sidebar").classList.remove("open");
  $("#backdrop").classList.remove("show");
}

function goTab(id) {
  if (id !== "scanner") stopCamera();
  $$(".nav-btn[data-open-scan]").forEach((b) => b.classList.remove("active"));
  $$(".nav-btn[data-tab], .bnav-btn[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === id));
  $$(".panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${id}`));
  $("#pageTitle").textContent = TITLES[id] || "Home";
  closeDrawer();
  if (id === "dashboard") refreshHealth();
  if (id === "scanner") setScanMode(state.scanMode);
  if (id === "assistant") renderChat();
  if (id === "scamdb") loadDb();
  if (id === "history") loadHistory();
  if (id === "download") checkDownloads();
}

function setScanMode(mode) {
  if (mode !== "qr") stopCamera();
  state.scanMode = mode;
  $$(".mode-tab").forEach((b) => b.classList.toggle("active", b.dataset.scanMode === mode));
  $$(".scan-pane").forEach((p) => p.classList.toggle("active", p.id === `pane-${mode}`));
  $$(".nav-btn[data-open-scan]").forEach((b) => b.classList.toggle("active", b.dataset.openScan === mode));
  const scanTitles = { qr: "QR Code Scanner", url: "Link & Website Checker", message: "AI Message Scam Detector", apk: "APK Shield" };
  if ($("#tab-scanner").classList.contains("active")) {
    $("#pageTitle").textContent = scanTitles[mode] || "Scanner";
  }
}

// ---------- Greeting & Auth ----------
function greeting() {
  const h = new Date().getHours();
  if (h < 12) return t().greetMorning;
  if (h < 17) return t().greetAfternoon;
  return t().greetEvening;
}
function firstName(n) {
  return String(n || "there").trim().split(/\s+/)[0] || "there";
}

function updateUserUI() {
  const gate = $("#authGate");
  const card = $("#userCard");
  if (!state.user) {
    card.style.display = "none";
    gate.classList.add("open");
    document.body.classList.add("auth-locked");
    $("#authModeHint").textContent = state.online ? "Server account" : "On-device mode";
    return;
  }
  gate.classList.remove("open");
  document.body.classList.remove("auth-locked");
  card.style.display = "flex";
  $("#userName").textContent = state.user.full_name || "User";
  $("#userEmail").textContent = state.user.email || "";
  $("#greetingTitle").textContent = `${greeting()}, ${firstName(state.user.full_name)}`;
  refreshHealth();
}

function showAuthErr(msg) {
  const el = $("#authError");
  el.textContent = msg || "";
  el.classList.toggle("show", Boolean(msg));
}

function getLocalUsers() {
  try { return JSON.parse(localStorage.getItem(LS_USERS) || "[]"); } catch { return []; }
}
function saveLocalUsers(list) {
  localStorage.setItem(LS_USERS, JSON.stringify(list));
}
async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
function randHex(n = 12) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return Array.from(a).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function restoreSession() {
  const tok = localStorage.getItem(LS_TOKEN) || "";
  if (state.online && tok && !tok.startsWith("local:")) {
    try {
      const r = await fetch(apiUrl("/api/auth/me"), { headers: { Authorization: `Bearer ${tok}` } });
      if (r.ok) {
        const d = await r.json();
        state.user = d.user;
        state.authMode = "server";
        localStorage.setItem(LS_USER, JSON.stringify(d.user));
        return updateUserUI();
      }
      localStorage.removeItem(LS_TOKEN);
      localStorage.removeItem(LS_USER);
    } catch (_) {}
  }
  if (tok.startsWith("local:")) {
    try {
      const u = JSON.parse(localStorage.getItem(LS_USER) || "null");
      if (u?.email) {
        state.user = u;
        state.authMode = "local";
        return updateUserUI();
      }
    } catch (_) {}
  }
  state.user = null;
  updateUserUI();
}

// Real Google OAuth Popup Window (Google Identity Services Token Client)
function loadGsi() {
  return new Promise((resolve, reject) => {
    if (window.google?.accounts?.oauth2) return resolve();
    const s = document.createElement("script");
    s.src = "https://accounts.google.com/gsi/client";
    s.async = true;
    s.defer = true;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error("Could not reach Google Sign-In."));
    document.head.appendChild(s);
  });
}

async function handleGoogleClick() {
  const notice = $("#oauthNotice");
  notice.classList.remove("show");
  showAuthErr("");

  let info = null;
  if (state.online) {
    try {
      const r = await fetch(apiUrl("/api/auth/providers"));
      if (r.ok) info = await r.json();
    } catch (_) {}
  }

  if (!info?.google || !info?.google_client_id) {
    notice.innerHTML =
      `Google Sign-In needs a <strong>Google OAuth Client ID</strong> (<code>GOOGLE_CLIENT_ID</code>) to open Google's account window. ` +
      `<a href="https://console.cloud.google.com/apis/credentials" target="_blank" rel="noopener noreferrer">Get one free in Google Cloud ↗</a> ` +
      `— or sign in with email below.`;
    notice.classList.add("show");
    return;
  }

  try {
    await loadGsi();
    // Opens the real Google account-picker popup window
    const client = window.google.accounts.oauth2.initTokenClient({
      client_id: info.google_client_id,
      scope: "openid email profile",
      prompt: "select_account",
      callback: async (tokenResp) => {
        if (!tokenResp?.access_token) {
          showAuthErr("Google sign-in was cancelled.");
          return;
        }
        try {
          const r = await fetch(apiUrl("/api/auth/google/access-token"), {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ access_token: tokenResp.access_token }),
          });
          const d = await r.json();
          if (!r.ok) return showAuthErr(d.error || "Google verification failed.");
          localStorage.setItem(LS_TOKEN, d.token);
          localStorage.setItem(LS_USER, JSON.stringify(d.user));
          state.user = d.user;
          state.authMode = "server";
          updateUserUI();
          toast(`Welcome, ${firstName(d.user.full_name)}`);
        } catch {
          showAuthErr("Network error verifying Google sign-in.");
        }
      },
    });
    client.requestAccessToken();
  } catch (err) {
    notice.textContent = err.message || "Unable to open Google sign-in window.";
    notice.classList.add("show");
  }
}

async function handleLogin(e) {
  e.preventDefault();
  showAuthErr("");
  const email = $("#loginEmail").value.trim().toLowerCase();
  const password = $("#loginPassword").value;
  if (!email || !password) return showAuthErr("Enter both email and password.");

  const btn = $("#loginSubmitBtn");
  btn.disabled = true;
  try {
    if (state.online) {
      const r = await fetch(apiUrl("/api/auth/login"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      const d = await r.json();
      if (!r.ok) return showAuthErr(d.error || "Invalid email or password.");
      localStorage.setItem(LS_TOKEN, d.token);
      localStorage.setItem(LS_USER, JSON.stringify(d.user));
      state.user = d.user;
      state.authMode = "server";
    } else {
      const found = getLocalUsers().find((u) => u.email === email);
      if (!found || (await sha256(`${found.salt}:${password}`)) !== found.pw_hash) {
        return showAuthErr("Invalid email or password.");
      }
      const user = { id: found.id, full_name: found.full_name, email: found.email, created_at: found.created_at };
      localStorage.setItem(LS_TOKEN, `local:${randHex(14)}`);
      localStorage.setItem(LS_USER, JSON.stringify(user));
      state.user = user;
      state.authMode = "local";
    }
    e.target.reset();
    updateUserUI();
    toast(`Welcome back, ${firstName(state.user.full_name)}`);
  } catch {
    showAuthErr("Could not sign in. Please try again.");
  } finally {
    btn.disabled = false;
  }
}

async function handleRegister(e) {
  e.preventDefault();
  showAuthErr("");
  const full_name = $("#regName").value.trim();
  const email = $("#regEmail").value.trim().toLowerCase();
  const password = $("#regPassword").value;
  if (full_name.length < 2) return showAuthErr("Enter your full name.");
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return showAuthErr("Enter a valid email address.");
  if (password.length < 8) return showAuthErr("Password must be at least 8 characters.");
  if (["password", "password1", "password123", "12345678", "qwerty123"].includes(password.toLowerCase())) {
    return showAuthErr("Choose a stronger password.");
  }

  const btn = $("#regSubmitBtn");
  btn.disabled = true;
  try {
    if (state.online) {
      const r = await fetch(apiUrl("/api/auth/register"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ full_name, email, password }),
      });
      const d = await r.json();
      if (!r.ok) return showAuthErr(d.error || "Could not create account.");
      localStorage.setItem(LS_TOKEN, d.token);
      localStorage.setItem(LS_USER, JSON.stringify(d.user));
      state.user = d.user;
      state.authMode = "server";
    } else {
      const users = getLocalUsers();
      if (users.some((u) => u.email === email)) return showAuthErr("Email already registered. Please sign in.");
      const salt = randHex(12);
      const pw_hash = await sha256(`${salt}:${password}`);
      const user = { id: Date.now(), full_name, email, created_at: new Date().toISOString() };
      users.push({ ...user, salt, pw_hash });
      saveLocalUsers(users);
      localStorage.setItem(LS_TOKEN, `local:${randHex(14)}`);
      localStorage.setItem(LS_USER, JSON.stringify(user));
      state.user = user;
      state.authMode = "local";
    }
    e.target.reset();
    updateUserUI();
    toast(`Welcome, ${firstName(state.user.full_name)}`);
  } catch {
    showAuthErr("Could not create account. Please try again.");
  } finally {
    btn.disabled = false;
  }
}

async function handleSignOut() {
  const tok = localStorage.getItem(LS_TOKEN) || "";
  if (state.online && tok && !tok.startsWith("local:")) {
    fetch(apiUrl("/api/auth/logout"), { method: "POST", headers: { Authorization: `Bearer ${tok}` } }).catch(() => {});
  }
  localStorage.removeItem(LS_TOKEN);
  localStorage.removeItem(LS_USER);
  state.user = null;
  $("#scanResult").innerHTML = "";
  $("#historyBody").innerHTML = "";
  $("#chatFeed").innerHTML = "";
  goTab("dashboard");
  updateUserUI();
  toast("Signed out");
}

async function handleDeleteAccount() {
  if (!state.user || !confirm("Permanently delete your account? This cannot be undone.")) return;
  const emailToDrop = state.user.email;
  const tok = localStorage.getItem(LS_TOKEN) || "";
  if (state.authMode === "server" && state.online && tok && !tok.startsWith("local:")) {
    await fetch(apiUrl("/api/auth/me"), { method: "DELETE", headers: { Authorization: `Bearer ${tok}` } }).catch(() => {});
  } else {
    saveLocalUsers(getLocalUsers().filter((u) => u.email !== emailToDrop));
  }
  if (emailToDrop) {
    localStorage.removeItem(LS_HIST_PREFIX + emailToDrop.toLowerCase());
    localStorage.removeItem(LS_CHAT_PREFIX + emailToDrop.toLowerCase());
  }
  localStorage.removeItem(LS_TOKEN);
  localStorage.removeItem(LS_USER);
  state.user = null;
  $("#scanResult").innerHTML = "";
  $("#historyBody").innerHTML = "";
  $("#chatFeed").innerHTML = "";
  goTab("dashboard");
  updateUserUI();
  toast("Account deleted");
}

// ---------- Local Storage Fallback (Scoped Per Account) ----------
function currentAcctKey() {
  return (state.user?.email || "guest").toLowerCase();
}
function getDb() {
  try {
    const raw = localStorage.getItem(LS_DB);
    if (raw) return JSON.parse(raw);
  } catch (_) {}
  localStorage.setItem(LS_DB, JSON.stringify(SEED_DB));
  return [...SEED_DB];
}
function saveDb(list) { localStorage.setItem(LS_DB, JSON.stringify(list)); }
function getHist() {
  try { return JSON.parse(localStorage.getItem(LS_HIST_PREFIX + currentAcctKey()) || "[]"); }
  catch { return []; }
}
function addHist(item) {
  const key = LS_HIST_PREFIX + currentAcctKey();
  const l = getHist();
  l.unshift({ id: Date.now(), created_at: new Date().toISOString(), ...item });
  localStorage.setItem(key, JSON.stringify(l.slice(0, 100)));
}
function clearLocalHist() {
  localStorage.removeItem(LS_HIST_PREFIX + currentAcctKey());
}

// ---------- AI Assistant (Scoped Per Account) ----------
function getChat() {
  try { return JSON.parse(localStorage.getItem(LS_CHAT_PREFIX + currentAcctKey()) || "[]"); }
  catch { return []; }
}
function saveChat(list) {
  localStorage.setItem(LS_CHAT_PREFIX + currentAcctKey(), JSON.stringify(list.slice(-40)));
}
function renderChat(typing = false) {
  const feed = $("#chatFeed");
  if (!feed) return;
  const list = getChat();
  if (!list.length && !typing) {
    const welcome = t().chatWelcome.replace("{name}", esc(firstName(state.user?.full_name)));
    feed.innerHTML = `<div class="chat-msg assistant">${welcome}<span class="chat-msg-meta">CYBER NOVA AI</span></div>`;
    return;
  }
  feed.innerHTML = list.map((m) => `
    <div class="chat-msg ${m.role === "user" ? "user" : "assistant"}">${esc(m.content)}${m.meta ? `<span class="chat-msg-meta">${esc(m.meta)}</span>` : ""}</div>
  `).join("") + (typing ? `<div class="chat-msg assistant"><span class="typing-dots"><span></span><span></span><span></span></span></div>` : "");
  feed.scrollTop = feed.scrollHeight;
}
async function handleChatSend(e) {
  e.preventDefault();
  const inp = $("#chatInput");
  const btn = $("#chatSendBtn");
  const msg = inp.value.trim();
  if (!msg) return;
  const history = getChat();
  history.push({ role: "user", content: msg });
  saveChat(history);
  inp.value = "";
  btn.disabled = true;
  renderChat(true);

  let reply = "";
  let meta = "Offline guidance";
  if (state.online) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 25000);
      const r = await fetch(apiUrl("/api/assistant/chat"), {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ message: msg, history: history.slice(-8), lang: state.lang }),
        signal: controller.signal,
      });
      clearTimeout(timer);
      const ct = r.headers.get("content-type") || "";
      if (r.ok && ct.includes("application/json")) {
        const d = await r.json();
        reply = d.reply || "";
        meta = d.ai_used ? `CYBER NOVA AI · ${d.model || "gemini-3.5-flash-lite"}` : "Offline guidance";
      }
    } catch (_) {}
  }
  if (!reply) {
    reply = "I couldn't reach the AI server right now. Check any suspicious link, QR code, message, or APK in the Scanner tools. Never share OTPs or PINs, and call 1930 for urgent financial fraud in India.";
  }
  history.push({ role: "assistant", content: reply, meta });
  saveChat(history);
  btn.disabled = false;
  renderChat(false);
}

// ---------- Local Rule Analyzer ----------
function steps(level, type) {
  if (level === "High Risk") {
    const s = [
      "Do not click, pay, share OTP/PIN, or install any APK.",
      "Verify with the sender using a separate trusted call.",
      "If funds or credentials were exposed, call 1930 and report at cybercrime.gov.in.",
    ];
    if (type === "apk") s.splice(1, 0, "If installed, enable Airplane Mode and uninstall the app immediately.");
    return s;
  }
  if (level === "Suspicious") return [
    "Pause and verify directly on the official website or app.",
    "Never enter passwords, OTPs, or UPI PINs via forwarded links.",
    "Report suspicious indicators to the Scam Database.",
  ];
  if (level === "Unknown") return [
    "Too little evidence to classify reliably — treat cautiously.",
    "Provide the full link, complete message, or QR payload.",
  ];
  return [
    "No strong warning signs seen, though Safe does not guarantee harmless.",
    "Verify the address bar and UPI payee name before approving.",
  ];
}

function summarize(level, flags, type) {
  if (level === "Unknown") return `Not enough information to assess this ${type}.`;
  if (!flags.length) return `No obvious warning signs found in this ${type}. Still double-check before acting.`;
  const top = flags.slice(0, 3).map((f) => f.title).join("; ");
  if (level === "High Risk") return `Strong warning signs detected (${top}). Avoid interacting.`;
  if (level === "Suspicious") return `Caution advised (${top}). Verify from an official source first.`;
  return `Minor notes only (${top}).`;
}

function localUrl(raw, type = "url") {
  const text = raw.trim();
  if (text.length < 4) return { risk_level: "Unknown", score: 0, summary: "No valid URL provided.", flags: [], extracted: {}, next_steps: steps("Unknown", type) };
  if (text.toLowerCase().startsWith("upi://")) return localQr(text);
  let p;
  try { p = new URL(text.includes("://") ? text : `https://${text}`); }
  catch { return { risk_level: "Unknown", score: 0, summary: "Could not parse address.", flags: [], extracted: {}, next_steps: steps("Unknown", type) }; }
  const host = p.hostname.toLowerCase().replace(/^www\./, "");
  if (!host.includes(".") && host !== "localhost") return { risk_level: "Unknown", score: 0, summary: "Missing recognizable domain name.", flags: [], extracted: {}, next_steps: steps("Unknown", type) };

  let score = 0;
  const flags = [];
  if (p.username || text.includes("@")) { score += 45; flags.push({ severity: "High", title: "Hidden '@' redirect", detail: `Real host: ${host}` }); }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) { score += 42; flags.push({ severity: "High", title: "Raw IP address", detail: host }); }
  if (["bit.ly", "tinyurl.com", "t.co", "rb.gy", "shorturl.at", "cutt.ly", "is.gd", "goo.gl"].includes(host)) { score += 28; flags.push({ severity: "Medium", title: "Shortened link", detail: `'${host}' hides final destination.` }); }
  if (host.includes("xn--") || /[^\x00-\x7f]/.test(host)) { score += 38; flags.push({ severity: "High", title: "Non-ASCII / Punycode lookalike", detail: host }); }
  if (host.includes("rn") && ["amazon", "paytm", "instagram", "microsoft"].some((b) => host.replace(/rn/g, "m").includes(b) && !host.includes(b))) { score += 38; flags.push({ severity: "High", title: "Homograph typosquat ('rn'→'m')", detail: host }); }
  if (host.includes("0") && ["google", "amazon", "kotak", "zomato", "facebook"].some((b) => host.replace(/0/g, "o").includes(b) && !host.includes(b))) { score += 38; flags.push({ severity: "High", title: "Homograph typosquat ('0'→'o')", detail: host }); }
  if (text.toLowerCase().startsWith("http://")) { score += 18; flags.push({ severity: "Medium", title: "Insecure HTTP", detail: "Avoid entering sensitive data." }); }
  if (host.split(".").length >= 4) { score += 22; flags.push({ severity: "Medium", title: "Nested subdomains", detail: host }); }
  const badTld = [".xyz", ".top", ".click", ".zip", ".tk", ".ml", ".ga", ".cf", ".vip", ".online", ".buzz", ".icu"].find((t) => host.endsWith(t));
  if (badTld) { score += 24; flags.push({ severity: "Medium", title: `High-abuse TLD (${badTld})`, detail: "Common in short-lived scams." }); }
  if (p.pathname.toLowerCase().endsWith(".apk")) { score += 45; flags.push({ severity: "High", title: "Direct APK download", detail: "Only install apps from official stores." }); }
  if (["redirect", "url", "next", "to", "dest"].some((k) => p.searchParams.has(k))) { score += 18; flags.push({ severity: "Medium", title: "Redirect parameter", detail: "Can forward you elsewhere." }); }
  const brands = { sbi: ["sbi.co.in", "onlinesbi.sbi"], hdfc: ["hdfcbank.com"], icici: ["icicibank.com"], paytm: ["paytm.com"], phonepe: ["phonepe.com"], amazon: ["amazon.in", "amazon.com"], flipkart: ["flipkart.com"] };
  for (const [b, ok] of Object.entries(brands)) {
    if (host.includes(b) && !ok.some((d) => host === d || host.endsWith("." + d))) {
      score += 36; flags.push({ severity: "High", title: `Possible ${b.toUpperCase()} impersonation`, detail: host }); break;
    }
  }
  const kw = ["login", "verify", "kyc", "otp", "update", "suspend", "reward", "prize", "cashback", "refund", "wedding", "invite", "challan", "apk", "claim"].filter((k) => `${host}${p.pathname}${p.search}`.toLowerCase().includes(k));
  if (kw.length) { score += Math.min(30, kw.length * 10); flags.push({ severity: kw.length > 1 ? "High" : "Medium", title: "Sensitive URL keywords", detail: kw.join(", ") }); }
  const lvl = score >= 55 ? "High Risk" : score >= 22 ? "Suspicious" : "Safe";
  return { risk_level: lvl, score: Math.min(100, score), summary: summarize(lvl, flags, type), flags, extracted: { host, path: p.pathname || "/" }, next_steps: steps(lvl, type) };
}

function localQr(raw) {
  const t = raw.trim();
  if (!t) return { risk_level: "Unknown", score: 0, summary: "No QR data provided.", flags: [], extracted: {}, next_steps: steps("Unknown", "qr") };
  if (t.toLowerCase().startsWith("upi://")) {
    const p = new URL(t);
    const pa = p.searchParams.get("pa") || "";
    const pn = p.searchParams.get("pn") || "Unspecified";
    const am = p.searchParams.get("am") || "";
    const tn = p.searchParams.get("tn") || "";
    let score = 12;
    const flags = [{ severity: "Info", title: "UPI Payment QR", detail: "Scanning a QR only sends money — never enter a PIN to receive money." }];
    if (am && Number(am) >= 5000) { score += 30; flags.push({ severity: "High", title: `High pre-filled amount (₹${am})`, detail: "Verify before approving." }); }
    else if (am) { score += 14; flags.push({ severity: "Medium", title: `Pre-filled amount (₹${am})`, detail: "Confirm exact payment." }); }
    if (/(refund|cashback|prize|won|lottery|kyc|urgent|verify|pin)/i.test(tn)) { score += 42; flags.push({ severity: "High", title: "Suspicious payment note", detail: tn }); }
    if (/(refund|cashback|lottery|kyc|helpdesk|sbi|hdfc|paytm)/i.test(pa)) { score += 35; flags.push({ severity: "High", title: "Suspicious UPI handle", detail: pa }); }
    const lvl = score >= 55 ? "High Risk" : score >= 22 ? "Suspicious" : "Safe";
    return { risk_level: lvl, score: Math.min(100, score), summary: summarize(lvl, flags.filter((f) => f.severity !== "Info"), "qr"), flags, extracted: { type: "UPI Payment", payee: pa, name: pn, amount: am ? `₹${am}` : "Manual", note: tn || "None" }, next_steps: steps(lvl, "qr") };
  }
  if (/^(https?:\/\/|www\.)/i.test(t)) return localUrl(t.startsWith("www.") ? `http://${t}` : t, "qr");
  if (/^(sms:|smsto:|tel:)/i.test(t)) return { risk_level: "Suspicious", score: 32, summary: "QR opens your dialer or SMS app.", flags: [{ severity: "Medium", title: "Auto SMS/Call action", detail: t.slice(0, 120) }], extracted: { type: "SMS/Tel" }, next_steps: steps("Suspicious", "qr") };
  return { risk_level: "Unknown", score: 0, summary: "Plain text QR payload — verify carefully.", flags: [], extracted: { raw: t.slice(0, 160) }, next_steps: steps("Unknown", "qr") };
}

function localMsg(raw) {
  const t = raw.trim();
  if (t.length < 8) return { risk_level: "Unknown", score: 0, summary: "Message is too short to assess.", flags: [], extracted: {}, next_steps: steps("Unknown", "message") };
  const rules = [
    ["OTP / PIN Request", 38, /\b(otp|upi[\s-]?pin|cvv|mpin|password|secret code)\b/i, "Asks for sensitive verification codes."],
    ["Threat / Account Block", 28, /\b(suspend|block(ed)?|deactivat|freez|disconnect|penalty|digital arrest|warrant)\b/i, "Uses fear or suspension threats."],
    ["KYC / Bank / Tax Lure", 26, /\b(kyc|pan[\s-]?card|aadhaar|bank account|electricity bill|customs|challan)\b/i, "Impersonates bank or official notices."],
    ["Urgency Pressure", 20, /\b(urgent|immediately|right now|within \d+\s*(min|hr)|last chance|hurry|final warning)\b/i, "Rushes action before verification."],
    ["Reward / Job Lure", 24, /\b(won|winner|lottery|prize|cashback|work from home|part[\s-]?time job|earn ₹?\d+|daily income|telegram task|bonus)\b/i, "Unrealistic earnings or prize claim."],
    ["Suspicious APK / Invite", 32, /(wedding\s*(card|invite|invitation)|\.apk\b|download\s+(this|the)\s+app|click here to view)/i, "Lures users into installing an APK."],
    ["Remote Access App", 35, /\b(anydesk|teamviewer|quicksupport|screen\s*share)\b/i, "Requests screen-sharing control."],
    ["Digital Arrest / Agency Impersonation", 40, /\b(cbi|narcotics|ncb|supreme\s+court|cyber\s+cell|mumbai\s+police|trai|sim\s+(block|disconnect)|aadhaar\s+misuse|money\s+laundering)\b/i, "Real agencies never demand money or video-call 'digital arrests'."],
    ["Fake Loan / FASTag / Utility Fee", 24, /\b(instant\s+loan|processing\s+fee|fastag|gas\s+connection|voter\s+id|passport\s+verify|free\s+laptop)\b/i, "Common fee-advance or utility scam lure."],
  ];
  let score = 0;
  const flags = [];
  for (const [title, pts, re, detail] of rules) {
    if (re.test(t)) { score += pts; flags.push({ severity: pts >= 28 ? "High" : "Medium", title, detail }); }
  }
  const urls = (t.match(/(https?:\/\/[^\s<>"']+|www\.[^\s<>"']+)/gi) || []).map((u) => (u.startsWith("www.") ? `http://${u}` : u));
  let worst = 0;
  urls.slice(0, 4).forEach((u) => {
    const r = localUrl(u, "url");
    worst = Math.max(worst, r.score);
    if (r.risk_level === "High Risk" || r.risk_level === "Suspicious") {
      flags.push({ severity: r.risk_level === "High Risk" ? "High" : "Medium", title: `Embedded ${r.risk_level} link`, detail: u });
    }
  });
  if (urls.length) score = Math.max(score, worst) + (worst >= 22 ? 15 : 6);
  const lvl = score >= 55 ? "High Risk" : score >= 22 ? "Suspicious" : "Safe";
  return { risk_level: lvl, score: Math.min(100, score), summary: summarize(lvl, flags, "message"), flags, extracted: { urls_found: urls.slice(0, 4) }, next_steps: steps(lvl, "message") };
}

function smartDetectType(text) {
  const t = text.trim();
  if (/^upi:\/\//i.test(t)) return "qr";
  if (!/\s/.test(t) && (/^https?:\/\//i.test(t) || /^www\./i.test(t) || /^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(t))) return "url";
  return "message";
}

// ---------- Health & Downloads ----------
async function refreshHealth(retry = true) {
  const dot = $("#statusDot");
  const st = $("#statusText");
  const canTry = apiBase() || (location.protocol !== "file:" && location.protocol !== "capacitor:");
  if (!canTry) return setOffline(dot, st);
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    const r = await fetch(apiUrl("/api/health"), { cache: "no-store", headers: authHeaders(), signal: controller.signal });
    clearTimeout(timer);
    if (!r.ok) throw new Error();
    const d = await r.json();
    state.online = true;
    state.aiReady = Boolean(d.gemini?.configured);
    $("#statTotal").textContent = d.stats.total_scans;
    $("#statHigh").textContent = d.stats.high_risk_scans;
    dot.className = state.aiReady ? "status-dot ai" : "status-dot server";
    st.textContent = state.aiReady ? "Server + AI ready" : "Server connected";
    $("#statMode").textContent = state.aiReady ? "AI + Rules" : "Server Rules";
  } catch {
    if (retry) {
      await new Promise((res) => setTimeout(res, 1800));
      return refreshHealth(false);
    }
    setOffline(dot, st);
  }
}

function setOffline(dot, st) {
  state.online = false;
  state.aiReady = false;
  const h = getHist();
  $("#statTotal").textContent = h.length;
  $("#statHigh").textContent = h.filter((x) => x.risk_level === "High Risk").length;
  dot.className = "status-dot";
  st.textContent = "On-device mode";
  $("#statMode").textContent = "Local Rules";
}

async function checkDownloads() {
  $("#apiBaseInput").value = localStorage.getItem(LS_API) || "";
  const btn = $("#apkDlBtn");
  const tag = $("#apkStatusTag");
  if (!state.online) { btn.style.display = "none"; tag.textContent = "Android Studio"; return; }
  try {
    const d = await (await fetch(apiUrl("/api/downloads"))).json();
    if (d.apk_available) {
      btn.href = apiUrl(d.apk_url);
      btn.style.display = "inline-flex";
      tag.textContent = `${d.apk_size_mb} MB`;
    }
  } catch (_) {}
}

// ---------- Render Result ----------
function renderResult(payload) {
  const r = payload.result;
  const ai = payload.ai || {};
  const s = slug(r.risk_level);
  const meta = Object.entries(r.extracted || {}).filter(([, v]) => v && !(Array.isArray(v) && !v.length));
  const flagsHtml = (r.flags || []).length
    ? r.flags.map((f) => `<div class="flag-row"><span class="sev-tag ${esc(String(f.severity || "").toLowerCase())}">${esc(f.severity)}</span><strong>${esc(f.title)}</strong> — ${esc(f.detail)}</div>`).join("")
    : `<div class="flag-row" style="color:var(--ink-muted)">No specific warning signs triggered.</div>`;
  const stepsHtml = (r.next_steps || []).map((x) => `<li>${esc(x)}</li>`).join("");
  const reportBtn = (r.risk_level === "High Risk" || r.risk_level === "Suspicious") && payload.raw && payload.type !== "apk"
    ? `<button type="button" class="btn btn-ghost btn-sm" id="quickReportBtn">Report to Scam DB</button>` : "";

  $("#scanResult").innerHTML = `
    <div class="result-card risk-${s}">
      <div class="result-head">
        <span class="risk-pill ${s}">${esc(riskLabel(r.risk_level))}</span>
        <div class="score-meter">Score <strong>${r.score}/100</strong><div class="meter-track"><div class="meter-fill ${s}" style="width:${Math.max(4, r.score)}%"></div></div></div>
      </div>
      <p class="result-summary">${esc(r.summary)}</p>
      <div class="result-cols">
        <div class="sub-card"><h4>Signals</h4>${flagsHtml}</div>
        <div class="sub-card"><h4>Next Steps</h4><ol class="clean-list" style="padding-left:18px">${stepsHtml}</ol></div>
      </div>
      ${meta.length ? `<div class="sub-card" style="margin-top:14px"><h4>Details</h4><dl class="kv-list">${meta.map(([k, v]) => `<dt>${esc(k.replace(/_/g, " "))}</dt><dd>${esc(Array.isArray(v) ? v.join(", ") : v)}</dd>`).join("")}</dl></div>` : ""}
      <div class="result-foot">
        <span>${esc(ai.note || "Local rule check")} · Safe does not guarantee harmless.</span>
        ${reportBtn}
      </div>
    </div>`;

  const rb = $("#quickReportBtn");
  if (rb) rb.addEventListener("click", async () => {
    await addDbEntry({ indicator: payload.raw, category: payload.type, risk_level: r.risk_level, reason: r.summary.slice(0, 140) });
    rb.disabled = true;
    rb.textContent = "Reported";
  });
}

function runLocalAnalysis(type, text, noteText = "On-device rules") {
  const result = type === "qr" ? localQr(text) : type === "message" ? localMsg(text) : localUrl(text, type);
  const hit = getDb().find((x) => text.toLowerCase().includes(x.indicator.toLowerCase()));
  if (hit) {
    result.score = Math.max(result.score, 88);
    result.risk_level = "High Risk";
    result.flags.unshift({ severity: "High", title: "Scam DB match", detail: `${hit.indicator}: ${hit.reason}` });
    result.summary = `Matches reported item '${hit.indicator}'. ${hit.reason}`;
  }
  addHist({ scan_type: type, target_preview: text.slice(0, 140), risk_level: result.risk_level, score: result.score, summary: result.summary });
  return { type, result, ai: { note: noteText } };
}

async function analyze(type, content, btn) {
  const text = (content || "").trim();
  if (!text) return toast("Enter something to check first.");
  const orig = btn?.textContent;
  if (btn) { btn.disabled = true; btn.textContent = "Checking..."; }
  try {
    let data;
    if (state.online) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 20000);
      try {
        const r = await fetch(apiUrl("/api/analyze"), {
          method: "POST",
          headers: authHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({ type, content: text, use_ai: true, lang: state.lang }),
          signal: controller.signal,
        });
        const ct = r.headers.get("content-type") || "";
        if (!ct.includes("application/json")) {
          throw new Error("Server returned non-JSON response");
        }
        const parsed = await r.json();
        if (!r.ok) throw new Error(parsed.error || `Server error (${r.status})`);
        data = parsed;
      } catch (netErr) {
        // Never leave the user stuck on "Checking..." — fall back cleanly to instant local rules
        const reason = netErr?.name === "AbortError" ? "Server timed out" : "Server busy";
        data = runLocalAnalysis(type, text, `${reason} — instant rule check shown`);
        toast("Used instant rule check (AI server slow)");
      } finally {
        clearTimeout(timer);
      }
    } else {
      data = runLocalAnalysis(type, text, "On-device rules");
    }
    data.raw = text;
    renderResult(data);
    refreshHealth();
  } catch (e) {
    toast(e.message || "Error running check.");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

// ---------- APK Static Check ----------
async function inspectApk() {
  if (!state.apkFile) return toast("Choose an .apk file first.");
  const btn = $("#apkAnalyzeBtn");
  btn.disabled = true;
  btn.textContent = "Inspecting...";
  try {
    let data;
    if (state.online) {
      const fd = new FormData();
      fd.append("file", state.apkFile);
      const r = await fetch(apiUrl("/api/analyze/apk"), { method: "POST", headers: authHeaders(), body: fd });
      data = await r.json();
      if (!r.ok) throw new Error(data.error || "Inspection failed");
    } else {
      const buf = await state.apkFile.arrayBuffer();
      const b = new Uint8Array(buf);
      const isZip = b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b;
      const sample = isZip ? new TextDecoder("latin1").decode(b.subarray(0, Math.min(b.length, 4 * 1024 * 1024))) : "";
      let score = 0;
      const flags = [];
      if (!isZip) { score = 40; flags.push({ severity: "High", title: "Invalid APK archive", detail: "Missing ZIP header." }); }
      if (/(wedding|invite|challan|kyc|sbi|hdfc|paytm|loan|reward)/i.test(state.apkFile.name)) { score += 26; flags.push({ severity: "High", title: "Lure filename", detail: state.apkFile.name }); }
      ["BIND_ACCESSIBILITY_SERVICE", "BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_DEVICE_ADMIN", "READ_SMS", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"].forEach((p) => {
        if (sample.includes(p)) { score += 24; flags.push({ severity: "High", title: `Permission: ${p}`, detail: "Sensitive capability detected statically." }); }
      });
      const lvl = !flags.length ? "Unknown" : score >= 55 ? "High Risk" : score >= 22 ? "Suspicious" : "Safe";
      const result = { risk_level: lvl, score: Math.min(100, score), summary: summarize(lvl, flags, "apk"), flags, extracted: { filename: state.apkFile.name, size_kb: (state.apkFile.size / 1024).toFixed(1), mode: "Static on-device" }, next_steps: steps(lvl, "apk") };
      data = { type: "apk", result, ai: { note: "Static on-device scan" } };
      addHist({ scan_type: "apk", target_preview: state.apkFile.name, risk_level: result.risk_level, score: result.score, summary: result.summary });
    }
    renderResult(data);
    refreshHealth();
  } catch (e) {
    toast(e.message || "APK check failed.");
  } finally {
    btn.disabled = false;
    btn.textContent = "Inspect APK";
  }
}

// ---------- Camera & Offline QR Decoding ----------
async function decodeFrame(src, w, h) {
  if ("BarcodeDetector" in window) {
    try {
      const codes = await new BarcodeDetector({ formats: ["qr_code"] }).detect(src);
      if (codes[0]?.rawValue) return codes[0].rawValue;
    } catch (_) {}
  }
  if (typeof window.jsQR === "function" && w > 0 && h > 0) {
    const c = $("#qrCanvas");
    const sc = Math.min(1, 720 / Math.max(w, h));
    c.width = Math.max(1, Math.round(w * sc));
    c.height = Math.max(1, Math.round(h * sc));
    const ctx = c.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(src, 0, 0, c.width, c.height);
    const img = ctx.getImageData(0, 0, c.width, c.height);
    const hit = window.jsQR(img.data, c.width, c.height, { inversionAttempts: "attemptBoth" });
    if (hit?.data) return hit.data;
  }
  return "";
}

function stopCamera() {
  if (state.raf) { cancelAnimationFrame(state.raf); state.raf = null; }
  if (state.stream) { state.stream.getTracks().forEach((t) => t.stop()); state.stream = null; }
  state.track = null;
  state.torch = false;
  $("#qrCamWrap")?.classList.remove("active");
  const tb = $("#qrTorchBtn");
  if (tb) { tb.style.display = "none"; tb.textContent = "Flash"; }
}

async function startCamera() {
  if (state.stream) return stopCamera();
  if (!navigator.mediaDevices?.getUserMedia) return toast("Camera unavailable — upload an image or paste the code.");
  const v = $("#qrVideo");
  const wrap = $("#qrCamWrap");
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 } }, audio: false });
    state.stream = stream;
    state.track = stream.getVideoTracks()[0] || null;
    v.srcObject = stream;
    await v.play();
    wrap.classList.add("active");
    $("#qrCamStatus").textContent = "Point at a QR code";
    if (state.track?.getCapabilities?.()?.torch) $("#qrTorchBtn").style.display = "inline-block";

    let last = 0;
    const loop = async (ts) => {
      if (!state.stream) return;
      if (ts - last >= 170 && v.readyState >= 2) {
        last = ts;
        const val = await decodeFrame(v, v.videoWidth, v.videoHeight);
        if (val) {
          if (navigator.vibrate) navigator.vibrate(55);
          $("#qrInput").value = val;
          $("#qrDecodeStatus").textContent = `Scanned: ${val.slice(0, 72)}`;
          stopCamera();
          toast("QR scanned");
          analyze("qr", val, $("#qrAnalyzeBtn"));
          return;
        }
      }
      state.raf = requestAnimationFrame(loop);
    };
    state.raf = requestAnimationFrame(loop);
  } catch (e) {
    stopCamera();
    toast(e?.name === "NotAllowedError" ? "Camera permission denied." : "No camera found — paste or upload instead.");
  }
}

async function decodeImage(file) {
  $("#qrDecodeStatus").textContent = "Reading image...";
  try {
    const bmp = await createImageBitmap(file);
    const val = await decodeFrame(bmp, bmp.width, bmp.height);
    if (bmp.close) bmp.close();
    if (val) {
      $("#qrInput").value = val;
      $("#qrDecodeStatus").textContent = `Decoded: ${val.slice(0, 72)}`;
      analyze("qr", val, $("#qrAnalyzeBtn"));
    } else {
      $("#qrDecodeStatus").textContent = "No QR found in image — paste manually below.";
    }
  } catch {
    $("#qrDecodeStatus").textContent = "Could not read image.";
  }
}

// ---------- Scam DB & History ----------
async function loadDb() {
  const q = ($("#dbSearch").value || "").trim();
  let items = [];
  if (state.online) {
    items = (await (await fetch(apiUrl(`/api/scam-db${q ? `?q=${encodeURIComponent(q)}` : ""}`))).json()).items || [];
  } else {
    items = getDb().filter((i) => !q || i.indicator.toLowerCase().includes(q.toLowerCase()) || i.reason.toLowerCase().includes(q.toLowerCase()));
  }
  $("#dbCountTag").textContent = `${items.length} entries`;
  $("#dbBody").innerHTML = items.length
    ? items.map((i) => `<tr><td><code>${esc(i.indicator)}</code></td><td>${esc(i.category.toUpperCase())}</td><td><span class="risk-pill ${slug(i.risk_level)}" style="padding:2px 8px;font-size:0.72rem">${esc(i.risk_level)}</span></td><td>${esc(i.reason)}</td><td>${esc(i.reports_count || 1)}</td><td><button class="del-link" data-del="${esc(i.id)}">Remove</button></td></tr>`).join("")
    : `<tr><td colspan="6" style="color:var(--ink-muted)">No entries found.</td></tr>`;
  $$("[data-del]").forEach((b) => b.addEventListener("click", async () => {
    if (state.online) {
      const r = await fetch(apiUrl(`/api/scam-db/${b.dataset.del}`), { method: "DELETE", headers: authHeaders() });
      if (!r.ok) return toast((await r.json().catch(() => ({}))).error || "Sign in required");
    } else saveDb(getDb().filter((x) => String(x.id) !== b.dataset.del));
    loadDb();
  }));
}

async function addDbEntry(entry) {
  if (state.online) {
    const r = await fetch(apiUrl("/api/scam-db"), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(entry) });
    if (!r.ok) return toast("Could not add entry.");
  } else {
    const l = getDb();
    const hit = l.find((x) => x.indicator.toLowerCase() === entry.indicator.toLowerCase());
    if (hit) hit.reports_count = (hit.reports_count || 1) + 1;
    else l.unshift({ id: Date.now(), reports_count: 1, ...entry });
    saveDb(l);
  }
  toast("Saved to Scam DB");
  loadDb();
}

async function loadHistory() {
  let items = [];
  if (state.online && state.authMode === "server") {
    try {
      const r = await fetch(apiUrl("/api/history?limit=60"), { headers: authHeaders() });
      if (r.ok) items = (await r.json()).items || [];
    } catch (_) {}
  } else {
    items = getHist();
  }
  $("#historyBody").innerHTML = items.length
    ? items.map((h) => `<tr><td style="color:var(--ink-muted);white-space:nowrap">${esc((h.created_at || "").replace("T", " ").slice(0, 16))}</td><td>${esc((h.scan_type || "").toUpperCase())}</td><td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(h.target_preview)}</td><td><span class="risk-pill ${slug(h.risk_level)}" style="padding:2px 8px;font-size:0.72rem">${esc(h.risk_level)}</span></td><td><strong>${esc(h.score)}</strong></td></tr>`).join("")
    : `<tr><td colspan="5" style="color:var(--ink-muted)">No checks saved in this account yet.</td></tr>`;
}

// ---------- Wire Events ----------
function init() {
  $$(".nav-btn[data-tab], .bnav-btn[data-tab]").forEach((b) => b.addEventListener("click", () => goTab(b.dataset.tab)));
  $$("[data-jump]").forEach((b) => b.addEventListener("click", () => goTab(b.dataset.jump)));
  $$("[data-open-scan]").forEach((b) => b.addEventListener("click", () => { goTab("scanner"); setScanMode(b.dataset.openScan); }));
  $$(".mode-tab").forEach((b) => b.addEventListener("click", () => setScanMode(b.dataset.scanMode)));

  $("#mobileMenuBtn").addEventListener("click", () => { $("#sidebar").classList.add("open"); $("#backdrop").classList.add("show"); });
  $("#backdrop").addEventListener("click", closeDrawer);

  $$("[data-theme-set]").forEach((b) => b.addEventListener("click", () => { applyTheme(b.dataset.themeSet); toast(`Theme: ${b.dataset.themeSet}`); }));
  $$("[data-lang-set]").forEach((b) => b.addEventListener("click", () => { applyLang(b.dataset.langSet); toast(`Language: ${b.textContent}`); }));

  // Auth
  $("#googleSignInBtn").addEventListener("click", handleGoogleClick);
  $$(".auth-tab").forEach((b) => b.addEventListener("click", () => {
    $$(".auth-tab").forEach((x) => x.classList.toggle("active", x === b));
    $("#loginForm").classList.toggle("active", b.dataset.authMode === "login");
    $("#registerForm").classList.toggle("active", b.dataset.authMode === "register");
    showAuthErr("");
  }));
  $("#loginForm").addEventListener("submit", handleLogin);
  $("#registerForm").addEventListener("submit", handleRegister);
  $("#signOutBtn").addEventListener("click", handleSignOut);
  $("#aboutSignOutBtn").addEventListener("click", handleSignOut);
  $("#deleteAccountBtn").addEventListener("click", handleDeleteAccount);
  $$("[data-pw-for]").forEach((b) => b.addEventListener("click", () => {
    const inp = document.getElementById(b.dataset.pwFor);
    inp.type = inp.type === "password" ? "text" : "password";
    b.textContent = inp.type === "password" ? "Show" : "Hide";
  }));

  // Quick Home scan
  $("#quickScanForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const val = $("#quickScanInput").value.trim();
    if (!val) return toast("Paste a link, QR code, or message first.");
    const mode = smartDetectType(val);
    goTab("scanner");
    setScanMode(mode);
    if (mode === "qr") $("#qrInput").value = val;
    else if (mode === "url") $("#urlInput").value = val;
    else $("#msgInput").value = val;
    analyze(mode, val, null);
  });
  $("#heroCameraBtn").addEventListener("click", () => { goTab("scanner"); setScanMode("qr"); startCamera(); });

  // Clear buttons
  $$("[data-clear]").forEach((b) => b.addEventListener("click", () => { const el = document.getElementById(b.dataset.clear); if (el) el.value = ""; }));

  // AI Assistant chat
  $("#chatForm").addEventListener("submit", handleChatSend);
  $("#chatClearBtn").addEventListener("click", () => {
    localStorage.removeItem(LS_CHAT_PREFIX + currentAcctKey());
    renderChat(false);
    toast("Chat cleared");
  });

  // Scanner buttons
  $("#qrAnalyzeBtn").addEventListener("click", () => analyze("qr", $("#qrInput").value, $("#qrAnalyzeBtn")));
  $("#urlAnalyzeBtn").addEventListener("click", () => analyze("url", $("#urlInput").value, $("#urlAnalyzeBtn")));
  $("#msgAnalyzeBtn").addEventListener("click", () => analyze("message", $("#msgInput").value, $("#msgAnalyzeBtn")));

  // Camera + Image upload
  $("#qrCamStartBtn").addEventListener("click", startCamera);
  $("#qrCamStopBtn").addEventListener("click", stopCamera);
  $("#qrTorchBtn").addEventListener("click", async () => {
    if (!state.track) return;
    try { state.torch = !state.torch; await state.track.applyConstraints({ advanced: [{ torch: state.torch }] }); $("#qrTorchBtn").textContent = state.torch ? "Flash Off" : "Flash"; }
    catch { toast("Flash unavailable"); }
  });
  $("#qrUploadBtn").addEventListener("click", () => $("#qrFileInput").click());
  $("#qrFileInput").addEventListener("change", (e) => e.target.files[0] && decodeImage(e.target.files[0]));
  $("#qrDrop").addEventListener("dragover", (e) => { e.preventDefault(); $("#qrDrop").classList.add("dragover"); });
  $("#qrDrop").addEventListener("dragleave", () => $("#qrDrop").classList.remove("dragover"));
  $("#qrDrop").addEventListener("drop", (e) => { e.preventDefault(); $("#qrDrop").classList.remove("dragover"); e.dataTransfer.files[0] && decodeImage(e.dataTransfer.files[0]); });

  // APK
  const setApk = (f) => { state.apkFile = f; $("#apkName").textContent = f ? `${f.name} (${(f.size / 1024).toFixed(1)} KB)` : "Drop .apk file or click to select"; $("#apkAnalyzeBtn").disabled = !f; };
  $("#apkFileInput").addEventListener("change", (e) => setApk(e.target.files[0] || null));
  $("#apkDrop").addEventListener("dragover", (e) => { e.preventDefault(); $("#apkDrop").classList.add("dragover"); });
  $("#apkDrop").addEventListener("dragleave", () => $("#apkDrop").classList.remove("dragover"));
  $("#apkDrop").addEventListener("drop", (e) => { e.preventDefault(); $("#apkDrop").classList.remove("dragover"); e.dataTransfer.files[0] && setApk(e.dataTransfer.files[0]); });
  $("#apkAnalyzeBtn").addEventListener("click", inspectApk);
  $("#apkClearBtn").addEventListener("click", () => { $("#apkFileInput").value = ""; setApk(null); $("#scanResult").innerHTML = ""; });

  // DB & History
  $("#dbForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    await addDbEntry({ indicator: $("#dbIndicator").value.trim(), category: $("#dbCategory").value, risk_level: $("#dbRisk").value, reason: $("#dbReason").value.trim() || "Reported item" });
    e.target.reset();
  });
  $("#dbSearch").addEventListener("input", loadDb);
  $("#clearHistoryBtn").addEventListener("click", async () => {
    if (state.online && state.authMode === "server") {
      const r = await fetch(apiUrl("/api/history"), { method: "DELETE", headers: authHeaders() });
      if (!r.ok) return toast((await r.json().catch(() => ({}))).error || "Sign in required");
    } else clearLocalHist();
    loadHistory();
    refreshHealth();
    toast("History cleared");
  });

  // Helpline & Download
  $("#copy1930Btn").addEventListener("click", async () => { try { await navigator.clipboard.writeText("1930"); toast("Copied 1930"); } catch { toast("1930"); } });
  $("#copyStudioCmd").addEventListener("click", async () => { try { await navigator.clipboard.writeText('cd "C:\\Users\\Kuppa Anirudh\\.gemini\\antigravity\\scratch\\cyber-nova\\mobile"; npm.cmd run open:android'); toast("Command copied"); } catch {} });
  $("#saveApiBtn").addEventListener("click", async () => {
    const v = $("#apiBaseInput").value.trim().replace(/\/+$/, "");
    if (v && !/^https?:\/\//i.test(v)) return toast("Use https:// or http://");
    v ? localStorage.setItem(LS_API, v) : localStorage.removeItem(LS_API);
    await refreshHealth();
    toast(state.online ? "Connected" : "Unreachable — using local mode");
  });
  $("#resetApiBtn").addEventListener("click", async () => { localStorage.removeItem(LS_API); $("#apiBaseInput").value = ""; await refreshHealth(); toast("Reset to default"); });

  window.addEventListener("beforeinstallprompt", (e) => { e.preventDefault(); state.pwaPrompt = e; $("#installPwaBtn").style.display = "inline-flex"; });
  $("#installPwaBtn").addEventListener("click", async () => {
    if (!state.pwaPrompt) return;
    state.pwaPrompt.prompt();
    state.pwaPrompt = null;
    $("#installPwaBtn").style.display = "none";
  });
}

if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost" || location.hostname === "127.0.0.1")) {
  window.addEventListener("load", () => navigator.serviceWorker.register("sw.js").catch(() => {}));
}

// Android Share-to-Scan hook (invoked automatically when user taps Share -> CYBER NOVA from WhatsApp/SMS/Chrome)
window.cyberNovaHandleSharedText = function (rawText) {
  const txt = String(rawText || "").trim();
  if (!txt) return;
  const mode = smartDetectType(txt);
  goTab("scanner");
  setScanMode(mode);
  if (mode === "qr") $("#qrInput").value = txt;
  else if (mode === "url") $("#urlInput").value = txt;
  else $("#msgInput").value = txt;
  toast("Checking shared item...");
  analyze(mode, txt, null);
};

initNewYear2027();
applyTheme(resolveInitialTheme());
applyLang(state.lang);
init();
(async () => {
  const t0 = Date.now();
  await refreshHealth();
  await restoreSession();
  setTimeout(() => {
    const sp = $("#splashScreen");
    if (sp) { sp.classList.add("hide"); setTimeout(() => sp.remove(), 420); }
  }, Math.max(0, 1400 - (Date.now() - t0)));
})();
