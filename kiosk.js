/**
 * ==========================================================================
 * SHREE SWAMINARAYAN GURUKUL INTERNATIONAL SCHOOL • BHARUCH
 * Gurukul Attendo — Z+ Hardened Multi-Tab Shared Kiosk Terminal (kiosk.js)
 * ==========================================================================
 * Enterprise Kiosk Architecture (100% Pure English UI):
 *  - Page/Tab 1: Quick Punch Terminal (Live Camera + Face Guide + Touch Keypad
 *                + Emp Code & PIN Verification + Auto-Clear Privacy Shield)
 *  - Page/Tab 2: Staff Self-Service (PIN-Protected Leave Balance, Today Hours,
 *                Personal Attendance History & Admin Notices)
 *  - Page/Tab 3: Terminal Activity Feed (Today's Punch Counter & Live Log)
 *  - Page/Tab 4: Holiday Calendar & Terminal Diagnostics (Camera, Cloud Sync,
 *                Offline Queue & Masked Admin-PIN Exit Modal)
 *  - Z+ Security: Persistent Brute-Force Lockout, Blank-Lens Detector,
 *                 Rapid-Punch Guard, XSS Escaping & Admin Exit Verification
 * ==========================================================================
 */

(function (global) {
  "use strict";

  const KIOSK_LOCK_STORAGE = "GURUKUL_KIOSK_LOCK_V2";
  const KIOSK_CONFIG = {
    MAX_FAILED_ATTEMPTS: 3,
    LOCKOUT_MS: 30000,
    PRIVACY_CLEAR_MS: 30000,
    SELF_SERVICE_TIMEOUT_MS: 45000,
    RAPID_PUNCH_COOLDOWN_MS: 120000,
    MIN_LUMA_VARIANCE: 16
  };

  const KIOSK_STATE = {
    activeTab: "punch", // punch | self | feed | info
    camStream: null,
    cameraReady: false,
    cameraError: "",
    clockTimer: null,
    privacyTimer: null,
    selfServiceTimer: null,
    selfServiceEmp: null,
    keypadVisible: false,
    activeInputId: "kioskEmpId",
    isSubmitting: false,
    stylesInjected: false,
    todayTerminalLogs: [],
    qrScanTimer: null,
    qrCooldownUntil: 0,
    qrLastGps: null,
    qrLastGpsAt: 0,
    qrDetector: null,
    qrBusy: false,
    facingMode: (() => {
      try { return localStorage.getItem("UPASTHITI_KIOSK_CAM_MODE") === "environment" ? "environment" : "user"; } catch (_) { return "user"; }
    })(),
    jsQrLoading: null
  };

  // ------------------------------------------------------------------------
  // 0. SAFE HELPERS & PERSISTENT LOCKOUT ENGINE
  // ------------------------------------------------------------------------
  function esc(val) {
    if (typeof global.escapeHtml === "function") return global.escapeHtml(val);
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function cloud() {
    if (!global.CLOUD) global.CLOUD = {};
    return global.CLOUD;
  }

  function todayStr() {
    if (typeof global.getTodayDateStr === "function") return global.getTodayDateStr();
    const d = new Date();
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  }

  function currentTimeStr() {
    if (typeof global.getCurrentTimeStr === "function") return global.getCurrentTimeStr();
    return new Date().toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", hour12: true });
  }

  function getKioskRadiusMeters(s) {
    const cfg = s || cloud().settings || {};
    const qr = Number(cfg.QR_GPS_RADIUS || 0);
    const main = Number(cfg.GPS_RADIUS || 0);
    if (qr > 0) return qr === 40 && main > 40 ? main : qr;
    return main > 0 ? main : 50;
  }

  function normEmpKeyKiosk(val) {
    const raw = String(val || "").trim().toUpperCase();
    if (!raw) return "";
    if (/^\d+$/.test(raw)) return `EMP${raw}`;
    return raw;
  }

  function findEmpSafe(code) {
    if (typeof global.findEmployee === "function") return global.findEmployee(code);
    const key = String(code || "").trim().toUpperCase();
    return (cloud().employees || []).find(e => String(e.Emp_Code || "").trim().toUpperCase() === key) || null;
  }

  function getLockState() {
    try {
      const raw = localStorage.getItem(KIOSK_LOCK_STORAGE);
      return raw ? JSON.parse(raw) : { fails: 0, lockUntil: 0 };
    } catch (_) {
      return { fails: 0, lockUntil: 0 };
    }
  }

  function saveLockState(st) {
    try {
      localStorage.setItem(KIOSK_LOCK_STORAGE, JSON.stringify(st));
    } catch (_) {}
  }

  function checkKioskLockout() {
    const st = getLockState();
    const now = Date.now();
    if (st.lockUntil && now < st.lockUntil) {
      return { locked: true, secsLeft: Math.ceil((st.lockUntil - now) / 1000) };
    }
    return { locked: false, secsLeft: 0 };
  }

  function recordKioskAuthFailure() {
    const st = getLockState();
    const fails = (st.fails || 0) + 1;
    if (fails >= KIOSK_CONFIG.MAX_FAILED_ATTEMPTS) {
      saveLockState({ fails: 0, lockUntil: Date.now() + KIOSK_CONFIG.LOCKOUT_MS });
      return { locked: true, secsLeft: Math.ceil(KIOSK_CONFIG.LOCKOUT_MS / 1000), attemptsLeft: 0 };
    }
    saveLockState({ fails, lockUntil: 0 });
    return { locked: false, secsLeft: 0, attemptsLeft: KIOSK_CONFIG.MAX_FAILED_ATTEMPTS - fails };
  }

  function resetKioskAuthFailures() {
    saveLockState({ fails: 0, lockUntil: 0 });
  }

  function injectKioskStyles() {
    if (KIOSK_STATE.stylesInjected || document.getElementById("kiosk-zplus-styles")) {
      KIOSK_STATE.stylesInjected = true;
      return;
    }
    const style = document.createElement("style");
    style.id = "kiosk-zplus-styles";
    style.textContent = `
      .kiosk-shell{max-width:680px;margin:10px auto;}
      .kiosk-nav{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;padding:6px;background:#f1f5f9;border-radius:12px;border:1px solid var(--border,#e2e8f0);}
      .kiosk-nav-btn{flex:1;min-width:120px;padding:8px 10px;border:none;border-radius:9px;background:transparent;font-size:.79rem;font-weight:800;color:#475569;cursor:pointer;transition:all .15s ease;}
      .kiosk-nav-btn:hover{background:#e2e8f0;color:#0f172a;}
      .kiosk-nav-btn.active{background:var(--navy,#0f172a);color:#fff;box-shadow:0 3px 10px rgba(15,23,42,.2);}
      .kiosk-cam-wrap{position:relative;display:inline-block;margin:0 auto 12px;}
      .kiosk-face-guide{position:absolute;inset:14px 24px;border:2px dashed rgba(103,232,249,.75);border-radius:50%;pointer-events:none;}
      .kiosk-keypad{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;max-width:260px;margin:10px auto;}
      .kiosk-key{padding:11px 0;border-radius:10px;border:1px solid #cbd5e1;background:#f8fafc;font-size:1rem;font-weight:800;color:#0f172a;cursor:pointer;}
      .kiosk-key:active{background:#cbd5e1;}
      .kiosk-modal-bg{position:fixed;inset:0;background:rgba(15,23,42,.75);backdrop-filter:blur(6px);z-index:99998;display:flex;align-items:center;justify-content:center;padding:16px;}
      .kiosk-modal{background:#fff;color:#0f172a;border-radius:16px;padding:22px;max-width:380px;width:100%;box-shadow:0 20px 50px rgba(0,0,0,.35);}
      .kiosk-stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:12px;}
      .kiosk-stat{padding:10px;border-radius:10px;background:#f8fafc;border:1px solid #e2e8f0;text-align:center;}
      .kiosk-stat h4{margin:0;font-size:1.25rem;color:#0f172a;}
      .kiosk-stat p{margin:2px 0 0;font-size:.73rem;color:#64748b;font-weight:700;}
    `;
    document.head.appendChild(style);
    KIOSK_STATE.stylesInjected = true;
  }

  // ------------------------------------------------------------------------
  // 1. INITIALIZE SHARED KIOSK MODE
  // ------------------------------------------------------------------------
  function initKioskMode() {
    injectKioskStyles();

    const sidebar = document.querySelector(".sidebar");
    const bottomNav = document.getElementById("bottomNav");
    const mainWrap = document.querySelector(".main-wrap");
    const menuToggle = document.querySelector(".menu-toggle");

    if (sidebar) sidebar.style.display = "none";
    if (bottomNav) bottomNav.style.display = "none";
    if (menuToggle) menuToggle.style.display = "none";
    if (mainWrap) mainWrap.style.marginLeft = "0";

    const topSub = document.getElementById("topbarSub");
    if (topSub) topSub.textContent = "Shared Attendance Terminal • Shree Swaminarayan Gurukul International School - Bharuch";

    KIOSK_STATE.activeTab = "punch";
    renderKioskPage();
    if (typeof global.showPage === "function") global.showPage("kiosk");
    startKioskClock();
    startKioskCamera();
    // Safe speedup: pre-warm AI face model immediately on Kiosk launch
    if (typeof global.preloadFaceApiModels === "function") {
      try { global.preloadFaceApiModels(); } catch (_) {}
    }
    if (navigator.onLine && typeof global.syncAllData === "function") {
      try { global.syncAllData(false); } catch (_) {}
    }
  }

  function renderKioskAll() {
    // Avoid interrupting user while typing in Punch tab or active camera stream
    if (KIOSK_STATE.activeTab === "punch") {
      const empEl = document.getElementById("kioskEmpId");
      const pinEl = document.getElementById("kioskPin");
      const hasTyped = (empEl && empEl.value.trim()) || (pinEl && pinEl.value.trim());
      if (hasTyped || KIOSK_STATE.isSubmitting) return;
      updateKioskStatusIndicators();
      return;
    }
    renderKioskPage();
  }

  function startKioskClock() {
    clearInterval(KIOSK_STATE.clockTimer);
    const update = () => {
      const c = document.getElementById("kioskLiveClock");
      const d = document.getElementById("kioskLiveDate");
      if (c) c.textContent = new Date().toLocaleTimeString("en-IN", { hour12: true });
      if (d) {
        d.textContent = new Date().toLocaleDateString("en-IN", {
          weekday: "long",
          day: "2-digit",
          month: "long",
          year: "numeric"
        });
      }
    };
    update();
    KIOSK_STATE.clockTimer = setInterval(update, 1000);
  }

  function updateKioskStatusIndicators() {
    const netPill = document.getElementById("kioskNetPill");
    if (netPill) {
      const qCount = typeof global.getOfflineQueueCount === "function" ? global.getOfflineQueueCount() : 0;
      netPill.className = `pill ${navigator.onLine ? "pill-green" : "pill-amber"}`;
      netPill.textContent = navigator.onLine
        ? `🟢 Terminal Live${qCount > 0 ? ` • ${qCount} Queued` : ""}`
        : `📴 Offline Mode${qCount > 0 ? ` • ${qCount} Queued` : ""}`;
    }
  }

  // ------------------------------------------------------------------------
  // 2. MULTI-TAB KIOSK TERMINAL RENDERER
  // ------------------------------------------------------------------------
  function renderKioskPage() {
    const box = document.getElementById("page-kiosk");
    if (!box) return;

    const tab = KIOSK_STATE.activeTab;
    const qCount = typeof global.getOfflineQueueCount === "function" ? global.getOfflineQueueCount() : 0;
    const netLabel = navigator.onLine
      ? `🟢 Terminal Live${qCount > 0 ? ` • ${qCount} Queued` : ""}`
      : `📴 Offline Mode${qCount > 0 ? ` • ${qCount} Queued` : ""}`;

    const navHtml = `
      <div class="kiosk-nav">
        <button class="kiosk-nav-btn ${tab === "punch" ? "active" : ""}" data-kiosk-tab="punch">⚡ PIN Punch</button>
        <button class="kiosk-nav-btn ${tab === "qr" ? "active" : ""}" data-kiosk-tab="qr">📷 QR + Face</button>
        <button class="kiosk-nav-btn ${tab === "self" ? "active" : ""}" data-kiosk-tab="self">👤 My Status</button>
        <button class="kiosk-nav-btn ${tab === "feed" ? "active" : ""}" data-kiosk-tab="feed">🕒 Today's Feed</button>
        <button class="kiosk-nav-btn ${tab === "info" ? "active" : ""}" data-kiosk-tab="info">🎉 Holidays</button>
      </div>
    `;

    let bodyHtml = "";
    if (tab === "punch") {
      bodyHtml = renderPunchTabHtml();
    } else if (tab === "qr") {
      bodyHtml = renderQrPunchTabHtml();
    } else if (tab === "self") {
      bodyHtml = renderSelfServiceTabHtml();
    } else if (tab === "feed") {
      bodyHtml = renderFeedTabHtml();
    } else {
      bodyHtml = renderInfoTabHtml();
    }

    box.innerHTML = `
      <div class="kiosk-shell">
        <div class="card" style="padding:12px 16px;margin-bottom:10px;border-top:5px solid var(--red,#dc2626);">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <span id="kioskNetPill" class="pill ${navigator.onLine ? "pill-green" : "pill-amber"}">${esc(netLabel)}</span>
            <strong style="font-size:0.9rem;color:var(--navy);">Upasthiti • Shared Kiosk</strong>
            <button class="btn btn-outline btn-sm" id="kioskAdminExitBtn">🔒 Admin Exit</button>
          </div>
        </div>
        ${navHtml}
        ${bodyHtml}
      </div>
    `;

    bindKioskTabEvents(box);

    if (tab === "punch") {
      stopQrScannerLoop();
      startKioskClock();
      attachStreamToVideoElement();
    } else if (tab === "qr") {
      startKioskClock();
      attachStreamToVideoElement();
      startQrRapidSession();
    } else {
      stopQrScannerLoop();
    }
  }

  function renderQrPunchTabHtml() {
    const qrRadius = getKioskRadiusMeters();
    const recentQr = KIOSK_STATE.todayTerminalLogs.slice(0, 6);
    return `
      <div class="card kiosk-card-compact" style="text-align:center;box-shadow:var(--shadow-lg);">
        <h2 style="color:var(--navy);font-size:1.1rem;font-weight:900;margin:0 0 2px;">📷 Rapid QR + Face Attendance</h2>
        <p class="kiosk-subtitle" style="font-size:0.76rem;color:var(--text-muted);margin:0 0 6px;">Shared mobile mode for staff without phones • Strict ${qrRadius}m GPS + AI Face Check</p>

        <div class="kiosk-steps-strip">
          <span><strong>1️⃣</strong> Show QR Badge</span>
          <span class="kiosk-step-arrow">→</span>
          <span><strong>2️⃣</strong> Look at Camera</span>
          <span class="kiosk-step-arrow">→</span>
          <span><strong>3️⃣</strong> Auto IN / OUT</span>
        </div>

        <div id="qrGpsStatusBar" style="padding:7px 10px;border-radius:10px;background:#e0f2fe;border:1.5px solid #38bdf8;color:#0369a1;font-size:0.77rem;font-weight:800;margin-bottom:8px;">
          📡 Checking ${qrRadius}m campus GPS zone...
        </div>

        <div class="kiosk-cam-wrap kiosk-cam-compact">
          <video id="kioskVideo" class="camera-frame kiosk-video-compact" autoplay playsinline muted style="max-width:260px;border:3px solid #06b6d4;border-radius:18px;display:block;"></video>
          <div class="kiosk-face-guide"></div>
          <div style="margin-top:5px;display:flex;justify-content:center;gap:6px;flex-wrap:wrap;">
            <button type="button" class="btn btn-dark btn-sm" id="kioskCamFlipBtn">${KIOSK_STATE.facingMode === "environment" ? "🤳 Front Cam" : "📷 Back Cam"}</button>
            <button type="button" class="btn btn-outline btn-sm" id="qrGpsRecheckBtn">📡 Recheck ${qrRadius}m GPS</button>
            <button type="button" class="btn btn-outline btn-sm" id="kioskCamRetryBtn">🔄 Restart</button>
          </div>
        </div>

        <div id="qrScanStatus" style="min-height:24px;font-size:0.83rem;font-weight:800;color:#0f172a;margin:6px 0;">
          Hold QR badge in camera OR enter code below
        </div>

        <div class="row-2" style="text-align:left;max-width:440px;margin:6px auto 0;">
          <input id="qrManualCode" placeholder="Code (e.g. EMP105)" style="text-transform:uppercase;font-weight:800;text-align:center;">
          <button type="button" class="btn btn-green" id="qrManualPunchBtn">⚡ Instant Face Punch</button>
        </div>

        <div style="margin-top:10px;text-align:left;font-size:0.75rem;color:#475569;">
          <strong>Recent Rapid Punches (${recentQr.length}):</strong>
          ${recentQr.length === 0 ? " <span>None yet this session.</span>" : recentQr.map(l => `<div style="padding:3px 0;border-bottom:1px solid #f1f5f9;">✅ <strong>${esc(l.name)}</strong> (${esc(l.empId)}) — <strong>${esc(l.type)}</strong> at ${esc(l.time)}</div>`).join("")}
        </div>
      </div>
    `;
  }

  function stopQrScannerLoop() {
    if (KIOSK_STATE.qrScanTimer) {
      clearInterval(KIOSK_STATE.qrScanTimer);
      KIOSK_STATE.qrScanTimer = null;
    }
  }

  async function verifyQr20mGps(announce = true, forceFresh = false) {
    const qrRadius = getKioskRadiusMeters();
    const bar = document.getElementById("qrGpsStatusBar");
    // Fast path: reuse verified campus GPS reading within 30 seconds for rapid staff queue!
    if (!forceFresh && KIOSK_STATE.qrLastGps && KIOSK_STATE.qrLastGps.allowed && Date.now() - (KIOSK_STATE.qrLastGpsAt || 0) < 30000) {
      return KIOSK_STATE.qrLastGps;
    }
    if (typeof global.verifyCampusFence !== "function") {
      return { allowed: true, distance: 0, coords: "NO_GPS_HELPER", maxRadius: qrRadius };
    }
    const fence = await global.verifyCampusFence(qrRadius);
    KIOSK_STATE.qrLastGps = fence;
    KIOSK_STATE.qrLastGpsAt = Date.now();
    if (bar) {
      if (fence.allowed) {
        bar.style.background = "#dcfce7";
        bar.style.borderColor = "#22c55e";
        bar.style.color = "#166534";
        bar.textContent = `✅ GPS Verified: Inside ${qrRadius}m zone (${fence.distance}m away, ±${fence.accuracy || 0}m) — Ready!`;
        if (announce && typeof global.speakEnglish === "function") {
          global.speakEnglish(`GPS verified. You are inside the ${qrRadius} meter zone. Ready for rapid QR punch.`);
        }
      } else {
        bar.style.background = "#fee2e2";
        bar.style.borderColor = "#dc2626";
        bar.style.color = "#991b1b";
        const dTxt = fence.distance >= 0 ? `${fence.distance}m away` : "GPS unavailable";
        const vpnHint = fence.distance > 5000 ? " (Desktop IP/VPN? Use mobile GPS)" : "";
        bar.textContent = `❌ OUTSIDE ${qrRadius}m ZONE (${dTxt})${vpnHint} — Punch blocked!`;
        if (announce && typeof global.speakOutOfFenceAlert === "function") {
          global.speakOutOfFenceAlert(fence.distance, qrRadius);
        }
      }
    }
    return fence;
  }

  function loadJsQrFallback() {
    if (global.jsQR) return Promise.resolve(true);
    if (KIOSK_STATE.jsQrLoading) return KIOSK_STATE.jsQrLoading;
    KIOSK_STATE.jsQrLoading = new Promise(resolve => {
      const s = document.createElement("script");
      s.src = "https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js";
      s.async = true;
      s.onload = () => resolve(Boolean(global.jsQR));
      s.onerror = () => resolve(false);
      document.head.appendChild(s);
    });
    return KIOSK_STATE.jsQrLoading;
  }

  async function startQrRapidSession() {
    stopQrScannerLoop();
    await verifyQr20mGps(true, true);
    if (!KIOSK_STATE.camStream) await startKioskCamera();

    if ("BarcodeDetector" in global) {
      try {
        if (!KIOSK_STATE.qrDetector) {
          KIOSK_STATE.qrDetector = new global.BarcodeDetector({ formats: ["qr_code"] });
        }
      } catch (_) {
        KIOSK_STATE.qrDetector = null;
      }
    }

    // Fallback to jsQR for iPhone Safari, Windows Chrome/Edge, and Firefox!
    let useJsQr = false;
    if (!KIOSK_STATE.qrDetector) {
      const st = document.getElementById("qrScanStatus");
      if (st) st.textContent = "Loading universal QR scanner...";
      useJsQr = await loadJsQrFallback();
      if (st) {
        st.textContent = useJsQr
          ? "📷 Hold staff QR badge in front of camera (or enter code below)"
          : "Enter Employee Code below for instant Face Punch.";
      }
      if (!useJsQr) return;
    }

    const qrCanvas = document.createElement("canvas");
    const qrCtx = qrCanvas.getContext("2d", { willReadFrequently: true });

    KIOSK_STATE.qrScanTimer = setInterval(async () => {
      if (KIOSK_STATE.activeTab !== "qr" || KIOSK_STATE.qrBusy || Date.now() < KIOSK_STATE.qrCooldownUntil) return;
      const video = document.getElementById("kioskVideo");
      if (!video || video.readyState < 2 || !video.videoWidth) return;
      try {
        let rawVal = "";
        if (KIOSK_STATE.qrDetector) {
          const codes = await KIOSK_STATE.qrDetector.detect(video);
          if (codes && codes.length > 0 && codes[0].rawValue) rawVal = String(codes[0].rawValue);
        } else if (global.jsQR && qrCtx) {
          const w = 320;
          const h = Math.max(180, Math.round((video.videoHeight / video.videoWidth) * w));
          qrCanvas.width = w;
          qrCanvas.height = h;
          qrCtx.drawImage(video, 0, 0, w, h);
          const img = qrCtx.getImageData(0, 0, w, h);
          const hit = global.jsQR(img.data, w, h, { inversionAttempts: "dontInvert" });
          if (hit && hit.data) rawVal = String(hit.data);
        }
        if (rawVal) {
          const raw = rawVal.trim().toUpperCase();
          const empCode = raw.startsWith("GURUKUL:") ? raw.replace("GURUKUL:", "").trim() : raw;
          if (empCode) await processRapidQrFacePunch(empCode);
        }
      } catch (_) {}
    }, 350);
  }

  function normKioskDate(val) {
    if (typeof global.normDateSafe === "function") return global.normDateSafe(val);
    return String(val || "").replace(/^'/, "").slice(0, 10);
  }

  function renderKioskTimingBadge(timeStr, typeStr) {
    if (typeof global.getLateEarlyBadgeInfo !== "function") return "";
    const info = global.getLateEarlyBadgeInfo(timeStr, typeStr);
    if (!info) return "";
    return `<span class="pill ${info.status === "LATE" ? "pill-red" : info.status === "EARLY_EXIT" ? "pill-amber" : info.status === "EXTRA_OUT" ? "pill-blue" : "pill-green"}" style="font-size:.68rem;">${esc(info.symbol)} ${esc(info.label)}</span>`;
  }

  function getEmpTodayStatusKiosk(empCode) {
    const today = todayStr();
    const code = normEmpKeyKiosk(empCode);
    const logs = (cloud().attendance || []).filter(
      r => normEmpKeyKiosk(r.Emp_Code) === code && normKioskDate(r.Date) === today
    );
    const inLogs = logs.filter(r => String(r.Type || r.Action || "").trim().toUpperCase() === "IN");
    const inLog = inLogs[0] || null;
    const outLog = logs.find(r => String(r.Type || r.Action || "").trim().toUpperCase() === "OUT") || null;
    let lastInLog = inLogs.length ? inLogs[inLogs.length - 1] : null;
    let lastInMins = null;
    inLogs.forEach(r => {
      const m = typeof global.parseTimeMinsSafe === "function" ? global.parseTimeMinsSafe(r.Time) : null;
      if (m !== null && (lastInMins === null || m >= lastInMins)) {
        lastInMins = m;
        lastInLog = r;
      }
    });
    const inCooldownMins = Math.max(0, Number((cloud().settings || {}).IN_REPEAT_COOLDOWN_MINS ?? 30));
    const now = new Date();
    const nowMins = now.getHours() * 60 + now.getMinutes();
    const elapsed = lastInMins !== null ? nowMins - lastInMins : -1;
    const inLocked = Boolean(lastInLog && inCooldownMins > 0 && elapsed >= 0 && elapsed < inCooldownMins);
    const inMinsLeft = inLocked ? Math.ceil(inCooldownMins - elapsed) : 0;
    return { inLog, lastInLog, outLog, hasIn: Boolean(inLog), hasOut: Boolean(outLog), inLocked, inMinsLeft, inCooldownMins };
  }

  function detectNextPunchTypeForEmp(empCode) {
    const st = getEmpTodayStatusKiosk(empCode);
    if (!st.hasIn) return "IN";
    if (!st.hasOut) return "OUT";
    return "COMPLETE";
  }

  async function processRapidQrFacePunch(empCodeRaw) {
    if (KIOSK_STATE.qrBusy) return;
    const empCode = normEmpKeyKiosk(empCodeRaw);
    const statusEl = document.getElementById("qrScanStatus");
    const manualBtn = document.getElementById("qrManualPunchBtn");
    const origManualTxt = manualBtn ? manualBtn.textContent : "";
    const setSt = (color, txt) => {
      if (statusEl) {
        statusEl.style.color = color;
        statusEl.textContent = txt;
      }
    };
    try {
      if (document.activeElement && /INPUT|TEXTAREA/.test(document.activeElement.tagName)) {
        document.activeElement.blur();
      }
    } catch (_) {}

    const emp = findEmpSafe(empCode);
    if (!emp || String(emp.Status || "Active").trim().toLowerCase() !== "active") {
      setSt("#dc2626", `❌ Unknown or inactive staff code: ${empCode}`);
      if (typeof global.speakEnglish === "function") global.speakEnglish("Invalid employee code.");
      KIOSK_STATE.qrCooldownUntil = Date.now() + 2000;
      return;
    }

    KIOSK_STATE.qrBusy = true;
    if (manualBtn) {
      manualBtn.disabled = true;
      manualBtn.textContent = "⏳ Verifying...";
    }
    try {
      // -1. 3-Day Unapproved Absence Auto-Block Check
      if (typeof global.checkConsecutiveAbsenceBlock === "function") {
        const ab = global.checkConsecutiveAbsenceBlock(emp.Emp_Code, todayStr());
        if (ab.blocked) {
          const msg = `${emp.Full_Name} is BLOCKED (${ab.absentDays} consecutive unapproved absent days). Admin must unblock.`;
          setSt("#dc2626", `🚫 ${msg}`);
          if (typeof global.speakEnglish === "function") global.speakEnglish(`Punch blocked for ${emp.Full_Name} due to ${ab.absentDays} consecutive absent days. Please contact administration.`);
          if (typeof global.playAlertTone === "function") global.playAlertTone();
          KIOSK_STATE.qrCooldownUntil = Date.now() + 2500;
          return;
        }
      }
      // 0. STRICT ONCE-PER-DAY CHECK (instant local cache check — server also strictly enforces!)
      const punchType = detectNextPunchTypeForEmp(emp.Emp_Code);
      if (punchType === "COMPLETE") {
        const stToday = getEmpTodayStatusKiosk(emp.Emp_Code);
        setSt("#15803d", `✅ ${emp.Full_Name} already completed attendance today (IN ${stToday.inLog.Time} → OUT ${stToday.outLog.Time}).`);
        if (typeof global.speakEnglish === "function") global.speakEnglish(`Attendance already completed today for ${emp.Full_Name}.`);
        KIOSK_STATE.qrCooldownUntil = Date.now() + 2500;
        return;
      }

      // 1. Strict 40m GPS check
      const fence = await verifyQr20mGps(false);
      if (!fence.allowed) {
        setSt("#dc2626", `❌ Outside ${fence.maxRadius}m zone (${fence.distance >= 0 ? fence.distance + "m" : "GPS off"}) — Punch blocked!`);
        if (typeof global.speakOutOfFenceAlert === "function") global.speakOutOfFenceAlert(fence.distance, fence.maxRadius);
        if (typeof global.playAlertTone === "function") global.playAlertTone();
        KIOSK_STATE.qrCooldownUntil = Date.now() + 2500;
        return;
      }

      // 2. Capture live selfie with instant shutter click + white flash!
      const video = document.getElementById("kioskVideo");
      const cameraLive = Boolean(video && video.videoWidth > 0 && video.readyState >= 2);
      if (!cameraLive) {
        setSt("#dc2626", "⚠️ Camera not ready. Click Restart Cam.");
        return;
      }
      if (!isVideoFrameClear(video)) {
        setSt("#dc2626", "⚠️ Camera lens blocked or too dark. Look clearly at camera.");
        if (typeof global.speakEnglish === "function") global.speakEnglish("Please face the camera clearly.");
        return;
      }
      if (typeof global.playShutterClick === "function") global.playShutterClick();
      if (typeof global.triggerCameraFlash === "function") global.triggerCameraFlash();

      const today = todayStr();
      const nowTime = currentTimeStr();
      const stamp = `QR • ${emp.Emp_Code} • ${today} ${nowTime} • ${fence.distance}m`;
      // Capture RAW unwatermarked frame FIRST for real AI 128D face matching
      const rawSelfieBase64 = typeof global.captureVideoSelfie === "function" ? global.captureVideoSelfie(video, 480, 0.85, "") : "";
      const selfieBase64 = typeof global.captureVideoSelfie === "function" ? global.captureVideoSelfie(video, 300, 0.62, stamp) : "";

      // 3. Real AI Face Match + Liveness (cross-device cache + safe Pending Admin Approval fallback!)
      const sCfg = cloud().settings || {};
      const faceRule = String(sCfg.FACE_MATCH_RULE || "STRICT").toUpperCase();
      const maxDist = Math.min(0.75, Math.max(0.35, Number(sCfg.FACE_MAX_DISTANCE || 0.58)));
      const allowFallback = String(sCfg.FACE_ALLOW_PENDING_FALLBACK || "ON").toUpperCase() !== "OFF";
      let faceInfo = { comparable: false, passed: false, score: null, distance: null, maxDistance: maxDist };
      let facePendingApproval = false;
      if (rawSelfieBase64 && faceRule !== "OFF" && typeof global.computeFaceMatchScore === "function") {
        setSt("#2563eb", `🤖 AI Face check for ${emp.Full_Name}...`);
        faceInfo = await global.computeFaceMatchScore(rawSelfieBase64, emp.Photo_URL || "", emp.Emp_Code);
        const isPass = Boolean(faceInfo.comparable && faceInfo.passed);
        if (!isPass) {
          if (faceRule === "PENDING_APPROVAL" || (faceRule === "STRICT" && allowFallback && faceInfo.reason !== "NO_FACE" && faceInfo.reason !== "FACE_TOO_FAR")) {
            facePendingApproval = true;
          } else if (faceRule === "STRICT") {
            const msg = faceInfo.livenessMsg || `Face mismatch for ${emp.Full_Name}.`;
            setSt("#dc2626", `❌ ${msg} — Punch BLOCKED!`);
            if (typeof global.speakEnglish === "function") global.speakEnglish(msg);
            if (typeof global.playAlertTone === "function") global.playAlertTone();
            KIOSK_STATE.qrCooldownUntil = Date.now() + 2500;
            return;
          }
        }
      }

      const faceMeta = faceInfo.comparable ? `AI:${faceInfo.score}% (d=${faceInfo.distance})` : (faceInfo.reason ? `AI:${faceInfo.reason}` : "");
      const faceNote = facePendingApproval ? `FACE_PENDING_APPROVAL | QR | ${faceMeta}` : (faceMeta ? `QR • ${faceMeta}` : "QR Rapid Punch");
      const payload = {
        action: "ATTENDANCE_PUNCH",
        empId: emp.Emp_Code,
        empName: emp.Full_Name,
        department: emp.Department || "Staff",
        type: punchType,
        date: today,
        time: nowTime,
        gps: fence.coords,
        distance: fence.distance,
        photoBase64: selfieBase64,
        faceMatchScore: faceInfo.comparable ? faceInfo.score : "",
        faceDistance: faceInfo.distance ?? "",
        remark: faceNote,
        source: "QR_KIOSK"
      };

      // 4. Wait for server verification BEFORE announcing Punch Done!
      setSt("#2563eb", `⏳ Verifying ${punchType} punch for ${emp.Full_Name}...`);
      const res = typeof global.postCloud === "function"
        ? await global.postCloud(payload, `QR_${emp.Emp_Code}_${punchType}_${today}`)
        : { ok: false, error: "postCloud API unavailable" };
      if (!res.ok) {
        setSt("#dc2626", `❌ ${res.error || "Server rejected punch."}`);
        if (typeof global.speakEnglish === "function") global.speakEnglish(res.error || "Punch rejected.");
        if (typeof global.playAlertTone === "function") global.playAlertTone();
        KIOSK_STATE.qrCooldownUntil = Date.now() + 2500;
        return;
      }

      if (selfieBase64 && typeof global.savePunchPhotoVault === "function") {
        global.savePunchPhotoVault(`${today}|${emp.Emp_Code}|${punchType}|${nowTime}`, selfieBase64);
      }
      if (!Array.isArray(cloud().attendance)) cloud().attendance = [];
      cloud().attendance.push({
        Date: today, Emp_Code: emp.Emp_Code, Full_Name: emp.Full_Name,
        Department: payload.department, Type: punchType, Time: nowTime,
        GPS_Dist_m: fence.distance, Photo_URL: res.photoUrl || selfieBase64 || "", Source: "QR_KIOSK", Remark: payload.remark
      });
      KIOSK_STATE.todayTerminalLogs.unshift({ empId: emp.Emp_Code, name: emp.Full_Name, type: punchType, time: nowTime, ts: Date.now() });

      setSt(
        facePendingApproval ? "#b45309" : "#15803d",
        facePendingApproval
          ? `⏳ ${emp.Full_Name} — ${punchType} saved for PENDING ADMIN APPROVAL at ${nowTime}!${faceInfo.comparable ? ` (AI: ${faceInfo.score}%, d=${faceInfo.distance})` : ""}`
          : `✅ ${emp.Full_Name} — ${punchType} VERIFIED & DONE at ${nowTime}!${faceInfo.comparable ? ` (AI: ${faceInfo.score}%, d=${faceInfo.distance})` : ""} Next person ready!`
      );
      if (typeof global.speakEnglish === "function") {
        global.speakEnglish(
          facePendingApproval
            ? `${punchType} punch saved for pending admin approval for ${emp.Full_Name}.`
            : `Face verified. ${punchType} punch done for ${emp.Full_Name}.`
        );
      }
      const mInp = document.getElementById("qrManualCode");
      if (mInp) mInp.value = "";
      KIOSK_STATE.qrCooldownUntil = Date.now() + 1800;
      renderKioskPage();
    } finally {
      KIOSK_STATE.qrBusy = false;
      const b = document.getElementById("qrManualPunchBtn");
      if (b) {
        b.disabled = false;
        b.textContent = origManualTxt || "⚡ Instant Face Punch";
      }
    }
  }

  function renderPunchTabHtml() {
    const qrRadius = getKioskRadiusMeters();
    return `
      <div class="card kiosk-card-compact" style="text-align:center;box-shadow:var(--shadow-lg);">
        <h2 class="kiosk-school-title" style="color:var(--navy);font-size:1.12rem;font-weight:900;margin:0 0 2px;">Shree Swaminarayan Gurukul International School - Bharuch</h2>
        <p class="kiosk-subtitle" style="font-size:0.75rem;color:var(--text-muted);margin:0 0 6px;">Dual-Verified Selfie & PIN Attendance • ${qrRadius}m GPS</p>

        <div id="kioskLiveClock" class="kiosk-clock kiosk-clock-compact">--:--:--</div>
        <div id="kioskLiveDate" class="kiosk-date-compact" style="font-size:0.78rem;color:var(--text-muted);font-weight:700;margin-bottom:8px;"></div>

        <div class="kiosk-cam-wrap kiosk-cam-compact">
          <video id="kioskVideo" class="camera-frame kiosk-video-compact" autoplay playsinline muted style="max-width:250px;border:3px solid var(--cyan,#06b6d4);border-radius:18px;display:block;"></video>
          <div class="kiosk-face-guide"></div>
          <div style="margin-top:5px;display:flex;justify-content:center;gap:6px;align-items:center;flex-wrap:wrap;">
            <span id="kioskCamBadge" class="pill ${KIOSK_STATE.cameraReady ? "pill-green" : "pill-amber"}" style="font-size:0.68rem;">
              ${KIOSK_STATE.cameraReady ? "📸 Camera Ready" : "⏳ Starting Camera..."}
            </span>
            <button type="button" class="btn btn-dark btn-sm" id="kioskCamFlipBtn">${KIOSK_STATE.facingMode === "environment" ? "🤳 Front Cam" : "📷 Back Cam"}</button>
            <button type="button" class="btn btn-outline btn-sm" id="kioskCamRetryBtn">🔄 Restart</button>
          </div>
        </div>

        <div class="row-2" style="text-align:left;margin-top:4px;">
          <div>
            <label>Employee Code</label>
            <input id="kioskEmpId" type="text" placeholder="Example: EMP101" autocomplete="off" style="text-transform:uppercase;font-weight:800;text-align:center;letter-spacing:1px;">
          </div>
          <div>
            <label>Secret PIN (4-6 digits)</label>
            <div style="display:flex;gap:4px;">
              <input id="kioskPin" type="password" inputmode="numeric" maxlength="6" placeholder="****" autocomplete="off" style="flex:1;font-weight:800;text-align:center;letter-spacing:3px;">
              <button type="button" class="btn btn-outline btn-sm" id="kioskTogglePinBtn" title="Show/Hide PIN">👁️</button>
            </div>
          </div>
        </div>

        <div style="display:flex;justify-content:space-between;align-items:center;margin:6px 0;">
          <button type="button" class="btn btn-outline btn-sm" id="kioskToggleKeypadBtn">
            ${KIOSK_STATE.keypadVisible ? "⌨️ Hide Touch Keypad" : "🔢 Open Touch Keypad"}
          </button>
          <button type="button" class="btn btn-outline btn-sm" id="kioskClearBtn">🧹 Clear</button>
        </div>

        ${
          KIOSK_STATE.keypadVisible
            ? `
              <div class="kiosk-keypad" id="kioskKeypad">
                ${["1", "2", "3", "4", "5", "6", "7", "8", "9", "CLR", "0", "⌫"]
                  .map(k => `<button type="button" class="kiosk-key" data-kiosk-key="${k}">${k}</button>`)
                  .join("")}
              </div>
            `
            : ""
        }

        <div id="kioskMsgBox" style="min-height:22px;font-size:0.82rem;font-weight:700;margin:6px 0 8px;"></div>

        <div class="row-2 kiosk-punch-actions">
          <button type="button" class="btn btn-green" data-kiosk-punch="IN">✅ Punch IN</button>
          <button type="button" class="btn btn-danger" data-kiosk-punch="OUT">🚪 Punch OUT</button>
        </div>
      </div>

      <div class="card" style="padding:10px 14px;text-align:center;font-size:0.74rem;color:var(--text-muted);">
        🛡️ <strong>SmartGuard Anti-Proxy Shield:</strong> 3 failed attempts trigger a 30s lockout. Camera stays visible when typing closes.
      </div>
    `;
  }

  function renderSelfServiceTabHtml() {
    const emp = KIOSK_STATE.selfServiceEmp;
    if (!emp) {
      return `
        <div class="card" style="max-width:460px;margin:0 auto;">
          <div class="card-header"><span>👤 Staff Self-Service Portal</span></div>
          <p style="font-size:0.82rem;color:#64748b;margin-bottom:12px;">
            Verify your Employee Code and Secret PIN to view your leave balances, today's attendance, and Admin notices.
          </p>
          <label>Employee Code</label>
          <input id="ssEmpId" placeholder="Example: EMP101" style="text-transform:uppercase;">
          <label>Secret PIN</label>
          <input id="ssPin" type="password" inputmode="numeric" maxlength="6" placeholder="****">
          <div id="ssErr" style="color:#dc2626;font-size:0.78rem;min-height:18px;margin-bottom:8px;"></div>
          <button class="btn btn-primary btn-block" id="ssLoginBtn">🔓 View My Profile & Logs</button>
        </div>
      `;
    }

    const code = String(emp.Emp_Code || "").toUpperCase();
    const today = todayStr();
    const myLogs = (cloud().attendance || [])
      .filter(r => String(r.Emp_Code || "").toUpperCase() === code)
      .slice()
      .reverse();
    const todayLogs = myLogs.filter(r => String(r.Date || "").startsWith(today));
    const myMsgs =
      typeof global.getMyMessages === "function"
        ? global.getMyMessages(code).slice(0, 5)
        : (cloud().messages || [])
            .filter(m => ["ALL", code].includes(String(m.Target || "").toUpperCase()))
            .slice(-5)
            .reverse();

    return `
      <div class="card">
        <div class="card-header">
          <span>👤 ${esc(emp.Full_Name)} (${esc(emp.Emp_Code)})</span>
          <button class="btn btn-danger btn-sm" id="ssLogoutBtn">🔒 Close Session</button>
        </div>
        <div class="kiosk-stat-grid">
          <div class="kiosk-stat"><h4>${esc(emp.PL ?? 0)}</h4><p>PL Balance</p></div>
          <div class="kiosk-stat"><h4>${esc(emp.CL ?? 0)}</h4><p>CL Balance</p></div>
          <div class="kiosk-stat"><h4>${esc(emp.SL ?? 0)}</h4><p>SL Balance</p></div>
          <div class="kiosk-stat"><h4>${todayLogs.length}</h4><p>Punches Today</p></div>
        </div>
        <p style="font-size:0.75rem;color:#64748b;margin:0;">Session automatically closes after 45 seconds of inactivity.</p>
      </div>

      <div class="card">
        <div class="card-header"><span>📬 Recent Admin Notices (${myMsgs.length})</span></div>
        ${
          myMsgs.length === 0
            ? `<p style="font-size:0.82rem;color:#64748b;">No notices found.</p>`
            : myMsgs
                .map(
                  m => `
                    <div style="padding:7px 0;border-bottom:1px solid #f1f5f9;font-size:0.8rem;">
                      <strong>${esc(m.Title || "-")}</strong>: ${esc(m.Message || "")}
                      <div style="font-size:0.68rem;color:#94a3b8;">${esc(m.Sent_At || "")}</div>
                    </div>
                  `
                )
                .join("")
        }
      </div>

      <div class="card">
        <div class="card-header"><span>🕒 My Recent Punches (Last 10)</span></div>
        ${
          myLogs.length === 0
            ? `<p style="font-size:0.82rem;color:#64748b;">No attendance logs recorded yet.</p>`
            : `
              <div class="table-wrap">
                <table style="min-width:100%;">
                  <thead><tr><th>Date</th><th>Type</th><th>Time</th><th>Status</th></tr></thead>
                  <tbody>
                    ${myLogs
                      .slice(0, 10)
                      .map(r => `<tr><td>${esc(r.Date || "-")}</td><td><span class="pill ${String(r.Type || "").includes("IN") ? "pill-green" : "pill-amber"}">${esc(r.Type || r.Action || "-")}</span></td><td>${esc(r.Time || "-")}</td><td>${esc(r.Source || "Portal")}</td></tr>`)
                      .join("")}
                  </tbody>
                </table>
              </div>
            `
        }
      </div>
    `;
  }

  function renderFeedTabHtml() {
    const today = todayStr();
    const todayCloud = (cloud().attendance || []).filter(r => normKioskDate(r.Date) === today);
    const byEmp = new Map();
    todayCloud.forEach(r => {
      const code = normEmpKeyKiosk(r.Emp_Code);
      if (!code) return;
      if (!byEmp.has(code)) {
        const emp = findEmpSafe(code);
        byEmp.set(code, { code, name: (emp && emp.Full_Name) || r.Full_Name || r.Emp_Name || code, ins: [], outs: [] });
      }
      const g = byEmp.get(code);
      const t = String(r.Type || r.Action || "").trim().toUpperCase();
      const mins = typeof global.parseTimeMinsSafe === "function" ? global.parseTimeMinsSafe(r.Time) : null;
      if (t === "IN") g.ins.push({ time: String(r.Time || "—"), mins: mins ?? 9999 });
      else if (t === "OUT") g.outs.push({ time: String(r.Time || "—"), mins: mins ?? 9999 });
    });
    const rows = Array.from(byEmp.values()).map(g => {
      g.ins.sort((a, b) => a.mins - b.mins);
      g.outs.sort((a, b) => a.mins - b.mins);
      const inT = g.ins.length ? g.ins[0].time : "—";
      const outT = g.outs.length ? g.outs[g.outs.length - 1].time : "—";
      let workTxt = "—";
      let otTxt = "—";
      if (g.ins.length && g.outs.length && typeof global.computeDutyAndOt === "function") {
        const c = global.computeDutyAndOt(inT, outT, cloud().settings || {});
        if (c.dutyMins > 0) workTxt = `${Math.floor(c.dutyMins / 60)}h ${c.dutyMins % 60}m`;
        if (c.otMins > 0) otTxt = `+${Math.floor(c.otMins / 60)}h ${c.otMins % 60}m`;
      }
      return { code: g.code, name: g.name, inT, outT, workTxt, otTxt };
    }).sort((a, b) => a.code.localeCompare(b.code));

    return `
      <div class="card">
        <div class="card-header">
          <span>🕒 Today's Campus Attendance (${esc(today)})</span>
          <button class="btn btn-dark btn-sm" id="kioskSyncNowBtn">🔄 Refresh</button>
        </div>
        <div class="kiosk-stat-grid">
          <div class="kiosk-stat"><h4>${rows.length}</h4><p>Staff Present</p></div>
          <div class="kiosk-stat"><h4>${todayCloud.length}</h4><p>Raw Punches</p></div>
          <div class="kiosk-stat"><h4>${KIOSK_STATE.todayTerminalLogs.length}</h4><p>This Session</p></div>
        </div>
        ${
          rows.length === 0
            ? `<p style="font-size:0.84rem;color:#64748b;">No punches recorded yet today.</p>`
            : `
              <div class="table-wrap" style="max-height:340px;overflow-y:auto;">
                <table style="min-width:100%;">
                  <thead><tr><th>Code</th><th>Staff Name</th><th>IN</th><th>OUT</th><th>Work Hrs</th><th>OT (2h+)</th></tr></thead>
                  <tbody>
                    ${rows
                      .map(r => `<tr><td><strong>${esc(r.code)}</strong></td><td>${esc(r.name)}</td><td><strong>${esc(r.inT)}</strong></td><td><strong>${esc(r.outT)}</strong></td><td>${esc(r.workTxt)}</td><td>${r.otTxt !== "—" ? `<span class="pill pill-purple">${esc(r.otTxt)}</span>` : "—"}</td></tr>`)
                      .join("")}
                  </tbody>
                </table>
              </div>
            `
        }
      </div>
    `;
  }

  function renderInfoTabHtml() {
    const holidays = (cloud().holidays || [])
      .slice()
      .sort((a, b) => String(a.Date || "").localeCompare(String(b.Date || "")))
      .filter(h => String(h.Date || "") >= todayStr());
    const s = cloud().settings || {};
    const qCount = typeof global.getOfflineQueueCount === "function" ? global.getOfflineQueueCount() : 0;

    return `
      <div class="card">
        <div class="card-header"><span>🎉 Upcoming School Holidays (${holidays.length})</span></div>
        ${
          holidays.length === 0
            ? `<p style="font-size:0.82rem;color:#64748b;">No upcoming holidays listed.</p>`
            : `
              <div class="table-wrap">
                <table style="min-width:100%;">
                  <thead><tr><th>Date</th><th>Holiday Name</th></tr></thead>
                  <tbody>
                    ${holidays.slice(0, 15).map(h => `<tr><td><strong>${esc(h.Date)}</strong></td><td>${esc(h.Title || h.Name || "-")}</td></tr>`).join("")}
                  </tbody>
                </table>
              </div>
            `
        }
      </div>

      <div class="card">
        <div class="card-header"><span>⚙️ Kiosk Terminal Diagnostics</span></div>
        <div style="font-size:0.82rem;line-height:1.7;color:#334155;">
          <div>• <strong>Network Status:</strong> ${navigator.onLine ? "Online" : "Offline"}</div>
          <div>• <strong>Offline Queued Punches:</strong> ${qCount}</div>
          <div>• <strong>Mandatory Selfie Rule:</strong> ${esc(s.SELFIE_RULE !== "OFF" ? "ON" : "OFF")}</div>
          <div>• <strong>Shift Start / Late Cutoff:</strong> ${esc(s.LATE_CUTOFF_TIME || "08:00")} • <strong>Shift End / OT After:</strong> ${esc(s.SHIFT_END_TIME || "17:30")}</div>
          <div>• <strong>Camera Status:</strong> ${KIOSK_STATE.cameraReady ? "Live Stream Active" : esc(KIOSK_STATE.cameraError || "Standby")}</div>
        </div>
        <div class="row-2" style="margin-top:12px;">
          <button class="btn btn-dark" id="kioskDiagSyncBtn">🔄 Sync Cloud Now</button>
          <button class="btn btn-danger" id="kioskDiagExitBtn">🔒 Admin Exit</button>
        </div>
      </div>
    `;
  }

  function bindKioskTabEvents(box) {
    box.onclick = async ev => {
      const tabBtn = ev.target.closest("[data-kiosk-tab]");
      if (tabBtn) {
        const nextTab = tabBtn.getAttribute("data-kiosk-tab");
        KIOSK_STATE.activeTab = nextTab;
        if (nextTab !== "self") clearSelfServiceSession();
        renderKioskPage();
        return;
      }

      const keyBtn = ev.target.closest("[data-kiosk-key]");
      if (keyBtn) {
        handleKeypadInput(keyBtn.getAttribute("data-kiosk-key"));
        return;
      }

      const punchBtn = ev.target.closest("[data-kiosk-punch]");
      if (punchBtn) {
        await submitKioskPunch(punchBtn.getAttribute("data-kiosk-punch"));
      }
    };

    const bind = (id, evt, fn) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener(evt, fn);
    };

    bind("kioskAdminExitBtn", "click", exitKioskWithAdminPin);
    bind("kioskDiagExitBtn", "click", exitKioskWithAdminPin);
    bind("kioskCamRetryBtn", "click", startKioskCamera);
    bind("kioskCamFlipBtn", "click", flipKioskCamera);
    bind("kioskTogglePinBtn", "click", () => {
      const inp = document.getElementById("kioskPin");
      if (inp) inp.type = inp.type === "password" ? "text" : "password";
    });
    bind("kioskToggleKeypadBtn", "click", () => {
      KIOSK_STATE.keypadVisible = !KIOSK_STATE.keypadVisible;
      renderKioskPage();
    });
    bind("kioskClearBtn", "click", clearPunchInputs);

    const restoreViewAfterKb = () => {
      setTimeout(() => {
        const active = document.activeElement;
        if (!active || !/INPUT|TEXTAREA|SELECT/.test(active.tagName)) {
          try { window.scrollTo({ top: 0, behavior: "smooth" }); } catch (_) {}
          attachStreamToVideoElement();
        }
      }, 180);
    };
    bind("kioskEmpId", "focus", () => { KIOSK_STATE.activeInputId = "kioskEmpId"; });
    bind("kioskPin", "focus", () => { KIOSK_STATE.activeInputId = "kioskPin"; });
    bind("kioskEmpId", "blur", restoreViewAfterKb);
    bind("kioskPin", "blur", restoreViewAfterKb);
    bind("qrManualCode", "blur", restoreViewAfterKb);
    bind("kioskEmpId", "input", schedulePrivacyReset);
    bind("kioskPin", "input", schedulePrivacyReset);
    bind("kioskPin", "keydown", ev => {
      if (ev.key === "Enter") submitKioskPunch("IN");
    });

    bind("ssLoginBtn", "click", loginSelfService);
    bind("ssLogoutBtn", "click", () => {
      clearSelfServiceSession();
      renderKioskPage();
    });
    bind("kioskSyncNowBtn", "click", () => {
      if (typeof global.syncAllData === "function") global.syncAllData(true);
    });
    bind("kioskDiagSyncBtn", "click", () => {
      if (typeof global.syncAllData === "function") global.syncAllData(true);
    });
    bind("qrGpsRecheckBtn", "click", () => verifyQr20mGps(true, true));
    bind("qrManualPunchBtn", "click", () => {
      const val = document.getElementById("qrManualCode")?.value || "";
      if (val.trim()) processRapidQrFacePunch(val.trim());
    });
    bind("qrManualCode", "keydown", ev => {
      if (ev.key === "Enter") {
        const val = ev.target.value || "";
        if (val.trim()) processRapidQrFacePunch(val.trim());
      }
    });
  }

  function handleKeypadInput(key) {
    const target = document.getElementById(KIOSK_STATE.activeInputId) || document.getElementById("kioskPin");
    if (!target) return;
    if (key === "CLR") {
      target.value = "";
    } else if (key === "⌫") {
      target.value = target.value.slice(0, -1);
    } else {
      const maxLen = Number(target.getAttribute("maxlength") || 16);
      if (target.value.length < maxLen) target.value += key;
    }
    schedulePrivacyReset();
  }

  function clearPunchInputs() {
    const empEl = document.getElementById("kioskEmpId");
    const pinEl = document.getElementById("kioskPin");
    const msgEl = document.getElementById("kioskMsgBox");
    if (empEl) empEl.value = "";
    if (pinEl) pinEl.value = "";
    if (msgEl) msgEl.textContent = "";
    clearTimeout(KIOSK_STATE.privacyTimer);
  }

  function schedulePrivacyReset() {
    clearTimeout(KIOSK_STATE.privacyTimer);
    KIOSK_STATE.privacyTimer = setTimeout(() => {
      clearPunchInputs();
    }, KIOSK_CONFIG.PRIVACY_CLEAR_MS);
  }

  function clearSelfServiceSession() {
    KIOSK_STATE.selfServiceEmp = null;
    clearTimeout(KIOSK_STATE.selfServiceTimer);
  }

  function loginSelfService() {
    const errEl = document.getElementById("ssErr");
    const lock = checkKioskLockout();
    if (lock.locked) {
      if (errEl) errEl.textContent = `🔒 Locked for ${lock.secsLeft}s due to failed attempts.`;
      return;
    }
    const code = String(document.getElementById("ssEmpId")?.value || "").trim().toUpperCase();
    const pin = String(document.getElementById("ssPin")?.value || "").trim();
    if (!code || !pin) {
      if (errEl) errEl.textContent = "Please enter both Employee Code and PIN.";
      return;
    }
    const emp = findEmpSafe(code);
    if (!emp || String(emp.Status || "Active").toLowerCase() !== "active" || String(emp.PIN || "") !== pin) {
      const res = recordKioskAuthFailure();
      if (errEl) {
        errEl.textContent = res.locked
          ? `🔒 Too many failed attempts! Terminal locked for ${res.secsLeft}s.`
          : `❌ Invalid Employee Code or PIN (${res.attemptsLeft} attempt(s) left).`;
      }
      return;
    }
    resetKioskAuthFailures();
    KIOSK_STATE.selfServiceEmp = emp;
    clearTimeout(KIOSK_STATE.selfServiceTimer);
    KIOSK_STATE.selfServiceTimer = setTimeout(() => {
      clearSelfServiceSession();
      if (KIOSK_STATE.activeTab === "self") renderKioskPage();
    }, KIOSK_CONFIG.SELF_SERVICE_TIMEOUT_MS);
    renderKioskPage();
  }

  // ------------------------------------------------------------------------
  // 3. LIVE CAMERA CONTROL & BLANK-LENS GUARD
  // ------------------------------------------------------------------------
  function attachStreamToVideoElement() {
    const video = document.getElementById("kioskVideo");
    if (!video || !KIOSK_STATE.camStream) return;
    if (video.srcObject !== KIOSK_STATE.camStream) {
      video.srcObject = KIOSK_STATE.camStream;
    }
    // Never mirror rear camera so printed QR badges read naturally!
    video.style.transform = KIOSK_STATE.facingMode === "environment" ? "none" : "scaleX(-1)";
    video.play().catch(() => {});
  }

  async function flipKioskCamera() {
    KIOSK_STATE.facingMode = KIOSK_STATE.facingMode === "environment" ? "user" : "environment";
    try { localStorage.setItem("UPASTHITI_KIOSK_CAM_MODE", KIOSK_STATE.facingMode); } catch (_) {}
    const flipBtn = document.getElementById("kioskCamFlipBtn");
    if (flipBtn) {
      flipBtn.textContent = KIOSK_STATE.facingMode === "environment" ? "🤳 Front Cam" : "📷 Back Cam";
    }
    await startKioskCamera();
  }

  async function startKioskCamera() {
    const msg = document.getElementById("kioskMsgBox");
    const badge = document.getElementById("kioskCamBadge");

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      KIOSK_STATE.cameraReady = false;
      KIOSK_STATE.cameraError = "Camera API unsupported (HTTPS required).";
      if (badge) {
        badge.className = "pill pill-red";
        badge.textContent = "❌ Camera Unavailable";
      }
      if (msg) {
        msg.style.color = "var(--danger)";
        msg.textContent = "⚠️ Live Camera API unavailable. Open over HTTPS.";
      }
      return;
    }

    try {
      if (KIOSK_STATE.camStream) {
        KIOSK_STATE.camStream.getTracks().forEach(t => t.stop());
      }
      KIOSK_STATE.camStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: KIOSK_STATE.facingMode || "user" }, width: { ideal: 480 }, height: { ideal: 480 } },
        audio: false
      });
      KIOSK_STATE.cameraReady = true;
      KIOSK_STATE.cameraError = "";
      attachStreamToVideoElement();
      if (badge) {
        badge.className = "pill pill-green";
        badge.textContent = "📸 Live Camera Ready";
      }
    } catch (e) {
      KIOSK_STATE.cameraReady = false;
      KIOSK_STATE.cameraError = "Camera permission denied or device busy.";
      if (badge) {
        badge.className = "pill pill-red";
        badge.textContent = "❌ Camera Blocked";
      }
      if (msg) {
        msg.style.color = "var(--danger)";
        msg.textContent = "⚠️ Camera permission denied. Allow camera access and click Restart Cam.";
      }
    }
  }

  function isVideoFrameClear(video) {
    try {
      const c = document.createElement("canvas");
      c.width = 64;
      c.height = 64;
      const ctx = c.getContext("2d");
      ctx.drawImage(video, 0, 0, 64, 64);
      const data = ctx.getImageData(0, 0, 64, 64).data;
      let sum = 0;
      let sumSq = 0;
      let n = 0;
      for (let i = 0; i < data.length; i += 16) {
        const luma = 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
        sum += luma;
        sumSq += luma * luma;
        n++;
      }
      if (!n) return false;
      const mean = sum / n;
      const stdDev = Math.sqrt(Math.max(0, sumSq / n - mean * mean));
      return stdDev >= KIOSK_CONFIG.MIN_LUMA_VARIANCE && mean > 10;
    } catch (_) {
      return true;
    }
  }

  // ------------------------------------------------------------------------
  // 4. SECURE KIOSK PUNCH (DUAL VERIFICATION + LOCKOUT + SELFIE + AUTO-CLEAR)
  // ------------------------------------------------------------------------
  async function submitKioskPunch(punchType) {
    if (KIOSK_STATE.isSubmitting) return;

    const empIdEl = document.getElementById("kioskEmpId");
    const pinEl = document.getElementById("kioskPin");
    const msgEl = document.getElementById("kioskMsgBox");
    const tappedBtn = document.querySelector(`[data-kiosk-punch="${punchType}"]`);
    const origBtnText = tappedBtn ? tappedBtn.textContent : "";

    try {
      if (document.activeElement && /INPUT|TEXTAREA/.test(document.activeElement.tagName)) {
        document.activeElement.blur();
      }
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (_) {}

    const setMsg = (color, text) => {
      if (msgEl) {
        msgEl.style.color = color;
        msgEl.textContent = text;
      }
    };
    const setPunchBusy = busy => {
      document.querySelectorAll("[data-kiosk-punch]").forEach(b => { b.disabled = busy; });
      if (tappedBtn) {
        tappedBtn.textContent = busy ? `⏳ Checking ${punchType}...` : origBtnText;
      }
    };

    const lock = checkKioskLockout();
    if (lock.locked) {
      setMsg("var(--danger)", `🔒 Too many failed attempts. Please wait ${lock.secsLeft}s.`);
      if (typeof global.playAlertTone === "function") global.playAlertTone();
      return;
    }

    const empId = normEmpKeyKiosk(empIdEl?.value || "");
    const pin = String(pinEl?.value || "").trim();

    if (!empId || !pin) {
      setMsg("var(--danger)", "Please enter both Employee Code and Secret PIN.");
      return;
    }

    const emp = findEmpSafe(empId);
    if (!emp || String(emp.PIN || "").trim() !== pin) {
      if (pinEl) pinEl.value = "";
      const failRes = recordKioskAuthFailure();
      if (typeof global.playAlertTone === "function") global.playAlertTone();
      setMsg(
        "var(--danger)",
        failRes.locked
          ? `🔒 3 failed attempts! Terminal locked for ${failRes.secsLeft} seconds.`
          : `❌ Invalid Employee Code or PIN (${failRes.attemptsLeft} attempt(s) remaining).`
      );
      return;
    }

    if (String(emp.Status || "Active").toLowerCase() !== "active") {
      setMsg("var(--danger)", "❌ This account is Inactive. Please contact Administration.");
      return;
    }

    resetKioskAuthFailures();

    // Disable Break/Exit, enforce 30-min IN cooldown & once-per-day OUT lock for PIN punch
    if (punchType === "TEMP_EXIT" || punchType === "BREAK") {
      setMsg("var(--amber)", "ℹ️ Break / Exit punch option is disabled.");
      return;
    }
    const today = todayStr();
    if (typeof global.checkConsecutiveAbsenceBlock === "function") {
      const ab = global.checkConsecutiveAbsenceBlock(emp.Emp_Code, today);
      if (ab.blocked) {
        const msg = `🚫 ${emp.Full_Name}'s punch is BLOCKED (${ab.absentDays} consecutive unapproved absent days). Contact Admin to unblock.`;
        setMsg("var(--danger)", msg);
        if (typeof global.speakEnglish === "function") global.speakEnglish(`Punch blocked for ${emp.Full_Name} due to ${ab.absentDays} consecutive absent days. Please contact administration.`);
        if (typeof global.playAlertTone === "function") global.playAlertTone();
        return;
      }
    }
    let stToday = getEmpTodayStatusKiosk(emp.Emp_Code);
    setPunchBusy(true);
    try {
      if (punchType === "OUT" && !stToday.hasIn && navigator.onLine && typeof global.syncAllData === "function") {
        setMsg("var(--blue)", "🔄 Syncing today's IN record from cloud...");
        try {
          await global.syncAllData(false);
          stToday = getEmpTodayStatusKiosk(emp.Emp_Code);
        } catch (_) {}
      }
      if (punchType === "IN" && stToday.inLocked) {
        setMsg("var(--amber)", `⏳ IN locked for ${stToday.inCooldownMins} min (${stToday.inMinsLeft} min left). Last IN: ${stToday.lastInLog.Time}.`);
        if (typeof global.speakEnglish === "function") {
          global.speakEnglish(`Already checked in at ${stToday.lastInLog.Time}. Please try again after ${stToday.inMinsLeft} minutes.`);
        }
        return;
      }
      if (punchType === "OUT" && !stToday.hasIn) {
        setMsg("var(--amber)", "⚠️ No IN punch found for today. Please punch IN first before punching OUT.");
        if (typeof global.speakEnglish === "function") global.speakEnglish("Please punch in first.");
        return;
      }
      if (punchType === "OUT" && stToday.hasOut) {
        setMsg("var(--amber)", `✅ Already checked OUT today at ${stToday.outLog.Time}. Only 1 OUT allowed.`);
        if (typeof global.speakEnglish === "function") global.speakEnglish(`Already checked out today at ${stToday.outLog.Time}.`);
        return;
      }

      // Enforce campus GPS radius on Shared Kiosk PIN Punch
      const sCfg = cloud().settings || {};
      const gpsRuleOn = String(sCfg.GPS_RULE || "ON").toUpperCase() !== "OFF";
      const qrRadius = getKioskRadiusMeters(sCfg);
      let fence = { allowed: true, distance: 0, coords: "KIOSK_TERMINAL", maxRadius: qrRadius };
      if (gpsRuleOn && typeof global.verifyCampusFence === "function") {
        setMsg("var(--blue)", `📡 Checking ${qrRadius}m campus GPS...`);
        fence = await global.verifyCampusFence(qrRadius);
        if (!fence.allowed) {
          setMsg("var(--danger)", `❌ Outside ${qrRadius}m zone (${fence.distance >= 0 ? fence.distance + "m" : "GPS off"}) — Punch blocked!`);
          if (typeof global.speakOutOfFenceAlert === "function") global.speakOutOfFenceAlert(fence.distance, qrRadius);
          if (typeof global.playAlertTone === "function") global.playAlertTone();
          return;
        }
      }

      // Enforce Selfie Rule & Live Blank-Lens Check (re-attach video after mobile keyboard closes)
      const selfieRequired = !(sCfg.SELFIE_RULE === "OFF");
      attachStreamToVideoElement();
      let video = document.getElementById("kioskVideo");
      let track = KIOSK_STATE.camStream ? KIOSK_STATE.camStream.getVideoTracks()[0] : null;
      if ((!video || !video.videoWidth || video.readyState < 2) && track && track.readyState === "live") {
        await new Promise(r => setTimeout(r, 250));
        video = document.getElementById("kioskVideo");
      }
      const cameraLive = Boolean(video && track && track.readyState === "live" && video.videoWidth > 0 && video.readyState >= 2);

    let rawSelfieBase64 = "";
    let selfieBase64 = "";
    if (cameraLive) {
      if (!isVideoFrameClear(video)) {
        setMsg("var(--danger)", "⚠️ Camera appears covered or too dark. Please face the camera clearly.");
        return;
      }
      if (typeof global.playShutterClick === "function") global.playShutterClick();
      if (typeof global.triggerCameraFlash === "function") global.triggerCameraFlash();
      const stamp = `KIOSK • ${emp.Emp_Code} • ${today} ${currentTimeStr()} • ${fence.distance}m`;
      // Capture RAW unwatermarked image FIRST for AI face matching
      rawSelfieBase64 =
        typeof global.captureVideoSelfie === "function"
          ? global.captureVideoSelfie(video, 480, 0.85, "")
          : "";
      selfieBase64 =
        typeof global.captureVideoSelfie === "function"
          ? global.captureVideoSelfie(video, 360, 0.72, stamp)
          : "";
    } else if (selfieRequired) {
      setMsg("var(--danger)", "⚠️ Live camera is required for Kiosk attendance. Click Restart Cam.");
      return;
    }

    // Real AI Face Match + Liveness (with safe Pending Admin Approval fallback)
    const faceRule = String(sCfg.FACE_MATCH_RULE || "STRICT").toUpperCase();
    const maxDist = Math.min(0.75, Math.max(0.35, Number(sCfg.FACE_MAX_DISTANCE || 0.58)));
    const allowFallback = String(sCfg.FACE_ALLOW_PENDING_FALLBACK || "ON").toUpperCase() !== "OFF";
    let faceInfo = { comparable: false, passed: false, score: null, distance: null, maxDistance: maxDist };
    let facePendingApproval = false;
    if (rawSelfieBase64 && faceRule !== "OFF" && typeof global.computeFaceMatchScore === "function") {
      setMsg("var(--blue)", `🤖 AI Face check for ${emp.Full_Name}...`);
      faceInfo = await global.computeFaceMatchScore(rawSelfieBase64, emp.Photo_URL || "", emp.Emp_Code);
      const isPass = Boolean(faceInfo.comparable && faceInfo.passed);
      if (!isPass) {
        if (faceRule === "PENDING_APPROVAL") {
          facePendingApproval = true;
        } else if (faceRule === "STRICT") {
          const msg = !faceInfo.comparable
            ? (faceInfo.livenessMsg || "Cannot verify face photo.")
            : `AI Face mismatch (${faceInfo.score}%, dist ${faceInfo.distance} > ${faceInfo.maxDistance}).`;
          if (allowFallback && faceInfo.reason !== "NO_FACE" && faceInfo.reason !== "FACE_TOO_FAR") {
            const okPending = confirm(`⚠️ ${msg}\n\nClick OK to save for "Pending Admin Approval" with live selfie, or Cancel to retry.`);
            if (!okPending) {
              setMsg("var(--danger)", `❌ ${msg} Punch blocked.`);
              if (typeof global.speakEnglish === "function") global.speakEnglish(msg);
              if (typeof global.playAlertTone === "function") global.playAlertTone();
              return;
            }
            facePendingApproval = true;
          } else {
            setMsg("var(--danger)", `❌ ${msg} Punch blocked.`);
            if (typeof global.speakEnglish === "function") global.speakEnglish(msg);
            if (typeof global.playAlertTone === "function") global.playAlertTone();
            return;
          }
        }
      }
    }

    const nowTime = currentTimeStr();
    const faceMeta = faceInfo.comparable ? `AI:${faceInfo.score}% (d=${faceInfo.distance})` : (faceInfo.reason ? `AI:${faceInfo.reason}` : "");
    const faceNote = facePendingApproval ? `FACE_PENDING_APPROVAL${faceMeta ? " | " + faceMeta : ""}` : faceMeta;
    const payload = {
      action: "ATTENDANCE_PUNCH",
      empId: emp.Emp_Code,
      empName: emp.Full_Name,
      department: emp.Department || "Staff",
      type: punchType,
      date: today,
      time: nowTime,
      gps: fence.coords,
      distance: fence.distance,
      photoBase64: selfieBase64,
      faceMatchScore: faceInfo.comparable ? faceInfo.score : "",
      faceDistance: faceInfo.distance ?? "",
      remark: faceNote,
      source: "SHARED_KIOSK"
    };

    // Wait for server confirmation BEFORE showing "Punch Done!"
    KIOSK_STATE.isSubmitting = true;
    setMsg("var(--blue)", `⏳ Verifying ${punchType} punch...`);
    try {
      const uniqueLock = `KIOSK_${emp.Emp_Code}_${punchType}_${today}`;
      const res = typeof global.postCloud === "function"
        ? await global.postCloud(payload, uniqueLock)
        : { ok: false, error: "postCloud API unavailable" };
      if (!res.ok) {
        setMsg("var(--danger)", `❌ ${res.error || "Server rejected punch."}`);
        if (typeof global.speakEnglish === "function") global.speakEnglish(res.error || "Punch rejected.");
        if (typeof global.playAlertTone === "function") global.playAlertTone();
        return;
      }

      if (selfieBase64 && typeof global.savePunchPhotoVault === "function") {
        global.savePunchPhotoVault(`${today}|${emp.Emp_Code}|${punchType}|${nowTime}`, selfieBase64);
      }
      if (!Array.isArray(cloud().attendance)) cloud().attendance = [];
      cloud().attendance.push({
        Date: payload.date,
        Emp_Code: emp.Emp_Code,
        Full_Name: emp.Full_Name,
        Department: payload.department,
        Type: punchType,
        Time: payload.time,
        GPS_Dist_m: fence.distance,
        Photo_URL: res.photoUrl || selfieBase64 || "",
        Source: "SHARED_KIOSK",
        Remark: faceNote
      });
      KIOSK_STATE.todayTerminalLogs.unshift({ empId: emp.Emp_Code, name: emp.Full_Name, type: punchType, time: payload.time, ts: Date.now() });

      if (typeof global.speakEnglish === "function") {
        global.speakEnglish(
          facePendingApproval
            ? `${punchType} punch saved for pending admin approval for ${emp.Full_Name}.`
            : `Face verified. ${punchType} punch done for ${emp.Full_Name}.`
        );
      }
      if (typeof global.showPopup === "function") {
        global.showPopup(
          facePendingApproval ? `⏳ ${punchType} Pending Admin Approval` : `✅ ${punchType} Verified & Done!`,
          `<p><strong>${esc(emp.Full_Name)}</strong> (${esc(emp.Emp_Code)})</p>
           <p>Time: <strong>${esc(payload.time)}</strong> ${renderKioskTimingBadge(payload.time, punchType)} • Distance: <strong>${esc(fence.distance)}m</strong></p>
           ${faceInfo.comparable ? `<p style="font-size:0.78rem;color:${facePendingApproval ? "#b45309" : "#15803d"};">AI Face Match: <strong>${faceInfo.score}%</strong> (dist ${faceInfo.distance})</p>` : ""}
           ${facePendingApproval ? `<p style="font-size:0.76rem;color:#b45309;font-weight:700;">⏳ Saved with live selfie for Admin Face Review.</p>` : ""}
           <p style="font-size:0.75rem;color:#15803d;">☁️ Confirmed & saved to Google Sheet.</p>`,
          selfieBase64
        );
      }
      clearPunchInputs();
      setMsg("var(--green)", `✅ ${emp.Full_Name}'s ${punchType} punch verified & saved!`);
    } finally {
      KIOSK_STATE.isSubmitting = false;
      setPunchBusy(false);
      setTimeout(() => {
        const m = document.getElementById("kioskMsgBox");
        if (m && m.textContent && m.textContent.startsWith("✅")) m.textContent = "";
      }, 6000);
    }
    } finally {
      setPunchBusy(false);
    }
  }

  // ------------------------------------------------------------------------
  // 5. MASKED ADMIN-LOCKED EXIT MODAL (NO PLAINTEXT PROMPT)
  // ------------------------------------------------------------------------
  function exitKioskWithAdminPin() {
    const existing = document.getElementById("kioskExitModal");
    if (existing) existing.remove();

    const modal = document.createElement("div");
    modal.id = "kioskExitModal";
    modal.className = "kiosk-modal-bg";
    modal.innerHTML = `
      <div class="kiosk-modal">
        <h3 style="margin:0 0 6px;">🔒 Admin Kiosk Exit</h3>
        <p style="font-size:0.82rem;color:#64748b;margin:0 0 12px;">Enter Administrator PIN to unlock and exit Shared Kiosk Mode.</p>
        <input id="kioskExitPinInput" type="password" inputmode="numeric" maxlength="8" placeholder="Admin PIN" style="text-align:center;font-size:1.05rem;letter-spacing:3px;margin-bottom:8px;">
        <div id="kioskExitErr" style="color:#dc2626;font-size:0.78rem;min-height:18px;margin-bottom:10px;"></div>
        <div class="row-2">
          <button type="button" id="kioskExitCancel" class="btn btn-outline">Cancel</button>
          <button type="button" id="kioskExitConfirm" class="btn btn-danger">Unlock & Exit</button>
        </div>
      </div>
    `;
    document.body.appendChild(modal);

    const inp = document.getElementById("kioskExitPinInput");
    const err = document.getElementById("kioskExitErr");
    const cancel = document.getElementById("kioskExitCancel");
    const confirmBtn = document.getElementById("kioskExitConfirm");

    const closeModal = () => modal.remove();
    cancel.addEventListener("click", closeModal);

    const attemptExit = async () => {
      const pin = inp.value.trim();
      if (!pin) {
        err.textContent = "Please enter Admin PIN.";
        return;
      }

      let verified = false;
      if (typeof global.verifyAdminMasterPin === "function") {
        const res = await global.verifyAdminMasterPin(pin);
        if (!res.ok) {
          err.textContent = res.error || "❌ Incorrect Admin PIN!";
          inp.value = "";
          inp.focus();
          return;
        }
        verified = true;
      } else {
        const admins = (cloud().employees || []).filter(
          e => String(e.Role || "").toLowerCase() === "admin" && String(e.Status || "Active").toLowerCase() === "active"
        );
        verified = admins.some(a => String(a.PIN || "") === pin);
      }

      if (!verified) {
        err.textContent = "❌ Incorrect Admin PIN!";
        inp.value = "";
        inp.focus();
        return;
      }

      clearInterval(KIOSK_STATE.clockTimer);
      clearTimeout(KIOSK_STATE.privacyTimer);
      clearTimeout(KIOSK_STATE.selfServiceTimer);
      if (KIOSK_STATE.camStream) {
        KIOSK_STATE.camStream.getTracks().forEach(t => t.stop());
      }
      location.reload();
    };

    confirmBtn.addEventListener("click", attemptExit);
    inp.addEventListener("keydown", ev => {
      if (ev.key === "Enter") attemptExit();
    });
    setTimeout(() => inp.focus(), 50);
  }

  // Expose public API globally
  global.initKioskMode = initKioskMode;
  global.renderKioskAll = renderKioskAll;
  global.renderKioskPage = renderKioskPage;
  global.startKioskCamera = startKioskCamera;
  global.submitKioskPunch = submitKioskPunch;
  global.exitKioskWithAdminPin = exitKioskWithAdminPin;
})(window);
