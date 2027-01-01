/**
 * ==========================================================================
 * SHREE SWAMINARAYAN GURUKUL INTERNATIONAL SCHOOL • BHARUCH
 * Gurukul Attendo — Z+ Hardened Cloud API, Security, GPS & Media Engine (api.js)
 * ==========================================================================
 * Enterprise Upgrades:
 *  - In-Flight Sync Mutex & Visibility-Aware Auto-Sync (Zero Race Conditions)
 *  - CORS-Aware POST with Automatic Fallback + Server Response Inspection
 *  - Mutex-Protected Offline Queue with Unique Client Transaction IDs (clientTxId)
 *  - Checksum-Verified Local Cache + QuotaExceeded Protection
 *  - WebCrypto SHA-256 PIN Hashing, Brute-Force Lockout & Device Fingerprinting
 *  - Multi-Mode GPS Engine with Accuracy Guard & Anti-Spoof Flagging
 *  - Selfie Watermarking (Emp_Code + Timestamp + GPS) & 5MB Image Guard
 *  - Singleton AudioContext, Glassmorphic Toast System & Live Network/Sync HUD
 * ==========================================================================
 */

(function (global) {
  "use strict";

  // ------------------------------------------------------------------------
  // 1. CORE CONFIGURATION & GLOBAL STATE
  // ------------------------------------------------------------------------
  const GOOGLE_SCRIPT_URL =
    "https://script.google.com/macros/s/AKfycbxuw1qmdZkr7eCutF7XCY6wSLz-qiSVqoFka6tal3yWFhQ4h3LK-PXi6H1GjLUW6so7vg/exec";

  // Security note: Never hardcode plaintext master PINs in client JS.
  // Configure ADMIN_MASTER_PIN_HASH (SHA-256) in backend settings, or authenticate
  // against active Admin records via verifyAdminMasterPin().
  const ADMIN_MASTER_PIN = ""; // Deprecated plaintext constant; use verifyAdminMasterPin()

  const STORAGE_KEYS = {
    CACHE: "GURUKUL_CLOUD_CACHE_V3",
    QUEUE: "GURUKUL_OFFLINE_QUEUE_V3",
    DEVICE_ID: "GURUKUL_DEVICE_ID_V1",
    AUTH_GUARD: "GURUKUL_AUTH_GUARD_V1"
  };

  const API_CONFIG = {
    SYNC_TIMEOUT_MS: 14000,
    AUTO_SYNC_INTERVAL_MS: 120000,
    MAX_QUEUE_ITEMS: 100,
    MAX_GPS_ACCURACY_M: 250,
    MAX_AUTH_ATTEMPTS: 5,
    AUTH_LOCKOUT_MS: 60000,
    MAX_IMAGE_BYTES: 5 * 1024 * 1024
  };

  // Preserve existing reference if already created
  const defaultCloud = () => ({
    employees: [],
    attendance: [],
    leaves: [],
    missedPunch: [],
    messages: [],
    holidays: [],
    settings: {},
    auditLogs: [],
    movementLogs: [],
    salaryMaster: [],
    serverTime: "",
    currentUser: null
  });

  if (!global.CLOUD || typeof global.CLOUD !== "object") {
    global.CLOUD = defaultCloud();
  }

  global.CURRENT_USER = global.CURRENT_USER || null;
  global.CURRENT_ROLE = global.CURRENT_ROLE || null; // 'ADMIN' | 'EMPLOYEE' | 'KIOSK'

  const _IN_FLIGHT_REQUESTS = new Set();
  const _SYNC_LISTENERS = new Set();
  let _activeSyncPromise = null;
  let _isFlushingQueue = false;
  let _audioCtx = null;
  let _hudStylesInjected = false;
  let _lastSyncAt = null;

  // ------------------------------------------------------------------------
  // 2. SANITIZATION, CRYPTO & ANTI-BRUTE-FORCE SECURITY UTILITIES
  // ------------------------------------------------------------------------
  function escapeHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function sanitizeMediaUrl(url) {
    const s = String(url || "").trim();
    if (!s) return "";
    return /^(https?:\/\/|data:image\/(png|jpeg|jpg|webp|gif);base64,)/i.test(s) ? s : "";
  }

  function fnv1aChecksum(str) {
    let hash = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
      hash ^= str.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193);
    }
    return (hash >>> 0).toString(16).padStart(8, "0");
  }

  async function sha256Hex(text) {
    const input = String(text ?? "");
    if (global.crypto && global.crypto.subtle && typeof TextEncoder !== "undefined") {
      const data = new TextEncoder().encode(input);
      const digest = await global.crypto.subtle.digest("SHA-256", data);
      return Array.from(new Uint8Array(digest))
        .map(b => b.toString(16).padStart(2, "0"))
        .join("");
    }
    return fnv1aChecksum(input);
  }

  function getDeviceId() {
    try {
      let id = localStorage.getItem(STORAGE_KEYS.DEVICE_ID);
      if (!id) {
        const rand =
          global.crypto && global.crypto.getRandomValues
            ? Array.from(global.crypto.getRandomValues(new Uint8Array(8)))
                .map(b => b.toString(16).padStart(2, "0"))
                .join("")
            : Math.random().toString(36).slice(2, 12);
        id = `DEV_${rand.toUpperCase()}`;
        localStorage.setItem(STORAGE_KEYS.DEVICE_ID, id);
      }
      return id;
    } catch (_) {
      return "DEV_EPHEMERAL";
    }
  }

  function getDeviceTelemetry() {
    return {
      deviceId: getDeviceId(),
      platform: navigator.platform || "unknown",
      online: Boolean(navigator.onLine),
      tz: Intl.DateTimeFormat().resolvedOptions().timeZone || "Asia/Kolkata"
    };
  }

  function getAuthGuardState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEYS.AUTH_GUARD);
      return raw ? JSON.parse(raw) : { fails: 0, lockUntil: 0 };
    } catch (_) {
      return { fails: 0, lockUntil: 0 };
    }
  }

  function saveAuthGuardState(state) {
    try {
      localStorage.setItem(STORAGE_KEYS.AUTH_GUARD, JSON.stringify(state));
    } catch (_) {}
  }

  function isAuthLockedOut() {
    const st = getAuthGuardState();
    const now = Date.now();
    if (st.lockUntil && now < st.lockUntil) {
      return { locked: true, remainingSec: Math.ceil((st.lockUntil - now) / 1000) };
    }
    return { locked: false, remainingSec: 0 };
  }

  function recordAuthResult(success) {
    if (success) {
      saveAuthGuardState({ fails: 0, lockUntil: 0 });
      return { locked: false, remainingSec: 0 };
    }
    const st = getAuthGuardState();
    const fails = (st.fails || 0) + 1;
    if (fails >= API_CONFIG.MAX_AUTH_ATTEMPTS) {
      const lockUntil = Date.now() + API_CONFIG.AUTH_LOCKOUT_MS;
      saveAuthGuardState({ fails: 0, lockUntil });
      return { locked: true, remainingSec: Math.ceil(API_CONFIG.AUTH_LOCKOUT_MS / 1000) };
    }
    saveAuthGuardState({ fails, lockUntil: 0 });
    return { locked: false, attemptsLeft: API_CONFIG.MAX_AUTH_ATTEMPTS - fails };
  }

  async function verifyAdminMasterPin(enteredPin) {
    const lock = isAuthLockedOut();
    if (lock.locked) {
      return { ok: false, locked: true, remainingSec: lock.remainingSec, error: `Too many failed attempts. Wait ${lock.remainingSec}s.` };
    }
    const pin = String(enteredPin || "").trim();
    if (!pin) return { ok: false, error: "PIN is required." };

    const settingsHash = String((global.CLOUD.settings && global.CLOUD.settings.ADMIN_MASTER_PIN_HASH) || "").trim();
    const enteredHash = await sha256Hex(pin);
    const admins = (global.CLOUD.employees || []).filter(
      e => String(e.Role || "").toLowerCase() === "admin" && String(e.Status || "Active").toLowerCase() === "active"
    );

    // Match against backend-configured hash or active Admin employee PINs
    const adminEmpMatch = admins.some(e => String(e.PIN || "") === pin);
    let matched = Boolean((settingsHash && enteredHash === settingsHash) || adminEmpMatch);

    if (!matched && navigator.onLine && !GOOGLE_SCRIPT_URL.includes("PASTE_YOUR")) {
      const serverCheck = await postCloud({ action: "VERIFY_ADMIN_LOGIN", pin }, `ADMIN_VERIFY_${Date.now()}`, false);
      if (serverCheck && serverCheck.ok && serverCheck.data && serverCheck.data.verified === true) {
        matched = true;
      }
    } else if (!matched && !settingsHash && admins.length === 0) {
      return { ok: false, error: "Offline and no cached admin credentials found. Connect to internet to sign in." };
    }

    const guardRes = recordAuthResult(matched);
    if (!matched) {
      return {
        ok: false,
        locked: guardRes.locked,
        remainingSec: guardRes.remainingSec || 0,
        error: guardRes.locked
          ? `Account locked for ${guardRes.remainingSec}s due to repeated invalid PINs.`
          : `Invalid PIN (${guardRes.attemptsLeft} attempt(s) remaining).`
      };
    }
    return { ok: true };
  }

  function setSessionUser(user, role) {
    global.CURRENT_USER = user || null;
    global.CURRENT_ROLE = role || (user && String(user.Role || "").toUpperCase() === "ADMIN" ? "ADMIN" : user ? "EMPLOYEE" : null);
    if (global.CLOUD) global.CLOUD.currentUser = global.CURRENT_USER;
  }

  function clearSessionUser() {
    global.CURRENT_USER = null;
    global.CURRENT_ROLE = null;
    if (global.CLOUD) global.CLOUD.currentUser = null;
  }

  // ------------------------------------------------------------------------
  // 3. CLOUD SYNC ENGINE (Mutex, Integrity Cache, Online/Offline Recovery)
  // ------------------------------------------------------------------------
  function normalizeCloudPayload(json) {
    const c = global.CLOUD;
    c.employees = Array.isArray(json.employees) ? json.employees : [];
    c.attendance = Array.isArray(json.attendance) ? json.attendance : [];
    c.leaves = Array.isArray(json.leaves) ? json.leaves : [];
    c.missedPunch = Array.isArray(json.missedPunch) ? json.missedPunch : [];
    c.messages = Array.isArray(json.messages) ? json.messages : [];
    c.holidays = Array.isArray(json.holidays) ? json.holidays : [];
    c.settings = json.settings && typeof json.settings === "object" ? json.settings : {};
    c.auditLogs = Array.isArray(json.auditLogs) ? json.auditLogs : [];
    c.movementLogs = Array.isArray(json.movementLogs) ? json.movementLogs : [];
    c.salaryMaster = Array.isArray(json.salaryMaster) ? json.salaryMaster : [];
    c.serverTime = json.serverTime || new Date().toLocaleString("en-IN");
    c.currentUser = global.CURRENT_USER || c.currentUser || null;
  }

  function saveCloudCache() {
    try {
      const snapshot = {
        employees: global.CLOUD.employees,
        attendance: global.CLOUD.attendance,
        leaves: global.CLOUD.leaves,
        missedPunch: global.CLOUD.missedPunch,
        messages: global.CLOUD.messages,
        holidays: global.CLOUD.holidays,
        settings: global.CLOUD.settings,
        auditLogs: global.CLOUD.auditLogs,
        movementLogs: global.CLOUD.movementLogs,
        salaryMaster: global.CLOUD.salaryMaster,
        serverTime: global.CLOUD.serverTime
      };
      const serialized = JSON.stringify(snapshot);
      const envelope = {
        v: 3,
        savedAt: Date.now(),
        checksum: fnv1aChecksum(serialized),
        data: serialized
      };
      localStorage.setItem(STORAGE_KEYS.CACHE, JSON.stringify(envelope));
    } catch (e) {
      console.warn("Unable to persist cloud cache (storage full or restricted):", e);
    }
  }

  function loadCachedData() {
    try {
      const raw = localStorage.getItem(STORAGE_KEYS.CACHE);
      if (!raw) return false;
      const envelope = JSON.parse(raw);
      if (!envelope || envelope.v !== 3 || typeof envelope.data !== "string") return false;
      if (fnv1aChecksum(envelope.data) !== envelope.checksum) {
        console.warn("Cloud cache checksum mismatch; ignoring corrupted cache.");
        return false;
      }
      const parsed = JSON.parse(envelope.data);
      normalizeCloudPayload(parsed);
      refreshActivePortalUI();
      updateNetworkHud();
      return true;
    } catch (_) {
      return false;
    }
  }

  function onCloudSync(callback) {
    if (typeof callback === "function") _SYNC_LISTENERS.add(callback);
    return () => _SYNC_LISTENERS.delete(callback);
  }

  function refreshActivePortalUI() {
    if (global.CURRENT_ROLE === "ADMIN" && typeof global.renderAdminAll === "function") {
      global.renderAdminAll();
    } else if (global.CURRENT_ROLE === "EMPLOYEE" && typeof global.renderEmployeeAll === "function") {
      global.renderEmployeeAll();
    } else if (global.CURRENT_ROLE === "KIOSK" && typeof global.renderKioskAll === "function") {
      global.renderKioskAll();
    }
    _SYNC_LISTENERS.forEach(fn => {
      try {
        fn(global.CLOUD);
      } catch (_) {}
    });
    updateNetworkHud();
  }

  async function syncAllData(showToast = false) {
    if (!GOOGLE_SCRIPT_URL || GOOGLE_SCRIPT_URL.includes("PASTE_YOUR")) {
      console.warn("GOOGLE_SCRIPT_URL is not configured.");
      loadCachedData();
      return false;
    }

    if (!navigator.onLine) {
      loadCachedData();
      updateNetworkHud();
      if (showToast) showToastMessage("📴 Offline mode — displaying verified local cache.", "warn");
      return false;
    }

    // Deduplicate concurrent sync requests & throttle rapid background re-syncs (keeps app super snappy!)
    if (_activeSyncPromise) {
      return _activeSyncPromise;
    }
    if (!showToast && _lastSyncAt && Date.now() - _lastSyncAt.getTime() < 15000) {
      return true;
    }

    _activeSyncPromise = (async () => {
      updateNetworkHud("syncing");
      beginNetFeedback("Syncing live data...");
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), API_CONFIG.SYNC_TIMEOUT_MS);

      try {
        const res = await fetch(`${GOOGLE_SCRIPT_URL}?t=${Date.now()}`, {
          method: "GET",
          cache: "no-store",
          signal: controller.signal
        });
        clearTimeout(timeoutId);

        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = await res.json();

        if (json && json.status === "success") {
          normalizeCloudPayload(json);
          _lastSyncAt = new Date();
          saveCloudCache();

          await flushOfflineQueue();
          refreshActivePortalUI();

          if (showToast) {
            const pending = getOfflineQueueCount();
            showToastMessage(
              pending > 0
                ? `Cloud synced (${pending} offline item(s) still queued)`
                : "Cloud data synchronized successfully!",
              pending > 0 ? "warn" : "success"
            );
          }
          return true;
        }
        throw new Error((json && json.message) || "Invalid cloud response");
      } catch (err) {
        clearTimeout(timeoutId);
        console.warn("Cloud sync error (falling back to cache):", err);
        loadCachedData();
        if (showToast) {
          showToastMessage("⚠️ Network slow or unreachable — using cached data.", "warn");
        }
        return false;
      } finally {
        endNetFeedback();
        _activeSyncPromise = null;
        updateNetworkHud();
      }
    })();

    return _activeSyncPromise;
  }

  // ------------------------------------------------------------------------
  // 4. SECURE POST ENGINE (Real Response Inspection + Idempotency + Queue)
  // ------------------------------------------------------------------------
  function createClientTxId(action) {
    return `${String(action || "TX")}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  }

  async function sendPostRequest(enrichedPayload) {
    // Use text/plain;charset=utf-8 so browser sends a CORS simple request (no preflight),
    // allowing Google Apps Script ContentService JSON responses to be read directly.
    const body = JSON.stringify(enrichedPayload);
    try {
      const controller = new AbortController();
      const tId = setTimeout(() => controller.abort(), API_CONFIG.SYNC_TIMEOUT_MS);
      const res = await fetch(GOOGLE_SCRIPT_URL, {
        method: "POST",
        headers: { "Content-Type": "text/plain;charset=utf-8" },
        body,
        signal: controller.signal
      });
      clearTimeout(tId);

      const text = await res.text();
      try {
        const parsed = JSON.parse(text);
        const ok = parsed && (parsed.status === "success" || parsed.ok === true);
        return {
          ok: Boolean(ok),
          data: parsed,
          photoUrl: parsed.photoUrl || "",
          error: ok ? "" : parsed.message || parsed.error || "Server rejected request"
        };
      } catch (_) {
        const looksHtml = /^\s*</.test(text);
        return {
          ok: false,
          data: text,
          error: looksHtml
            ? "Server returned HTML instead of JSON. Re-deploy Apps Script Web App with 'Anyone' access."
            : res.ok
              ? "Unexpected non-JSON response from server."
              : `HTTP ${res.status}`
        };
      }
    } catch (corsOrNetErr) {
      // Do NOT blindly return ok:true via no-cors — surface real failure or offline queue honestly
      throw corsOrNetErr;
    }
  }

  async function postCloud(payload, lockKey = null, autoSyncAfter = true) {
    if (!GOOGLE_SCRIPT_URL || GOOGLE_SCRIPT_URL.includes("PASTE_YOUR")) {
      showToastMessage("Configure GOOGLE_SCRIPT_URL in api.js first.", "error");
      return { ok: false, error: "URL_MISSING" };
    }
    if (!payload || !payload.action) {
      return { ok: false, error: "INVALID_PAYLOAD" };
    }

    const requestSignature = lockKey || `${payload.action}_${payload.empId || "SYS"}`;
    if (_IN_FLIGHT_REQUESTS.has(requestSignature)) {
      return { ok: false, error: "DUPLICATE_BLOCKED" };
    }
    _IN_FLIGHT_REQUESTS.add(requestSignature);

    const enriched = Object.assign({}, payload, {
      clientTxId: payload.clientTxId || createClientTxId(payload.action),
      clientTime: new Date().toISOString(),
      meta: getDeviceTelemetry()
    });

    if (!navigator.onLine) {
      const queued = enqueueOfflinePayload(enriched);
      updateNetworkHud();
      setTimeout(() => _IN_FLIGHT_REQUESTS.delete(requestSignature), 1500);
      if (!queued.ok) {
        return { ok: false, offline: true, error: queued.error };
      }
      return { ok: true, offline: true, queuedCount: getOfflineQueueCount() };
    }

    try {
      beginNetFeedback("Verifying...");
      const result = await sendPostRequest(enriched);
      if (!result.ok) {
        return { ok: false, offline: false, error: result.error || "SERVER_ERROR" };
      }

      if (autoSyncAfter) {
        setTimeout(() => {
          if (navigator.onLine) syncAllData(false);
        }, 1600);
      }

      return {
        ok: true,
        offline: false,
        photoUrl: result.photoUrl || "",
        data: result.data
      };
    } catch (err) {
      console.warn("POST failed; queuing payload offline:", err);
      const queued = enqueueOfflinePayload(enriched);
      updateNetworkHud();
      if (!queued.ok) {
        return { ok: false, offline: true, error: queued.error };
      }
      return { ok: true, offline: true, queuedCount: getOfflineQueueCount() };
    } finally {
      endNetFeedback();
      setTimeout(() => _IN_FLIGHT_REQUESTS.delete(requestSignature), 2500);
    }
  }

  function getOfflineQueue() {
    try {
      const q = JSON.parse(localStorage.getItem(STORAGE_KEYS.QUEUE) || "[]");
      return Array.isArray(q) ? q : [];
    } catch (_) {
      return [];
    }
  }

  function getOfflineQueueCount() {
    return getOfflineQueue().length;
  }

  function clearOfflineQueue() {
    try {
      localStorage.removeItem(STORAGE_KEYS.QUEUE);
      updateNetworkHud();
    } catch (_) {}
  }

  function enqueueOfflinePayload(payload) {
    try {
      const q = getOfflineQueue();
      if (q.length >= API_CONFIG.MAX_QUEUE_ITEMS) {
        return { ok: false, error: "Offline queue limit reached. Please connect to internet and sync." };
      }
      // Deduplicate by clientTxId
      if (payload.clientTxId && q.some(it => it.payload && it.payload.clientTxId === payload.clientTxId)) {
        return { ok: true };
      }
      q.push({ payload, savedAt: new Date().toISOString(), retries: 0 });
      localStorage.setItem(STORAGE_KEYS.QUEUE, JSON.stringify(q));
      return { ok: true };
    } catch (err) {
      return { ok: false, error: "Device storage full — could not queue offline item." };
    }
  }

  async function flushOfflineQueue() {
    if (!navigator.onLine || _isFlushingQueue) return;
    const q = getOfflineQueue();
    if (!q.length) return;

    _isFlushingQueue = true;
    const remaining = [];
    let flushedCount = 0;

    try {
      for (const item of q) {
        try {
          const res = await sendPostRequest(item.payload);
          if (res.ok) {
            flushedCount++;
          } else {
            item.retries = (item.retries || 0) + 1;
            if (item.retries < 5) remaining.push(item);
          }
        } catch (_) {
          remaining.push(item);
        }
      }
      localStorage.setItem(STORAGE_KEYS.QUEUE, JSON.stringify(remaining));
      if (flushedCount > 0) {
        showToastMessage(`📤 Synced ${flushedCount} offline record(s) to cloud.`, "success");
      }
    } catch (err) {
      console.warn("Queue flush storage error:", err);
    } finally {
      _isFlushingQueue = false;
      updateNetworkHud();
    }
  }

  // ------------------------------------------------------------------------
  // 5. GOOGLE DRIVE PHOTO COMPRESSOR & ANTI-TAMPER SELFIE WATERMARK
  // ------------------------------------------------------------------------
  function drawWatermarkOnCanvas(ctx, width, height, metaText) {
    if (!metaText) return;
    const barHeight = Math.max(22, Math.round(height * 0.08));
    ctx.fillStyle = "rgba(15, 23, 42, 0.72)";
    ctx.fillRect(0, height - barHeight, width, barHeight);
    ctx.fillStyle = "#67e8f9";
    ctx.font = `bold ${Math.max(10, Math.round(barHeight * 0.48))}px sans-serif`;
    ctx.textBaseline = "middle";
    ctx.fillText(metaText, 8, height - barHeight / 2, width - 16);
  }

  function compressImageFile(file, maxWidth = 480, quality = 0.72, watermarkText = "") {
    return new Promise((resolve, reject) => {
      if (!file) return resolve("");
      if (!file.type || !file.type.startsWith("image/")) {
        return reject(new Error("Invalid file type. Only image files are supported."));
      }
      if (file.size > API_CONFIG.MAX_IMAGE_BYTES) {
        return reject(new Error("Image file exceeds 5 MB limit."));
      }

      const reader = new FileReader();
      reader.onload = e => {
        const img = new Image();
        img.onload = () => {
          if (!img.width || !img.height) return reject(new Error("Corrupted image file."));
          const scale = Math.min(1, maxWidth / img.width);
          const canvas = document.createElement("canvas");
          canvas.width = Math.max(1, Math.round(img.width * scale));
          canvas.height = Math.max(1, Math.round(img.height * scale));
          const ctx = canvas.getContext("2d");
          if (!ctx) return reject(new Error("Canvas context unavailable."));
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          if (watermarkText) drawWatermarkOnCanvas(ctx, canvas.width, canvas.height, watermarkText);
          resolve(canvas.toDataURL("image/jpeg", quality));
        };
        img.onerror = () => reject(new Error("Unable to decode selected image."));
        img.src = e.target.result;
      };
      reader.onerror = () => reject(new Error("Failed to read selected file."));
      reader.readAsDataURL(file);
    });
  }

  function captureVideoSelfie(videoEl, maxWidth = 360, quality = 0.72, watermarkText = "") {
    if (!videoEl || !videoEl.videoWidth || !videoEl.videoHeight) return "";
    const scale = Math.min(1, maxWidth / videoEl.videoWidth);
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(videoEl.videoWidth * scale));
    canvas.height = Math.max(1, Math.round(videoEl.videoHeight * scale));
    const ctx = canvas.getContext("2d");
    if (!ctx) return "";
    ctx.drawImage(videoEl, 0, 0, canvas.width, canvas.height);
    const stamp =
      watermarkText ||
      `${(global.CURRENT_USER && global.CURRENT_USER.Emp_Code) || "STAFF"} • ${getTodayDateStr()} ${getCurrentTimeStr()}`;
    drawWatermarkOnCanvas(ctx, canvas.width, canvas.height, stamp);
    return canvas.toDataURL("image/jpeg", quality);
  }

  // ------------------------------------------------------------------------
  // 6. HIGH-ACCURACY GPS GEO-FENCE & ANTI-SPOOF ENGINE
  // ------------------------------------------------------------------------
  function distMeters(lat1, lon1, lat2, lon2) {
    const R = 6371000;
    const toRad = d => (d * Math.PI) / 180;
    const dLat = toRad(lat2 - lat1);
    const dLon = toRad(lon2 - lon1);
    const a =
      Math.sin(dLat / 2) ** 2 +
      Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
    return Math.round(R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a)));
  }

  function requestPosition(enableHighAccuracy, timeoutMs) {
    return new Promise(resolve => {
      if (!navigator.geolocation) return resolve({ ok: false, error: "NO_GPS" });
      navigator.geolocation.getCurrentPosition(
        p =>
          resolve({
            ok: true,
            lat: p.coords.latitude,
            lng: p.coords.longitude,
            accuracy: Math.round(p.coords.accuracy || 0),
            highAccuracy: enableHighAccuracy
          }),
        err => resolve({ ok: false, error: err && err.message ? err.message : "GPS_ERROR", code: err ? err.code : 0 }),
        { enableHighAccuracy, timeout: timeoutMs, maximumAge: 0 }
      );
    });
  }

  async function getGpsPos(timeoutMs = 8000) {
    const primary = await requestPosition(true, timeoutMs);
    if (primary.ok || primary.code === 1 /* PERMISSION_DENIED */ || primary.error === "NO_GPS") {
      return primary;
    }
    // Indoor fallback with standard accuracy if high-accuracy GPS timed out
    return requestPosition(false, Math.max(4000, Math.round(timeoutMs * 0.7)));
  }

  async function verifyCampusFence(customMaxRadius = null) {
    const settings = (global.CLOUD && global.CLOUD.settings) || {};
    const gpsRule = String(settings.GPS_RULE || "ON").toUpperCase();
    const maxRadius = Number(customMaxRadius !== null && customMaxRadius > 0 ? customMaxRadius : (settings.GPS_RADIUS || 40));

    if (gpsRule === "OFF") {
      const pos = await getGpsPos(4000);
      return {
        allowed: true,
        distance: 0,
        accuracy: pos.ok ? pos.accuracy : 0,
        coords: pos.ok ? `${pos.lat.toFixed(5)},${pos.lng.toFixed(5)}` : "GPS_RULE_OFF",
        maxRadius,
        status: "RULE_OFF"
      };
    }

    const sLat = parseFloat(settings.SCHOOL_LAT);
    const sLng = parseFloat(settings.SCHOOL_LNG);
    if (Number.isNaN(sLat) || Number.isNaN(sLng)) {
      return {
        allowed: false,
        distance: -1,
        accuracy: 0,
        coords: "SCHOOL_GPS_NOT_CONFIGURED",
        maxRadius,
        status: "SETTINGS_MISSING"
      };
    }

    const pos = await getGpsPos();
    if (!pos.ok) {
      return {
        allowed: false,
        distance: -1,
        accuracy: 0,
        coords: "GPS_OFF",
        maxRadius,
        status: "GPS_UNAVAILABLE",
        error: pos.error
      };
    }

    const distance = distMeters(sLat, sLng, pos.lat, pos.lng);
    const coords = `${pos.lat.toFixed(5)},${pos.lng.toFixed(5)}`;
    const lowAccuracy = pos.accuracy > API_CONFIG.MAX_GPS_ACCURACY_M;
    const withinFence = distance <= maxRadius && !lowAccuracy;

    return {
      allowed: withinFence,
      distance,
      accuracy: pos.accuracy,
      lowAccuracy,
      coords,
      maxRadius,
      status: withinFence ? "VERIFIED" : lowAccuracy ? "LOW_ACCURACY" : "OUTSIDE_FENCE"
    };
  }

  // ------------------------------------------------------------------------
  // 7. PREMIUM AUDIO, GLASSMORPHIC TOASTS, MODALS & LIVE NETWORK HUD
  // ------------------------------------------------------------------------
  function injectApiHudStyles() {
    if (_hudStylesInjected || document.getElementById("gurukul-api-hud-styles")) {
      _hudStylesInjected = true;
      return;
    }
    const style = document.createElement("style");
    style.id = "gurukul-api-hud-styles";
    style.textContent = `
      #gurukulToast{position:fixed;bottom:82px;left:50%;transform:translateX(-50%) translateY(8px);padding:11px 20px;border-radius:999px;font-size:.82rem;font-weight:700;z-index:100001;box-shadow:0 12px 30px rgba(15,23,42,.35);backdrop-filter:blur(10px);opacity:0;pointer-events:none;transition:opacity .25s ease,transform .25s ease;max-width:90vw;text-align:center;}
      #gurukulToast.show{opacity:1;transform:translateX(-50%) translateY(0);}
      #gurukulToast.toast-info{background:rgba(15,23,42,.92);color:#67e8f9;border:1px solid #06b6d4;}
      #gurukulToast.toast-success{background:rgba(20,83,45,.94);color:#dcfce7;border:1px solid #22c55e;}
      #gurukulToast.toast-warn{background:rgba(120,53,15,.94);color:#fef3c7;border:1px solid #f59e0b;}
      #gurukulToast.toast-error{background:rgba(127,29,29,.95);color:#fee2e2;border:1px solid #ef4444;}
      #gurukulNetHud{position:fixed;bottom:14px;right:14px;z-index:99990;display:flex;align-items:center;gap:7px;padding:6px 12px;border-radius:999px;font-size:.73rem;font-weight:700;background:rgba(15,23,42,.88);color:#e2e8f0;border:1px solid rgba(148,163,184,.35);backdrop-filter:blur(8px);box-shadow:0 6px 20px rgba(0,0,0,.22);cursor:pointer;user-select:none;}
      #gurukulNetHud .hud-dot{width:8px;height:8px;border-radius:50%;display:inline-block;}
      #gurukulNetHud.online .hud-dot{background:#22c55e;box-shadow:0 0 8px #22c55e;}
      #gurukulNetHud.offline .hud-dot{background:#ef4444;box-shadow:0 0 8px #ef4444;}
      #gurukulNetHud.syncing .hud-dot{background:#38bdf8;box-shadow:0 0 8px #38bdf8;}
      @media(max-width:640px){#gurukulNetHud{bottom:66px;right:8px;padding:4px 9px;font-size:0.64rem;opacity:0.88;}}
    `;
    document.head.appendChild(style);
    _hudStylesInjected = true;
  }

  function updateNetworkHud(overrideState) {
    if (!document.body) return;
    injectApiHudStyles();
    let hud = document.getElementById("gurukulNetHud");
    if (!hud) {
      hud = document.createElement("div");
      hud.id = "gurukulNetHud";
      hud.title = "Click to sync cloud data";
      hud.addEventListener("click", () => syncAllData(true));
      document.body.appendChild(hud);
    }

    const isOnline = navigator.onLine;
    const state = overrideState === "syncing" ? "syncing" : isOnline ? "online" : "offline";
    const qCount = getOfflineQueueCount();
    const syncTime = _lastSyncAt ? _lastSyncAt.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" }) : "Not synced";

    hud.className = state;
    const label =
      state === "syncing"
        ? "Syncing..."
        : isOnline
          ? `Online • ${syncTime}${qCount > 0 ? ` • ⏳${qCount}` : ""}`
          : `Offline${qCount > 0 ? ` • ⏳${qCount} queued` : ""}`;
    hud.innerHTML = `<span class="hud-dot"></span><span>${escapeHtml(label)}</span>`;
  }

  function playTone(freq = 880, duration = 0.16, type = "sine") {
    try {
      const AudioCtx = global.AudioContext || global.webkitAudioContext;
      if (!AudioCtx) return;
      if (!_audioCtx) _audioCtx = new AudioCtx();
      if (_audioCtx.state === "suspended") _audioCtx.resume();
      const osc = _audioCtx.createOscillator();
      const gain = _audioCtx.createGain();
      osc.connect(gain);
      gain.connect(_audioCtx.destination);
      osc.type = type;
      osc.frequency.value = freq;
      gain.gain.setValueAtTime(0.12, _audioCtx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, _audioCtx.currentTime + duration);
      osc.start();
      osc.stop(_audioCtx.currentTime + duration);
    } catch (_) {}
  }

  function playSuccessBeep() {
    playTone(880, 0.15, "sine");
    if (navigator.vibrate) navigator.vibrate([90, 40, 90]);
  }

  function playAlertTone() {
    playTone(340, 0.22, "triangle");
    if (navigator.vibrate) navigator.vibrate([160]);
  }

  // Realistic instant camera shutter click via Web Audio API
  function playShutterClick() {
    try {
      const AudioCtx = global.AudioContext || global.webkitAudioContext;
      if (!AudioCtx) return;
      if (!_audioCtx) _audioCtx = new AudioCtx();
      if (_audioCtx.state === "suspended") _audioCtx.resume();
      const now = _audioCtx.currentTime;
      const sampleCount = Math.floor(_audioCtx.sampleRate * 0.06);
      const buffer = _audioCtx.createBuffer(1, sampleCount, _audioCtx.sampleRate);
      const data = buffer.getChannelData(0);
      for (let i = 0; i < sampleCount; i++) {
        const env = Math.exp(-i / (sampleCount * 0.22));
        data[i] = (Math.random() * 2 - 1) * env;
      }
      const noise = _audioCtx.createBufferSource();
      noise.buffer = buffer;
      const filter = _audioCtx.createBiquadFilter();
      filter.type = "bandpass";
      filter.frequency.value = 1800;
      const gain = _audioCtx.createGain();
      gain.gain.setValueAtTime(0.32, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.06);
      noise.connect(filter);
      filter.connect(gain);
      gain.connect(_audioCtx.destination);
      noise.start(now);
      noise.stop(now + 0.06);
      if (navigator.vibrate) navigator.vibrate(35);
    } catch (_) {}
  }

  // Brief white camera-flash visual feedback
  function triggerCameraFlash() {
    try {
      let flash = document.getElementById("gurukulCamFlash");
      if (!flash) {
        flash = document.createElement("div");
        flash.id = "gurukulCamFlash";
        flash.style.cssText =
          "position:fixed;inset:0;background:#ffffff;opacity:0;pointer-events:none;z-index:100005;transition:opacity 0.18s ease-out;";
        document.body.appendChild(flash);
      }
      flash.style.transition = "none";
      flash.style.opacity = "0.78";
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          flash.style.transition = "opacity 0.22s ease-out";
          flash.style.opacity = "0";
        });
      });
    } catch (_) {}
  }

  // Voice Alert Engine (Hindi speech with graceful fallback)
  let _voiceMuted = false;
  try {
    _voiceMuted = localStorage.getItem("GURUKUL_VOICE_MUTED") === "1";
  } catch (_) {}

  function isVoiceMuted() {
    return _voiceMuted;
  }

  function toggleVoiceMute() {
    _voiceMuted = !_voiceMuted;
    try {
      localStorage.setItem("GURUKUL_VOICE_MUTED", _voiceMuted ? "1" : "0");
    } catch (_) {}
    if (_voiceMuted && global.speechSynthesis) global.speechSynthesis.cancel();
    return _voiceMuted;
  }

  let _cachedVoices = [];
  if ("speechSynthesis" in global) {
    const loadV = () => {
      try { _cachedVoices = global.speechSynthesis.getVoices() || []; } catch (_) {}
    };
    loadV();
    if (global.speechSynthesis.addEventListener) {
      global.speechSynthesis.addEventListener("voiceschanged", loadV);
    } else {
      global.speechSynthesis.onvoiceschanged = loadV;
    }
  }

  function pickMaleEnglishVoice(voices) {
    const maleHint = /\b(male|david|mark|george|rishi|ravi|prabhat|madhur|daniel|james|alex|tom|oliver|guy|brian|andrew|christopher|ryan|arthur|aaron|fred|gordon|lee|sean|william|matthew|eric|jacob)\b/i;
    const femaleHint = /\b(female|zira|samantha|heera|kalpana|susan|hazel|victoria|karen|moira|tessa|fiona|veena|lekha|aria|jenny|natasha|linda|catherine|martha|neerja|sonia|libby|emma|ava)\b/i;
    const enVoices = voices.filter(v => /^en/i.test(v.lang));
    // Prefer Indian English male, then any English male, then non-female English voice
    return (
      enVoices.find(v => /^en-IN/i.test(v.lang) && maleHint.test(v.name)) ||
      enVoices.find(v => maleHint.test(v.name) && !femaleHint.test(v.name)) ||
      enVoices.find(v => !femaleHint.test(v.name) && /^en-IN/i.test(v.lang)) ||
      enVoices.find(v => !femaleHint.test(v.name)) ||
      enVoices[0] ||
      null
    );
  }

  function speakEnglish(text, force = false) {
    if (!force && _voiceMuted) return false;
    if (!("speechSynthesis" in global)) return false;
    try {
      global.speechSynthesis.cancel();
      const utter = new SpeechSynthesisUtterance(String(text || ""));
      const voices = (global.speechSynthesis.getVoices && global.speechSynthesis.getVoices()) || _cachedVoices || [];
      const maleVoice = pickMaleEnglishVoice(voices);
      if (maleVoice) {
        utter.voice = maleVoice;
        utter.lang = maleVoice.lang || "en-IN";
      } else {
        utter.lang = "en-IN";
      }
      utter.rate = 0.96;
      utter.pitch = 0.80; // Deeper masculine pitch across all devices
      global.speechSynthesis.speak(utter);
      return true;
    } catch (_) {
      return false;
    }
  }

  // Backward-compatible alias (all spoken prompts are now in clear English)
  function speakHindi(text, force = false) {
    return speakEnglish(text, force);
  }

  function speakOutOfFenceAlert(distance, maxRadius) {
    const r = Number(maxRadius || 40);
    const distInfo = distance >= 0 ? ` You are currently ${Math.round(distance)} meters away.` : "";
    const msg = `You are outside the ${r} meter campus zone. Punch blocked.${distInfo} Please move inside ${r} meters to mark attendance.`;
    speakEnglish(msg, false);
    return msg;
  }

  // ------------------------------------------------------------------------
  // 7B. INDEXEDDB LOCAL PHOTO & 128D DESCRIPTOR VAULT (Versioned Auto-Clear)
  // ------------------------------------------------------------------------
  const PHOTO_DB_NAME = "GurukulPhotoVaultV1";
  const PHOTO_DB_VERSION = 2;
  const PHOTO_STORE_STAFF = "staffPhotos";
  const PHOTO_STORE_PUNCH = "punchPhotos";
  const FACE_API_CDN_URLS = [
    "https://cdn.jsdelivr.net/npm/@vladmandic/face-api@1.7.14/dist/face-api.js",
    "https://unpkg.com/@vladmandic/face-api@1.7.14/dist/face-api.js"
  ];
  const FACE_MODEL_CDN_URLS = [
    "https://cdn.jsdelivr.net/npm/@vladmandic/face-api@1.7.14/model/",
    "https://unpkg.com/@vladmandic/face-api@1.7.14/model/"
  ];
  let _photoDbPromise = null;
  let _faceApiLoadPromise = null;
  let _faceModelsReady = false;
  let _faceModelsSource = "";

  function openPhotoVaultDb() {
    if (_photoDbPromise) return _photoDbPromise;
    _photoDbPromise = new Promise((resolve, reject) => {
      if (!global.indexedDB) return reject(new Error("INDEXEDDB_UNAVAILABLE"));
      const req = global.indexedDB.open(PHOTO_DB_NAME, PHOTO_DB_VERSION);
      req.onupgradeneeded = ev => {
        const db = ev.target.result;
        if (!db.objectStoreNames.contains(PHOTO_STORE_STAFF)) db.createObjectStore(PHOTO_STORE_STAFF);
        if (!db.objectStoreNames.contains(PHOTO_STORE_PUNCH)) db.createObjectStore(PHOTO_STORE_PUNCH);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error("INDEXEDDB_OPEN_FAILED"));
    });
    return _photoDbPromise;
  }

  async function idbPutRaw(storeName, key, val) {
    if (!key || val === undefined || val === null) return false;
    try {
      const db = await openPhotoVaultDb();
      return await new Promise(resolve => {
        const tx = db.transaction(storeName, "readwrite");
        tx.objectStore(storeName).put(val, String(key));
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      });
    } catch (_) {
      return false;
    }
  }

  async function idbGetRaw(storeName, key) {
    if (!key) return null;
    try {
      const db = await openPhotoVaultDb();
      return await new Promise(resolve => {
        const tx = db.transaction(storeName, "readonly");
        const req = tx.objectStore(storeName).get(String(key));
        req.onsuccess = () => resolve(req.result ?? null);
        req.onerror = () => resolve(null);
      });
    } catch (_) {
      return null;
    }
  }

  async function idbDelete(storeName, key) {
    if (!key) return false;
    try {
      const db = await openPhotoVaultDb();
      return await new Promise(resolve => {
        const tx = db.transaction(storeName, "readwrite");
        tx.objectStore(storeName).delete(String(key));
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      });
    } catch (_) {
      return false;
    }
  }

  function normalizePhotoVersionToken(url) {
    const clean = String(url || "").trim();
    if (!clean) return "";
    // Extract Google Drive file ID if present so =w480 / cache params stay consistent
    const dMatch = clean.match(/\/d\/([a-zA-Z0-9_-]{10,})/) || clean.match(/[?&]id=([a-zA-Z0-9_-]{10,})/);
    return dMatch ? `DRIVE:${dMatch[1]}` : clean;
  }

  async function saveStaffPhotoVault(empCode, dataUrl, sourceUrl = "", descriptor = null) {
    const k = String(empCode || "").toUpperCase().trim();
    if (!k || !String(dataUrl || "").startsWith("data:image/")) return false;
    const record = {
      empCode: k,
      dataUrl: String(dataUrl),
      sourceUrl: String(sourceUrl || ""),
      versionToken: normalizePhotoVersionToken(sourceUrl),
      descriptor: Array.isArray(descriptor) && descriptor.length === 128 ? descriptor : null,
      updatedAt: Date.now()
    };
    return idbPutRaw(PHOTO_STORE_STAFF, k, JSON.stringify(record));
  }

  async function getStaffPhotoVaultRecord(empCode) {
    const k = String(empCode || "").toUpperCase().trim();
    if (!k) return null;
    const raw = await idbGetRaw(PHOTO_STORE_STAFF, k);
    if (!raw) return null;
    const str = String(raw);
    // Legacy plain dataUrl string (no version metadata) -> wrap with empty version so URL changes auto-refresh
    if (str.startsWith("data:image/")) {
      return { empCode: k, dataUrl: str, sourceUrl: "", versionToken: "", descriptor: null, updatedAt: 0 };
    }
    try {
      const obj = JSON.parse(str);
      if (obj && obj.dataUrl && String(obj.dataUrl).startsWith("data:image/")) {
        return obj;
      }
    } catch (_) {}
    return null;
  }

  async function getStaffPhotoVault(empCode) {
    const rec = await getStaffPhotoVaultRecord(empCode);
    return rec ? rec.dataUrl : "";
  }

  function clearStaffPhotoVault(empCode) {
    const k = String(empCode || "").toUpperCase().trim();
    return k ? idbDelete(PHOTO_STORE_STAFF, k) : Promise.resolve(false);
  }

  function savePunchPhotoVault(punchKey, dataUrl) {
    const k = String(punchKey || "").trim();
    if (!k || !String(dataUrl || "").startsWith("data:image/")) return Promise.resolve(false);
    return idbPutRaw(PHOTO_STORE_PUNCH, k, String(dataUrl));
  }

  async function getPunchPhotoVault(punchKey) {
    const k = String(punchKey || "").trim();
    if (!k) return "";
    const val = await idbGetRaw(PHOTO_STORE_PUNCH, k);
    return val ? String(val) : "";
  }

  async function cacheStaffPhotoIfPossible(empCode, url) {
    const k = String(empCode || "").toUpperCase().trim();
    if (!k || !url) return "";
    if (String(url).startsWith("data:image/")) {
      await saveStaffPhotoVault(k, url, url, null);
      return url;
    }
    const existing = await getStaffPhotoVaultRecord(k);
    const wantedToken = normalizePhotoVersionToken(url);
    if (existing && (!wantedToken || existing.versionToken === wantedToken)) {
      return existing.dataUrl;
    }
    if (existing && wantedToken && existing.versionToken !== wantedToken) {
      await clearStaffPhotoVault(k);
    }
    return "";
  }

  // ------------------------------------------------------------------------
  // 7C. REAL AI FACE MATCHING ENGINE (face-api.js: 68 Landmarks + 128D Vector)
  // ------------------------------------------------------------------------
  function loadExternalScript(src, timeoutMs = 12000) {
    return new Promise((resolve, reject) => {
      const existing = document.querySelector(`script[src="${src}"]`);
      if (existing && global.faceapi) return resolve(true);
      const s = document.createElement("script");
      s.src = src;
      s.async = true;
      s.crossOrigin = "anonymous";
      const t = setTimeout(() => {
        s.remove();
        reject(new Error("FACE_API_SCRIPT_TIMEOUT"));
      }, timeoutMs);
      s.onload = () => {
        clearTimeout(t);
        resolve(true);
      };
      s.onerror = () => {
        clearTimeout(t);
        s.remove();
        reject(new Error("FACE_API_SCRIPT_LOAD_FAILED"));
      };
      document.head.appendChild(s);
    });
  }

  async function ensureFaceApiReady() {
    if (_faceModelsReady && global.faceapi) return true;
    if (_faceApiLoadPromise) return _faceApiLoadPromise;

    _faceApiLoadPromise = (async () => {
      try {
        if (!global.faceapi) {
          let loaded = false;
          for (const url of FACE_API_CDN_URLS) {
            try {
              await loadExternalScript(url, 14000);
              if (global.faceapi) { loaded = true; break; }
            } catch (_) {}
          }
          if (!loaded || !global.faceapi) {
            throw new Error("AI_ENGINE_UNAVAILABLE");
          }
        }

        const fa = global.faceapi;
        let modelsOk = false;
        for (const base of FACE_MODEL_CDN_URLS) {
          try {
            await Promise.all([
              fa.nets.tinyFaceDetector.loadFromUri(base),
              fa.nets.faceLandmark68Net.loadFromUri(base),
              fa.nets.faceRecognitionNet.loadFromUri(base)
            ]);
            _faceModelsSource = base;
            modelsOk = true;
            break;
          } catch (_) {}
        }
        if (!modelsOk) throw new Error("AI_MODELS_LOAD_FAILED");
        _faceModelsReady = true;
        return true;
      } catch (err) {
        _faceApiLoadPromise = null;
        throw err;
      }
    })();

    return _faceApiLoadPromise;
  }

  function preloadFaceApiModels() {
    if (navigator.onLine) {
      ensureFaceApiReady().catch(() => {});
    }
  }

  function loadImageForCanvas(src) {
    return new Promise((resolve, reject) => {
      const clean = sanitizeMediaUrl(src);
      if (!clean) return reject(new Error("NO_VALID_URL"));
      const img = new Image();
      if (!clean.startsWith("data:")) img.crossOrigin = "anonymous";
      const t = setTimeout(() => reject(new Error("IMG_TIMEOUT")), 6500);
      img.onload = () => {
        clearTimeout(t);
        resolve(img);
      };
      img.onerror = () => {
        clearTimeout(t);
        reject(new Error("IMG_LOAD_FAILED"));
      };
      img.src = clean;
    });
  }

  function createMirroredCanvasFromImg(img) {
    const c = document.createElement("canvas");
    c.width = img.naturalWidth || img.width || 320;
    c.height = img.naturalHeight || img.height || 320;
    const ctx = c.getContext("2d");
    ctx.translate(c.width, 0);
    ctx.scale(-1, 1);
    ctx.drawImage(img, 0, 0, c.width, c.height);
    return c;
  }

  function checkLightLiveness(detection, imgW) {
    if (!detection || !detection.detection || !detection.landmarks) {
      return { ok: false, reason: "NO_FACE", message: "No clear face detected. Look directly at the camera in good lighting." };
    }
    const box = detection.detection.box;
    const detScore = Number(detection.detection.score || 0);
    if (detScore < 0.42) {
      return { ok: false, reason: "LOW_CONFIDENCE", message: "Face is blurry or too dark. Please improve lighting and retry." };
    }
    if (imgW > 0 && box.width < imgW * 0.14) {
      return { ok: false, reason: "FACE_TOO_FAR", message: "Please move a little closer to the camera." };
    }
    // Eye-line tilt & nose centering check (68 landmarks)
    const leftEye = detection.landmarks.getLeftEye();
    const rightEye = detection.landmarks.getRightEye();
    const nose = detection.landmarks.getNose();
    if (leftEye.length && rightEye.length && nose.length) {
      const avg = pts => pts.reduce((a, p) => ({ x: a.x + p.x / pts.length, y: a.y + p.y / pts.length }), { x: 0, y: 0 });
      const le = avg(leftEye);
      const re = avg(rightEye);
      const nt = nose[Math.min(3, nose.length - 1)];
      const dx = re.x - le.x;
      const dy = re.y - le.y;
      const angleDeg = Math.abs(Math.atan2(dy, dx) * (180 / Math.PI));
      if (angleDeg > 25) {
        return { ok: false, reason: "HEAD_TILTED", message: "Please keep your face straight (avoid tilting your head)." };
      }
      const eyeSpan = Math.abs(dx) || 1;
      const eyeMidX = (le.x + re.x) / 2;
      const yawOffset = Math.abs(nt.x - eyeMidX) / eyeSpan;
      if (yawOffset > 0.52) {
        return { ok: false, reason: "FACE_TURNED", message: "Please look straight at the camera (do not turn sideways)." };
      }
    }
    return { ok: true, reason: "OK", message: "Live face verified." };
  }

  async function detectSingleFaceDescriptor(inputEl, inputSize = 320, threshold = 0.35) {
    const fa = global.faceapi;
    const opts = new fa.TinyFaceDetectorOptions({ inputSize, scoreThreshold: threshold });
    let det = await fa.detectSingleFace(inputEl, opts).withFaceLandmarks().withFaceDescriptor();
    if (!det && inputSize < 416) {
      // Retry once with higher resolution detector for difficult lighting / profile photos
      const optsHi = new fa.TinyFaceDetectorOptions({ inputSize: 416, scoreThreshold: 0.28 });
      det = await fa.detectSingleFace(inputEl, optsHi).withFaceLandmarks().withFaceDescriptor();
    }
    return det || null;
  }

  function euclideanDistance128(a, b) {
    if (!a || !b || a.length !== 128 || b.length !== 128) return 99;
    let sum = 0;
    for (let i = 0; i < 128; i++) {
      const d = Number(a[i]) - Number(b[i]);
      sum += d * d;
    }
    return Math.sqrt(sum);
  }

  function distanceToMatchPercent(dist) {
    if (!Number.isFinite(dist) || dist > 2) return 0;
    // Intuitive mapping: 0.00 -> 100%, 0.40 -> 72%, 0.58 -> 60%, 0.70 -> 52%, 1.00 -> 31%
    return Math.max(0, Math.min(100, Math.round((1 - dist * 0.69) * 100)));
  }

  async function fetchRemoteStaffPhotoToVault(empCode, sourceUrl = "") {
    const k = String(empCode || "").toUpperCase().trim();
    if (!k || !navigator.onLine || !GOOGLE_SCRIPT_URL || GOOGLE_SCRIPT_URL.includes("PASTE_YOUR")) return "";
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 9000);
      const res = await fetch(`${GOOGLE_SCRIPT_URL}?mode=staffphoto&empId=${encodeURIComponent(k)}&t=${Date.now()}`, {
        method: "GET",
        cache: "no-store",
        signal: controller.signal
      });
      clearTimeout(t);
      if (!res.ok) return "";
      const json = await res.json();
      if (json && json.photoDataUrl && String(json.photoDataUrl).startsWith("data:image/")) {
        await saveStaffPhotoVault(k, json.photoDataUrl, sourceUrl || json.photoUrl || "", null);
        return json.photoDataUrl;
      }
      return "";
    } catch (_) {
      return "";
    }
  }

  async function computeFaceMatchScore(rawSelfieDataUrl, profilePhotoUrl, empCode = "") {
    const s = (global.CLOUD && global.CLOUD.settings) || {};
    const maxDistance = Math.min(0.75, Math.max(0.35, Number(s.FACE_MAX_DISTANCE || 0.58)));
    const wantedToken = normalizePhotoVersionToken(profilePhotoUrl);
    const k = String(empCode || "").toUpperCase().trim();

    if (!rawSelfieDataUrl) {
      return { comparable: false, passed: false, score: null, distance: null, maxDistance, reason: "NO_SELFIE", engine: "face-api-128d" };
    }

    // 1. Version-aware IndexedDB cache check (auto-clears stale photo & descriptor if Photo_URL changed!)
    let vaultRec = k ? await getStaffPhotoVaultRecord(k) : null;
    if (vaultRec && wantedToken && vaultRec.versionToken && vaultRec.versionToken !== wantedToken) {
      await clearStaffPhotoVault(k);
      vaultRec = null;
    }

    // If profile photo exists on cloud and vault is empty (or legacy without version token when URL changed)
    let refDataUrl = vaultRec ? vaultRec.dataUrl : "";
    let cachedRefDescriptor = vaultRec && Array.isArray(vaultRec.descriptor) && vaultRec.descriptor.length === 128
      ? vaultRec.descriptor
      : null;

    if ((!refDataUrl || (wantedToken && vaultRec && !vaultRec.versionToken)) && profilePhotoUrl && k) {
      const remoteB64 = await fetchRemoteStaffPhotoToVault(k, profilePhotoUrl);
      if (remoteB64) {
        refDataUrl = remoteB64;
        cachedRefDescriptor = null; // must recompute descriptor for freshly pulled photo!
      }
    }
    if (!refDataUrl) refDataUrl = profilePhotoUrl || "";

    if (!refDataUrl) {
      return {
        comparable: false,
        passed: false,
        score: null,
        distance: null,
        maxDistance,
        reason: "NO_PROFILE_PHOTO",
        livenessOk: false,
        livenessMsg: "No registered profile photo found. Ask Admin to upload your photo.",
        engine: "face-api-128d"
      };
    }

    // 2. Load real face-api.js models
    try {
      await ensureFaceApiReady();
    } catch (err) {
      return {
        comparable: false,
        passed: false,
        score: null,
        distance: null,
        maxDistance,
        reason: err.message || "AI_ENGINE_UNAVAILABLE",
        livenessOk: false,
        livenessMsg: "AI Face engine could not load (check internet connection).",
        engine: "face-api-128d"
      };
    }

    // 3. Detect live face + Light Liveness Check on RAW (unwatermarked) selfie
    try {
      const liveImg = await loadImageForCanvas(rawSelfieDataUrl);
      const liveDet = await detectSingleFaceDescriptor(liveImg, 320, 0.35);
      const liveness = checkLightLiveness(liveDet, liveImg.naturalWidth || liveImg.width || 0);
      if (!liveness.ok) {
        return {
          comparable: false,
          passed: false,
          score: 0,
          distance: null,
          maxDistance,
          livenessOk: false,
          livenessMsg: liveness.message,
          reason: liveness.reason,
          engine: "face-api-128d"
        };
      }

      // 4. Get or compute 128D descriptor for registered reference photo (cached in IndexedDB for speed!)
      let refDesc = cachedRefDescriptor;
      if (!refDesc) {
        const refImg = await loadImageForCanvas(refDataUrl);
        const refDet = await detectSingleFaceDescriptor(refImg, 320, 0.30);
        if (!refDet || !refDet.descriptor) {
          return {
            comparable: false,
            passed: false,
            score: null,
            distance: null,
            maxDistance,
            livenessOk: true,
            livenessMsg: "Profile photo does not show a clear face. Ask Admin to re-upload a front-facing photo.",
            reason: "NO_FACE_IN_PROFILE_PHOTO",
            engine: "face-api-128d"
          };
        }
        refDesc = Array.from(refDet.descriptor);
        if (k && refDataUrl.startsWith("data:image/")) {
          saveStaffPhotoVault(k, refDataUrl, profilePhotoUrl || "", refDesc).catch(() => {});
        }
      }

      // 5. Compute real Euclidean distance (also check mirrored selfie if borderline)
      let dist = euclideanDistance128(liveDet.descriptor, refDesc);
      if (dist > maxDistance && dist < maxDistance + 0.14) {
        try {
          const mirCanvas = createMirroredCanvasFromImg(liveImg);
          const mirDet = await detectSingleFaceDescriptor(mirCanvas, 320, 0.32);
          if (mirDet && mirDet.descriptor) {
            const mirDist = euclideanDistance128(mirDet.descriptor, refDesc);
            if (mirDist < dist) dist = mirDist;
          }
        } catch (_) {}
      }

      const roundedDist = Number(dist.toFixed(3));
      const score = distanceToMatchPercent(roundedDist);
      const passed = roundedDist <= maxDistance;

      return {
        comparable: true,
        passed,
        score,
        distance: roundedDist,
        maxDistance,
        livenessOk: true,
        livenessMsg: passed ? "AI Face & liveness verified." : `Face mismatch (distance ${roundedDist} > ${maxDistance}).`,
        reason: passed ? "OK" : "FACE_MISMATCH",
        usedVault: Boolean(cachedRefDescriptor || refDataUrl.startsWith("data:")),
        engine: "face-api-128d"
      };
    } catch (err) {
      return {
        comparable: false,
        passed: false,
        score: null,
        distance: null,
        maxDistance,
        livenessOk: false,
        livenessMsg: "Could not verify face photo. Check internet or try again.",
        reason: err.message || "FACE_MATCH_ERROR",
        engine: "face-api-128d"
      };
    }
  }

  function showPopup(title, html, photoSrc = "") {
    playSuccessBeep();
    const titleEl = document.getElementById("smTitle");
    const bodyEl = document.getElementById("smBody");
    const imgEl = document.getElementById("smPhoto");
    const modalEl = document.getElementById("successModal");

    if (titleEl) titleEl.textContent = String(title || "");
    if (bodyEl) bodyEl.innerHTML = String(html || "");
    if (imgEl) {
      const cleanSrc = sanitizeMediaUrl(photoSrc);
      if (cleanSrc) {
        imgEl.src = cleanSrc;
        imgEl.style.display = "block";
      } else {
        imgEl.removeAttribute("src");
        imgEl.style.display = "none";
      }
    }
    if (modalEl) modalEl.style.display = "flex";
  }

  function viewPhoto(url, caption = "") {
    const cleanUrl = sanitizeMediaUrl(url);
    if (!cleanUrl) return alert("No valid photo is attached to this record.");
    const img = document.getElementById("pvImg");
    const capEl = document.getElementById("pvCaption");
    const linkEl = document.getElementById("pvOpenLink");
    const modal = document.getElementById("photoViewerModal");
    if (img && modal) {
      img.src = cleanUrl;
      if (capEl) capEl.textContent = String(caption || "");
      if (linkEl) {
        if (/^https?:\/\//i.test(cleanUrl)) {
          linkEl.href = cleanUrl;
          linkEl.style.display = "inline-flex";
        } else {
          linkEl.style.display = "none";
        }
      }
      modal.style.display = "flex";
    } else {
      window.open(cleanUrl, "_blank", "noopener,noreferrer");
    }
  }

  function showToastMessage(text, level = "info") {
    injectApiHudStyles();
    let toast = document.getElementById("gurukulToast");
    if (!toast) {
      toast = document.createElement("div");
      toast.id = "gurukulToast";
      document.body.appendChild(toast);
    }
    const validLevel = ["info", "success", "warn", "error"].includes(level) ? level : "info";
    toast.className = `toast-${validLevel} show`;
    toast.textContent = String(text || "");
    clearTimeout(global._toastTimer);
    global._toastTimer = setTimeout(() => {
      toast.classList.remove("show");
    }, 3000);
  }

  // ------------------------------------------------------------------------
  // 8. SAFE DATE / TIME, EMPLOYEE & MESSAGE HELPERS
  // ------------------------------------------------------------------------
  function getTodayDateStr() {
    const d = new Date();
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  }

  function getCurrentTimeStr() {
    return new Date().toLocaleTimeString("en-IN", {
      hour: "2-digit",
      minute: "2-digit",
      hour12: true
    });
  }

  function normDateSafe(val) {
    const s = String(val || "").replace(/^'/, "").trim();
    if (!s) return "";
    if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(0, 10);
    const dmy = s.match(/^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{4})$/);
    if (dmy) {
      return `${dmy[3]}-${String(dmy[2]).padStart(2, "0")}-${String(dmy[1]).padStart(2, "0")}`;
    }
    const d = new Date(s);
    if (Number.isNaN(d.getTime())) return "";
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  }

  function normalizeTimeHHMM(val, fallback = "08:00") {
    if (val instanceof Date && !Number.isNaN(val.getTime())) {
      return `${String(val.getHours()).padStart(2, "0")}:${String(val.getMinutes()).padStart(2, "0")}`;
    }
    const s = String(val ?? "").replace(/^'/, "").trim();
    if (!s) return fallback;
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}.*Z$/i.test(s)) {
      const dt = new Date(s);
      if (!Number.isNaN(dt.getTime())) {
        return `${String(dt.getHours()).padStart(2, "0")}:${String(dt.getMinutes()).padStart(2, "0")}`;
      }
    }
    const match = s.match(/(\d{1,2}):(\d{2})(?::\d{2})?\s*(AM|PM)?/i);
    if (!match) return fallback;
    let h = parseInt(match[1], 10);
    const m = parseInt(match[2], 10);
    const ampm = match[3] ? match[3].toUpperCase() : "";
    if (ampm === "PM" && h < 12) h += 12;
    if (ampm === "AM" && h === 12) h = 0;
    if (h < 0 || h > 23 || m < 0 || m > 59) return fallback;
    return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}`;
  }

  function parseTimeMinsSafe(timeStr) {
    const s = String(timeStr || "").trim().toUpperCase();
    if (!s) return null;
    const match = s.match(/(\d{1,2}):(\d{2})(?::\d{2})?\s*(AM|PM)?/i);
    if (!match) return null;
    let h = parseInt(match[1], 10);
    const m = parseInt(match[2], 10);
    const ampm = match[3] ? match[3].toUpperCase() : "";
    if (ampm === "PM" && h < 12) h += 12;
    if (ampm === "AM" && h === 12) h = 0;
    if (h < 0 || h > 23 || m < 0 || m > 59) return null;
    return h * 60 + m;
  }

  function formatDurationMins(mins) {
    const m = Math.max(0, Math.round(Number(mins) || 0));
    const h = Math.floor(m / 60);
    const r = m % 60;
    return h > 0 ? `${h}h ${r}m` : `${r}m`;
  }

  function toProperCase(str) {
    const s = String(str ?? "").trim();
    if (!s) return "";
    return s.toLowerCase().replace(/\b([a-z])/g, c => c.toUpperCase());
  }

  function normalizeDeptName(dept) {
    const raw = String(dept ?? "").trim();
    if (!raw) return "Staff";
    const up = raw.toUpperCase();
    if (up === "ADMIN" || up === "ADM" || up === "ADMINISTRATOR" || up === "ADMINISTRATION") {
      return "Administration";
    }
    return toProperCase(raw);
  }

  function computeDutyAndOt(inTimeStr, outTimeStr, settingsOverride) {
    const s = settingsOverride || (global.CLOUD && global.CLOUD.settings) || {};
    const shiftStartMins = parseTimeMinsSafe(s.LATE_CUTOFF_TIME || "08:00");
    const shiftEndMins = parseTimeMinsSafe(s.SHIFT_END_TIME || "17:30");
    const otMinMins = Math.max(
      0,
      Number(s.OT_MIN_EXTRA_MINS !== undefined && s.OT_MIN_EXTRA_MINS !== "" ? s.OT_MIN_EXTRA_MINS : 120)
    );
    const otGraceMins = Math.max(
      0,
      Number(s.OT_GRACE_MINS !== undefined && s.OT_GRACE_MINS !== "" ? s.OT_GRACE_MINS : 0)
    );
    const shiftDurMins =
      shiftStartMins !== null && shiftEndMins !== null && shiftEndMins > shiftStartMins
        ? shiftEndMins - shiftStartMins
        : 570;

    const inMins = inTimeStr ? parseTimeMinsSafe(inTimeStr) : null;
    const outMins = outTimeStr ? parseTimeMinsSafe(outTimeStr) : null;
    const totalStayMins = inMins !== null && outMins !== null && outMins > inMins ? outMins - inMins : 0;
    const extraPastEnd = outMins !== null && shiftEndMins !== null && outMins > shiftEndMins ? outMins - shiftEndMins : 0;
    const extraPastShift = totalStayMins > shiftDurMins ? totalStayMins - shiftDurMins : 0;
    // Calculate OT strictly from TOTAL Work Hrs above shift duration (so early arrivals who work 11h+ still earn OT!)
    const rawExtraMins = inMins !== null && totalStayMins > 0 ? extraPastShift : extraPastEnd;
    const meetsThreshold = otMinMins === 0 ? rawExtraMins > 0 : rawExtraMins >= Math.max(0, otMinMins - otGraceMins);
    const otMins = meetsThreshold
      ? (rawExtraMins < otMinMins ? otMinMins : rawExtraMins)
      : 0;
    // Keep regular Working Hrs strictly separate from Overtime!
    const dutyMins = otMins > 0 && inMins !== null ? Math.min(totalStayMins, shiftDurMins) : totalStayMins;
    return {
      totalStayMins,
      dutyMins,
      otMins,
      extraPastEnd,
      extraPastShift,
      otMinMins,
      otGraceMins,
      isOtQualified: otMins > 0
    };
  }

  function getLateEarlyBadgeInfo(timeStr, typeStr, inTimeStrOpt) {
    const t = String(typeStr || "").toUpperCase();
    const s = (global.CLOUD && global.CLOUD.settings) || {};
    const punchMins = parseTimeMinsSafe(timeStr);
    if (punchMins === null) return null;

    if (t.includes("IN")) {
      const cutoffMins = parseTimeMinsSafe(s.LATE_CUTOFF_TIME || "08:00");
      const grace = Number(s.GRACE_MINS || 0);
      if (cutoffMins === null) return null;
      const diff = punchMins - (cutoffMins + grace);
      if (diff > 0) {
        return { status: "LATE", mins: diff, label: `Late +${formatDurationMins(diff)}`, symbol: "⏰" };
      }
      const earlyDiff = cutoffMins - punchMins;
      if (earlyDiff > 0) {
        return { status: "EARLY", mins: earlyDiff, label: `Early ${formatDurationMins(earlyDiff)}`, symbol: "⚡" };
      }
      return { status: "ONTIME", mins: 0, label: "On Time", symbol: "✅" };
    }

    if (t === "OUT" || t.includes("OUT")) {
      const endMins = parseTimeMinsSafe(s.SHIFT_END_TIME || "17:30");
      if (endMins === null) return null;
      if (punchMins < endMins) {
        const earlyOut = endMins - punchMins;
        return { status: "EARLY_EXIT", mins: earlyOut, label: `Early Exit -${formatDurationMins(earlyOut)}`, symbol: "🏃" };
      }
      if (punchMins > endMins) {
        const calc = computeDutyAndOt(inTimeStrOpt || "", timeStr, s);
        if (calc.isOtQualified) {
          return { status: "EXTRA_OUT", mins: calc.otMins, label: `Overtime +${formatDurationMins(calc.otMins)} OT`, symbol: "⭐" };
        }
        const extra = punchMins - endMins;
        return { status: "LATE_EXIT", mins: extra, label: `Late Exit +${formatDurationMins(extra)}`, symbol: "🕒" };
      }
      return { status: "ONTIME_OUT", mins: 0, label: "On Time Exit", symbol: "✅" };
    }

    return null;
  }

  function formatMobileIN(mob) {
    const digits = String(mob || "").replace(/\D/g, "");
    if (digits.length === 10) return `91${digits}`;
    if (digits.length === 12 && digits.startsWith("91")) return digits;
    if (digits.length === 11 && digits.startsWith("0")) return `91${digits.slice(1)}`;
    return digits;
  }

  function buildWhatsAppUrl(mob, text) {
    const num = formatMobileIN(mob);
    if (!num) return "";
    return `https://wa.me/${num}?text=${encodeURIComponent(String(text || ""))}`;
  }

  function buildSmsUrl(mob, text) {
    const num = formatMobileIN(mob);
    if (!num) return "";
    return `sms:+${num}?body=${encodeURIComponent(String(text || ""))}`;
  }

  function checkConsecutiveAbsenceBlock(empCode, todayStrOpt) {
    const s = (global.CLOUD && global.CLOUD.settings) || {};
    if (String(s.ABSENCE_BLOCK_RULE || "ON").toUpperCase() === "OFF") {
      return { blocked: false, absentDays: 0, threshold: Number(s.ABSENCE_BLOCK_DAYS || 3), dates: [] };
    }
    const threshold = Math.max(1, Number(s.ABSENCE_BLOCK_DAYS || 3));
    const code = String(empCode || "").toUpperCase().trim();
    const emp = findEmployee(code);
    if (!emp || String(emp.Status || "Active").toLowerCase() !== "active") {
      return { blocked: false, absentDays: 0, threshold, dates: [] };
    }
    const unblockDate = normDateSafe(emp.Punch_Unblock_Date || "");
    const att = (global.CLOUD && global.CLOUD.attendance) || [];
    const punchSet = new Set();
    let firstPunch = "";
    for (let i = 0; i < att.length; i++) {
      const r = att[i];
      if (String(r.Emp_Code || "").toUpperCase().trim() === code) {
        const ds = normDateSafe(r.Date);
        if (ds) {
          punchSet.add(ds);
          if (!firstPunch || ds < firstPunch) firstPunch = ds;
        }
      }
    }
    // Protect new staff with zero punches yet
    if (!firstPunch && !unblockDate) {
      return { blocked: false, absentDays: 0, threshold, dates: [] };
    }
    const startAfter = unblockDate && (!firstPunch || unblockDate >= firstPunch) ? unblockDate : firstPunch;
    const holSet = new Set();
    ((global.CLOUD && global.CLOUD.holidays) || []).forEach(h => {
      const ds = normDateSafe(h.Date);
      if (ds) holSet.add(ds);
    });
    const leaveSet = new Set();
    ((global.CLOUD && global.CLOUD.leaves) || []).forEach(l => {
      if (String(l.Status || "").toUpperCase().trim() !== "APPROVED") return;
      if (String(l.Emp_Code || "").toUpperCase().trim() !== code) return;
      const f = normDateSafe(l.From_Date);
      const t = normDateSafe(l.To_Date || l.From_Date);
      if (!f || !t) return;
      const p1 = f.split("-").map(Number);
      const p2 = t.split("-").map(Number);
      const d = new Date(p1[0], p1[1] - 1, p1[2]);
      const end = new Date(p2[0], p2[1] - 1, p2[2]);
      while (d <= end) {
        leaveSet.add(`${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`);
        d.setDate(d.getDate() + 1);
      }
    });
    const isWknd = d => {
      const dow = d.getDay();
      const rule = String(s.WEEKEND_RULE || "SUN").toUpperCase();
      if (rule === "SAT_SUN") return dow === 0 || dow === 6;
      if (rule === "ALT_SAT") {
        const wk = Math.ceil(d.getDate() / 7);
        return dow === 0 || (dow === 6 && (wk === 2 || wk === 4));
      }
      return dow === 0;
    };
    const todayStr = todayStrOpt || getTodayDateStr();
    const tp = todayStr.split("-").map(Number);
    const cur = new Date(tp[0], tp[1] - 1, tp[2]);
    cur.setDate(cur.getDate() - 1);
    const missed = [];
    for (let i = 0; i < 45; i++) {
      const ds = `${cur.getFullYear()}-${String(cur.getMonth() + 1).padStart(2, "0")}-${String(cur.getDate()).padStart(2, "0")}`;
      if (unblockDate && ds <= unblockDate) break;
      if (startAfter && ds < startAfter) break;
      if (!isWknd(cur) && !holSet.has(ds)) {
        if (punchSet.has(ds) || leaveSet.has(ds)) break;
        missed.push(ds);
        if (missed.length >= threshold) {
          return { blocked: true, absentDays: missed.length, threshold, dates: missed };
        }
      }
      cur.setDate(cur.getDate() - 1);
    }
    return { blocked: false, absentDays: missed.length, threshold, dates: missed };
  }

  let __netDelayTimer = null;
  let __netActiveCount = 0;
  function beginNetFeedback(label = "Syncing live data...") {
    __netActiveCount++;
    const bar = document.getElementById("upasthitiTabLoader");
    if (bar) bar.classList.add("active");
    clearTimeout(__netDelayTimer);
    __netDelayTimer = setTimeout(() => {
      if (__netActiveCount <= 0) return;
      const pill = document.getElementById("upasthitiNetPill");
      if (pill) {
        pill.textContent = `⏳ ${label}`;
        pill.classList.add("show");
      }
    }, 220);
  }
  function endNetFeedback() {
    __netActiveCount = Math.max(0, __netActiveCount - 1);
    if (__netActiveCount === 0) {
      clearTimeout(__netDelayTimer);
      const bar = document.getElementById("upasthitiTabLoader");
      if (bar) bar.classList.remove("active");
      const pill = document.getElementById("upasthitiNetPill");
      if (pill) pill.classList.remove("show");
    }
  }

  function findEmployee(empId) {
    const key = String(empId || "").trim().toUpperCase();
    const list = (global.CLOUD && global.CLOUD.employees) || [];
    return list.find(e => String(e.Emp_Code || "").trim().toUpperCase() === key) || null;
  }

  function getMyMessages(empId) {
    const key = String(empId || "").trim().toUpperCase();
    const emp = findEmployee(key);
    const deptKey = emp && emp.Department ? `DEPT:${String(emp.Department).trim().toUpperCase()}` : "";
    const list = (global.CLOUD && global.CLOUD.messages) || [];
    return list
      .filter(m => {
        const target = String(m.Target || "").trim().toUpperCase();
        return target === "ALL" || target === key || (deptKey && target === deptKey);
      })
      .slice()
      .reverse();
  }

  // ------------------------------------------------------------------------
  // 9. VISIBILITY-AWARE AUTO-SYNC & NETWORK LISTENERS
  // ------------------------------------------------------------------------
  global.addEventListener("online", () => {
    updateNetworkHud();
    showToastMessage("🌐 Back online — syncing queued records...", "success");
    if (global.CURRENT_ROLE) syncAllData(false);
  });

  global.addEventListener("offline", () => {
    updateNetworkHud();
    showToastMessage("📴 You are offline. Punches will be saved safely in local queue.", "warn");
  });

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && global.CURRENT_ROLE && navigator.onLine) {
      syncAllData(false);
    }
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => updateNetworkHud());
  } else {
    updateNetworkHud();
  }

  setInterval(() => {
    if (!document.hidden && global.CURRENT_ROLE && navigator.onLine) {
      syncAllData(false);
    }
  }, API_CONFIG.AUTO_SYNC_INTERVAL_MS);

  // Expose public API globally
  global.GOOGLE_SCRIPT_URL = GOOGLE_SCRIPT_URL;
  global.ADMIN_MASTER_PIN = ADMIN_MASTER_PIN;
  global.syncAllData = syncAllData;
  global.loadCachedData = loadCachedData;
  global.refreshActivePortalUI = refreshActivePortalUI;
  global.postCloud = postCloud;
  global.getOfflineQueue = getOfflineQueue;
  global.getOfflineQueueCount = getOfflineQueueCount;
  global.clearOfflineQueue = clearOfflineQueue;
  global.flushOfflineQueue = flushOfflineQueue;
  global.compressImageFile = compressImageFile;
  global.captureVideoSelfie = captureVideoSelfie;
  global.distMeters = distMeters;
  global.getGpsPos = getGpsPos;
  global.verifyCampusFence = verifyCampusFence;
  global.playSuccessBeep = playSuccessBeep;
  global.playAlertTone = playAlertTone;
  global.playShutterClick = playShutterClick;
  global.triggerCameraFlash = triggerCameraFlash;
  global.speakEnglish = speakEnglish;
  global.speakHindi = speakHindi;
  global.speakOutOfFenceAlert = speakOutOfFenceAlert;
  global.saveStaffPhotoVault = saveStaffPhotoVault;
  global.getStaffPhotoVault = getStaffPhotoVault;
  global.getStaffPhotoVaultRecord = getStaffPhotoVaultRecord;
  global.clearStaffPhotoVault = clearStaffPhotoVault;
  global.savePunchPhotoVault = savePunchPhotoVault;
  global.getPunchPhotoVault = getPunchPhotoVault;
  global.saveCloudCache = saveCloudCache;
  global.cacheStaffPhotoIfPossible = cacheStaffPhotoIfPossible;
  global.fetchRemoteStaffPhotoToVault = fetchRemoteStaffPhotoToVault;
  global.preloadFaceApiModels = preloadFaceApiModels;
  global.isVoiceMuted = isVoiceMuted;
  global.toggleVoiceMute = toggleVoiceMute;
  global.computeFaceMatchScore = computeFaceMatchScore;
  global.normDateSafe = normDateSafe;
  global.normalizeTimeHHMM = normalizeTimeHHMM;
  global.parseTimeMinsSafe = parseTimeMinsSafe;
  global.formatDurationMins = formatDurationMins;
  global.toProperCase = toProperCase;
  global.normalizeDeptName = normalizeDeptName;
  global.computeDutyAndOt = computeDutyAndOt;
  global.getLateEarlyBadgeInfo = getLateEarlyBadgeInfo;
  global.formatMobileIN = formatMobileIN;
  global.buildWhatsAppUrl = buildWhatsAppUrl;
  global.buildSmsUrl = buildSmsUrl;
  global.checkConsecutiveAbsenceBlock = checkConsecutiveAbsenceBlock;
  global.beginNetFeedback = beginNetFeedback;
  global.endNetFeedback = endNetFeedback;
  global.showPopup = showPopup;
  global.viewPhoto = viewPhoto;
  global.showToastMessage = showToastMessage;
  global.getTodayDateStr = getTodayDateStr;
  global.getCurrentTimeStr = getCurrentTimeStr;
  global.findEmployee = findEmployee;
  global.getMyMessages = getMyMessages;
  global.verifyAdminMasterPin = verifyAdminMasterPin;
  global.sha256Hex = sha256Hex;
  global.setSessionUser = setSessionUser;
  global.clearSessionUser = clearSessionUser;
  global.onCloudSync = onCloudSync;
  global.escapeHtml = escapeHtml;
  global.sanitizeMediaUrl = sanitizeMediaUrl;
  global.getDeviceTelemetry = getDeviceTelemetry;
})(window);
