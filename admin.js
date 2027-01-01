/**
 * ==========================================================================
 * SHREE SWAMINARAYAN GURUKUL INTERNATIONAL SCHOOL • BHARUCH
 * Gurukul Attendo — Z+ Hardened Multi-Layer Admin Command Center (admin.js)
 * ==========================================================================
 * Architecture:
 *  - 8 Main Modules with 27 Multi-Layer Sub-Tabs
 *  - Interactive Full-Year (12-Month) & Monthly Attendance Calendar Archive
 *  - Multi-Year Historical Data Explorer (Current + Past Years)
 *  - Payroll-Ready Attendance Matrix, Late/Half-Day/OT/Working-Hours Engine
 *  - Z+ Client Security: XSS Escaping, Safe URLs, Delegated Events,
 *    CSV Formula Shield, Idle Auto-Lock, 2-Step PIN Confirmation,
 *    Weak PIN Scanner, GPS/Selfie/Rapid-Punch Anomaly Detection
 * ==========================================================================
 */

(function (global) {
  "use strict";

  // ------------------------------------------------------------------------
  // 0. CENTRAL STATE & SECURITY CONFIGURATION
  // ------------------------------------------------------------------------
  const ADMIN_STATE = {
    layers: {
      dash: "pulse",        // pulse | live | dept | calendar
      approvals: "leaves",  // leaves | missed | ot | insights
      staff: "directory",   // directory | form | quotas | security
      broadcast: "compose", // compose | history | templates
      features: "toggles",  // toggles | shifts | security
      holidays: "manage",   // manage | timeline | presets
      reports: "monthly",   // monthly | annual | punctuality | exports
      settings: "posture"   // posture | geofence | audit
    },
    dashFilter: { query: "", dept: "ALL", type: "ALL", alertsOnly: false },
    calendar: {
      year: new Date().getFullYear(),
      month: new Date().getMonth() + 1, // 1..12
      empCode: "ALL",
      selectedDate: ""
    },
    dayInspector: {
      query: "",
      filter: "ALL", // ALL | LATE | FLAGS | FAILED
      page: 1,
      pageSize: 25
    },
    dayInspectorGroups: new Map(),
    approvalTab: "PENDING",
    approvalQuery: "",
    staffQuery: "",
    staffDept: "ALL",
    staffStatus: "Active", // default clean Active view; click Inactive/All to inspect!
    editingEmpCode: "",
    qrIncludeInactive: false,
    qrSelectedCodes: new Set(),
    photoPreviewUrl: "",
    historyQuery: "",
    historyPriority: "ALL",
    holidayYear: new Date().getFullYear(),
    holidayQuery: "",
    holidayCatFilter: "ALL",
    holidayEdit: null, // { holId, oldDate, title, category }
    reportYear: new Date().getFullYear(),
    reportMonth: new Date().getMonth() + 1, // 1..12 or 0 for Full Year
    reportDept: "ALL",
    reportQuery: "",
    auditQuery: "",
    auditFilter: "ALL",
    moveDate: "",
    moveQuery: "",
    autoRefreshTimer: null,
    autoRefreshEnabled: false,
    idleTimer: null,
    isLocked: false,
    stylesInjected: false,
    localAudits: []
  };

  const WEAK_PINS = new Set([
    "0000", "1111", "2222", "3333", "4444", "5555", "6666", "7777", "8888", "9999",
    "1234", "4321", "1122", "1212", "2580", "0852", "123456", "000000", "111111"
  ]);

  const MONTH_NAMES = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December"
  ];
  const SHORT_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

  // ------------------------------------------------------------------------
  // 0.1 CORE SANITIZATION, DATE, TIME & GEO HELPERS
  // ------------------------------------------------------------------------
  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeUrl(url) {
    const s = String(url || "").trim();
    if (!s) return "";
    return /^(https?:\/\/|data:image\/(png|jpeg|jpg|webp|gif);base64,)/i.test(s) ? s : "";
  }

  function cloud() {
    if (!global.CLOUD) global.CLOUD = {};
    return global.CLOUD;
  }

  function getSettings() {
    const c = cloud();
    if (!c.settings) c.settings = {};
    return c.settings;
  }

  function todayStr() {
    if (typeof global.getTodayDateStr === "function") return global.getTodayDateStr();
    const d = new Date();
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  }

  function normDate(val) {
    if (typeof global.normDateSafe === "function") return global.normDateSafe(val);
    const s = String(val || "").replace(/^'/, "").trim();
    if (!s) return "";
    if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(0, 10);
    const dmy = s.match(/^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{4})$/);
    if (dmy) return `${dmy[3]}-${String(dmy[2]).padStart(2, "0")}-${String(dmy[1]).padStart(2, "0")}`;
    const d = new Date(s);
    if (Number.isNaN(d.getTime())) return "";
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  }

  function properName(str) {
    if (typeof global.toProperCase === "function") return global.toProperCase(str);
    return String(str ?? "").trim().toLowerCase().replace(/\b([a-z])/g, c => c.toUpperCase());
  }

  function normDept(dept) {
    if (typeof global.normalizeDeptName === "function") return global.normalizeDeptName(dept);
    const raw = String(dept ?? "").trim();
    if (!raw) return "Staff";
    if (/^(admin|adm|administrator|administration)$/i.test(raw)) return "Administration";
    return properName(raw);
  }

  function normEmpCodeKey(rawCode) {
    const c = String(rawCode || "").toUpperCase().trim();
    if (!c) return "";
    if (/^\d+$/.test(c)) return `EMP${c}`;
    return c;
  }

  function renderTimingBadge(timeStr, typeStr, inTimeStrOpt) {
    if (typeof global.getLateEarlyBadgeInfo !== "function") return "";
    const info = global.getLateEarlyBadgeInfo(timeStr, typeStr, inTimeStrOpt);
    if (!info) return "";
    const cls =
      info.status === "LATE" ? "adm-badge-danger"
      : info.status === "EARLY_EXIT" ? "adm-badge-warn"
      : info.status === "LATE_EXIT" ? "pill pill-blue"
      : info.status === "EXTRA_OUT" ? "pill pill-purple"
      : "adm-badge-ok";
    return `<span class="${cls}">${esc(info.symbol)} ${esc(info.label)}</span>`;
  }

  function formatWorkHrsText(mins) {
    if (!mins || mins <= 0) return "-";
    const h = Math.floor(mins / 60);
    const m = Math.round(mins % 60);
    return h > 0 ? `${h}h ${m}m` : `${m}m`;
  }

  function getEmpDayWorkMins(logsForDay, empCode) {
    const code = String(empCode || "").toUpperCase();
    const empLogs = (logsForDay || []).filter(r => String(r.Emp_Code || "").toUpperCase() === code);
    return computeWorkMinutesForLogs(empLogs);
  }

  function ymStr(year, month) {
    return `${year}-${String(month).padStart(2, "0")}`;
  }

  function uniqueKey(prefix) {
    return `${prefix}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  }

  function parseMinutesFromTimeStr(timeStr) {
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

  function haversineMeters(lat1, lng1, lat2, lng2) {
    const toRad = deg => (deg * Math.PI) / 180;
    const R = 6371000;
    const dLat = toRad(lat2 - lat1);
    const dLng = toRad(lng2 - lng1);
    const a =
      Math.sin(dLat / 2) * Math.sin(dLat / 2) +
      Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) * Math.sin(dLng / 2);
    return Math.round(R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a)));
  }

  function getAvailableYears() {
    const years = new Set([new Date().getFullYear(), new Date().getFullYear() - 1]);
    const collect = (arr, getter) => {
      (arr || []).forEach(item => {
        const d = normDate(getter(item));
        if (d) years.add(Number(d.slice(0, 4)));
      });
    };
    collect(cloud().attendance, r => r.Date);
    collect(cloud().leaves, l => l.From_Date || l.From);
    collect(cloud().holidays, h => h.Date);
    return Array.from(years).filter(y => !Number.isNaN(y) && y > 2000).sort((a, b) => b - a);
  }

  function getDepartments() {
    return Array.from(
      new Set((cloud().employees || []).map(e => normDept(e.Department || "")).filter(Boolean))
    ).sort();
  }

  function findEmployeeSafe(code) {
    if (typeof global.findEmployee === "function") return global.findEmployee(code);
    const target = String(code || "").trim().toUpperCase();
    return (cloud().employees || []).find(e => String(e.Emp_Code || "").trim().toUpperCase() === target) || null;
  }

  function notifyToast(msg) {
    if (typeof global.showToastMessage === "function") global.showToastMessage(msg);
  }

  function notifyPopup(title, html) {
    if (typeof global.showPopup === "function") {
      global.showPopup(title, html);
    } else {
      alert(title.replace(/<[^>]*>/g, "") + "\n" + html.replace(/<[^>]*>/g, ""));
    }
  }

  async function safePostCloud(payload, reqKey, autoSyncAfter = true) {
    if (typeof global.postCloud !== "function") return { ok: false, error: "postCloud API is unavailable" };
    try {
      return await global.postCloud(payload, reqKey, autoSyncAfter);
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : "Network error" };
    }
  }

  function restoreInputFocus(id) {
    const el = document.getElementById(id);
    if (el) {
      el.focus();
      if (typeof el.setSelectionRange === "function") {
        const len = el.value.length;
        el.setSelectionRange(len, len);
      }
    }
  }

  // ------------------------------------------------------------------------
  // 0.2 Z+ SECURITY ENGINE (ROLE GUARD, IDLE LOCK, 2-STEP PIN, AUDIT)
  // ------------------------------------------------------------------------
  function getCurrentAdminUser() {
    if (global.CURRENT_USER && typeof global.CURRENT_USER === "object") return global.CURRENT_USER;
    const c = cloud();
    if (c.currentUser && typeof c.currentUser === "object") return c.currentUser;
    try {
      const raw =
        localStorage.getItem("gurukul_user") ||
        localStorage.getItem("attendo_user") ||
        sessionStorage.getItem("gurukul_user");
      if (raw) return JSON.parse(raw);
    } catch (_) {
      // Ignore storage errors
    }
    return null;
  }

  function hasAdminAccess() {
    if (global.CURRENT_ROLE) {
      return String(global.CURRENT_ROLE).toUpperCase() === "ADMIN";
    }
    const user = getCurrentAdminUser();
    if (!user) return true;
    return String(user.Role || user.role || "Admin").toLowerCase() === "admin";
  }

  function getAdminPinForLock() {
    const user = getCurrentAdminUser();
    if (user && user.PIN) return String(user.PIN);
    const admins = getAdminsWithKnownPin();
    if (admins.length === 1) return String(admins[0].PIN);
    return "";
  }

  function getAdminsWithKnownPin() {
    return (cloud().employees || []).filter(
      e =>
        String(e.Role || "").toLowerCase() === "admin" &&
        String(e.Status || "Active").toLowerCase() === "active" &&
        String(e.PIN || "").trim() !== ""
    );
  }

  function hasVerifiableAdminPin() {
    return Boolean(getAdminPinForLock() || getAdminsWithKnownPin().length > 0);
  }

  function verifyAdminPinInput(enteredPin) {
    const pin = String(enteredPin || "").trim();
    if (!pin) return false;
    const exactPin = getAdminPinForLock();
    if (exactPin) return pin === exactPin;
    return getAdminsWithKnownPin().some(e => String(e.PIN || "") === pin);
  }

  function logLocalAudit(action, details) {
    const user = getCurrentAdminUser();
    const actor = (user && (user.Emp_Code || user.Full_Name)) || "ADMIN";
    const entry = {
      Timestamp: new Date().toLocaleString("en-IN"),
      User: actor,
      Action: action,
      Details: details
    };
    ADMIN_STATE.localAudits.push(entry);
    if (!Array.isArray(cloud().auditLogs)) cloud().auditLogs = [];
    cloud().auditLogs.push(entry);
  }

  function injectAdminStyles() {
    if (ADMIN_STATE.stylesInjected || document.getElementById("adm-zplus-styles")) {
      ADMIN_STATE.stylesInjected = true;
      return;
    }
    const style = document.createElement("style");
    style.id = "adm-zplus-styles";
    style.textContent = `
      .adm-layer-bar{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:14px;padding:6px;background:#f1f5f9;border-radius:12px;border:1px solid var(--border,#e2e8f0);}
      .adm-layer-btn{padding:7px 13px;border-radius:8px;border:none;background:transparent;cursor:pointer;font-size:.79rem;font-weight:700;color:#475569;transition:all .15s ease;}
      .adm-layer-btn:hover{background:#e2e8f0;color:#0f172a;}
      .adm-layer-btn.active{background:var(--navy,#0f172a);color:#fff;box-shadow:0 2px 6px rgba(15,23,42,.2);}
      .adm-toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px;}
      .adm-toolbar input,.adm-toolbar select{margin:0;flex:1;min-width:135px;}
      .adm-tabs{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;}
      .adm-tab{padding:6px 12px;border-radius:999px;border:1px solid var(--border,#cbd5e1);background:#fff;cursor:pointer;font-size:.76rem;font-weight:700;color:var(--navy,#0f172a);}
      .adm-tab.active{background:var(--navy,#0f172a);color:#fff;border-color:var(--navy,#0f172a);}
      .adm-prog-wrap{background:#e2e8f0;border-radius:999px;height:8px;overflow:hidden;margin-top:4px;}
      .adm-prog-bar{height:100%;background:var(--green,#16a34a);transition:width .3s ease;}
      .adm-sec-banner{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;padding:10px 14px;border-radius:10px;background:#f8fafc;border:1px solid var(--border,#e2e8f0);margin-bottom:14px;}
      .adm-lock-overlay{position:fixed;inset:0;background:rgba(15,23,42,.92);backdrop-filter:blur(8px);z-index:99999;display:flex;align-items:center;justify-content:center;padding:16px;}
      .adm-lock-card{background:#fff;color:#0f172a;border-radius:16px;padding:24px;max-width:380px;width:100%;box-shadow:0 20px 50px rgba(0,0,0,.35);text-align:center;}
      .adm-modal-overlay{position:fixed;inset:0;background:rgba(15,23,42,.65);backdrop-filter:blur(4px);z-index:99998;display:flex;align-items:center;justify-content:center;padding:16px;}
      .adm-modal-card{background:#fff;color:#0f172a;border-radius:14px;padding:20px;max-width:440px;width:100%;box-shadow:0 16px 40px rgba(0,0,0,.25);}
      .adm-badge-warn{background:#fef3c7;color:#92400e;padding:2px 7px;border-radius:6px;font-size:.7rem;font-weight:700;display:inline-block;margin:1px;}
      .adm-badge-danger{background:#fee2e2;color:#991b1b;padding:2px 7px;border-radius:6px;font-size:.7rem;font-weight:700;display:inline-block;margin:1px;}
      .adm-badge-ok{background:#dcfce7;color:#166534;padding:2px 7px;border-radius:6px;font-size:.7rem;font-weight:700;display:inline-block;margin:1px;}
      .adm-cal-grid{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:6px;margin-top:8px;}
      .adm-cal-head{text-align:center;font-size:.72rem;font-weight:800;color:#64748b;padding:4px 0;}
      .adm-cal-cell{border:1px solid #e2e8f0;border-radius:9px;padding:6px;min-height:66px;background:#fff;cursor:pointer;display:flex;flex-direction:column;justify-content:space-between;transition:transform .12s ease,border-color .12s ease;}
      .adm-cal-cell:hover{transform:translateY(-1px);border-color:#0f172a;}
      .adm-cal-cell.selected{outline:2px solid #2563eb;border-color:#2563eb;}
      .adm-cal-empty{background:#f8fafc;border:1px dashed #e2e8f0;cursor:default;}
      .adm-cal-empty:hover{transform:none;border-color:#e2e8f0;}
      .adm-year-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:10px;}
      .adm-mini-cal{border:1px solid #e2e8f0;border-radius:10px;padding:10px;background:#fff;cursor:pointer;}
      .adm-mini-cal:hover{border-color:#2563eb;box-shadow:0 4px 12px rgba(37,99,235,.08);}
      .adm-mini-dots{display:grid;grid-template-columns:repeat(7,1fr);gap:3px;margin-top:6px;}
      .adm-dot{height:12px;border-radius:3px;font-size:.55rem;display:flex;align-items:center;justify-content:center;font-weight:700;}
      .st-P{background:#dcfce7;color:#166534;}
      .st-L{background:#ffedd5;color:#9a3412;}
      .st-HD{background:#fef9c3;color:#854d0e;}
      .st-LV{background:#dbeafe;color:#1e40af;}
      .st-H{background:#f3e8ff;color:#6b21a8;}
      .st-A{background:#fee2e2;color:#991b1b;}
      .st-W{background:#f1f5f9;color:#64748b;}
      .st-F{background:#f8fafc;color:#94a3b8;}
      .adm-legend{display:flex;flex-wrap:wrap;gap:8px;font-size:.72rem;margin:8px 0;}
      .adm-legend span{padding:2px 8px;border-radius:999px;font-weight:700;}
      .adm-kpi-click{cursor:pointer;position:relative;}
      .adm-kpi-click:hover{transform:translateY(-3px);box-shadow:0 10px 24px rgba(15,23,42,.12);}
      .adm-kpi-hint{font-size:.68rem;color:#2563eb;font-weight:700;margin-top:5px;}
      .adm-modal-wide{max-width:760px;max-height:86vh;display:flex;flex-direction:column;}
      .adm-modal-scroll{overflow-y:auto;margin-top:8px;flex:1;}
    `;
    document.head.appendChild(style);
    ADMIN_STATE.stylesInjected = true;
  }

  function renderLayerBar(moduleKey, items) {
    const active = ADMIN_STATE.layers[moduleKey];
    return `
      <div class="adm-layer-bar">
        ${items
          .map(
            it =>
              `<button class="adm-layer-btn ${active === it.id ? "active" : ""}" data-set-layer="${esc(moduleKey)}:${esc(it.id)}">${esc(it.label)}</button>`
          )
          .join("")}
      </div>
    `;
  }

  function resetIdleTimer() {
    if (ADMIN_STATE.idleTimer) {
      clearTimeout(ADMIN_STATE.idleTimer);
      ADMIN_STATE.idleTimer = null;
    }
    const mins = Number(getSettings().AUTO_LOCK_MINS ?? 10);
    if (!mins || mins <= 0 || ADMIN_STATE.isLocked) return;
    ADMIN_STATE.idleTimer = setTimeout(() => {
      lockAdminPortal(`Automatic lock after ${mins} minutes of inactivity`);
    }, mins * 60 * 1000);
  }

  function setupIdleMonitor() {
    if (global.__admIdleBound) return;
    global.__admIdleBound = true;
    ["click", "keydown", "mousemove", "touchstart"].forEach(evt => {
      document.addEventListener(evt, resetIdleTimer, { passive: true });
    });
    resetIdleTimer();
  }

  function lockAdminPortal(reason) {
    if (ADMIN_STATE.isLocked) return;
    ADMIN_STATE.isLocked = true;
    logLocalAudit("ADMIN_LOCKED", reason || "Manual lock");
    const existing = document.getElementById("admLockOverlay");
    if (existing) existing.remove();

    const overlay = document.createElement("div");
    overlay.id = "admLockOverlay";
    overlay.className = "adm-lock-overlay";
    overlay.innerHTML = `
      <div class="adm-lock-card">
        <div style="font-size:2.3rem;margin-bottom:6px;">🔐</div>
        <h3 style="margin:0 0 6px;">Admin Session Locked</h3>
        <p style="font-size:0.82rem;color:#64748b;margin:0 0 14px;">${esc(reason || "SmartGuard Session Lock Active")}</p>
        <input id="admUnlockPin" type="password" inputmode="numeric" maxlength="8" placeholder="Enter Admin PIN" style="text-align:center;font-size:1.05rem;letter-spacing:3px;margin-bottom:10px;">
        <div id="admUnlockErr" style="color:#dc2626;font-size:0.78rem;min-height:18px;margin-bottom:8px;"></div>
        <button id="admUnlockBtn" class="btn btn-primary btn-block">🔓 Unlock Command Center</button>
      </div>
    `;
    document.body.appendChild(overlay);

    const input = document.getElementById("admUnlockPin");
    const errEl = document.getElementById("admUnlockErr");
    const btn = document.getElementById("admUnlockBtn");

    const attemptUnlock = () => {
      const val = input.value.trim();
      if (!hasVerifiableAdminPin()) {
        if (!val) {
          errEl.textContent = "Please enter your PIN to unlock.";
          return;
        }
      } else if (!verifyAdminPinInput(val)) {
        errEl.textContent = "❌ Invalid Admin PIN.";
        logLocalAudit("UNLOCK_FAILED", "Invalid Admin PIN attempt");
        input.value = "";
        input.focus();
        return;
      }
      ADMIN_STATE.isLocked = false;
      overlay.remove();
      logLocalAudit("ADMIN_UNLOCKED", "Session unlocked");
      resetIdleTimer();
    };

    btn.addEventListener("click", attemptUnlock);
    input.addEventListener("keydown", e => {
      if (e.key === "Enter") attemptUnlock();
    });
    setTimeout(() => input.focus(), 50);
  }

  function confirmCriticalAction(title, message, requirePin) {
    const enforceConfirm = getSettings().REQUIRE_ADMIN_CONFIRM !== "OFF";
    if (!enforceConfirm && !requirePin) return Promise.resolve(true);

    return new Promise(resolve => {
      const modal = document.createElement("div");
      modal.className = "adm-modal-overlay";
      const needPin = Boolean(requirePin && hasVerifiableAdminPin());
      modal.innerHTML = `
        <div class="adm-modal-card">
          <h3 style="margin:0 0 8px;font-size:1.02rem;">🛡️ ${esc(title)}</h3>
          <p style="font-size:0.84rem;color:#475569;margin:0 0 12px;">${esc(message)}</p>
          ${needPin ? `<label style="font-size:0.78rem;">Confirm with Admin PIN</label><input id="admCritPin" type="password" inputmode="numeric" maxlength="8" placeholder="Admin PIN" style="margin-bottom:8px;">` : ""}
          <div id="admCritErr" style="color:#dc2626;font-size:0.76rem;min-height:16px;margin-bottom:8px;"></div>
          <div class="row-2">
            <button id="admCritCancel" class="btn btn-outline">Cancel</button>
            <button id="admCritOk" class="btn btn-danger">Confirm Action</button>
          </div>
        </div>
      `;
      document.body.appendChild(modal);

      const close = ok => {
        modal.remove();
        resolve(ok);
      };

      modal.querySelector("#admCritCancel").addEventListener("click", () => close(false));
      modal.querySelector("#admCritOk").addEventListener("click", () => {
        if (needPin) {
          const pinVal = modal.querySelector("#admCritPin").value;
          if (!verifyAdminPinInput(pinVal)) {
            modal.querySelector("#admCritErr").textContent = "❌ Incorrect Admin PIN.";
            logLocalAudit("CRITICAL_PIN_FAILED", title);
            return;
          }
        }
        close(true);
      });
    });
  }

  function openKpiDrilldownModal(kpiType, ctx) {
    const existing = document.getElementById("admKpiModal");
    if (existing) existing.remove();

    let title = "KPI Details";
    let rows = [];
    let columns = [];
    let jumpBtn = null;

    if (kpiType === "active") {
      title = `👥 Total Active Staff (${ctx.activeEmps.length})`;
      columns = ["Code", "Name", "Department", "Role", "Mobile"];
      rows = ctx.activeEmps.map(e => ({
        search: `${e.Emp_Code || ""} ${e.Full_Name || ""} ${e.Department || ""} ${e.Mobile || ""}`,
        cells: [
          `<strong>${esc(e.Emp_Code || "-")}</strong>`,
          esc(e.Full_Name || "-"),
          esc(e.Department || "-"),
          `<span class="pill pill-blue">${esc(e.Role || "Staff")}</span>`,
          esc(e.Mobile || "-")
        ]
      }));
      jumpBtn = { label: "Open Staff Directory →", action: "jump-staff" };
    } else if (kpiType === "present") {
      title = `✅ Present Today (${ctx.presentEmps.length})`;
      columns = ["Code", "Name", "Department", "Punch Time(s)", "Latest"];
      rows = ctx.presentEmps.map(p => ({
        search: `${p.code} ${p.name} ${p.dept}`,
        cells: [
          `<strong>${esc(p.code)}</strong>`,
          esc(p.name),
          esc(p.dept),
          esc(p.time),
          `<span class="pill ${String(p.status).toUpperCase().includes("IN") ? "pill-green" : "pill-amber"}">${esc(p.status)}</span>`
        ]
      }));
      jumpBtn = { label: "Open Punch Feed →", action: "jump-feed" };
    } else if (kpiType === "leave") {
      title = `🏖️ On Approved Leave Today (${ctx.onLeaveToday.length})`;
      columns = ["Code", "Name", "Department", "Leave Type", "Dates"];
      rows = ctx.onLeaveToday.map(e => {
        const lv = ctx.idxData.leaveByDateEmp.get(`${ctx.today}|${String(e.Emp_Code || "").toUpperCase()}`) || {};
        return {
          search: `${e.Emp_Code || ""} ${e.Full_Name || ""} ${e.Department || ""}`,
          cells: [
            `<strong>${esc(e.Emp_Code)}</strong>`,
            esc(e.Full_Name || "-"),
            esc(e.Department || "-"),
            `<span class="pill pill-blue">${esc(lv.Type || lv.Leave_Type || "Leave")}</span>`,
            `${esc(lv.From_Date || lv.From || ctx.today)} → ${esc(lv.To_Date || lv.To || ctx.today)}`
          ]
        };
      });
      jumpBtn = { label: "Open Approvals →", action: "jump-leaves" };
    } else if (kpiType === "late") {
      title = `⏰ Late Arrivals Today (${ctx.lateLogs.length})`;
      columns = ["Code", "Name", "Department", "IN Time", "Photo"];
      rows = ctx.lateLogs.map(r => {
        const pUrl = safeUrl(r.Photo_URL);
        return {
          search: `${r.Emp_Code || ""} ${r.Full_Name || r.Emp_Name || ""} ${r.Department || ""}`,
          cells: [
            `<strong>${esc(r.Emp_Code || "-")}</strong>`,
            esc(r.Full_Name || r.Emp_Name || "-"),
            esc(r.Department || "-"),
            `<span class="adm-badge-warn">${esc(r.Time || "-")}</span>`,
            pUrl ? `<button class="btn btn-outline btn-sm" data-kpi-photo="${esc(pUrl)}">View</button>` : "-"
          ]
        };
      });
      jumpBtn = { label: "Filter Punch Feed →", action: "jump-feed" };
    } else if (kpiType === "oncampus") {
      title = `🏫 Active On Campus — No OUT Yet (${ctx.onCampusEmps.length})`;
      columns = ["Code", "Name", "Department", "IN Time", "GPS Dist."];
      rows = ctx.onCampusEmps.map(p => ({
        search: `${p.code} ${p.name} ${p.dept}`,
        cells: [
          `<strong>${esc(p.code)}</strong>`,
          esc(p.name),
          esc(p.dept),
          `<strong>${esc(p.time)}</strong>`,
          p.dist !== undefined && p.dist !== "" && p.dist !== "OK" ? `${esc(p.dist)}m` : "OK"
        ]
      }));
    } else if (kpiType === "gps") {
      title = `🚨 GPS Range Alerts Today (${ctx.alertLogs.length})`;
      columns = ["Code", "Name", "Type", "Time", "Distance", "Photo"];
      rows = ctx.alertLogs.map(r => {
        const pUrl = safeUrl(r.Photo_URL);
        const dist = r.GPS_Dist_m ?? r.Distance;
        return {
          search: `${r.Emp_Code || ""} ${r.Full_Name || r.Emp_Name || ""}`,
          cells: [
            `<strong>${esc(r.Emp_Code || "-")}</strong>`,
            esc(r.Full_Name || r.Emp_Name || "-"),
            esc(r.Type || r.Action || "-"),
            esc(r.Time || "-"),
            `<span class="adm-badge-danger">${esc(dist ?? "-")}m</span>`,
            pUrl ? `<button class="btn btn-outline btn-sm" data-kpi-photo="${esc(pUrl)}">View</button>` : "-"
          ]
        };
      });
      jumpBtn = { label: "Filter Alerts in Feed →", action: "jump-alerts" };
    }

    const modal = document.createElement("div");
    modal.id = "admKpiModal";
    modal.className = "adm-modal-overlay";
    modal.innerHTML = `
      <div class="adm-modal-card adm-modal-wide">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;border-bottom:1px solid #e2e8f0;padding-bottom:10px;">
          <h3 style="margin:0;font-size:1.05rem;">${esc(title)}</h3>
          <button type="button" class="btn btn-outline btn-sm" id="kpiModalCloseTop">✖</button>
        </div>
        <div style="margin-top:10px;">
          <input id="kpiModalSearch" placeholder="🔍 Filter list by code, name or department..." style="margin-bottom:6px;">
        </div>
        <div class="adm-modal-scroll" id="kpiModalBody"></div>
        <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px;padding-top:10px;border-top:1px solid #e2e8f0;flex-wrap:wrap;">
          ${jumpBtn ? `<button type="button" class="btn btn-primary btn-sm" id="kpiModalJumpBtn">${esc(jumpBtn.label)}</button>` : ""}
          <button type="button" class="btn btn-outline btn-sm" id="kpiModalCloseBtn">Close</button>
        </div>
      </div>
    `;
    document.body.appendChild(modal);

    const renderModalTable = query => {
      const q = String(query || "").trim().toLowerCase();
      const filtered = q ? rows.filter(r => r.search.toLowerCase().includes(q)) : rows;
      const bodyEl = document.getElementById("kpiModalBody");
      if (!bodyEl) return;
      if (filtered.length === 0) {
        bodyEl.innerHTML = `<p style="color:#64748b;font-size:0.84rem;padding:12px 0;">No matching records found.</p>`;
        return;
      }
      bodyEl.innerHTML = `
        <div class="table-wrap">
          <table style="min-width:100%;">
            <thead><tr>${columns.map(c => `<th>${esc(c)}</th>`).join("")}</tr></thead>
            <tbody>${filtered.map(r => `<tr>${r.cells.map(c => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody>
          </table>
        </div>
      `;
    };

    renderModalTable("");

    const close = () => modal.remove();
    modal.addEventListener("click", ev => {
      if (ev.target === modal) close();
      const photoBtn = ev.target.closest("[data-kpi-photo]");
      if (photoBtn && typeof global.viewPhoto === "function") {
        const u = safeUrl(photoBtn.getAttribute("data-kpi-photo"));
        if (u) global.viewPhoto(u);
      }
    });
    modal.querySelector("#kpiModalCloseTop").addEventListener("click", close);
    modal.querySelector("#kpiModalCloseBtn").addEventListener("click", close);
    modal.querySelector("#kpiModalSearch").addEventListener("input", ev => renderModalTable(ev.target.value));

    const jBtn = modal.querySelector("#kpiModalJumpBtn");
    if (jBtn && jumpBtn) {
      jBtn.addEventListener("click", () => {
        close();
        if (jumpBtn.action === "jump-staff") {
          ADMIN_STATE.layers.staff = "directory";
          renderAdmStaff();
          if (typeof global.showPage === "function") global.showPage("adm-staff");
        } else if (jumpBtn.action === "jump-feed") {
          ADMIN_STATE.layers.dash = "live";
          ADMIN_STATE.dashFilter.alertsOnly = false;
          renderAdmDashboard();
        } else if (jumpBtn.action === "jump-alerts") {
          ADMIN_STATE.layers.dash = "live";
          ADMIN_STATE.dashFilter.alertsOnly = true;
          renderAdmDashboard();
        } else if (jumpBtn.action === "jump-leaves") {
          ADMIN_STATE.layers.approvals = "leaves";
          ADMIN_STATE.approvalTab = "APPROVED";
          renderAdmApprovals();
          if (typeof global.showPage === "function") global.showPage("adm-approvals");
        }
      });
    }
  }

  // ------------------------------------------------------------------------
  // 0.3 ATTENDANCE CALCULATION, ANOMALIES & CALENDAR ENGINE
  // ------------------------------------------------------------------------
  function getManualSourceInfo(row) {
    if (!row) return null;
    const src = String(row.Source || "").toUpperCase().trim();
    const rem = String(row.Remark || "").toUpperCase();
    if (src.includes("MISSED_PUNCH") || src.includes("CORRECTION") || rem.includes("MISSED PUNCH")) {
      return { label: "Manual (Missed Punch)", level: "blue" };
    }
    if (src.includes("ADMIN_BACKFILL") || src.includes("ADMIN_MANUAL") || rem.includes("ADMIN BACKFILL")) {
      return { label: "Manual (Admin)", level: "purple" };
    }
    return null;
  }

  function isPunchLate(row) {
    const type = String(row.Type || row.Action || "").toUpperCase();
    if (!type.includes("IN")) return false;
    const s = getSettings();
    const cutoffMins = parseMinutesFromTimeStr(s.LATE_CUTOFF_TIME || "08:00");
    const grace = Number(s.GRACE_MINS || 0);
    const punchMins = parseMinutesFromTimeStr(row.Time);
    if (cutoffMins === null || punchMins === null) return false;
    return punchMins > cutoffMins + grace;
  }

  function getPunchFlags(row, allDayLogs) {
    const flags = [];
    const s = getSettings();
    const maxRadius = Number(s.GPS_RADIUS || 40);
    const manualInfo = getManualSourceInfo(row);
    const dist = parseFloat(row.GPS_Dist_m ?? row.Distance ?? "");
    if (!manualInfo && !Number.isNaN(dist) && s.GPS_RULE !== "OFF" && dist > maxRadius) {
      flags.push({ label: `Outside GPS (${Math.round(dist)}m > ${maxRadius}m)`, level: "danger" });
    }
    if (manualInfo) {
      flags.push({ label: manualInfo.label, level: manualInfo.level });
    } else if (s.SELFIE_RULE !== "OFF" && !safeUrl(row.Photo_URL)) {
      flags.push({ label: "Missing Selfie", level: "warn" });
    }
    if (isPunchLate(row)) {
      flags.push({ label: "Late IN", level: "warn" });
    }
    // Rapid duplicate punch check
    const cooldown = Number(s.PUNCH_COOLDOWN_MINS || 2);
    if (Array.isArray(allDayLogs) && cooldown > 0) {
      const m1 = parseMinutesFromTimeStr(row.Time);
      const code = String(row.Emp_Code || "").toUpperCase();
      if (m1 !== null) {
        const dup = allDayLogs.some(
          other =>
            other !== row &&
            String(other.Emp_Code || "").toUpperCase() === code &&
            Math.abs((parseMinutesFromTimeStr(other.Time) ?? -999) - m1) <= cooldown
        );
        if (dup) flags.push({ label: "Rapid Punch", level: "warn" });
      }
    }
    return flags;
  }

  function calcLeaveDays(fromStr, toStr) {
    const f = normDate(fromStr);
    const t = normDate(toStr || fromStr);
    if (!f) return 1;
    const d1 = new Date(f);
    const d2 = new Date(t || f);
    if (Number.isNaN(d1.getTime()) || Number.isNaN(d2.getTime())) return 1;
    return Math.max(1, Math.round((d2 - d1) / 86400000) + 1);
  }

  function isWeekendDate(dateStr) {
    const d = new Date(dateStr + "T00:00:00");
    if (Number.isNaN(d.getTime())) return false;
    const day = d.getDay();
    const rule = getSettings().WEEKEND_RULE || "SUN";
    if (rule === "SAT_SUN") return day === 0 || day === 6;
    if (rule === "ALT_SAT") {
      if (day === 0) return true;
      if (day === 6) {
        const weekNum = Math.ceil(d.getDate() / 7);
        return weekNum === 2 || weekNum === 4;
      }
      return false;
    }
    return day === 0;
  }

  function computeWorkMinutesForLogs(dayLogs) {
    const ins = dayLogs
      .filter(r => String(r.Type || r.Action || "").toUpperCase().includes("IN"))
      .map(r => parseMinutesFromTimeStr(r.Time))
      .filter(v => v !== null)
      .sort((a, b) => a - b);
    const outs = dayLogs
      .filter(r => String(r.Type || r.Action || "").toUpperCase().includes("OUT"))
      .map(r => parseMinutesFromTimeStr(r.Time))
      .filter(v => v !== null)
      .sort((a, b) => a - b);
    if (ins.length === 0 || outs.length === 0) return 0;
    const diff = outs[outs.length - 1] - ins[0];
    return diff > 0 ? diff : 0;
  }

  function buildDayIndex() {
    const holidayMap = new Map();
    (cloud().holidays || []).forEach(h => {
      const d = normDate(h.Date);
      if (d) holidayMap.set(d, h.Title || h.Name || "Holiday");
    });

    const attByDateEmp = new Map();
    (cloud().attendance || []).forEach(r => {
      const d = normDate(r.Date);
      const c = normEmpCodeKey(r.Emp_Code);
      if (!d || !c) return;
      const key = `${d}|${c}`;
      if (!attByDateEmp.has(key)) attByDateEmp.set(key, []);
      attByDateEmp.get(key).push(r);
    });

    const leaveByDateEmp = new Map();
    (cloud().leaves || []).forEach(l => {
      if (String(l.Status || "").trim().toUpperCase() !== "APPROVED") return;
      const f = normDate(l.From_Date || l.From);
      const t = normDate(l.To_Date || l.To || f);
      const c = normEmpCodeKey(l.Emp_Code);
      if (!f || !c) return;
      const cur = new Date(f + "T00:00:00");
      const end = new Date((t || f) + "T00:00:00");
      let guard = 0;
      while (cur <= end && guard < 90) {
        const ds = `${cur.getFullYear()}-${String(cur.getMonth() + 1).padStart(2, "0")}-${String(cur.getDate()).padStart(2, "0")}`;
        leaveByDateEmp.set(`${ds}|${c}`, l);
        cur.setDate(cur.getDate() + 1);
        guard++;
      }
    });

    return { holidayMap, attByDateEmp, leaveByDateEmp };
  }

  function getEmployeeDayStatus(dateStr, empCode, idxData) {
    const today = todayStr();
    const code = String(empCode || "").toUpperCase();
    const key = `${dateStr}|${code}`;
    const logs = idxData.attByDateEmp.get(key) || [];
    const halfDayHrs = Number(getSettings().HALF_DAY_HOURS || 4);

    if (logs.length > 0) {
      const workMins = computeWorkMinutesForLogs(logs);
      const hasOut = logs.some(r => String(r.Type || r.Action || "").toUpperCase().includes("OUT"));
      const late = logs.some(isPunchLate);
      if (hasOut && workMins > 0 && workMins < halfDayHrs * 60) {
        return { code: "HD", label: "Half Day", logs, workMins };
      }
      if (late) return { code: "L", label: "Late", logs, workMins };
      return { code: "P", label: "Present", logs, workMins };
    }
    if (idxData.holidayMap.has(dateStr)) {
      return { code: "H", label: idxData.holidayMap.get(dateStr), logs: [], workMins: 0 };
    }
    if (idxData.leaveByDateEmp.has(key)) {
      const lv = idxData.leaveByDateEmp.get(key);
      return { code: "LV", label: `Leave (${lv.Type || lv.Leave_Type || "Approved"})`, logs: [], workMins: 0 };
    }
    if (isWeekendDate(dateStr)) return { code: "W", label: "Weekend", logs: [], workMins: 0 };
    if (dateStr > today) return { code: "F", label: "Upcoming", logs: [], workMins: 0 };
    return { code: "A", label: "Absent", logs: [], workMins: 0 };
  }

  function getCampusDayStatus(dateStr, activeEmps, idxData) {
    const today = todayStr();
    if (idxData.holidayMap.has(dateStr)) {
      return { code: "H", label: idxData.holidayMap.get(dateStr), present: 0, total: activeEmps.length, late: 0 };
    }
    if (dateStr > today) {
      return { code: "F", label: "Upcoming", present: 0, total: activeEmps.length, late: 0 };
    }
    let present = 0;
    let late = 0;
    let leaveCnt = 0;
    activeEmps.forEach(e => {
      const st = getEmployeeDayStatus(dateStr, e.Emp_Code, idxData);
      if (st.code === "P" || st.code === "L" || st.code === "HD") present++;
      if (st.code === "L") late++;
      if (st.code === "LV") leaveCnt++;
    });
    if (isWeekendDate(dateStr) && present === 0) {
      return { code: "W", label: "Weekend", present: 0, total: activeEmps.length, late: 0, leaveCnt };
    }
    const code = present > 0 ? (late > 0 && present === late ? "L" : "P") : "A";
    return { code, label: `${present}/${activeEmps.length} Present`, present, total: activeEmps.length, late, leaveCnt };
  }

  function renderCalendarLayerHtml() {
    const cal = ADMIN_STATE.calendar;
    const years = getAvailableYears();
    const emps = cloud().employees || [];
    const activeEmps = emps.filter(e => String(e.Status || "Active").toLowerCase() === "active");
    const idxData = buildDayIndex();
    const selectedEmp = cal.empCode === "ALL" ? null : findEmployeeSafe(cal.empCode);

    // Build Monthly Day Grid
    const daysInMonth = new Date(cal.year, cal.month, 0).getDate();
    const firstWeekday = new Date(cal.year, cal.month - 1, 1).getDay();
    const prefix = ymStr(cal.year, cal.month);

    const monthCounts = { P: 0, L: 0, HD: 0, LV: 0, H: 0, A: 0 };
    const dayCells = [];
    for (let i = 0; i < firstWeekday; i++) {
      dayCells.push(`<div class="adm-cal-cell adm-cal-empty"></div>`);
    }

    for (let d = 1; d <= daysInMonth; d++) {
      const dateStr = `${prefix}-${String(d).padStart(2, "0")}`;
      const isSelected = cal.selectedDate === dateStr;
      if (selectedEmp) {
        const st = getEmployeeDayStatus(dateStr, selectedEmp.Emp_Code, idxData);
        if (monthCounts[st.code] !== undefined) monthCounts[st.code]++;
        const hrsText = st.workMins > 0 ? `${(st.workMins / 60).toFixed(1)}h` : "";
        dayCells.push(`
          <div class="adm-cal-cell st-${st.code} ${isSelected ? "selected" : ""}" data-cal-date="${dateStr}">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong>${d}</strong>
              <span style="font-size:.66rem;font-weight:800;">${esc(st.code)}</span>
            </div>
            <div style="font-size:.64rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(hrsText || st.label)}</div>
          </div>
        `);
      } else {
        const st = getCampusDayStatus(dateStr, activeEmps, idxData);
        const sub = st.code === "H" ? st.label : st.code === "W" ? "Weekend" : st.code === "F" ? "-" : `${st.present}/${st.total}`;
        dayCells.push(`
          <div class="adm-cal-cell st-${st.code} ${isSelected ? "selected" : ""}" data-cal-date="${dateStr}">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong>${d}</strong>
              <span style="font-size:.65rem;font-weight:800;">${esc(st.code)}</span>
            </div>
            <div style="font-size:.64rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(sub)}</div>
          </div>
        `);
      }
    }

    // Build Full 12-Month Yearly Overview Cards
    const yearlyCards = MONTH_NAMES.map((mName, mIdx) => {
      const mNum = mIdx + 1;
      const mDays = new Date(cal.year, mNum, 0).getDate();
      const fDay = new Date(cal.year, mIdx, 1).getDay();
      const mPrefix = ymStr(cal.year, mNum);
      let pDays = 0;
      let aDays = 0;
      const dots = [];
      for (let b = 0; b < fDay; b++) dots.push(`<div class="adm-dot"></div>`);
      for (let day = 1; day <= mDays; day++) {
        const ds = `${mPrefix}-${String(day).padStart(2, "0")}`;
        const st = selectedEmp
          ? getEmployeeDayStatus(ds, selectedEmp.Emp_Code, idxData)
          : getCampusDayStatus(ds, activeEmps, idxData);
        if (st.code === "P" || st.code === "L" || st.code === "HD") pDays++;
        if (st.code === "A") aDays++;
        dots.push(`<div class="adm-dot st-${st.code}" title="${esc(ds)}: ${esc(st.label)}">${day}</div>`);
      }
      return `
        <div class="adm-mini-cal" data-cal-jump-month="${mNum}" style="${cal.month === mNum ? "border-color:#2563eb;background:#f8fafc;" : ""}">
          <div style="display:flex;justify-content:space-between;align-items:center;font-size:.82rem;font-weight:800;">
            <span>${esc(mName)} ${cal.year}</span>
            <span style="font-size:.7rem;color:#475569;">P:${pDays} A:${aDays}</span>
          </div>
          <div class="adm-mini-dots">${dots.join("")}</div>
        </div>
      `;
    }).join("");

    // Day Drilldown Inspector — Scalable Master-Detail ("One Employee, One Row")
    let drillHtml = `<p style="font-size:.82rem;color:#64748b;margin:0;">Click any day on the monthly calendar above to inspect daily summary, working hours, GPS logs, duplicates, and failed attempts.</p>`;
    if (cal.selectedDate) {
      const ds = cal.selectedDate;
      const hol = idxData.holidayMap.get(ds);
      const summary = buildDayInspectorGroups(ds, cal.empCode);
      ADMIN_STATE.dayInspectorGroups = summary.groupMap;
      const diState = ADMIN_STATE.dayInspector;
      const qDi = String(diState.query || "").trim().toLowerCase();

      const filteredRows = summary.rows.filter(g => {
        if (diState.filter === "LATE" && !g.isLate) return false;
        if (diState.filter === "FLAGS" && g.dupCount === 0 && g.flagCount === 0) return false;
        if (diState.filter === "FAILED" && g.failedCount === 0) return false;
        if (qDi && !`${g.code} ${g.name} ${g.status}`.toLowerCase().includes(qDi)) return false;
        return true;
      });

      const showAll = diState.pageSize === 0;
      const totalPages = showAll ? 1 : Math.max(1, Math.ceil(filteredRows.length / diState.pageSize));
      const safePage = Math.min(Math.max(1, diState.page), totalPages);
      diState.page = safePage;
      const visibleRows = showAll
        ? filteredRows
        : filteredRows.slice((safePage - 1) * diState.pageSize, safePage * diState.pageSize);

      drillHtml = `
        <div style="margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
          <strong>📅 Day Inspector: ${esc(ds)} ${hol ? `• 🎉 ${esc(hol)}` : ""}</strong>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <span class="pill pill-blue">${summary.rows.length} Staff</span>
            <span class="pill pill-green">${summary.rawCount} Raw Punches</span>
            ${summary.totalFailed > 0 ? `<span class="pill pill-red">${summary.totalFailed} Failed</span>` : ""}
          </div>
        </div>
        <div class="adm-toolbar" style="margin-bottom:8px;">
          <input id="dayInspSearch" placeholder="🔍 Search Code or Name..." value="${esc(diState.query)}">
          <select id="dayInspFilter">
            <option value="ALL" ${diState.filter === "ALL" ? "selected" : ""}>All Staff (${summary.rows.length})</option>
            <option value="LATE" ${diState.filter === "LATE" ? "selected" : ""}>Late Only (${summary.lateCount})</option>
            <option value="FLAGS" ${diState.filter === "FLAGS" ? "selected" : ""}>Duplicates / Flags (${summary.flaggedStaffCount})</option>
            <option value="FAILED" ${diState.filter === "FAILED" ? "selected" : ""}>Failed Attempts (${summary.failedStaffCount})</option>
          </select>
          <select id="dayInspPageSize">
            <option value="25" ${diState.pageSize === 25 ? "selected" : ""}>25 / page</option>
            <option value="50" ${diState.pageSize === 50 ? "selected" : ""}>50 / page</option>
            <option value="100" ${diState.pageSize === 100 ? "selected" : ""}>100 / page</option>
            <option value="0" ${diState.pageSize === 0 ? "selected" : ""}>Show All</option>
          </select>
        </div>
        ${
          visibleRows.length === 0
            ? `<p style="font-size:.82rem;color:#64748b;">No matching staff records on ${esc(ds)}.</p>`
            : `
              <div class="table-wrap">
                <table style="min-width:860px;">
                  <thead>
                    <tr>
                      <th>Code</th>
                      <th>Name</th>
                      <th>Status</th>
                      <th>IN Time</th>
                      <th>OUT Time</th>
                      <th>Timing (Late / Early)</th>
                      <th>Work Hrs</th>
                      <th>OT (2h+)</th>
                      <th>GPS (m)</th>
                      <th>Flags / Verification</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${visibleRows
                      .map(g => {
                        const stClass = g.status === "Late"
                          ? "pill-red"
                          : g.status === "Pending"
                            ? "pill-amber"
                            : g.status === "Half Day"
                              ? "pill-amber"
                              : g.status === "Absent"
                                ? "pill-red"
                                : g.status === "On Leave" || g.status === "Holiday"
                                  ? "pill-blue"
                                  : "pill-green";
                        return `
                          <tr data-di-view="${esc(g.code)}" style="cursor:pointer;${g.status === "Absent" ? "background:#fef2f2;" : ""}" title="Click to inspect all punch attempts for ${esc(g.name)}">
                            <td><strong>${esc(g.code)}</strong></td>
                            <td class="staff-name-cap" style="${g.status === "Absent" ? "color:#991b1b;font-weight:700;" : ""}">${esc(g.name)}</td>
                            <td><span class="pill ${stClass}">${esc(g.status)}</span></td>
                            <td><strong>${esc(g.inTime || "—")}</strong></td>
                            <td><strong>${esc(g.outTime || "—")}</strong></td>
                            <td style="font-size:.74rem;white-space:nowrap;">${g.timingHtml}</td>
                            <td><strong>${esc(g.dayHrs)}</strong></td>
                            <td style="white-space:nowrap;">${g.otText !== "—" ? `<span class="pill pill-purple">${esc(g.otText)}</span>` : `<span style="color:#94a3b8;">—</span>`}</td>
                            <td style="font-size:.74rem;white-space:nowrap;">${esc(g.gpsText)}</td>
                            <td style="white-space:nowrap;">${g.flagsHtml}</td>
                            <td><button type="button" class="btn btn-outline btn-sm" data-di-view="${esc(g.code)}">View (${g.totalAttempts})</button></td>
                          </tr>
                        `;
                      })
                      .join("")}
                  </tbody>
                </table>
              </div>
              ${
                !showAll && totalPages > 1
                  ? `
                    <div style="display:flex;justify-content:space-between;align-items:center;margin-top:8px;font-size:.78rem;color:#475569;flex-wrap:wrap;gap:6px;">
                      <span>Showing ${(safePage - 1) * diState.pageSize + 1}–${Math.min(safePage * diState.pageSize, filteredRows.length)} of ${filteredRows.length} staff</span>
                      <div style="display:flex;gap:6px;">
                        <button type="button" class="btn btn-outline btn-sm" data-di-page="${safePage - 1}" ${safePage <= 1 ? "disabled" : ""}>← Prev</button>
                        <span style="padding:5px 8px;font-weight:800;">Page ${safePage} / ${totalPages}</span>
                        <button type="button" class="btn btn-outline btn-sm" data-di-page="${safePage + 1}" ${safePage >= totalPages ? "disabled" : ""}>Next →</button>
                      </div>
                    </div>
                  `
                  : ""
              }
            `
        }
      `;
    }

    return `
      <div class="card">
        <div class="card-header">
          <span>📆 Interactive Monthly & Full-Year Attendance Calendar</span>
          <span class="pill pill-blue">${esc(MONTH_NAMES[cal.month - 1])} ${cal.year}</span>
        </div>
        <div class="adm-toolbar">
          <select id="calYearSel">
            ${years.map(y => `<option value="${y}" ${cal.year === y ? "selected" : ""}>Year: ${y}</option>`).join("")}
          </select>
          <select id="calMonthSel">
            ${MONTH_NAMES.map((m, idx) => `<option value="${idx + 1}" ${cal.month === idx + 1 ? "selected" : ""}>${esc(m)}</option>`).join("")}
          </select>
          <select id="calEmpSel">
            <option value="ALL">👥 All Staff (Campus View)</option>
            ${emps.map(e => `<option value="${esc(e.Emp_Code)}" ${cal.empCode === String(e.Emp_Code || "").toUpperCase() ? "selected" : ""}>👤 ${esc(e.Full_Name)} (${esc(e.Emp_Code)})</option>`).join("")}
          </select>
        </div>
        <div class="adm-legend">
          <span class="st-P">P: Present</span>
          <span class="st-L">L: Late</span>
          <span class="st-HD">HD: Half Day</span>
          <span class="st-LV">LV: Leave</span>
          <span class="st-H">H: Holiday</span>
          <span class="st-W">W: Weekend</span>
          <span class="st-A">A: Absent</span>
        </div>
        ${
          selectedEmp
            ? `<div style="font-size:.8rem;font-weight:700;margin-bottom:6px;color:#334155;">
                 ${esc(selectedEmp.Full_Name)} (${esc(selectedEmp.Emp_Code)}) —
                 Present: ${monthCounts.P} | Late: ${monthCounts.L} | Half-Day: ${monthCounts.HD} | Leave: ${monthCounts.LV} | Holiday: ${monthCounts.H} | Absent: ${monthCounts.A}
               </div>`
            : ""
        }
        <div class="adm-cal-grid">
          ${WEEKDAYS.map(w => `<div class="adm-cal-head">${w}</div>`).join("")}
          ${dayCells.join("")}
        </div>
      </div>

      <div class="card">${drillHtml}</div>

      <div class="card">
        <div class="card-header"><span>🗓️ Full ${cal.year} Yearly Attendance Overview (Click any month to open)</span></div>
        <div class="adm-year-grid">${yearlyCards}</div>
      </div>
    `;
  }

  function toggleAutoRefresh(enable) {
    ADMIN_STATE.autoRefreshEnabled = Boolean(enable);
    if (ADMIN_STATE.autoRefreshTimer) {
      clearInterval(ADMIN_STATE.autoRefreshTimer);
      ADMIN_STATE.autoRefreshTimer = null;
    }
    if (ADMIN_STATE.autoRefreshEnabled) {
      ADMIN_STATE.autoRefreshTimer = setInterval(() => {
        if (!ADMIN_STATE.isLocked && typeof global.syncAllData === "function") global.syncAllData(false);
      }, 45000);
      notifyToast("📡 Live Auto-Sync enabled (every 45 seconds).");
    } else {
      notifyToast("⏸️ Live Auto-Sync paused.");
    }
    renderAdmDashboard();
  }

  // ------------------------------------------------------------------------
  // 1. INITIALIZE ADMIN PORTAL
  // ------------------------------------------------------------------------
  function initAdminPortal() {
    injectAdminStyles();

    if (!hasAdminAccess()) {
      logLocalAudit("UNAUTHORIZED_ACCESS", "Non-admin user attempted Admin Command Center access");
      const dash = document.getElementById("page-adm-dash");
      if (dash) {
        dash.innerHTML = `
          <div class="card" style="border-left:4px solid var(--danger);">
            <h3>⛔ Access Denied</h3>
            <p style="font-size:0.86rem;color:#64748b;">Administrator privileges are required to open the Management Command Center.</p>
          </div>
        `;
      }
      return;
    }

    setupIdleMonitor();

    const sbMenu = document.getElementById("sbMenu");
    if (sbMenu) {
      sbMenu.innerHTML = `
        <button class="sb-item active" data-page="adm-dash" onclick="showPage('adm-dash', this)">📊 Command Center & Calendar</button>
        <button class="sb-item" data-page="adm-approvals" onclick="showPage('adm-approvals', this)">✅ Approvals & Regularization</button>
        <button class="sb-item" data-page="adm-staff" onclick="showPage('adm-staff', this)">👥 Staff Master & Quotas</button>
        <button class="sb-item" data-page="adm-broadcast" onclick="showPage('adm-broadcast', this)">📢 Communications & Notices</button>
        <button class="sb-item" data-page="adm-features" onclick="showPage('adm-features', this)">🎛️ Rules, Shifts & SmartGuard</button>
        <button class="sb-item" data-page="adm-holidays" onclick="showPage('adm-holidays', this)">🎉 Holiday & Year Calendar</button>
        <button class="sb-item" data-page="adm-reports" onclick="showPage('adm-reports', this)">📑 Payroll Matrix & Exports</button>
        <button class="sb-item" data-page="adm-settings" onclick="showPage('adm-settings', this)">🛡️ Geo-Fence & Audit Trail</button>
        <button class="sb-item" style="margin-top:8px;background:rgba(6,182,212,0.16);border:1px solid rgba(103,232,249,0.45);color:#e0f2fe;" onclick="enterSharedKiosk()">📷 Reception QR & Shared Kiosk</button>
      `;
    }

    const bNav = document.getElementById("bottomNav");
    if (bNav) {
      bNav.innerHTML = `
        <button class="bn-btn active" onclick="showPage('adm-dash', this)"><span>📊</span><span>Command</span></button>
        <button class="bn-btn" onclick="showPage('adm-approvals', this)"><span>✅</span><span>Approvals</span></button>
        <button class="bn-btn" onclick="showPage('adm-reports', this)"><span>📑</span><span>Reports</span></button>
        <button class="bn-btn" onclick="showPage('adm-staff', this)"><span>👥</span><span>Staff</span></button>
      `;
    }

    const roleBadge = document.getElementById("sbRoleBadge");
    if (roleBadge) roleBadge.textContent = "ADMIN • SMARTGUARD";
    const topSub = document.getElementById("topbarSub");
    if (topSub) topSub.textContent = "Enterprise Attendance Control • Shree Swaminarayan Gurukul International School - Bharuch";

    renderAdminAll();
    if (typeof global.showPage === "function") global.showPage("adm-dash");
  }

  function renderAdminAll() {
    renderAdmDashboard();
    renderAdmApprovals();
    renderAdmStaff();
    renderAdmBroadcast();
    renderAdmFeatures();
    renderAdmHolidays();
    renderAdmReports();
    renderAdmSettings();
  }

  // ------------------------------------------------------------------------
  // 2. MODULE 1: LIVE COMMAND CENTER (4 LAYERS)
  // ------------------------------------------------------------------------
  function renderAdmDashboard() {
    const box = document.getElementById("page-adm-dash");
    if (!box) return;

    const today = todayStr();
    const emps = cloud().employees || [];
    const logs = cloud().attendance || [];
    const leaves = cloud().leaves || [];
    const missed = cloud().missedPunch || [];
    const activeEmps = emps.filter(e => String(e.Status || "Active").toLowerCase() === "active");
    const activeCodeSet = new Set(activeEmps.map(e => String(e.Emp_Code || "").toUpperCase()));
    const todayLogs = logs.filter(r => normDate(r.Date) === today);
    const presentSet = new Set(todayLogs.map(r => String(r.Emp_Code || "").toUpperCase()));
    const activePresentSet = new Set(Array.from(presentSet).filter(code => activeCodeSet.has(code)));

    const idxData = buildDayIndex();
    const onLeaveToday = activeEmps.filter(e => idxData.leaveByDateEmp.has(`${today}|${String(e.Emp_Code || "").toUpperCase()}`));
    const isTodayWeekend = isWeekendDate(today);
    const isTodayHoliday = idxData.holidayMap.has(today);
    const absentEmps = (isTodayWeekend || isTodayHoliday)
      ? []
      : activeEmps.filter(
          e => !activePresentSet.has(String(e.Emp_Code || "").toUpperCase()) && !idxData.leaveByDateEmp.has(`${today}|${String(e.Emp_Code || "").toUpperCase()}`)
        );

    const pendingLeaves = leaves.filter(l => String(l.Status || "PENDING").toUpperCase() === "PENDING").length;
    const pendingMissed = missed.filter(m => String(m.Status || "PENDING").toUpperCase() === "PENDING").length;
    const pendingOT = logs.filter(r => parseFloat(r.OT_Hours || 0) > 0 && String(r.OT_Status || "PENDING").toUpperCase() === "PENDING").length;
    const pendingFace = logs.filter(r => String(r.Remark || "").toUpperCase().includes("FACE_PENDING_APPROVAL")).length;
    const totalPendingApprovals = pendingLeaves + pendingMissed + pendingOT + pendingFace;
    const presentPct = activeEmps.length ? Math.round((activePresentSet.size / activeEmps.length) * 100) : 0;

    let lateCount = 0;
    let alertCount = 0;
    const lateEmpSet = new Set();
    const lateLogs = [];
    const alertLogs = [];
    todayLogs.forEach(r => {
      const codeKey = String(r.Emp_Code || "").toUpperCase();
      if (isPunchLate(r) && !lateEmpSet.has(codeKey)) {
        lateEmpSet.add(codeKey);
        lateCount++;
        lateLogs.push(r);
      }
      if (getPunchFlags(r, todayLogs).some(fl => fl.level === "danger")) {
        alertCount++;
        alertLogs.push(r);
      }
    });

    // Incomplete OUT check
    const inOnlyCodes = Array.from(presentSet).filter(code => {
      const empToday = todayLogs.filter(r => String(r.Emp_Code || "").toUpperCase() === code);
      const hasIn = empToday.some(r => String(r.Type || r.Action || "").toUpperCase().includes("IN"));
      const hasOut = empToday.some(r => String(r.Type || r.Action || "").toUpperCase().includes("OUT"));
      return hasIn && !hasOut;
    });
    const inOnlyCount = inOnlyCodes.length;

    const deptMap = {};
    activeEmps.forEach(e => {
      const d = String(e.Department || "General").trim() || "General";
      if (!deptMap[d]) deptMap[d] = { total: 0, present: 0 };
      deptMap[d].total++;
      if (presentSet.has(String(e.Emp_Code || "").toUpperCase())) deptMap[d].present++;
    });
    const deptOptions = Object.keys(deptMap).sort();

    const mvStats = buildUnifiedMovementRecords(today);
    const mvAlertCount = mvStats.filter(r => r.isHighAlert || r.isOpen).length;
    const layer = ADMIN_STATE.layers.dash;
    const topBarHtml = `
      <div class="adm-sec-banner">
        <div>
          <strong>🛡️ SmartGuard Multi-Layer Shield</strong>
          <span style="font-size:0.78rem;color:#64748b;margin-left:8px;">
            Auto-Lock: ${esc(getSettings().AUTO_LOCK_MINS ?? 10)}m • GPS: ${esc(getSettings().GPS_RULE !== "OFF" ? `${getSettings().GPS_RADIUS || 40}m` : "OFF")} • Selfie: ${esc(getSettings().SELFIE_RULE !== "OFF" ? "ON" : "OFF")} • Exit Alert: ${esc(getSettings().MOVEMENT_ALERT_MINS || 15)}m
          </span>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn btn-outline btn-sm" data-dash-action="toggle-auto">${ADMIN_STATE.autoRefreshEnabled ? "⏸️ Auto-Sync: ON" : "📡 Auto-Sync: OFF"}</button>
          <button class="btn btn-dark btn-sm" data-dash-action="sync">🔄 Sync Live</button>
          <button class="btn btn-outline btn-sm" onclick="enterSharedKiosk()" title="Open Reception QR & Shared Kiosk">📷 QR Kiosk</button>
          <button class="btn btn-danger btn-sm" data-dash-action="lock">🔒 Lock Screen</button>
        </div>
      </div>
      ${renderLayerBar("dash", [
        { id: "pulse", label: "⚡ Live Pulse" },
        { id: "live", label: `🕒 Punch Feed (${todayLogs.length})` },
        { id: "dept", label: `🏢 Dept & Absentees (${absentEmps.length})` },
        { id: "calendar", label: "📆 Calendar" },
        { id: "backfill", label: "➕ Add / Backfill" },
        { id: "movement", label: `🚶 Exit Alerts (${mvAlertCount})` }
      ])}
      ${isTodayWeekend ? `<div class="adm-sec-banner" style="background:#f1f5f9;border-left:4px solid #64748b;"><span><strong>📅 Today (${esc(today)}) is a Scheduled Weekend.</strong> Staff without punches are not counted as Absent.</span></div>` : ""}
      ${isTodayHoliday ? `<div class="adm-sec-banner" style="background:#f3e8ff;border-left:4px solid #7e22ce;"><span><strong>🎉 Holiday Today:</strong> ${esc(idxData.holidayMap.get(today))}</span></div>` : ""}
      ${(() => {
        if (typeof global.checkConsecutiveAbsenceBlock !== "function") return "";
        const blockedList = activeEmps
          .map(e => ({ emp: e, blk: global.checkConsecutiveAbsenceBlock(e.Emp_Code, today) }))
          .filter(x => x.blk && x.blk.blocked);
        if (blockedList.length === 0) return "";
        return `<div class="adm-sec-banner" style="background:#fef2f2;border-left:4px solid #dc2626;flex-wrap:wrap;gap:8px;">
          <span style="color:#991b1b;"><strong>🚫 Punch-Blocked Staff (${blockedList.length}) — 3+ Consecutive Unapproved Absent Days:</strong> ${blockedList.map(x => `${esc(x.emp.Full_Name || x.emp.Emp_Code)} (${esc(x.emp.Emp_Code)}, ${x.blk.absentDays}d) <button type="button" class="btn btn-green btn-sm" style="padding:2px 8px;font-size:0.7rem;margin:0 4px;" data-dash-action="unblock" data-emp="${esc(x.emp.Emp_Code)}">🔓 Unblock</button>`).join(" ")}</span>
        </div>`;
      })()}
    `;

    let bodyHtml = "";
    if (layer === "pulse" || layer === "live") {
      const f = ADMIN_STATE.dashFilter;
      const q = f.query.trim().toLowerCase();
      // Master-Detail "One Employee, One Row" summary for today!
      const liveSummary = buildDayInspectorGroups(today, "ALL");
      ADMIN_STATE.dayInspectorGroups = liveSummary.groupMap;
      const filteredRows = liveSummary.rows.filter(g => {
        if (g.status === "Absent" && g.totalAttempts === 0) return false;
        const emp = findEmployeeSafe(g.code);
        const dept = String(g.dept || (emp && emp.Department) || "");
        if (f.dept !== "ALL" && dept !== f.dept) return false;
        if (f.type === "IN" && !(g.inTime && !g.outTime)) return false;
        if (f.type === "OUT" && !g.outTime) return false;
        if (f.type === "LATE" && !g.isLate) return false;
        if (f.alertsOnly && g.dupCount === 0 && g.flagCount === 0 && g.failedCount === 0) return false;
        if (q && !`${g.code} ${g.name} ${dept}`.toLowerCase().includes(q)) return false;
        return true;
      });
      const totalRawShown = filteredRows.reduce((acc, g) => acc + g.validCount + g.dupCount, 0);

      const kpiHtml =
        layer === "pulse"
          ? `
            <div class="stats-row kpi-8">
              <div class="stat-card adm-kpi-click" role="button" tabindex="0" data-kpi-card="active" style="border-left-color:var(--blue);"><h3>${activeEmps.length}</h3><p>Total Active Staff</p><div class="adm-kpi-hint">View staff list →</div></div>
              <div class="stat-card adm-kpi-click" role="button" tabindex="0" data-kpi-card="present" style="border-left-color:var(--green);"><h3>${activePresentSet.size} <span style="font-size:0.82rem;color:#64748b;">(${presentPct}%)</span></h3><p>Present Today</p><div class="adm-kpi-hint">View present staff →</div></div>
              <div class="stat-card adm-kpi-click" role="button" tabindex="0" data-kpi-card="absent" style="border-left-color:var(--danger);"><h3>${absentEmps.length}</h3><p>Absent Today</p><div class="adm-kpi-hint">Open absent list →</div></div>
              <div class="stat-card adm-kpi-click" role="button" tabindex="0" data-kpi-card="leave" style="border-left-color:#3b82f6;"><h3>${onLeaveToday.length}</h3><p>Approved Leave</p><div class="adm-kpi-hint">View on leave →</div></div>
              <div class="stat-card adm-kpi-click" role="button" tabindex="0" data-kpi-card="pending" style="border-left-color:var(--amber);"><h3>${totalPendingApprovals}</h3><p>Pending Approvals</p><div class="adm-kpi-hint">${pendingFace > 0 ? `${pendingFace} Face • ` : ""}Open approvals →</div></div>
              <div class="stat-card adm-kpi-click" role="button" tabindex="0" data-kpi-card="late" style="border-left-color:#f97316;"><h3>${lateCount}</h3><p>Late Arrivals</p><div class="adm-kpi-hint">View late staff →</div></div>
              <div class="stat-card adm-kpi-click" role="button" tabindex="0" data-kpi-card="oncampus" style="border-left-color:#8b5cf6;"><h3>${inOnlyCount}</h3><p>Active On Campus (No OUT)</p><div class="adm-kpi-hint">View active staff →</div></div>
              <div class="stat-card adm-kpi-click" role="button" tabindex="0" data-kpi-card="gps" style="border-left-color:#dc2626;"><h3>${alertCount}</h3><p>GPS Range Alerts</p><div class="adm-kpi-hint">Inspect GPS alerts →</div></div>
            </div>
          `
          : "";

      bodyHtml = `
        ${kpiHtml}
        <div class="card">
          <div class="card-header">
            <span>🕒 Today's Daily Attendance (${esc(today)}) — ${filteredRows.length} Staff (${totalRawShown} punches)</span>
            <span class="pill pill-purple" style="font-size:.69rem;">OT Rule: ${Math.round((Number(getSettings().OT_MIN_EXTRA_MINS ?? 120) / 60) * 10) / 10}h+ Extra Only</span>
          </div>
          <div class="adm-toolbar">
            <input id="dashSearch" placeholder="🔍 Search Code, Name or Department..." value="${esc(f.query)}">
            <select id="dashDept">
              <option value="ALL">All Departments</option>
              ${deptOptions.map(d => `<option value="${esc(d)}" ${f.dept === d ? "selected" : ""}>${esc(d)}</option>`).join("")}
            </select>
            <select id="dashType">
              <option value="ALL" ${f.type === "ALL" ? "selected" : ""}>All Staff</option>
              <option value="IN" ${f.type === "IN" ? "selected" : ""}>On Campus (No OUT)</option>
              <option value="OUT" ${f.type === "OUT" ? "selected" : ""}>Completed (IN + OUT)</option>
              <option value="LATE" ${f.type === "LATE" ? "selected" : ""}>Late Arrivals Only</option>
            </select>
            <label style="display:flex;align-items:center;gap:6px;font-size:0.8rem;margin:0;cursor:pointer;">
              <input id="dashAlertsOnly" type="checkbox" ${f.alertsOnly ? "checked" : ""} style="width:auto;margin:0;"> Security Flags Only
            </label>
          </div>
          ${
            filteredRows.length === 0
              ? `<p style="color:#64748b;font-size:0.85rem;">No staff attendance records match the current filter.</p>`
              : `
                <div class="table-wrap">
                  <table style="min-width:960px;">
                    <thead>
                      <tr>
                        <th>Code</th>
                        <th>Employee Name</th>
                        <th>Department</th>
                        <th>Status</th>
                        <th>IN Time</th>
                        <th>OUT Time</th>
                        <th>Timing (Late / Exit)</th>
                        <th>Work Hrs</th>
                        <th>OT (2h+)</th>
                        <th>GPS (m)</th>
                        <th>Security Flags</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${filteredRows
                        .map(g => {
                          const stClass = g.status === "Late"
                            ? "pill-red"
                            : g.status === "Pending"
                              ? "pill-amber"
                              : g.status === "Half Day"
                                ? "pill-amber"
                                : g.status === "Absent"
                                  ? "pill-red"
                                  : g.status === "On Leave" || g.status === "Holiday"
                                    ? "pill-blue"
                                    : "pill-green";
                          return `
                            <tr data-di-view="${esc(g.code)}" style="cursor:pointer;" title="Click to inspect IN/OUT selfies & all punch attempts for ${esc(g.name)}">
                              <td><a href="javascript:void(0)" data-dash-staff="${esc(g.code)}" style="color:var(--navy);font-weight:900;text-decoration:underline;text-decoration-color:rgba(185,28,28,0.3);">${esc(g.code)}</a></td>
                              <td><a href="javascript:void(0)" data-dash-staff="${esc(g.code)}" style="color:#1e293b;text-decoration:none;font-weight:600;">${esc(g.name)}</a></td>
                              <td>${esc(g.dept || "-")}</td>
                              <td><span class="pill ${stClass}">${esc(g.status)}</span></td>
                              <td><strong>${esc(g.inTime || "—")}</strong></td>
                              <td><strong>${esc(g.outTime || "—")}</strong></td>
                              <td style="font-size:.73rem;white-space:nowrap;">${g.timingHtml}</td>
                              <td><strong>${esc(g.dayHrs)}</strong></td>
                              <td style="white-space:nowrap;">${g.otText !== "—" ? `<span class="pill pill-purple">${esc(g.otText)}</span>` : `<span style="color:#94a3b8;">—</span>`}</td>
                              <td style="font-size:.73rem;white-space:nowrap;">${esc(g.gpsText)}</td>
                              <td style="white-space:nowrap;">${g.flagsHtml}</td>
                              <td><button type="button" class="btn btn-outline btn-sm" data-di-view="${esc(g.code)}">View (${g.totalAttempts})</button></td>
                            </tr>
                          `;
                        })
                        .join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>
      `;
    } else if (layer === "dept") {
      bodyHtml = `
        <div class="grid-2">
          <div class="card">
            <div class="card-header"><span>🏢 Department-Wise Live Coverage</span></div>
            ${
              deptOptions.length === 0
                ? `<p style="color:#64748b;font-size:0.84rem;">No departments available.</p>`
                : deptOptions
                    .map(d => {
                      const info = deptMap[d];
                      const pct = info.total ? Math.round((info.present / info.total) * 100) : 0;
                      return `
                        <div style="margin-bottom:10px;">
                          <div style="display:flex;justify-content:space-between;font-size:0.8rem;font-weight:700;">
                            <span>${esc(d)}</span>
                            <span>${info.present} / ${info.total} (${pct}%)</span>
                          </div>
                          <div class="adm-prog-wrap"><div class="adm-prog-bar" style="width:${pct}%;"></div></div>
                        </div>
                      `;
                    })
                    .join("")
            }
          </div>
          <div class="card">
            <div class="card-header"><span>🏖️ On Approved Leave Today (${onLeaveToday.length})</span></div>
            ${
              onLeaveToday.length === 0
                ? `<p style="color:#64748b;font-size:0.84rem;">No staff members are on approved leave today.</p>`
                : `
                  <div class="table-wrap">
                    <table style="min-width:100%;">
                      <thead><tr><th>Code</th><th>Name</th><th>Dept</th><th>Leave Type</th></tr></thead>
                      <tbody>
                        ${onLeaveToday
                          .map(e => {
                            const lv = idxData.leaveByDateEmp.get(`${today}|${String(e.Emp_Code || "").toUpperCase()}`);
                            return `<tr><td><strong>${esc(e.Emp_Code)}</strong></td><td>${esc(e.Full_Name)}</td><td>${esc(e.Department || "-")}</td><td><span class="pill pill-blue">${esc((lv && (lv.Type || lv.Leave_Type)) || "Leave")}</span></td></tr>`;
                          })
                          .join("")}
                      </tbody>
                    </table>
                  </div>
                `
            }
          </div>
        </div>
        <div class="card">
          <div class="card-header"><span>⏳ Absent / Not Punched Today (${absentEmps.length})</span></div>
          ${
            absentEmps.length === 0
              ? `<p style="color:#16a34a;font-size:0.85rem;font-weight:700;">🎉 100% of remaining active staff have punched in today.</p>`
              : `
                <div class="table-wrap">
                  <table style="min-width:100%;">
                    <thead><tr><th>Code</th><th>Full Name</th><th>Department</th><th>Mobile</th><th>Quick Action</th></tr></thead>
                    <tbody>
                      ${absentEmps
                        .map(e => {
                          const waMsg = `Hello ${e.Full_Name || e.Emp_Code} (${e.Emp_Code}), no attendance punch was recorded for you today (${today}). Please inform Administration or submit a Missed Punch Request in UPASTHITI.`;
                          const waUrl = typeof global.buildWhatsAppUrl === "function" ? global.buildWhatsAppUrl(e.Mobile, waMsg) : "";
                          const smsUrl = typeof global.buildSmsUrl === "function" ? global.buildSmsUrl(e.Mobile, waMsg) : "";
                          const blk = typeof global.checkConsecutiveAbsenceBlock === "function" ? global.checkConsecutiveAbsenceBlock(e.Emp_Code, today) : { blocked: false };
                          return `
                            <tr>
                              <td><strong>${esc(e.Emp_Code)}</strong>${blk.blocked ? `<br><span class="adm-badge-danger">Blocked ${blk.absentDays}d</span>` : ""}</td>
                              <td>${esc(e.Full_Name || "-")}</td>
                              <td>${esc(e.Department || "-")}</td>
                              <td>${esc(e.Mobile || "-")}</td>
                              <td style="white-space:nowrap;">
                                ${waUrl ? `<a class="btn btn-green btn-sm" style="text-decoration:none;padding:4px 8px;font-size:0.72rem;" href="${esc(waUrl)}" target="_blank" rel="noopener noreferrer">💬 WA</a>` : ""}
                                ${smsUrl ? `<a class="btn btn-outline btn-sm" style="text-decoration:none;padding:4px 8px;font-size:0.72rem;" href="${esc(smsUrl)}">📩 SMS</a>` : ""}
                                <button class="btn btn-outline btn-sm" data-dash-action="nudge" data-emp="${esc(e.Emp_Code)}">📢 App</button>
                                ${blk.blocked ? `<button class="btn btn-amber btn-sm" data-dash-action="unblock" data-emp="${esc(e.Emp_Code)}">🔓 Unblock</button>` : ""}
                              </td>
                            </tr>
                          `;
                        })
                        .join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>
      `;
    } else if (layer === "backfill") {
      bodyHtml = `
        <div class="card" style="max-width:740px;">
          <div class="card-header">
            <span>➕ Add / Backfill Past Attendance Record</span>
            <span class="pill pill-blue">Updates All Tabs</span>
          </div>
          <p style="font-size:0.82rem;color:#64748b;margin:0 0 12px;">
            Enter any past or missed IN / OUT punch with optional photo. It saves directly to <strong>Attendance_Logs</strong> and updates Live Pulse, Calendar, Late/Early counts, Working Hours, and Payroll reports automatically.
          </p>
          <div class="row-2">
            <div>
              <label>Staff Member</label>
              <select id="bfEmp">
                ${emps.map(e => `<option value="${esc(e.Emp_Code)}">${esc(e.Emp_Code)} — ${esc(e.Full_Name)} (${esc(e.Department || "Staff")})</option>`).join("")}
              </select>
            </div>
            <div>
              <label>Date (Past or Today)</label>
              <input id="bfDate" type="date" max="${esc(today)}" value="${esc(today)}">
            </div>
            <div>
              <label>Punch Type</label>
              <select id="bfType">
                <option value="IN">IN (Arrival)</option>
                <option value="OUT">OUT (Departure)</option>
              </select>
            </div>
            <div>
              <label>Punch Time</label>
              <input id="bfTime" type="time" value="08:00">
            </div>
          </div>
          <div class="row-2">
            <div>
              <label>Optional Photo / Selfie Proof</label>
              <input id="bfPhoto" type="file" accept="image/*">
            </div>
            <div>
              <label>Remark / Reason</label>
              <input id="bfRemark" placeholder="Example: Previous day manual entry">
            </div>
          </div>
          <button type="button" class="btn btn-primary btn-block" id="bfSubmitBtn" style="margin-top:10px;">💾 Save Record to Cloud & All Tabs</button>
          <div id="bfStatusMsg" style="font-size:0.82rem;font-weight:700;margin-top:8px;"></div>
        </div>
      `;
    } else if (layer === "movement") {
      bodyHtml = renderMovementAlertsLayerHtml();
    } else {
      bodyHtml = renderCalendarLayerHtml();
    }

    box.innerHTML = topBarHtml + bodyHtml;

    const handleKpiClick = kpiType => {
      if (kpiType === "absent") {
        ADMIN_STATE.layers.dash = "dept";
        renderAdmDashboard();
        return;
      }
      if (kpiType === "pending") {
        ADMIN_STATE.approvalTab = "PENDING";
        ADMIN_STATE.layers.approvals = pendingFace > 0 ? "face" : pendingLeaves > 0 ? "leaves" : pendingMissed > 0 ? "missed" : pendingOT > 0 ? "ot" : "leaves";
        renderAdmApprovals();
        if (typeof global.showPage === "function") global.showPage("adm-approvals");
        return;
      }

      const presentEmps = Array.from(activePresentSet).map(code => {
        const emp = findEmployeeSafe(code);
        const empLogs = todayLogs.filter(r => String(r.Emp_Code || "").toUpperCase() === code);
        const firstLog = empLogs[0] || {};
        const lastLog = empLogs[empLogs.length - 1] || {};
        return {
          code,
          name: (emp && emp.Full_Name) || firstLog.Full_Name || firstLog.Emp_Name || "-",
          dept: (emp && emp.Department) || firstLog.Department || "-",
          time: `${firstLog.Time || "-"}${empLogs.length > 1 ? ` → ${lastLog.Time || "-"}` : ""}`,
          status: lastLog.Type || lastLog.Action || "IN"
        };
      });

      const onCampusEmps = inOnlyCodes.map(code => {
        const emp = findEmployeeSafe(code);
        const empLogs = todayLogs.filter(r => String(r.Emp_Code || "").toUpperCase() === code);
        const firstIn = empLogs.find(r => String(r.Type || r.Action || "").toUpperCase().includes("IN")) || empLogs[0] || {};
        return {
          code,
          name: (emp && emp.Full_Name) || firstIn.Full_Name || firstIn.Emp_Name || "-",
          dept: (emp && emp.Department) || firstIn.Department || "-",
          time: firstIn.Time || "-",
          dist: firstIn.GPS_Dist_m ?? firstIn.Distance ?? "OK"
        };
      });

      openKpiDrilldownModal(kpiType, {
        today,
        activeEmps,
        presentEmps,
        onLeaveToday,
        lateLogs,
        onCampusEmps,
        alertLogs,
        idxData
      });
    };

    box.onkeydown = e => {
      if (e.key === "Enter" || e.key === " ") {
        const card = e.target.closest("[data-kpi-card]");
        if (card) {
          e.preventDefault();
          handleKpiClick(card.getAttribute("data-kpi-card"));
        }
      }
    };

    box.onclick = async e => {
      const kpiCard = e.target.closest("[data-kpi-card]");
      if (kpiCard) {
        handleKpiClick(kpiCard.getAttribute("data-kpi-card"));
        return;
      }

      const layerBtn = e.target.closest("[data-set-layer]");
      if (layerBtn) {
        const [mod, id] = layerBtn.getAttribute("data-set-layer").split(":");
        ADMIN_STATE.layers[mod] = id;
        renderAdmDashboard();
        return;
      }

      const calDateEl = e.target.closest("[data-cal-date]");
      if (calDateEl) {
        ADMIN_STATE.calendar.selectedDate = calDateEl.getAttribute("data-cal-date");
        ADMIN_STATE.dayInspector.page = 1;
        renderAdmDashboard();
        return;
      }

      const diPageBtn = e.target.closest("[data-di-page]");
      if (diPageBtn && !diPageBtn.disabled) {
        ADMIN_STATE.dayInspector.page = Math.max(1, Number(diPageBtn.getAttribute("data-di-page") || 1));
        renderAdmDashboard();
        return;
      }

      const diViewEl = e.target.closest("[data-di-view]");
      if (diViewEl) {
        openDayInspectorModal(diViewEl.getAttribute("data-di-view"));
        return;
      }

      const jumpMonthEl = e.target.closest("[data-cal-jump-month]");
      if (jumpMonthEl) {
        ADMIN_STATE.calendar.month = Number(jumpMonthEl.getAttribute("data-cal-jump-month"));
        ADMIN_STATE.calendar.selectedDate = "";
        renderAdmDashboard();
        return;
      }

      const dashStaffEl = e.target.closest("[data-dash-staff]");
      if (dashStaffEl) {
        e.preventDefault();
        e.stopPropagation();
        openStaffDetailModal(dashStaffEl.getAttribute("data-dash-staff"));
        return;
      }

      const btn = e.target.closest("[data-dash-action]");
      if (!btn) return;
      const act = btn.getAttribute("data-dash-action");
      if (act === "sync" && typeof global.syncAllData === "function") global.syncAllData(true);
      if (act === "toggle-auto") toggleAutoRefresh(!ADMIN_STATE.autoRefreshEnabled);
      if (act === "lock") lockAdminPortal("Manually locked by Administrator");
      if (act === "photo" && typeof global.viewPhoto === "function") {
        const u = safeUrl(btn.getAttribute("data-url"));
        const cap = btn.getAttribute("data-cap") || "Attendance Selfie";
        if (u) global.viewPhoto(u, cap);
      }
      if (act === "unblock") {
        await unblockStaffPunch(btn.getAttribute("data-emp"));
        return;
      }
      if (act === "nudge") {
        const empCode = btn.getAttribute("data-emp");
        ADMIN_STATE.layers.broadcast = "compose";
        renderAdmBroadcast();
        if (typeof global.showPage === "function") global.showPage("adm-broadcast");
        setTimeout(() => {
          const tSel = document.getElementById("msgTarget");
          const tTitle = document.getElementById("msgTitle");
          const tBody = document.getElementById("msgBody");
          const tPrio = document.getElementById("msgPriority");
          if (tSel) tSel.value = empCode;
          if (tPrio) tPrio.value = "COMMAND";
          if (tTitle) tTitle.value = "Attendance Punch Reminder";
          if (tBody) tBody.value = "Please mark your attendance punch immediately or submit a Missed Punch Request if already on campus.";
        }, 40);
      }
    };

    const sEl = document.getElementById("dashSearch");
    if (sEl) {
      sEl.addEventListener("input", ev => {
        ADMIN_STATE.dashFilter.query = ev.target.value;
        renderAdmDashboard();
        restoreInputFocus("dashSearch");
      });
    }
    const dEl = document.getElementById("dashDept");
    if (dEl) dEl.addEventListener("change", ev => { ADMIN_STATE.dashFilter.dept = ev.target.value; renderAdmDashboard(); });
    const tEl = document.getElementById("dashType");
    if (tEl) tEl.addEventListener("change", ev => { ADMIN_STATE.dashFilter.type = ev.target.value; renderAdmDashboard(); });
    const aEl = document.getElementById("dashAlertsOnly");
    if (aEl) aEl.addEventListener("change", ev => { ADMIN_STATE.dashFilter.alertsOnly = ev.target.checked; renderAdmDashboard(); });

    const cy = document.getElementById("calYearSel");
    if (cy) cy.addEventListener("change", ev => { ADMIN_STATE.calendar.year = Number(ev.target.value); ADMIN_STATE.calendar.selectedDate = ""; renderAdmDashboard(); });
    const cm = document.getElementById("calMonthSel");
    if (cm) cm.addEventListener("change", ev => { ADMIN_STATE.calendar.month = Number(ev.target.value); ADMIN_STATE.calendar.selectedDate = ""; renderAdmDashboard(); });
    const ce = document.getElementById("calEmpSel");
    if (ce) ce.addEventListener("change", ev => { ADMIN_STATE.calendar.empCode = ev.target.value; ADMIN_STATE.dayInspector.page = 1; renderAdmDashboard(); });
    const diSearch = document.getElementById("dayInspSearch");
    if (diSearch) {
      diSearch.addEventListener("input", ev => {
        ADMIN_STATE.dayInspector.query = ev.target.value;
        ADMIN_STATE.dayInspector.page = 1;
        renderAdmDashboard();
        restoreInputFocus("dayInspSearch");
      });
    }
    const diFilter = document.getElementById("dayInspFilter");
    if (diFilter) {
      diFilter.addEventListener("change", ev => {
        ADMIN_STATE.dayInspector.filter = ev.target.value;
        ADMIN_STATE.dayInspector.page = 1;
        renderAdmDashboard();
      });
    }
    const diSize = document.getElementById("dayInspPageSize");
    if (diSize) {
      diSize.addEventListener("change", ev => {
        ADMIN_STATE.dayInspector.pageSize = Number(ev.target.value);
        ADMIN_STATE.dayInspector.page = 1;
        renderAdmDashboard();
      });
    }
    const bfBtn = document.getElementById("bfSubmitBtn");
    if (bfBtn) bfBtn.addEventListener("click", submitAdminBackfillPunch);
    const mvDateEl = document.getElementById("mvDateFilter");
    if (mvDateEl) mvDateEl.addEventListener("change", ev => { ADMIN_STATE.moveDate = ev.target.value; renderAdmDashboard(); });
    const mvSearchEl = document.getElementById("mvSearch");
    if (mvSearchEl) {
      mvSearchEl.addEventListener("input", ev => {
        ADMIN_STATE.moveQuery = ev.target.value;
        renderAdmDashboard();
        restoreInputFocus("mvSearch");
      });
    }
    const mvSaveBtn = document.getElementById("mvSaveRuleBtn");
    if (mvSaveBtn) mvSaveBtn.addEventListener("click", saveMovementAlertSettings);
  }

  function buildUnifiedMovementRecords(filterDate) {
    const s = getSettings();
    const alertMins = Math.max(1, Number(s.MOVEMENT_ALERT_MINS || 15));
    const today = todayStr();
    const nowMins = new Date().getHours() * 60 + new Date().getMinutes();
    const records = [];

    // 1. Live GPS boundary exit/return logs from Movement_Logs sheet
    (cloud().movementLogs || []).forEach(m => {
      const d = normDate(m.Date);
      if (filterDate && d !== filterDate) return;
      const ev = String(m.Event || "OUTSIDE").toUpperCase();
      const isOpen = ev === "OUTSIDE";
      let dur = Number(m.Duration_Mins || 0);
      if (isOpen && d === today) {
        const em = parseMinutesFromTimeStr(m.Exit_Time);
        if (em !== null) dur = Math.max(dur, nowMins - em);
      }
      const isHigh = String(m.Alert_Level || "").toUpperCase() === "HIGH" || dur >= alertMins;
      records.push({
        date: d,
        code: String(m.Emp_Code || "").toUpperCase(),
        name: m.Full_Name || m.Emp_Code || "-",
        dept: m.Department || "-",
        exitTime: m.Exit_Time || "-",
        returnTime: isOpen ? "STILL OUTSIDE" : (m.Return_Time || "-"),
        durMins: Math.max(0, Math.round(dur)),
        maxDist: m.Max_Dist_m ?? 0,
        source: "LIVE_GPS",
        isOpen,
        isHighAlert: isHigh,
        note: m.Note || ""
      });
    });

    // 2. Punch-based break/exit intervals (TEMP_EXIT -> next IN) — works even if phone was closed!
    const byEmpDate = new Map();
    (cloud().attendance || []).forEach(r => {
      const d = normDate(r.Date);
      const code = String(r.Emp_Code || "").toUpperCase();
      if (!d || !code) return;
      if (filterDate && d !== filterDate) return;
      const key = `${d}|${code}`;
      if (!byEmpDate.has(key)) byEmpDate.set(key, []);
      byEmpDate.get(key).push(r);
    });

    byEmpDate.forEach((arr, key) => {
      const [d, code] = key.split("|");
      const sorted = arr
        .slice()
        .map(r => ({ r, mins: parseMinutesFromTimeStr(r.Time) ?? 0 }))
        .sort((a, b) => a.mins - b.mins);
      let openExit = null;
      sorted.forEach(({ r, mins }) => {
        const t = String(r.Type || r.Action || "").toUpperCase();
        if (t === "TEMP_EXIT" || t === "BREAK") {
          openExit = { r, mins };
        } else if (t.includes("IN") && openExit) {
          const dur = Math.max(0, mins - openExit.mins);
          records.push({
            date: d,
            code,
            name: r.Full_Name || openExit.r.Full_Name || code,
            dept: r.Department || openExit.r.Department || "-",
            exitTime: openExit.r.Time || "-",
            returnTime: r.Time || "-",
            durMins: dur,
            maxDist: openExit.r.GPS_Dist_m ?? 0,
            source: "TEMP_EXIT_PUNCH",
            isOpen: false,
            isHighAlert: dur >= alertMins,
            note: dur >= alertMins ? `Break exceeded ${alertMins}m` : "Break completed"
          });
          openExit = null;
        }
      });
      if (openExit) {
        const dur = d === today ? Math.max(0, nowMins - openExit.mins) : 0;
        records.push({
          date: d,
          code,
          name: openExit.r.Full_Name || code,
          dept: openExit.r.Department || "-",
          exitTime: openExit.r.Time || "-",
          returnTime: d === today ? "STILL OUTSIDE" : "NO RETURN",
          durMins: dur,
          maxDist: openExit.r.GPS_Dist_m ?? 0,
          source: "TEMP_EXIT_PUNCH",
          isOpen: d === today,
          isHighAlert: dur >= alertMins,
          note: d === today ? "No return IN punch yet" : "Missing return IN punch"
        });
      }
    });

    return records.sort((a, b) => {
      if (a.isOpen !== b.isOpen) return a.isOpen ? -1 : 1;
      if (a.isHighAlert !== b.isHighAlert) return a.isHighAlert ? -1 : 1;
      return String(b.date).localeCompare(String(a.date));
    });
  }

  function renderMovementAlertsLayerHtml() {
    const s = getSettings();
    const today = todayStr();
    const filterDate = ADMIN_STATE.moveDate === "ALL" ? "" : (ADMIN_STATE.moveDate || today);
    const alertMins = Math.max(1, Number(s.MOVEMENT_ALERT_MINS || 15));
    const maxRadius = Number(s.GPS_RADIUS || 40);
    const ruleOn = s.MOVEMENT_TRACKING_RULE !== "OFF";

    const allRecs = buildUnifiedMovementRecords(filterDate);
    const q = (ADMIN_STATE.moveQuery || "").trim().toLowerCase();
    const filtered = q
      ? allRecs.filter(r => `${r.code} ${r.name} ${r.dept} ${r.source} ${r.note}`.toLowerCase().includes(q))
      : allRecs;

    const openCount = allRecs.filter(r => r.isOpen).length;
    const highCount = allRecs.filter(r => r.isHighAlert).length;

    return `
      <div class="stats-row">
        <div class="stat-card" style="border-left-color:#f59e0b;"><h3>${openCount}</h3><p>Currently Outside Campus</p></div>
        <div class="stat-card" style="border-left-color:#dc2626;"><h3>${highCount}</h3><p>High Alerts (≥ ${alertMins} min)</p></div>
        <div class="stat-card" style="border-left-color:#2563eb;"><h3>${allRecs.length}</h3><p>Total Exit Events</p></div>
        <div class="stat-card" style="border-left-color:#16a34a;"><h3>${maxRadius}m / ${alertMins}m</h3><p>Radius / Alert Threshold</p></div>
      </div>

      <div class="card">
        <div class="card-header">
          <span>⚙️ Campus Exit Alert Controls</span>
          <span class="pill ${ruleOn ? "pill-green" : "pill-amber"}">${ruleOn ? "🟢 Guard ON" : "⏸️ Guard OFF"}</span>
        </div>
        <div class="row-3">
          <div>
            <label>Live Movement Guard</label>
            <select id="mvRuleSel">
              <option value="ON" ${ruleOn ? "selected" : ""}>ON (Track GPS Exits)</option>
              <option value="OFF" ${!ruleOn ? "selected" : ""}>OFF</option>
            </select>
          </div>
          <div>
            <label>High-Alert After (Minutes Outside)</label>
            <select id="mvMinsSel">
              ${[5, 10, 15, 20, 30, 45, 60].map(m => `<option value="${m}" ${alertMins === m ? "selected" : ""}>${m} Minutes</option>`).join("")}
            </select>
          </div>
          <div style="display:flex;align-items:flex-end;">
            <button type="button" class="btn btn-primary btn-block" id="mvSaveRuleBtn">💾 Save Alert Rule</button>
          </div>
        </div>
        <p style="font-size:0.74rem;color:#64748b;margin:8px 0 0;">
          ℹ️ Shows <strong>Live GPS Exits</strong> (recorded automatically while staff app is open) + <strong>Break/TEMP_EXIT intervals</strong> (works even if phone is locked/closed). For 24×7 locked-screen GPS tracking, wrap this app as a native Android APK with Capacitor Background Location.
        </p>
      </div>

      <div class="card">
        <div class="card-header">
          <span>🚶 Campus Exit & Movement Alerts (${filtered.length})</span>
          <button type="button" class="btn btn-dark btn-sm" data-dash-action="sync">🔄 Refresh</button>
        </div>
        <div class="adm-toolbar">
          <input id="mvSearch" placeholder="🔍 Search Code, Name or Department..." value="${esc(ADMIN_STATE.moveQuery || "")}">
          <select id="mvDateFilter">
            <option value="${esc(today)}" ${filterDate === today ? "selected" : ""}>Today (${esc(today)})</option>
            <option value="ALL" ${ADMIN_STATE.moveDate === "ALL" ? "selected" : ""}>All Dates</option>
          </select>
        </div>
        ${
          filtered.length === 0
            ? `<p style="color:#16a34a;font-size:0.85rem;font-weight:700;">✅ No outside campus exit alerts found for the selected view.</p>`
            : `
              <div class="table-wrap">
                <table>
                  <thead><tr><th>Date</th><th>Code</th><th>Name</th><th>Exit Time</th><th>Return Time</th><th>Duration</th><th>Max Dist.</th><th>Alert Status</th><th>Source</th></tr></thead>
                  <tbody>
                    ${filtered
                      .map(r => {
                        const badge = r.isHighAlert
                          ? `<span class="adm-badge-danger">🚨 HIGH (≥${alertMins}m)</span>`
                          : r.isOpen
                            ? `<span class="adm-badge-warn">⚠️ OUTSIDE</span>`
                            : `<span class="adm-badge-ok">✅ Returned</span>`;
                        return `
                          <tr style="${r.isHighAlert ? "background:#fef2f2;" : r.isOpen ? "background:#fffbeb;" : ""}">
                            <td>${esc(r.date)}</td>
                            <td><strong>${esc(r.code)}</strong></td>
                            <td>${esc(r.name)}</td>
                            <td><strong>${esc(r.exitTime)}</strong></td>
                            <td>${r.isOpen ? `<span class="adm-badge-warn">${esc(r.returnTime)}</span>` : esc(r.returnTime)}</td>
                            <td><strong>${r.durMins} min</strong></td>
                            <td>${esc(r.maxDist)}m</td>
                            <td>${badge}</td>
                            <td><span class="pill ${r.source === "LIVE_GPS" ? "pill-blue" : "pill-amber"}" style="font-size:.66rem;">${r.source === "LIVE_GPS" ? "Live GPS" : "Break Punch"}</span></td>
                          </tr>
                        `;
                      })
                      .join("")}
                  </tbody>
                </table>
              </div>
            `
        }
      </div>
    `;
  }

  async function saveMovementAlertSettings() {
    const rule = document.getElementById("mvRuleSel")?.value || "ON";
    const mins = Math.max(1, Number(document.getElementById("mvMinsSel")?.value || 15));
    const payload = {
      action: "SAVE_SETTINGS",
      MOVEMENT_TRACKING_RULE: rule,
      MOVEMENT_ALERT_MINS: String(mins)
    };
    const res = await safePostCloud(payload, uniqueKey("SAVE_MOVE_RULES"));
    if (res.ok) {
      Object.assign(getSettings(), payload);
      logLocalAudit("SAVE_MOVEMENT_RULES", `Rule=${rule}, AlertMins=${mins}`);
      notifyPopup("✅ Exit Alert Rules Updated!", `<p>Campus Exit Guard: <strong>${rule}</strong> | High Alert after: <strong>${mins} minutes</strong>.</p>`);
      renderAdmDashboard();
    } else {
      notifyToast(`❌ Failed to save rules: ${res.error || "Unknown error"}`);
    }
  }

  function convert24To12Time(hhmm) {
    const m = String(hhmm || "").match(/^(\d{1,2}):(\d{2})/);
    if (!m) return hhmm;
    let h = parseInt(m[1], 10);
    const mins = m[2];
    const ap = h >= 12 ? "PM" : "AM";
    h = h % 12 || 12;
    return `${String(h).padStart(2, "0")}:${mins} ${ap}`;
  }

  function buildDayInspectorGroups(dateStr, empFilter = "ALL") {
    const s = getSettings();
    const maxRadius = Number(s.GPS_RADIUS || 40);
    const halfDayHrs = Number(s.HALF_DAY_HOURS || 4);
    const selfieRequired = s.SELFIE_RULE !== "OFF";
    const filterUpper = String(empFilter || "ALL").toUpperCase();

    // O(E) Employee directory map supporting both "EMP102" and bare numeric "102"
    const empByCode = new Map();
    const empByDigits = new Map();
    (cloud().employees || []).forEach(e => {
      const code = String(e.Emp_Code || "").toUpperCase().trim();
      if (!code) return;
      empByCode.set(code, e);
      const digits = code.replace(/\D/g, "");
      if (digits && !empByDigits.has(digits)) empByDigits.set(digits, e);
    });

    const resolveEmp = rawCode => {
      const c = String(rawCode || "").toUpperCase().trim();
      if (!c) return { code: "UNKNOWN", name: "Unknown Staff" };
      const exact = empByCode.get(c);
      if (exact) return { code: String(exact.Emp_Code).toUpperCase().trim(), name: exact.Full_Name || c, dept: exact.Department || "" };
      const digits = c.replace(/\D/g, "");
      const byNum = digits ? empByDigits.get(digits) : null;
      if (byNum) return { code: String(byNum.Emp_Code).toUpperCase().trim(), name: byNum.Full_Name || c, dept: byNum.Department || "" };
      return { code: c, name: c, dept: "" };
    };

    const byEmp = new Map();
    const ensureBucket = rawCode => {
      const info = resolveEmp(rawCode);
      if (filterUpper !== "ALL" && info.code !== filterUpper) return null;
      if (!byEmp.has(info.code)) {
        byEmp.set(info.code, { code: info.code, name: info.name, dept: info.dept || "", rawLogs: [], failedLogs: [] });
      }
      return byEmp.get(info.code);
    };

    // Single O(N) pass over Attendance_Logs for selected date
    let rawCount = 0;
    const attAll = cloud().attendance || [];
    for (let i = 0; i < attAll.length; i++) {
      const r = attAll[i];
      if (normDate(r.Date) !== dateStr) continue;
      const bucket = ensureBucket(r.Emp_Code);
      if (!bucket) continue;
      if ((!bucket.name || bucket.name === bucket.code) && (r.Full_Name || r.Emp_Name)) {
        const candidate = String(r.Full_Name || r.Emp_Name).trim();
        if (candidate && candidate.toUpperCase() !== bucket.code) bucket.name = candidate;
      }
      bucket.rawLogs.push(r);
      rawCount++;
    }

    // Single O(A) pass over Audit_Logs to include BLOCKED / FAILED punch attempts (no Code.gs change needed!)
    const failedReasonMap = {
      BLOCKED_OUTSIDE_FENCE: "Outside GPS Fence",
      BLOCKED_INVALID_GPS: "Invalid GPS Reading",
      BLOCKED_DEVICE_MISMATCH: "Device Mismatch",
      BLOCKED_IN_COOLDOWN: "Rapid Punch / 30m IN Lock",
      BLOCKED_DUPLICATE_IN: "Duplicate IN Blocked",
      BLOCKED_DUPLICATE_OUT: "Duplicate OUT Blocked",
      BLOCKED_OUT_WITHOUT_IN: "OUT Without IN",
      BLOCKED_INACTIVE_PUNCH: "Inactive Account",
      BLOCKED_TEMP_EXIT: "Break/Exit Disabled"
    };
    const auditAll = cloud().auditLogs || [];
    let totalFailed = 0;
    for (let i = 0; i < auditAll.length; i++) {
      const a = auditAll[i];
      const act = String(a.Action || a.Event_Type || "").toUpperCase().trim();
      if (!failedReasonMap[act]) continue;
      const tsStr = String(a.Timestamp || "");
      const aDate = normDate(tsStr.slice(0, 10));
      if (aDate !== dateStr) continue;
      const bucket = ensureBucket(a.User || a.Emp_Code);
      if (!bucket) continue;
      const timeMatch = tsStr.match(/(\d{1,2}):(\d{2})/);
      let fmtTime = timeMatch ? `${timeMatch[1]}:${timeMatch[2]}` : "—";
      if (timeMatch) {
        const h24 = parseInt(timeMatch[1], 10);
        const m = timeMatch[2];
        const ap = h24 >= 12 ? "PM" : "AM";
        fmtTime = `${String(h24 % 12 || 12).padStart(2, "0")}:${m} ${ap}`;
      }
      const det = String(a.Details || "");
      const distMatch = det.match(/(\d+)\s*m/i);
      bucket.failedLogs.push({
        type: act.includes("OUT") && !act.includes("OUTSIDE") ? "OUT" : act.includes("IN") ? "IN" : "BLOCKED",
        time: fmtTime,
        sortMins: parseMinutesFromTimeStr(fmtTime) ?? 9999,
        status: "FAILED",
        reason: `${failedReasonMap[act]}${det ? " — " + det : ""}`,
        gps: distMatch ? `${distMatch[1]}m` : "—",
        photoUrl: ""
      });
      totalFailed++;
    }

    // If filtering a single employee who has 0 punches/fails, still show clean Absent row
    if (filterUpper !== "ALL" && !byEmp.has(filterUpper)) {
      const info = resolveEmp(filterUpper);
      byEmp.set(info.code, { code: info.code, name: info.name, rawLogs: [], failedLogs: [] });
    }

    // Build quick lookup for Holiday / Leave on selected date so absent rows show exact status
    const idxForDay = buildDayIndex();
    const isHolDay = idxForDay.holidayMap.has(dateStr);
    const isWkndDay = isWeekendDate(dateStr);
    const todayIso = todayStr();

    // Include ALL Active employees who have NO punch on dateStr as clear red "Absent" (or Holiday/Weekend/Leave) when viewing ALL staff!
    if (filterUpper === "ALL" && dateStr <= todayIso) {
      (cloud().employees || []).forEach(e => {
        if (String(e.Status || "Active").toLowerCase() !== "active") return;
        const code = String(e.Emp_Code || "").toUpperCase().trim();
        if (!code || byEmp.has(code)) return;
        byEmp.set(code, {
          code,
          name: properName(e.Full_Name || code),
          dept: normDept(e.Department || ""),
          rawLogs: [],
          failedLogs: []
        });
      });
    }

    const rows = [];
    const groupMap = new Map();
    let lateCount = 0;
    let flaggedStaffCount = 0;
    let failedStaffCount = 0;

    byEmp.forEach(bucket => {
      bucket.name = properName(bucket.name || bucket.code);
      bucket.dept = normDept(bucket.dept || (bucket.rawLogs[0] && bucket.rawLogs[0].Department) || "");
      const ins = [];
      const outs = [];
      const others = [];
      bucket.rawLogs.forEach(r => {
        const t = String(r.Type || r.Action || "").toUpperCase().trim();
        const mins = parseMinutesFromTimeStr(r.Time);
        const item = { raw: r, type: t || "PUNCH", time: String(r.Time || "—"), sortMins: mins ?? 9999 };
        if (t === "IN") ins.push(item);
        else if (t === "OUT") outs.push(item);
        else others.push(item);
      });
      ins.sort((a, b) => a.sortMins - b.sortMins);
      outs.sort((a, b) => a.sortMins - b.sortMins);

      const firstValidIn = ins.length ? ins[0] : null;
      const lastValidOut = outs.length ? outs[outs.length - 1] : null;
      const dupInCount = Math.max(0, ins.length - 1);
      const dupOutCount = Math.max(0, outs.length - 1);
      const dupCount = dupInCount + dupOutCount;

      let workMins = 0;
      let otMins = 0;
      if (firstValidIn && lastValidOut && firstValidIn.sortMins < 9999 && lastValidOut.sortMins < 9999 && lastValidOut.sortMins > firstValidIn.sortMins) {
        if (typeof global.computeDutyAndOt === "function") {
          const calc = global.computeDutyAndOt(firstValidIn.time, lastValidOut.time, s);
          workMins = calc.dutyMins;
          otMins = calc.otMins;
        } else {
          workMins = lastValidOut.sortMins - firstValidIn.sortMins;
        }
      }
      const dayHrs = workMins > 0 ? formatWorkHrsText(workMins) : "—";
      const otText = otMins > 0 ? `+${formatWorkHrsText(otMins)}` : "—";

      const isLate = Boolean(firstValidIn && isPunchLate(firstValidIn.raw));
      const isHalf = Boolean(firstValidIn && lastValidOut && workMins > 0 && workMins < halfDayHrs * 60);
      const hasApprovedLeave = idxForDay.leaveByDateEmp && idxForDay.leaveByDateEmp.has(`${dateStr}|${bucket.code}`);
      // Until OUT punch is recorded, show "Pending" — show final Present / Late / Half Day only after OUT!
      const status = !firstValidIn && !lastValidOut
        ? (isHolDay ? "Holiday" : hasApprovedLeave ? "On Leave" : isWkndDay ? "Weekend" : "Absent")
        : !lastValidOut
          ? "Pending"
          : isHalf
            ? "Half Day"
            : isLate
              ? "Late"
              : "Present";

      // Combined Timing column (passes firstValidIn.time so OUT checks 2h+ rule against working hours!)
      const timingParts = [];
      if (firstValidIn) {
        const tb = renderTimingBadge(firstValidIn.time, "IN");
        if (tb) timingParts.push(tb);
      }
      if (lastValidOut) {
        const tb = renderTimingBadge(lastValidOut.time, "OUT", firstValidIn ? firstValidIn.time : "");
        if (tb) timingParts.push(tb);
      }
      const timingHtml = timingParts.length ? timingParts.join(" <span style='color:#94a3b8;'>|</span> ") : "—";

      // Compact GPS column: IN: 12m | OUT: 25m
      const gpsFmt = it => {
        if (!it) return "";
        const d = it.raw.GPS_Dist_m ?? it.raw.Distance;
        return d !== undefined && d !== "" ? `${d}m` : "OK";
      };
      const gpsParts = [];
      if (firstValidIn) gpsParts.push(`IN: ${gpsFmt(firstValidIn)}`);
      if (lastValidOut) gpsParts.push(`OUT: ${gpsFmt(lastValidOut)}`);
      const gpsText = gpsParts.length ? gpsParts.join(" | ") : "—";

      // Build chronological drill-down attempts for View modal
      const attempts = [];
      ins.forEach((it, i) => {
        const r = it.raw;
        const d = Number(r.GPS_Dist_m ?? r.Distance);
        const rem = String(r.Remark || "");
        const mInfo = getManualSourceInfo(r);
        const reasons = [];
        if (i > 0) reasons.push("Duplicate IN");
        if (mInfo) reasons.push(mInfo.label);
        if (!mInfo && !Number.isNaN(d) && d > maxRadius) reasons.push(`Outside GPS (${d}m)`);
        if (!mInfo && selfieRequired && !r.Photo_URL) reasons.push("Missing Selfie");
        if (rem.includes("FACE_PENDING_APPROVAL")) reasons.push("Face Pending Approval");
        else if (rem.includes("FACE_REJECTED_BY_ADMIN")) reasons.push("Face Rejected");
        attempts.push({
          type: "IN",
          time: it.time,
          sortMins: it.sortMins,
          status: i === 0 ? "VALID" : "DUPLICATE",
          reason: reasons.length ? reasons.join(" • ") : (rem || "Verified"),
          gps: gpsFmt(it),
          photoUrl: safeUrl(r.Photo_URL)
        });
      });
      outs.forEach((it, i) => {
        const r = it.raw;
        const d = Number(r.GPS_Dist_m ?? r.Distance);
        const rem = String(r.Remark || "");
        const mInfo = getManualSourceInfo(r);
        const isLast = i === outs.length - 1;
        const reasons = [];
        if (!isLast) reasons.push("Earlier duplicate OUT");
        if (mInfo) reasons.push(mInfo.label);
        if (!mInfo && !Number.isNaN(d) && d > maxRadius) reasons.push(`Outside GPS (${d}m)`);
        if (!mInfo && selfieRequired && !r.Photo_URL) reasons.push("Missing Selfie");
        if (rem.includes("FACE_PENDING_APPROVAL")) reasons.push("Face Pending Approval");
        else if (rem.includes("FACE_REJECTED_BY_ADMIN")) reasons.push("Face Rejected");
        attempts.push({
          type: "OUT",
          time: it.time,
          sortMins: it.sortMins,
          status: isLast ? "VALID" : "DUPLICATE",
          reason: reasons.length ? reasons.join(" • ") : (rem || "Verified"),
          gps: gpsFmt(it),
          photoUrl: safeUrl(r.Photo_URL)
        });
      });
      others.forEach(it => {
        const r = it.raw;
        attempts.push({
          type: it.type,
          time: it.time,
          sortMins: it.sortMins,
          status: "INFO",
          reason: String(r.Remark || "Logged event"),
          gps: gpsFmt(it),
          photoUrl: safeUrl(r.Photo_URL)
        });
      });
      bucket.failedLogs.forEach(fl => attempts.push(fl));
      attempts.sort((a, b) => a.sortMins - b.sortMins);

      // Summary Flags / Verification column
      const badgeList = [];
      let flagCount = 0;
      let hasMissingSelfie = false;
      let hasOutsideGps = false;
      let hasFacePending = false;
      let manualLabel = "";
      bucket.rawLogs.forEach(r => {
        const mInfo = getManualSourceInfo(r);
        if (mInfo && !manualLabel) manualLabel = mInfo.label;
        const d = Number(r.GPS_Dist_m ?? r.Distance);
        if (!mInfo && !Number.isNaN(d) && d > maxRadius) hasOutsideGps = true;
        if (!mInfo && selfieRequired && !r.Photo_URL) hasMissingSelfie = true;
        if (String(r.Remark || "").includes("FACE_PENDING_APPROVAL")) hasFacePending = true;
      });
      if (hasOutsideGps) { badgeList.push(`<span class="adm-badge-danger">Outside GPS</span>`); flagCount++; }
      if (hasFacePending) { badgeList.push(`<span class="adm-badge-warn">Face Pending</span>`); flagCount++; }
      if (manualLabel) { badgeList.push(`<span class="pill ${manualLabel.includes("Admin") ? "pill-purple" : "pill-blue"}">${esc(manualLabel)}</span>`); }
      if (hasMissingSelfie) { badgeList.push(`<span class="adm-badge-warn">Missing Selfie</span>`); flagCount++; }
      if (dupCount > 0) badgeList.push(`<span class="adm-badge-warn">Duplicate (+${dupCount})</span>`);
      if (bucket.failedLogs.length > 0) badgeList.push(`<span class="adm-badge-danger">Failed (${bucket.failedLogs.length})</span>`);
      const flagsHtml = badgeList.length ? badgeList.join(" ") : (status === "Absent" ? `<span style="color:#94a3b8;font-size:.74rem;">No Punch</span>` : `<span class="adm-badge-ok">Verified</span>`);

      if (isLate) lateCount++;
      if (dupCount > 0 || flagCount > 0) flaggedStaffCount++;
      if (bucket.failedLogs.length > 0) failedStaffCount++;

      const row = {
        code: bucket.code,
        name: bucket.name,
        dept: bucket.dept || (bucket.rawLogs[0] && bucket.rawLogs[0].Department) || "",
        date: dateStr,
        status,
        isLate,
        inTime: firstValidIn ? firstValidIn.time : "",
        outTime: lastValidOut ? lastValidOut.time : "",
        timingHtml,
        dayHrs,
        otMins,
        otText,
        gpsText,
        flagsHtml,
        dupCount,
        flagCount,
        failedCount: bucket.failedLogs.length,
        validCount: (firstValidIn ? 1 : 0) + (lastValidOut ? 1 : 0),
        totalAttempts: attempts.length,
        attempts
      };
      rows.push(row);
      groupMap.set(row.code, row);
    });

    rows.sort((a, b) => a.code.localeCompare(b.code));
    return { rows, groupMap, rawCount, totalFailed, lateCount, flaggedStaffCount, failedStaffCount };
  }

  function openDayInspectorModal(empCode) {
    const code = String(empCode || "").toUpperCase();
    const g = ADMIN_STATE.dayInspectorGroups && ADMIN_STATE.dayInspectorGroups.get(code);
    const modal = document.getElementById("dayInspectorModal");
    const title = document.getElementById("diModalTitle");
    const sub = document.getElementById("diModalSub");
    const body = document.getElementById("diModalBody");
    if (!g || !modal || !body) return;

    if (title) title.textContent = `👤 ${g.name} (${g.code})`;
    if (sub) {
      sub.textContent = `Date: ${g.date} • Status: ${g.status} • Day Hrs: ${g.dayHrs} • Total Attempts: ${g.totalAttempts} (${g.validCount} Valid, ${g.dupCount} Duplicate, ${g.failedCount} Failed)`;
    }

    const tagCls = st => (st === "VALID" ? "pill-green" : st === "DUPLICATE" ? "pill-amber" : st === "FAILED" ? "pill-red" : "pill-blue");
    body.innerHTML = g.attempts.length === 0
      ? `<p style="font-size:.84rem;color:#64748b;padding:12px 0;">No punch attempts recorded on ${esc(g.date)}.</p>`
      : `
        <div class="table-wrap">
          <table style="min-width:600px;">
            <thead><tr><th>Type</th><th>Time</th><th>Status</th><th>Reason / Flags</th><th>GPS</th><th>Selfie</th></tr></thead>
            <tbody>
              ${g.attempts
                .map(a => `
                  <tr>
                    <td><span class="pill ${a.type === "IN" ? "pill-green" : a.type === "OUT" ? "pill-amber" : "pill-red"}">${esc(a.type)}</span></td>
                    <td><strong>${esc(a.time)}</strong></td>
                    <td><span class="pill ${tagCls(a.status)}">${esc(a.status)}</span></td>
                    <td style="font-size:.76rem;color:${a.status === "FAILED" ? "#b91c1c" : "#334155"};">${esc(a.reason)}</td>
                    <td style="white-space:nowrap;">${esc(a.gps)}</td>
                    <td>${a.photoUrl ? `<img src="${esc(a.photoUrl)}" class="avatar" style="width:38px;height:38px;border-radius:8px;cursor:pointer;" alt="${esc(g.name + " " + a.type + " " + a.time)}" title="Click to enlarge">` : "—"}</td>
                  </tr>
                `)
                .join("")}
            </tbody>
          </table>
        </div>
      `;
    modal.style.display = "flex";
  }

  async function submitAdminBackfillPunch() {
    const empCode = String(document.getElementById("bfEmp")?.value || "").trim().toUpperCase();
    const dateVal = String(document.getElementById("bfDate")?.value || "").trim();
    const typeVal = String(document.getElementById("bfType")?.value || "IN").trim().toUpperCase();
    const rawTime = String(document.getElementById("bfTime")?.value || "").trim();
    const remark = String(document.getElementById("bfRemark")?.value || "Admin manual backfill").trim();
    const fileInput = document.getElementById("bfPhoto");
    const statusEl = document.getElementById("bfStatusMsg");
    const btn = document.getElementById("bfSubmitBtn");

    if (!empCode || !dateVal || !rawTime) {
      return alert("Please select Staff, Date, and Time.");
    }
    const emp = findEmployeeSafe(empCode);
    const formattedTime = convert24To12Time(rawTime);

    let photoBase64 = "";
    if (fileInput && fileInput.files && fileInput.files[0] && typeof global.compressImageFile === "function") {
      try {
        photoBase64 = await global.compressImageFile(
          fileInput.files[0],
          420,
          0.72,
          `ADMIN • ${empCode} • ${dateVal} ${formattedTime}`
        );
      } catch (err) {
        return alert(`Photo error: ${err.message}`);
      }
    }

    if (btn) btn.disabled = true;
    if (statusEl) {
      statusEl.style.color = "#2563eb";
      statusEl.textContent = "⏳ Saving record to Google Cloud...";
    }

    const payload = {
      action: "ADMIN_ADD_ATTENDANCE",
      empId: empCode,
      empName: (emp && emp.Full_Name) || empCode,
      department: (emp && emp.Department) || "Staff",
      date: dateVal,
      time: formattedTime,
      type: typeVal,
      gps: "ADMIN_MANUAL",
      distance: 0,
      photoBase64,
      remark,
      source: "ADMIN_BACKFILL"
    };

    try {
      const res = await safePostCloud(payload, uniqueKey("ADMIN_BACKFILL"));
      if (!res.ok) {
        if (statusEl) {
          statusEl.style.color = "#dc2626";
          statusEl.textContent = `❌ Save failed: ${res.error || "Unknown server error"}`;
        }
        return;
      }

      if (!Array.isArray(cloud().attendance)) cloud().attendance = [];
      cloud().attendance.push({
        ID: "ATT-ADM-" + Date.now(),
        Date: dateVal,
        Emp_Code: empCode,
        Full_Name: payload.empName,
        Department: payload.department,
        Type: typeVal,
        Time: formattedTime,
        GPS_Dist_m: 0,
        GPS_Coords: "ADMIN_MANUAL",
        OT_Hours: 0,
        OT_Status: "",
        Photo_URL: res.photoUrl || photoBase64 || "",
        Source: "ADMIN_BACKFILL",
        Remark: remark
      });
      logLocalAudit("ADMIN_BACKFILL", `${empCode} ${dateVal} ${typeVal} ${formattedTime}`);
      notifyPopup(
        "✅ Backfill Record Saved!",
        `<p><strong>${esc(payload.empName)}</strong> (${esc(empCode)})</p>
         <p>Date: <strong>${esc(dateVal)}</strong> | ${esc(typeVal)} at <strong>${esc(formattedTime)}</strong> ${renderTimingBadge(formattedTime, typeVal)}</p>
         ${res.offline ? '<p style="color:#b45309;font-size:0.8rem;">Offline — queued safely.</p>' : '<p style="color:#15803d;font-size:0.8rem;">Synced to Google Sheet & all tabs updated!</p>'}`
      );
      renderAdminAll();
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  // ------------------------------------------------------------------------
  // 3. MODULE 2: APPROVALS & REGULARIZATION (4 LAYERS)
  // ------------------------------------------------------------------------
  function renderAdmApprovals() {
    const box = document.getElementById("page-adm-approvals");
    if (!box) return;

    const layer = ADMIN_STATE.layers.approvals;
    const tab = ADMIN_STATE.approvalTab;
    const q = ADMIN_STATE.approvalQuery.trim().toLowerCase();

    // Detect shifted Leaves rows (where Google Sheet missed To_Date -> Reason holds PENDING & Status holds Timestamp)
    const parseLeaveRow = l => {
      const fromD = normDate(l.From_Date || l.From) || String(l.From_Date || l.From || "").trim();
      let toD = normDate(l.To_Date || l.To) || String(l.To_Date || l.To || "").trim();
      let reason = String(l.Reason || "").trim();
      let status = String(l.Status || "").toUpperCase().trim();
      const rUpper = reason.toUpperCase();
      const isShifted =
        (rUpper === "PENDING" || rUpper === "APPROVED" || rUpper === "REJECTED" || rUpper === "CANCELLED") &&
        (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}/.test(status) || !status);
      if (isShifted) {
        reason = toD;
        toD = fromD;
        status = rUpper;
      }
      if (!toD) toD = fromD;
      if (!status) status = "PENDING";
      return { fromD, toD, reason, status, isShifted };
    };

    const normStatus = val => String(val || "PENDING").toUpperCase().trim();
    const filterList = (list, stFn, txtFn) =>
      list.filter(item => {
        const st = normStatus(stFn(item));
        if (tab !== "ALL" && st !== tab) return false;
        if (q && !txtFn(item).toLowerCase().includes(q)) return false;
        return true;
      });

    const allLeaves = (cloud().leaves || []).map((item, idx) => ({ item, idx, nl: parseLeaveRow(item) })).reverse();
    const allMissed = (cloud().missedPunch || []).map((item, idx) => ({ item, idx })).reverse();
    const allOt = (cloud().attendance || [])
      .map((item, idx) => ({ item, idx }))
      .filter(({ item }) => parseFloat(item.OT_Hours || 0) > 0 || String(item.OT_Status || "").toUpperCase().trim() === "PENDING")
      .reverse();
    const faceStatusOf = r => {
      const rem = String(r.Remark || "").toUpperCase();
      if (rem.includes("FACE_PENDING_APPROVAL")) return "PENDING";
      if (rem.includes("FACE_APPROVED_BY_ADMIN")) return "APPROVED";
      if (rem.includes("FACE_REJECTED_BY_ADMIN")) return "REJECTED";
      return "";
    };
    const allFace = (cloud().attendance || [])
      .map((item, idx) => ({ item, idx }))
      .filter(({ item }) => Boolean(faceStatusOf(item)))
      .reverse();

    const leaves = filterList(allLeaves, x => x.nl.status, x => `${x.item.Emp_Code || ""} ${x.item.Emp_Name || x.item.Full_Name || ""} ${x.nl.reason || ""}`);
    const missed = filterList(allMissed, x => x.item.Status, x => `${x.item.Emp_Code || ""} ${x.item.Emp_Name || ""} ${x.item.Reason || ""}`);
    const otLogs = filterList(allOt, x => x.item.OT_Status || "PENDING", x => `${x.item.Emp_Code || ""} ${x.item.Full_Name || x.item.Emp_Name || ""}`);
    const faceLogs = filterList(allFace, x => faceStatusOf(x.item), x => `${x.item.Emp_Code || ""} ${x.item.Full_Name || ""} ${x.item.Remark || ""}`);

    const pendLv = allLeaves.filter(x => x.nl.status === "PENDING").length;
    const pendMp = allMissed.filter(x => normStatus(x.item.Status) === "PENDING").length;
    const pendOt = allOt.filter(x => normStatus(x.item.OT_Status || "PENDING") === "PENDING").length;
    const pendFace = allFace.filter(x => faceStatusOf(x.item) === "PENDING").length;
    const hasShiftedLeaves = allLeaves.some(x => x.nl.isShifted);

    // Live per-status counts for the currently active queue!
    const activePool = layer === "leaves" ? allLeaves : layer === "missed" ? allMissed : layer === "ot" ? allOt : allFace;
    const activeStFn = x =>
      layer === "leaves"
        ? x.nl.status
        : layer === "ot"
          ? normStatus(x.item.OT_Status || "PENDING")
          : layer === "face"
            ? faceStatusOf(x.item)
            : normStatus(x.item.Status);
    const tabCounts = { PENDING: 0, ALL: activePool.length, APPROVED: 0, REJECTED: 0 };
    activePool.forEach(x => {
      const s = activeStFn(x);
      if (tabCounts[s] !== undefined) tabCounts[s]++;
    });
    const statusPill = st => (st === "APPROVED" ? "pill-green" : st === "REJECTED" ? "pill-red" : st === "CANCELLED" ? "pill-purple" : "pill-amber");

    let contentHtml = "";
    if (layer === "leaves") {
      contentHtml = `
        <div class="card">
          <div class="card-header">
            <span>📝 Leave Requests (${leaves.length})</span>
            ${pendLv > 1 ? `<button class="btn btn-green btn-sm" data-app-action="bulk-leaves">✔ Bulk Approve Pending (${pendLv})</button>` : ""}
          </div>
          ${
            leaves.length === 0
              ? `<p style="color:#64748b;font-size:0.85rem;">No leave applications found in "${esc(tab)}" filter.</p>`
              : `
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Code</th><th>Name</th><th>Type</th><th>Dates</th><th>Balance</th><th>Reason</th><th>Status</th><th>Action</th></tr></thead>
                    <tbody>
                      ${leaves
                        .map(({ item: l, idx, nl }) => {
                          const st = nl.status;
                          const fromD = nl.fromD;
                          const toD = nl.toD;
                          const emp = findEmployeeSafe(l.Emp_Code);
                          const bal = emp ? `PL:${emp.PL ?? 0} CL:${emp.CL ?? 0} SL:${emp.SL ?? 0}` : "-";
                          return `
                            <tr>
                              <td><strong>${esc(l.Emp_Code || "-")}</strong></td>
                              <td>${esc(l.Emp_Name || l.Full_Name || (emp && emp.Full_Name) || "-")}</td>
                              <td>${esc(l.Type || l.Leave_Type || "-")} <span class="pill pill-blue">${calcLeaveDays(fromD, toD)}d</span></td>
                              <td style="white-space:nowrap;">${esc(fromD || "-")} → ${esc(toD || "-")}</td>
                              <td style="font-size:0.74rem;color:#475569;white-space:nowrap;">${esc(bal)}</td>
                              <td>${esc(nl.reason || "-")}</td>
                              <td><span class="pill ${statusPill(st)}">${esc(st)}</span></td>
                              <td style="white-space:nowrap;">${st === "PENDING" ? `<button type="button" class="btn btn-green btn-sm" data-leave-idx="${idx}" data-status="APPROVED">Approve</button> <button type="button" class="btn btn-danger btn-sm" data-leave-idx="${idx}" data-status="REJECTED">Reject</button>` : `<span style="font-size:0.74rem;color:#64748b;">${st === "APPROVED" ? "✅ Approved" : st === "REJECTED" ? "❌ Rejected" : st === "CANCELLED" ? "↩️ Pulled Back" : esc(st)}</span>`}</td>
                            </tr>
                          `;
                        })
                        .join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>
      `;
    } else if (layer === "missed") {
      contentHtml = `
        <div class="card">
          <div class="card-header"><span>⏱️ Missed Punch Correction Requests (${missed.length})</span></div>
          ${
            missed.length === 0
              ? `<p style="color:#64748b;font-size:0.85rem;">No missed punch requests found in "${esc(tab)}" filter.</p>`
              : `
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Date</th><th>Code</th><th>Name</th><th>Type</th><th>Requested Time</th><th>Reason</th><th>Status</th><th>Action</th></tr></thead>
                    <tbody>
                      ${missed
                        .map(({ item: m, idx }) => {
                          const st = normStatus(m.Status);
                          const mDate = normDate(m.Date) || String(m.Date || "-");
                          return `
                            <tr>
                              <td style="white-space:nowrap;">${esc(mDate)}</td>
                              <td><strong>${esc(m.Emp_Code || "-")}</strong></td>
                              <td>${esc(m.Emp_Name || "-")}</td>
                              <td><span class="pill pill-blue">${esc(m.Type || "-")}</span></td>
                              <td><strong>${esc(m.Time || "-")}</strong></td>
                              <td>${esc(m.Reason || "-")}</td>
                              <td><span class="pill ${statusPill(st)}">${esc(st)}</span></td>
                              <td style="white-space:nowrap;">${st === "PENDING" ? `<button type="button" class="btn btn-green btn-sm" data-missed-idx="${idx}" data-status="APPROVED">Approve</button> <button type="button" class="btn btn-danger btn-sm" data-missed-idx="${idx}" data-status="REJECTED">Reject</button>` : `<span style="font-size:0.74rem;color:#64748b;">${st === "APPROVED" ? "✅ Done" : "❌ Rejected"}</span>`}</td>
                            </tr>
                          `;
                        })
                        .join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>
      `;
    } else if (layer === "ot") {
      contentHtml = `
        <div class="card">
          <div class="card-header"><span>⏳ Overtime (OT) Sanction Control (${otLogs.length})</span></div>
          ${
            otLogs.length === 0
              ? `<p style="color:#64748b;font-size:0.85rem;">No overtime records found in "${esc(tab)}" filter.</p>`
              : `
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Date</th><th>Code</th><th>Name</th><th>OT Hours</th><th>Status</th><th>Action</th></tr></thead>
                    <tbody>
                      ${otLogs
                        .map(({ item: r, idx }) => {
                          const st = normStatus(r.OT_Status);
                          const otDate = normDate(r.Date) || String(r.Date || "-");
                          return `
                            <tr>
                              <td style="white-space:nowrap;">${esc(otDate)}</td>
                              <td><strong>${esc(r.Emp_Code || "-")}</strong></td>
                              <td>${esc(r.Full_Name || r.Emp_Name || "-")}</td>
                              <td><strong>${esc(r.OT_Hours || 0)} hrs</strong></td>
                              <td><span class="pill ${statusPill(st)}">${esc(st)}</span></td>
                              <td style="white-space:nowrap;">${st === "PENDING" ? `<button type="button" class="btn btn-green btn-sm" data-ot-idx="${idx}" data-status="APPROVED">Approve</button> <button type="button" class="btn btn-danger btn-sm" data-ot-idx="${idx}" data-status="REJECTED">Reject</button>` : `<span style="font-size:0.74rem;color:#64748b;">${st === "APPROVED" ? "✅ Done" : "❌ Rejected"}</span>`}</td>
                            </tr>
                          `;
                        })
                        .join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>
      `;
    } else if (layer === "face") {
      contentHtml = `
        <div class="card">
          <div class="card-header"><span>🧑‍💼 AI Face Verification Reviews (${faceLogs.length})</span></div>
          ${
            faceLogs.length === 0
              ? `<p style="color:#64748b;font-size:0.85rem;">No face verification fallback records found in "${esc(tab)}" filter.</p>`
              : `
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Date / Time</th><th>Staff</th><th>Type</th><th>Selfie vs Profile</th><th>AI Note</th><th>Status</th><th>Action</th></tr></thead>
                    <tbody>
                      ${faceLogs
                        .map(({ item: r, idx }) => {
                          const st = faceStatusOf(r) || "PENDING";
                          const emp = findEmployeeSafe(r.Emp_Code);
                          const selfieUrl = safeUrl(r.Photo_URL);
                          const profUrl = emp ? safeUrl(emp.Photo_URL) : "";
                          return `
                            <tr>
                              <td><strong>${esc(r.Date || "-")}</strong><div style="font-size:0.72rem;color:#64748b;">${esc(r.Time || "-")}</div></td>
                              <td><strong>${esc(r.Emp_Code || "-")}</strong><div style="font-size:0.74rem;">${esc(r.Full_Name || "-")}</div></td>
                              <td><span class="pill pill-blue">${esc(r.Type || "-")}</span></td>
                              <td style="white-space:nowrap;">
                                ${selfieUrl ? `<img src="${esc(selfieUrl)}" alt="Selfie" style="width:44px;height:44px;object-fit:cover;border-radius:8px;border:2px solid #f59e0b;cursor:pointer;margin-right:4px;" data-adm-photo="${esc(selfieUrl)}" title="Live Selfie">` : `<span style="font-size:0.7rem;color:#94a3b8;">No selfie</span>`}
                                ${profUrl ? `<img src="${esc(profUrl)}" alt="Profile" style="width:44px;height:44px;object-fit:cover;border-radius:8px;border:2px solid #10b981;cursor:pointer;" data-adm-photo="${esc(profUrl)}" title="Profile Photo">` : `<span style="font-size:0.7rem;color:#94a3b8;">No ref</span>`}
                              </td>
                              <td style="font-size:0.72rem;color:#475569;">${esc(r.Remark || "-")}</td>
                              <td><span class="pill ${statusPill(st)}">${esc(st)}</span></td>
                              <td>${st === "PENDING" ? `<button class="btn btn-green btn-sm" data-face-idx="${idx}" data-status="APPROVED">Approve</button> <button class="btn btn-danger btn-sm" data-face-idx="${idx}" data-status="REJECTED">Reject</button>` : `<span style="font-size:0.74rem;color:#64748b;">Decided</span>`}</td>
                            </tr>
                          `;
                        })
                        .join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>
      `;
    } else {
      const appLv = allLeaves.filter(x => String(x.item.Status || "").toUpperCase() === "APPROVED").length;
      const rejLv = allLeaves.filter(x => String(x.item.Status || "").toUpperCase() === "REJECTED").length;
      const totalOtHrs = allOt
        .filter(x => String(x.item.OT_Status || "").toUpperCase() === "APPROVED")
        .reduce((acc, x) => acc + (parseFloat(x.item.OT_Hours || 0) || 0), 0);
      contentHtml = `
        <div class="stats-row">
          <div class="stat-card" style="border-left-color:var(--green);"><h3>${appLv}</h3><p>Total Approved Leaves</p></div>
          <div class="stat-card" style="border-left-color:var(--danger);"><h3>${rejLv}</h3><p>Rejected Leaves</p></div>
          <div class="stat-card" style="border-left-color:var(--amber);"><h3>${pendMp}</h3><p>Pending Missed Punches</p></div>
          <div class="stat-card" style="border-left-color:var(--blue);"><h3>${totalOtHrs.toFixed(1)}h</h3><p>Sanctioned OT Hours</p></div>
        </div>
      `;
    }

    const totalPendingAll = pendLv + pendMp + pendOt + pendFace;
    box.innerHTML = `
      ${
        totalPendingAll > 0
          ? `<div class="card" style="background:linear-gradient(90deg,#fff7ed,#fef3c7);border:1.5px solid #f59e0b;color:#92400e;padding:10px 14px;margin-bottom:12px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
              <span style="font-weight:800;font-size:0.86rem;">🔔 ${totalPendingAll} Pending Request(s) waiting for Admin action:
                ${pendLv > 0 ? `<strong>${pendLv} Leave</strong> • ` : ""}
                ${pendMp > 0 ? `<strong>${pendMp} Missed Punch</strong> • ` : ""}
                ${pendOt > 0 ? `<strong>${pendOt} OT</strong> • ` : ""}
                ${pendFace > 0 ? `<strong>${pendFace} Face Review</strong>` : ""}
              </span>
            </div>`
          : ""
      }
      ${
        hasShiftedLeaves
          ? `<div class="card" style="background:#fef2f2;border:1.5px solid #ef4444;color:#991b1b;padding:10px 14px;margin-bottom:12px;font-size:0.82rem;font-weight:700;">
              ⚠️ Your Google Sheet <strong>Leaves</strong> tab is missing the <strong>To_Date</strong> column (columns shifted left). Run <em>🏫 Gurukul Payroll → 📝 Repair Leaves Sheet</em> once in Google Sheets to permanently fix it! (Shown properly below using auto-recovery.)
            </div>`
          : ""
      }
      ${renderLayerBar("approvals", [
        { id: "leaves", label: `📝 Leaves (${pendLv})` },
        { id: "missed", label: `⏱️ Missed Punch (${pendMp})` },
        { id: "ot", label: `⏳ Overtime (${pendOt})` },
        { id: "face", label: `🧑‍💼 Face Review (${pendFace})` }
      ])}
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
          <div class="adm-tabs" style="margin:0;">
            ${["PENDING", "ALL", "APPROVED", "REJECTED"]
              .map(t => `<button type="button" class="adm-tab ${tab === t ? "active" : ""}" data-app-tab="${t}">${t} (${tabCounts[t] ?? 0})</button>`)
              .join("")}
          </div>
          <button type="button" class="btn btn-dark btn-sm" id="appSyncBtn">🔄 Refresh</button>
        </div>
        <div class="adm-toolbar" style="margin-bottom:0;">
          <input id="appSearch" placeholder="🔍 Search Employee Code, Name or Reason..." value="${esc(ADMIN_STATE.approvalQuery)}">
        </div>
      </div>
      ${contentHtml}
    `;

    box.onclick = async e => {
      const layerBtn = e.target.closest("[data-set-layer]");
      if (layerBtn) {
        const [mod, id] = layerBtn.getAttribute("data-set-layer").split(":");
        ADMIN_STATE.layers[mod] = id;
        renderAdmApprovals();
        return;
      }
      const tabBtn = e.target.closest("[data-app-tab]");
      if (tabBtn) {
        ADMIN_STATE.approvalTab = tabBtn.getAttribute("data-app-tab");
        renderAdmApprovals();
        return;
      }
      if (e.target.closest("[data-app-action='bulk-leaves']")) {
        await bulkApprovePendingLeaves();
        return;
      }
      const lvBtn = e.target.closest("[data-leave-idx]");
      if (lvBtn) {
        const item = (cloud().leaves || [])[Number(lvBtn.getAttribute("data-leave-idx"))];
        if (item) await decideLeave(item.Emp_Code, item.From_Date || item.From, lvBtn.getAttribute("data-status"), item);
        return;
      }
      const mpBtn = e.target.closest("[data-missed-idx]");
      if (mpBtn) {
        const item = (cloud().missedPunch || [])[Number(mpBtn.getAttribute("data-missed-idx"))];
        if (item) await decideMissedPunch(item, mpBtn.getAttribute("data-status"));
        return;
      }
      const otBtn = e.target.closest("[data-ot-idx]");
      if (otBtn) {
        const item = (cloud().attendance || [])[Number(otBtn.getAttribute("data-ot-idx"))];
        if (item) await decideOT(item.Emp_Code, item.Date, otBtn.getAttribute("data-status"), item);
        return;
      }
      const faceBtn = e.target.closest("[data-face-idx]");
      if (faceBtn) {
        const item = (cloud().attendance || [])[Number(faceBtn.getAttribute("data-face-idx"))];
        if (item) await decideFaceApproval(item, faceBtn.getAttribute("data-status"));
        return;
      }
      const photoImg = e.target.closest("[data-adm-photo]");
      if (photoImg && typeof global.viewPhoto === "function") {
        global.viewPhoto(photoImg.getAttribute("data-adm-photo"));
      }
    };

    document.getElementById("appSyncBtn")?.addEventListener("click", () => {
      if (typeof global.syncAllData === "function") global.syncAllData(true);
    });
    const searchEl = document.getElementById("appSearch");
    if (searchEl) {
      searchEl.addEventListener("input", ev => {
        ADMIN_STATE.approvalQuery = ev.target.value;
        renderAdmApprovals();
        restoreInputFocus("appSearch");
      });
    }
  }

  async function decideLeave(empId, fromDate, status, leaveObj) {
    const cleanFrom = normDate(fromDate) || String(fromDate || "");
    const target =
      leaveObj ||
      (cloud().leaves || []).find(
        l => String(l.Emp_Code || "").toUpperCase().trim() === String(empId || "").toUpperCase().trim() && normDate(l.From_Date || l.From) === cleanFrom
      );
    const leaveId = target && target.Leave_ID ? String(target.Leave_ID).trim() : "";
    const prevStatus = target ? target.Status : "";
    const lvType = target ? String(target.Type || target.Leave_Type || "CL").toUpperCase().trim() : "CL";
    const toD = target ? (normDate(target.To_Date || target.To) || cleanFrom) : cleanFrom;
    const days = calcLeaveDays(cleanFrom, toD);
    const emp = findEmployeeSafe(empId);
    const prevBal = emp && (lvType === "PL" || lvType === "CL" || lvType === "SL") ? Number(emp[lvType] ?? 0) : null;

    // Instant optimistic update + immediate local leave balance deduction!
    if (target) target.Status = status;
    if (status === "APPROVED" && prevBal !== null && String(prevStatus || "").toUpperCase().trim() !== "APPROVED") {
      emp[lvType] = Math.max(0, prevBal - days);
    }
    if (typeof global.saveCloudCache === "function") global.saveCloudCache();
    renderAdmApprovals();
    renderAdmDashboard();
    notifyToast(`⏳ Saving leave ${status}...`);

    const res = await safePostCloud(
      { action: "UPDATE_LEAVE_STATUS", leaveId, empId, fromDate: cleanFrom, status },
      uniqueKey(`LV_${empId}_${leaveId || cleanFrom}_${status}`),
      false
    );
    if (res.ok) {
      logLocalAudit("LEAVE_" + status, `${empId} (${cleanFrom})`);
      notifyToast(status === "APPROVED" ? `✅ Leave APPROVED (${lvType}${days > 0 && lvType !== "LWP" ? ` -${days}d` : ""})` : `❌ Leave REJECTED for ${empId}.`);
      renderAdmStaff();
    } else {
      if (target) target.Status = prevStatus;
      if (prevBal !== null) emp[lvType] = prevBal;
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      renderAdmApprovals();
      renderAdmDashboard();
      notifyToast(`❌ Failed to update leave: ${res.error || "Unknown error"}`);
    }
  }

  async function bulkApprovePendingLeaves() {
    const pending = (cloud().leaves || []).filter(l => String(l.Status || "PENDING").toUpperCase().trim() === "PENDING");
    if (pending.length === 0) return;
    const ok = await confirmCriticalAction("Bulk Approve Leaves", `Approve all ${pending.length} pending leave applications?`, false);
    if (!ok) return;

    let success = 0;
    for (const l of pending) {
      const fromDate = normDate(l.From_Date || l.From) || "";
      const toDate = normDate(l.To_Date || l.To) || fromDate;
      const leaveId = l.Leave_ID ? String(l.Leave_ID).trim() : "";
      const res = await safePostCloud(
        { action: "UPDATE_LEAVE_STATUS", leaveId, empId: l.Emp_Code, fromDate, status: "APPROVED" },
        uniqueKey(`LV_BULK_${l.Emp_Code}_${leaveId || fromDate}`),
        false
      );
      if (res.ok) {
        l.Status = "APPROVED";
        const lvType = String(l.Type || l.Leave_Type || "CL").toUpperCase().trim();
        const emp = findEmployeeSafe(l.Emp_Code);
        if (emp && (lvType === "PL" || lvType === "CL" || lvType === "SL")) {
          emp[lvType] = Math.max(0, Number(emp[lvType] ?? 0) - calcLeaveDays(fromDate, toDate));
        }
        success++;
      }
    }
    if (typeof global.saveCloudCache === "function") global.saveCloudCache();
    logLocalAudit("BULK_LEAVE_APPROVE", `Approved ${success}/${pending.length} pending leaves`);
    notifyToast(`✅ Bulk approved ${success} of ${pending.length} leaves.`);
    renderAdmApprovals();
    renderAdmDashboard();
    renderAdmStaff();
  }

  async function decideMissedPunch(missedObj, status) {
    if (!missedObj) return;
    const reqId = missedObj.Req_ID ? String(missedObj.Req_ID).trim() : "";
    const mDate = normDate(missedObj.Date) || String(missedObj.Date || "");
    const prevStatus = missedObj.Status;

    // Instant optimistic update
    missedObj.Status = status;
    let addedLocalAtt = null;
    if (status === "APPROVED" && String(prevStatus || "").toUpperCase().trim() !== "APPROVED") {
      if (!Array.isArray(cloud().attendance)) cloud().attendance = [];
      const emp = findEmployeeSafe(missedObj.Emp_Code);
      addedLocalAtt = {
        ID: `ATT-MP-LOCAL-${Date.now()}`,
        Date: mDate,
        Emp_Code: missedObj.Emp_Code,
        Full_Name: missedObj.Emp_Name || (emp && emp.Full_Name) || missedObj.Emp_Code,
        Department: (emp && emp.Department) || "Staff",
        Type: String(missedObj.Type || "IN").toUpperCase().trim(),
        Time: String(missedObj.Time || "").replace(/^'/, "").trim(),
        GPS_Dist_m: 0,
        GPS_Coords: "REGULARIZED",
        Source: "MISSED_PUNCH_APPROVED",
        Remark: `Regularized: ${missedObj.Reason || ""}`
      };
      cloud().attendance.push(addedLocalAtt);
    }
    if (typeof global.saveCloudCache === "function") global.saveCloudCache();
    renderAdmApprovals();
    renderAdmDashboard();
    notifyToast(`⏳ Saving missed punch ${status}...`);

    const res = await safePostCloud(
      {
        action: "UPDATE_MISSED_PUNCH_STATUS",
        reqId,
        empId: missedObj.Emp_Code,
        date: mDate,
        type: missedObj.Type,
        time: missedObj.Time,
        status
      },
      uniqueKey(`MP_${missedObj.Emp_Code}_${reqId || mDate}_${status}`),
      false
    );
    if (res.ok) {
      if (addedLocalAtt && res.data && res.data.attId) addedLocalAtt.ID = res.data.attId;
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      logLocalAudit("MISSED_PUNCH_" + status, `${missedObj.Emp_Code} on ${mDate} (${missedObj.Type} ${missedObj.Time})`);
      notifyToast(status === "APPROVED" ? `✅ Missed Punch APPROVED & added to attendance!` : `❌ Missed Punch REJECTED.`);
    } else {
      missedObj.Status = prevStatus;
      if (addedLocalAtt) {
        cloud().attendance = (cloud().attendance || []).filter(r => r !== addedLocalAtt);
      }
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      renderAdmApprovals();
      renderAdmDashboard();
      notifyToast(`❌ Failed to update Missed Punch: ${res.error || "Unknown error"}`);
    }
  }

  async function decideOT(empId, date, status, rowObj) {
    const target =
      rowObj ||
      (cloud().attendance || []).find(r => String(r.Emp_Code || "") === String(empId || "") && String(r.Date || "") === String(date || ""));
    const prevStatus = target ? target.OT_Status : "";
    const rowId = target && target.ID ? String(target.ID).trim() : "";

    // Instant 1-click optimistic update (feels instant; rolls back only if server fails!)
    if (target) target.OT_Status = status;
    if (typeof global.saveCloudCache === "function") global.saveCloudCache();
    renderAdmApprovals();
    renderAdmDashboard();
    notifyToast(`⏳ Saving OT ${status}...`);

    const res = await safePostCloud(
      { action: "UPDATE_OT_STATUS", rowId, empId, date, status },
      uniqueKey(`OT_${empId}_${rowId || date}_${status}`),
      false
    );
    if (res.ok) {
      logLocalAudit("OT_" + status, `${empId} on ${date}${rowId ? " (" + rowId + ")" : ""}`);
      notifyToast(`✅ Overtime marked as ${status}.`);
    } else {
      if (target) target.OT_Status = prevStatus;
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      renderAdmApprovals();
      renderAdmDashboard();
      notifyToast(`❌ Failed to update OT: ${res.error || "Unknown error"}`);
    }
  }

  async function decideFaceApproval(rowObj, status) {
    if (!rowObj) return;
    const rowId = String(rowObj.ID || "").trim();
    const prevRemark = String(rowObj.Remark || "");
    const replacement = status === "APPROVED" ? "FACE_APPROVED_BY_ADMIN" : "FACE_REJECTED_BY_ADMIN";
    const nextRemark = prevRemark.includes("FACE_PENDING_APPROVAL")
      ? prevRemark.replace(/FACE_PENDING_APPROVAL/g, replacement)
      : (prevRemark ? `${prevRemark} | ${replacement}` : replacement);
    rowObj.Remark = nextRemark;
    if (typeof global.saveCloudCache === "function") global.saveCloudCache();
    renderAdmApprovals();
    notifyToast(`⏳ Saving face review ${status}...`);

    const res = await safePostCloud(
      { action: "UPDATE_FACE_APPROVAL", rowId, empId: rowObj.Emp_Code, status },
      uniqueKey(`FACE_${rowId || rowObj.Emp_Code}_${status}`),
      false
    );
    if (res.ok) {
      logLocalAudit("FACE_" + status, `${rowObj.Emp_Code} (${rowId || rowObj.Date})`);
      notifyToast(`✅ Face verification marked as ${status}.`);
    } else {
      rowObj.Remark = prevRemark;
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      renderAdmApprovals();
      notifyToast(`❌ Failed to update face approval: ${res.error || "Unknown error"}`);
    }
  }

  // ------------------------------------------------------------------------
  // 4. MODULE 3: STAFF MASTER & LIFECYCLE (4 LAYERS)
  // ------------------------------------------------------------------------
  function generateStrongPin(len = 4) {
    const buf = new Uint32Array(len);
    if (global.crypto && global.crypto.getRandomValues) global.crypto.getRandomValues(buf);
    else for (let i = 0; i < len; i++) buf[i] = Math.floor(Math.random() * 10);
    let pin = "";
    for (let i = 0; i < len; i++) pin += String(buf[i] % 10);
    return WEAK_PINS.has(pin) ? generateStrongPin(len) : pin;
  }

  function renderAdmStaff() {
    const box = document.getElementById("page-adm-staff");
    if (!box) return;

    const layer = ADMIN_STATE.layers.staff;
    const emps = cloud().employees || [];
    const depts = getDepartments();
    const q = ADMIN_STATE.staffQuery.trim().toLowerCase();

    const filtered = emps.filter(e => {
      if (ADMIN_STATE.staffDept !== "ALL" && String(e.Department || "") !== ADMIN_STATE.staffDept) return false;
      if (ADMIN_STATE.staffStatus !== "ALL" && String(e.Status || "Active").toLowerCase() !== ADMIN_STATE.staffStatus.toLowerCase()) return false;
      if (q && !`${e.Emp_Code || ""} ${e.Full_Name || ""} ${e.Department || ""} ${e.Mobile || ""}`.toLowerCase().includes(q)) return false;
      return true;
    });

    const weakList = emps.filter(e => String(e.Status || "Active").toLowerCase() === "active" && WEAK_PINS.has(String(e.PIN || "")));
    const adminList = emps.filter(e => String(e.Role || "").toLowerCase() === "admin");
    const activeCount = emps.filter(e => String(e.Status || "Active").toLowerCase() === "active").length;
    const inactiveCount = emps.length - activeCount;
    const deviceLockList = cloud().deviceLocks || [];
    const editingCode = String(ADMIN_STATE.editingEmpCode || "").toUpperCase();
    const editingEmp = editingCode ? findEmployeeSafe(editingCode) : null;

    let contentHtml = "";
    if (layer === "directory") {
      contentHtml = `
        <div class="card">
          <div class="card-header">
            <span>👥 Staff Directory (${filtered.length} shown)</span>
            <button type="button" class="btn btn-primary btn-sm" id="stGoAddBtn">➕ Add New Staff</button>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">
            <button type="button" class="btn ${ADMIN_STATE.staffStatus === "Active" ? "btn-green" : "btn-outline"} btn-sm" data-st-quick="Active">✅ Active (${activeCount})</button>
            <button type="button" class="btn ${ADMIN_STATE.staffStatus === "Inactive" ? "btn-danger" : "btn-outline"} btn-sm" data-st-quick="Inactive">🚫 Inactive (${inactiveCount})</button>
            <button type="button" class="btn ${ADMIN_STATE.staffStatus === "ALL" ? "btn-dark" : "btn-outline"} btn-sm" data-st-quick="ALL">All (${emps.length})</button>
          </div>
          <div class="adm-toolbar">
            <input id="stSearch" placeholder="🔍 Search Code, Name, Dept, Mobile..." value="${esc(ADMIN_STATE.staffQuery)}">
            <select id="stDeptFilter">
              <option value="ALL">All Departments</option>
              ${depts.map(d => `<option value="${esc(d)}" ${ADMIN_STATE.staffDept === d ? "selected" : ""}>${esc(d)}</option>`).join("")}
            </select>
            <select id="stStatusFilter">
              <option value="ALL" ${ADMIN_STATE.staffStatus === "ALL" ? "selected" : ""}>All Status (${emps.length})</option>
              <option value="Active" ${ADMIN_STATE.staffStatus === "Active" ? "selected" : ""}>Active (${activeCount})</option>
              <option value="Inactive" ${ADMIN_STATE.staffStatus === "Inactive" ? "selected" : ""}>Inactive (${inactiveCount})</option>
            </select>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Photo</th><th>Code & Name</th><th>Department / Mobile</th><th>Role & Status</th><th>Leave Balance</th><th>Actions</th></tr></thead>
              <tbody>
                ${
                  filtered.length === 0
                    ? `<tr><td colspan="6" style="text-align:center;color:#64748b;">No matching staff members found.</td></tr>`
                    : filtered
                        .map(e => {
                          const pUrl = safeUrl(e.Photo_URL);
                          const initial = esc(String(e.Full_Name || "S")[0]).toUpperCase();
                          const isActive = String(e.Status || "Active").toLowerCase() === "active";
                          const isWeak = isActive && WEAK_PINS.has(String(e.PIN || ""));
                          const absBlk = isActive && typeof global.checkConsecutiveAbsenceBlock === "function" ? global.checkConsecutiveAbsenceBlock(e.Emp_Code, todayStr()) : { blocked: false };
                          return `
                            <tr ${!isActive ? `style="opacity:0.65;background:#f8fafc;"` : ""}>
                              <td>${pUrl ? `<img src="${esc(pUrl)}" class="avatar" style="cursor:pointer;" alt="${esc(e.Full_Name || e.Emp_Code)}" title="Click to view photo">` : `<div class="avatar">${initial}</div>`}</td>
                              <td>
                                <a href="javascript:void(0)" data-staff-detail="${esc(e.Emp_Code)}" style="color:var(--navy);font-weight:900;text-decoration:underline;text-decoration-color:rgba(185,28,28,0.35);cursor:pointer;">${esc(e.Emp_Code)}</a><br>
                                <a href="javascript:void(0)" data-staff-detail="${esc(e.Emp_Code)}" style="font-size:0.8rem;color:#334155;text-decoration:none;cursor:pointer;">${esc(e.Full_Name || "-")}</a>
                              </td>
                              <td>${esc(e.Department || "-")}<br><span style="font-size:0.72rem;color:#64748b;">${esc(e.Mobile || "-")}</span></td>
                              <td>
                                <span class="pill pill-blue">${esc(e.Role || "Staff")}</span>
                                <span class="pill ${isActive ? "pill-green" : "pill-red"}">${esc(e.Status || "Active")}</span>
                                ${absBlk.blocked ? `<br><span class="adm-badge-danger">🚫 Blocked (${absBlk.absentDays}d Absent)</span>` : ""}
                                ${isWeak ? `<br><span class="adm-badge-warn">Weak PIN</span>` : ""}
                              </td>
                              <td><span class="pill pill-blue">PL:${esc(e.PL ?? 0)} CL:${esc(e.CL ?? 0)} SL:${esc(e.SL ?? 0)}</span></td>
                              <td style="white-space:nowrap;">
                                ${absBlk.blocked ? `<button type="button" class="btn btn-green btn-sm" data-staff-unblock="${esc(e.Emp_Code)}">🔓 Unblock</button>` : ""}
                                <button type="button" class="btn btn-outline btn-sm" data-staff-edit="${esc(e.Emp_Code)}">✏️ Edit</button>
                                <button type="button" class="btn ${isActive ? "btn-amber" : "btn-green"} btn-sm" data-staff-toggle-status="${esc(e.Emp_Code)}" data-next-status="${isActive ? "Inactive" : "Active"}">${isActive ? "Deactivate" : "Activate"}</button>
                                <button type="button" class="btn btn-outline btn-sm" data-staff-cal="${esc(e.Emp_Code)}" title="Calendar">📆</button>
                              </td>
                            </tr>
                          `;
                        })
                        .join("")
                }
              </tbody>
            </table>
          </div>
        </div>
      `;
    } else if (layer === "form") {
      const editIsActive = editingEmp ? String(editingEmp.Status || "Active").toLowerCase() === "active" : true;
      contentHtml = `
        <div class="card" style="max-width:740px;">
          <div class="card-header">
            <span>${editingEmp ? `✏️ Edit Staff: ${esc(editingEmp.Full_Name || editingEmp.Emp_Code)} (${esc(editingEmp.Emp_Code)})` : "➕ Add New Staff Member"}</span>
            <button type="button" class="btn btn-outline btn-sm" id="stClearBtn">${editingEmp ? "➕ Switch to New" : "🧹 Clear Form"}</button>
          </div>
          <div class="row-2">
            <div>
              <label>Employee Code * ${editingEmp ? `<span style="font-size:0.7rem;color:#64748b;">(Locked while editing)</span>` : ""}</label>
              <input id="stCode" placeholder="Example: EMP102" ${editingEmp ? `readonly style="background:#f1f5f9;font-weight:800;cursor:not-allowed;"` : ""}>
            </div>
            <div><label>Full Name *</label><input id="stName" placeholder="Employee full name"></div>
          </div>
          <div class="row-2">
            <div><label>Department</label><input id="stDept" placeholder="Teaching / Admin / Accounts"></div>
            <div><label>Mobile Number (10 digits)</label><input id="stMob" maxlength="10" inputmode="numeric" placeholder="9876543210"></div>
          </div>
          <label>Email Address <span style="font-size:0.7rem;color:#64748b;">(Optional — for free auto absent email alerts)</span></label>
          <input id="stEmail" type="email" placeholder="example@school.org">
          <div class="row-3">
            <div>
              <label>Security PIN (4-6 digits) *</label>
              <div style="display:flex;gap:4px;">
                <input id="stPin" type="password" inputmode="numeric" maxlength="6" placeholder="Strong PIN" style="flex:1;">
                <button type="button" class="btn btn-outline btn-sm" id="stTogglePin" title="Show/Hide PIN">👁️</button>
                <button type="button" class="btn btn-outline btn-sm" id="stGenPin" title="Generate Strong PIN">🎲</button>
              </div>
            </div>
            <div><label>Role</label><select id="stRole"><option value="Staff">Staff</option><option value="Admin">Admin</option></select></div>
            <div><label>Account Status</label><select id="stStatus"><option value="Active">Active</option><option value="Inactive">Inactive</option></select></div>
          </div>
          <div class="row-3">
            <div><label>PL Quota</label><input id="stPL" type="number" min="0" value="15"></div>
            <div><label>CL Quota</label><input id="stCL" type="number" min="0" value="8"></div>
            <div><label>SL Quota</label><input id="stSL" type="number" min="0" value="6"></div>
          </div>
          <label>Employee Photo (Max 5MB, PNG/JPEG/WEBP — click photo to enlarge)</label>
          <div style="display:flex;align-items:center;gap:12px;margin:6px 0 12px;flex-wrap:wrap;">
            <img id="stPhotoPreview" src="" alt="Profile Photo Preview" style="display:none;width:72px;height:72px;border-radius:14px;object-fit:cover;border:2px solid #cbd5e1;cursor:pointer;" title="Click to enlarge photo" />
            <input id="stPhoto" type="file" accept="image/png,image/jpeg,image/webp" style="flex:1;min-width:180px;margin:0;">
          </div>
          <button type="button" class="btn btn-primary btn-block" id="stSaveBtn">${editingEmp ? "💾 Update Staff Profile" : "➕ Add Staff Member"}</button>
          ${
            editingEmp
              ? `
                <div style="margin-top:16px;padding-top:14px;border-top:1.5px dashed #fecaca;">
                  <div style="font-size:0.78rem;font-weight:800;color:#991b1b;margin-bottom:8px;">⚠️ Account Status &amp; Removal Controls</div>
                  <div class="row-3">
                    <button type="button" class="btn ${editIsActive ? "btn-amber" : "btn-green"} btn-sm" id="stFormToggleStatusBtn">${editIsActive ? "🚫 Deactivate Staff" : "🔄 Reactivate Staff"}</button>
                    <button type="button" class="btn btn-outline btn-sm" id="stFormResetDevBtn">🔓 Reset Device Lock</button>
                    <button type="button" class="btn btn-danger btn-sm" id="stDeleteBtn">🗑️ Delete Permanently</button>
                  </div>
                </div>
              `
              : ""
          }
        </div>
      `;
    } else if (layer === "quotas") {
      contentHtml = `
        <div class="card">
          <div class="card-header"><span>📊 Leave Quota &amp; Balance Overview</span></div>
          <div style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;padding:12px;margin-bottom:12px;">
            <div style="font-size:0.8rem;font-weight:800;color:var(--navy);margin-bottom:8px;">⚡ Set Leave Quota for All Active Staff (${activeCount})</div>
            <div class="row-3" style="align-items:end;">
              <div><label>PL</label><input id="bqPL" type="number" min="0" value="15" style="margin:0;"></div>
              <div><label>CL</label><input id="bqCL" type="number" min="0" value="8" style="margin:0;"></div>
              <div><label>SL</label><input id="bqSL" type="number" min="0" value="6" style="margin:0;"></div>
            </div>
            <button type="button" class="btn btn-primary btn-sm" id="bqApplyBtn" style="margin-top:8px;">✅ Apply to All Active Staff</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Code</th><th>Name</th><th>Department</th><th>Status</th><th>PL</th><th>CL</th><th>SL</th><th>Total</th><th>Quick Edit</th></tr></thead>
              <tbody>
                ${emps
                  .map(e => {
                    const pl = Number(e.PL ?? 0);
                    const cl = Number(e.CL ?? 0);
                    const sl = Number(e.SL ?? 0);
                    const isAct = String(e.Status || "Active").toLowerCase() === "active";
                    return `
                      <tr ${!isAct ? `style="opacity:0.6;"` : ""}>
                        <td><strong>${esc(e.Emp_Code)}</strong></td>
                        <td>${esc(e.Full_Name || "-")}</td>
                        <td>${esc(e.Department || "-")}</td>
                        <td><span class="pill ${isAct ? "pill-green" : "pill-red"}">${esc(e.Status || "Active")}</span></td>
                        <td>${pl}</td><td>${cl}</td><td>${sl}</td>
                        <td><strong>${pl + cl + sl}</strong></td>
                        <td><button type="button" class="btn btn-outline btn-sm" data-staff-edit="${esc(e.Emp_Code)}">Adjust</button></td>
                      </tr>
                    `;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>
        </div>
      `;
    } else if (layer === "security") {
      contentHtml = `
        <div class="grid-2">
          <div class="card">
            <div class="card-header"><span>⚠️ Weak / Default PIN Scanner (${weakList.length})</span></div>
            ${
              weakList.length === 0
                ? `<p style="color:#16a34a;font-size:0.84rem;font-weight:700;">✅ All active staff members have non-trivial PINs.</p>`
                : `
                  <div class="table-wrap">
                    <table style="min-width:100%;">
                      <thead><tr><th>Code</th><th>Name</th><th>Action</th></tr></thead>
                      <tbody>
                        ${weakList.map(e => `<tr><td><strong>${esc(e.Emp_Code)}</strong></td><td>${esc(e.Full_Name || "-")}</td><td><button class="btn btn-outline btn-sm" data-staff-edit="${esc(e.Emp_Code)}">Fix PIN</button></td></tr>`).join("")}
                      </tbody>
                    </table>
                  </div>
                `
            }
          </div>
          <div class="card">
            <div class="card-header"><span>👑 Admin Privilege Roster (${adminList.length})</span></div>
            <div class="table-wrap">
              <table style="min-width:100%;">
                <thead><tr><th>Code</th><th>Name</th><th>Status</th></tr></thead>
                <tbody>
                  ${adminList.map(a => `<tr><td><strong>${esc(a.Emp_Code)}</strong></td><td>${esc(a.Full_Name || "-")}</td><td><span class="pill ${String(a.Status || "Active").toLowerCase() === "active" ? "pill-green" : "pill-red"}">${esc(a.Status || "Active")}</span></td></tr>`).join("")}
                </tbody>
              </table>
            </div>
          </div>
        </div>
        <div class="card" style="margin-top:12px;">
          <div class="card-header"><span>📱 Registered Phone Locks (${deviceLockList.length})</span></div>
          ${
            deviceLockList.length === 0
              ? `<p style="color:#64748b;font-size:0.84rem;">No devices currently bound.</p>`
              : `
                <div class="table-wrap">
                  <table style="min-width:100%;">
                    <thead><tr><th>Code</th><th>Name</th><th>Device ID</th><th>Action</th></tr></thead>
                    <tbody>
                      ${deviceLockList.map(d => `<tr><td><strong>${esc(d.Emp_Code)}</strong></td><td>${esc(d.User_Name || "-")}</td><td style="font-size:0.74rem;color:#475569;">${esc(d.Locked_Device_ID || "-")}</td><td><button type="button" class="btn btn-outline btn-sm" data-reset-dev="${esc(d.Emp_Code)}">🔓 Reset</button></td></tr>`).join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>
      `;
    } else if (layer === "qr") {
      const qrEmps = ADMIN_STATE.qrIncludeInactive
        ? emps
        : emps.filter(e => String(e.Status || "Active").toLowerCase() === "active");
      const selSet = ADMIN_STATE.qrSelectedCodes instanceof Set ? ADMIN_STATE.qrSelectedCodes : new Set();
      ADMIN_STATE.qrSelectedCodes = selSet;
      const selCount = qrEmps.filter(e => selSet.has(String(e.Emp_Code || "").toUpperCase())).length;
      contentHtml = `
        <div class="card">
          <div class="card-header">
            <span>📱 Printable Staff QR Code Badges (${qrEmps.length})</span>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
              <label style="display:flex;align-items:center;gap:5px;font-size:0.78rem;margin:0;cursor:pointer;"><input type="checkbox" id="qrIncInactive" ${ADMIN_STATE.qrIncludeInactive ? "checked" : ""} style="width:auto;margin:0;"> Include Inactive</label>
              <button type="button" class="btn btn-outline btn-sm" id="qrToggleAllBtn">${selCount === qrEmps.length && qrEmps.length > 0 ? "Clear Selection" : "Select All"}</button>
              ${selCount > 0 ? `<button type="button" class="btn btn-primary btn-sm" id="printQrSelectedBtn">🖨️ Print / PDF Selected (${selCount})</button>` : ""}
              <button type="button" class="btn btn-dark btn-sm" id="printQrBadgesBtn">🖨️ Print / PDF All (${qrEmps.length})</button>
            </div>
          </div>
          <p style="font-size:0.8rem;color:#64748b;margin:0 0 12px;">
            Click <strong>Print / PDF</strong> on any card to save/print just <strong>1 individual badge</strong> (choose <em>Destination → Save as PDF</em> for PDF download), or tick checkboxes for selected staff.
          </p>
          <div id="qrBadgesGrid" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(205px,1fr));gap:12px;">
            ${qrEmps.map(e => {
              const code = String(e.Emp_Code || "").toUpperCase();
              const qrPayload = encodeURIComponent(`GURUKUL:${code}`);
              const qrSrc = `https://api.qrserver.com/v1/create-qr-code/?size=240x240&data=${qrPayload}`;
              const pUrl = safeUrl(e.Photo_URL);
              const initial = esc(String(e.Full_Name || code || "S")[0]).toUpperCase();
              const isSel = selSet.has(code);
              return `
                <div class="qr-badge-card" data-qr-card="${esc(code)}" style="border:2px solid ${isSel ? "#ea580c" : "#0f172a"};border-radius:12px;padding:12px;text-align:center;background:#fff;display:flex;flex-direction:column;align-items:center;justify-content:space-between;page-break-inside:avoid;position:relative;">
                  <label class="qr-no-print" style="position:absolute;top:8px;left:8px;display:flex;align-items:center;gap:4px;cursor:pointer;margin:0;" title="Select for bulk print">
                    <input type="checkbox" data-qr-sel="${esc(code)}" ${isSel ? "checked" : ""} style="width:16px;height:16px;margin:0;">
                  </label>
                  <div style="width:100%;">
                    <img src="icons/gurukul-emblem.png" alt="Logo" style="width:36px;height:36px;object-fit:contain;margin:0 auto 4px;display:block;border-radius:8px;">
                    <div style="font-size:0.6rem;font-weight:900;color:#b91c1c;letter-spacing:0.3px;line-height:1.25;">SHREE SWAMINARAYAN GURUKUL<br>INTERNATIONAL SCHOOL - BHARUCH</div>
                    ${pUrl
                      ? `<img src="${esc(pUrl)}" alt="${esc(e.Full_Name || code)}" data-view-photo="${esc(pUrl)}" style="width:52px;height:52px;border-radius:50%;object-fit:cover;border:2px solid #0f172a;margin:7px auto 5px;display:block;cursor:pointer;" title="Click to enlarge photo">`
                      : `<div style="width:52px;height:52px;border-radius:50%;background:#e0f2fe;color:#0369a1;font-weight:900;font-size:1.25rem;display:flex;align-items:center;justify-content:center;border:2px solid #0f172a;margin:7px auto 5px;">${initial}</div>`}
                    <img src="${qrSrc}" alt="QR ${esc(code)}" style="width:136px;height:136px;margin:4px auto;display:block;border:1px solid #e2e8f0;border-radius:8px;padding:4px;background:#fff;" />
                    <div style="font-weight:900;font-size:0.95rem;color:#0f172a;margin-top:2px;">${esc(e.Full_Name || code)}</div>
                    <div style="font-size:0.78rem;font-weight:800;color:#2563eb;">${esc(code)}</div>
                    <div style="font-size:0.7rem;color:#64748b;margin-bottom:8px;">${esc(e.Department || "Staff")}</div>
                  </div>
                  <div class="qr-no-print" style="display:flex;gap:6px;width:100%;padding-top:8px;border-top:1px dashed #cbd5e1;">
                    <button type="button" class="btn btn-dark btn-sm" style="flex:1;padding:6px 8px;font-size:0.74rem;" data-qr-print-one="${esc(code)}">🖨️ Print / Save PDF</button>
                  </div>
                </div>
              `;
            }).join("")}
          </div>
        </div>
      `;
    }

    box.innerHTML = `
      ${renderLayerBar("staff", [
        { id: "directory", label: `👥 Active (${activeCount}) / All (${emps.length})` },
        { id: "form", label: editingEmp ? `✏️ Edit: ${editingEmp.Emp_Code}` : "➕ Add / Edit Staff" },
        { id: "quotas", label: "🎟️ Leave Quotas" },
        { id: "security", label: `🔐 PIN Audit (${weakList.length})` },
        { id: "qr", label: `📱 QR Badges (${activeCount})` }
      ])}
      ${contentHtml}
    `;

    box.onclick = async ev => {
      const layerBtn = ev.target.closest("[data-set-layer]");
      if (layerBtn) {
        const [mod, id] = layerBtn.getAttribute("data-set-layer").split(":");
        if (id === "form" && ADMIN_STATE.layers.staff !== "form") ADMIN_STATE.editingEmpCode = "";
        ADMIN_STATE.layers[mod] = id;
        renderAdmStaff();
        return;
      }
      const qBtn = ev.target.closest("[data-st-quick]");
      if (qBtn) {
        ADMIN_STATE.staffStatus = qBtn.getAttribute("data-st-quick");
        renderAdmStaff();
        return;
      }
      const detailLink = ev.target.closest("[data-staff-detail]");
      if (detailLink) {
        ev.preventDefault();
        openStaffDetailModal(detailLink.getAttribute("data-staff-detail"));
        return;
      }
      const editBtn = ev.target.closest("[data-staff-edit]");
      if (editBtn) {
        const code = String(editBtn.getAttribute("data-staff-edit") || "").toUpperCase();
        ADMIN_STATE.editingEmpCode = code;
        ADMIN_STATE.layers.staff = "form";
        renderAdmStaff();
        prefillStaffEdit(code);
        return;
      }
      const togBtn = ev.target.closest("[data-staff-toggle-status]");
      if (togBtn) {
        const code = togBtn.getAttribute("data-staff-toggle-status");
        const nextSt = togBtn.getAttribute("data-next-status");
        await toggleStaffStatusQuick(code, nextSt);
        return;
      }
      const unbBtn = ev.target.closest("[data-staff-unblock]");
      if (unbBtn) {
        await unblockStaffPunch(unbBtn.getAttribute("data-staff-unblock"));
        return;
      }
      const rDevBtn = ev.target.closest("[data-reset-dev]");
      if (rDevBtn) {
        await resetStaffDeviceLock(rDevBtn.getAttribute("data-reset-dev"));
        return;
      }
      const qrOneBtn = ev.target.closest("[data-qr-print-one]");
      if (qrOneBtn) {
        openQrPrintWindow([qrOneBtn.getAttribute("data-qr-print-one")]);
        return;
      }
      const calBtn = ev.target.closest("[data-staff-cal]");
      if (calBtn) {
        ADMIN_STATE.calendar.empCode = String(calBtn.getAttribute("data-staff-cal") || "").toUpperCase();
        ADMIN_STATE.layers.dash = "calendar";
        renderAdmDashboard();
        if (typeof global.showPage === "function") global.showPage("adm-dash");
      }
    };

    document.getElementById("stGoAddBtn")?.addEventListener("click", () => {
      ADMIN_STATE.editingEmpCode = "";
      ADMIN_STATE.layers.staff = "form";
      renderAdmStaff();
    });
    document.getElementById("qrIncInactive")?.addEventListener("change", ev => {
      ADMIN_STATE.qrIncludeInactive = ev.target.checked;
      renderAdmStaff();
    });
    box.querySelectorAll("[data-qr-sel]").forEach(chk => {
      chk.addEventListener("change", () => {
        const c = String(chk.getAttribute("data-qr-sel") || "").toUpperCase();
        if (chk.checked) ADMIN_STATE.qrSelectedCodes.add(c);
        else ADMIN_STATE.qrSelectedCodes.delete(c);
        renderAdmStaff();
      });
    });
    document.getElementById("qrToggleAllBtn")?.addEventListener("click", () => {
      const qrList = ADMIN_STATE.qrIncludeInactive
        ? emps
        : emps.filter(e => String(e.Status || "Active").toLowerCase() === "active");
      const allSelected = qrList.length > 0 && qrList.every(e => ADMIN_STATE.qrSelectedCodes.has(String(e.Emp_Code || "").toUpperCase()));
      if (allSelected) ADMIN_STATE.qrSelectedCodes.clear();
      else qrList.forEach(e => ADMIN_STATE.qrSelectedCodes.add(String(e.Emp_Code || "").toUpperCase()));
      renderAdmStaff();
    });
    document.getElementById("printQrSelectedBtn")?.addEventListener("click", () => {
      const codes = Array.from(ADMIN_STATE.qrSelectedCodes || []);
      if (codes.length > 0) openQrPrintWindow(codes);
    });
    document.getElementById("bqApplyBtn")?.addEventListener("click", applyBulkLeaveQuotas);
    document.getElementById("stDeleteBtn")?.addEventListener("click", () => {
      if (editingEmp) deleteStaffPermanently(editingEmp.Emp_Code);
    });
    document.getElementById("stFormToggleStatusBtn")?.addEventListener("click", () => {
      if (editingEmp) {
        const nextSt = String(editingEmp.Status || "Active").toLowerCase() === "active" ? "Inactive" : "Active";
        toggleStaffStatusQuick(editingEmp.Emp_Code, nextSt);
      }
    });
    document.getElementById("stFormResetDevBtn")?.addEventListener("click", () => {
      if (editingEmp) resetStaffDeviceLock(editingEmp.Emp_Code);
    });

    const stSearch = document.getElementById("stSearch");
    if (stSearch) {
      stSearch.addEventListener("input", ev => {
        ADMIN_STATE.staffQuery = ev.target.value;
        renderAdmStaff();
        restoreInputFocus("stSearch");
      });
    }
    const stDeptF = document.getElementById("stDeptFilter");
    if (stDeptF) stDeptF.addEventListener("change", ev => { ADMIN_STATE.staffDept = ev.target.value; renderAdmStaff(); });
    const stStatF = document.getElementById("stStatusFilter");
    if (stStatF) stStatF.addEventListener("change", ev => { ADMIN_STATE.staffStatus = ev.target.value; renderAdmStaff(); });
    const printQrBtn = document.getElementById("printQrBadgesBtn");
    if (printQrBtn) {
      printQrBtn.addEventListener("click", () => {
        const qrList = ADMIN_STATE.qrIncludeInactive
          ? emps
          : emps.filter(e => String(e.Status || "Active").toLowerCase() === "active");
        openQrPrintWindow(qrList.map(e => String(e.Emp_Code || "").toUpperCase()));
      });
    }

    const togglePin = document.getElementById("stTogglePin");
    if (togglePin) togglePin.addEventListener("click", () => {
      const inp = document.getElementById("stPin");
      inp.type = inp.type === "password" ? "text" : "password";
    });
    const genPin = document.getElementById("stGenPin");
    if (genPin) genPin.addEventListener("click", () => {
      const inp = document.getElementById("stPin");
      inp.value = generateStrongPin(4);
      inp.type = "text";
      notifyToast("🎲 Strong 4-digit PIN generated.");
    });
    const clearBtn = document.getElementById("stClearBtn");
    if (clearBtn) clearBtn.addEventListener("click", clearStaffForm);
    const saveBtn = document.getElementById("stSaveBtn");
    if (saveBtn) saveBtn.addEventListener("click", saveStaffMember);
    const stPhotoInp = document.getElementById("stPhoto");
    if (stPhotoInp) {
      stPhotoInp.addEventListener("change", () => {
        const f = stPhotoInp.files && stPhotoInp.files[0];
        const prev = document.getElementById("stPhotoPreview");
        if (f && prev) {
          const reader = new FileReader();
          reader.onload = ev => {
            prev.src = ev.target.result;
            prev.style.display = "block";
            prev.setAttribute("data-photo-caption", "Selected New Profile Photo");
          };
          reader.readAsDataURL(f);
        }
      });
    }
  }

  function openQrPrintWindow(empCodes) {
    const codes = Array.isArray(empCodes) ? empCodes.map(c => String(c || "").toUpperCase()).filter(Boolean) : [];
    if (codes.length === 0) return alert("No staff selected to print.");
    const list = codes.map(c => findEmployeeSafe(c)).filter(Boolean);
    if (list.length === 0) return alert("Selected staff record(s) not found.");

    const isSingle = list.length === 1;
    const baseHref = window.location.href.split("#")[0].split("?")[0].replace(/[^/]*$/, "");
    const titleText = isSingle
      ? `QR Badge — ${list[0].Full_Name || list[0].Emp_Code} (${list[0].Emp_Code})`
      : `Staff QR Badges (${list.length}) — Gurukul Bharuch`;

    const cardsHtml = list.map(e => {
      const code = String(e.Emp_Code || "").toUpperCase();
      const qrSrc = `https://api.qrserver.com/v1/create-qr-code/?size=300x300&data=${encodeURIComponent(`GURUKUL:${code}`)}`;
      const pUrl = safeUrl(e.Photo_URL);
      const initial = esc(String(e.Full_Name || code || "S")[0]).toUpperCase();
      return `
        <div class="id-card">
          <img src="${esc(baseHref)}icons/gurukul-emblem.png" alt="Logo" class="emblem">
          <div class="school">SHREE SWAMINARAYAN GURUKUL<br>INTERNATIONAL SCHOOL - BHARUCH</div>
          ${pUrl
            ? `<img src="${esc(pUrl)}" alt="${esc(e.Full_Name || code)}" class="photo">`
            : `<div class="photo initial">${initial}</div>`}
          <img src="${qrSrc}" alt="QR ${esc(code)}" class="qr">
          <div class="name">${esc(e.Full_Name || code)}</div>
          <div class="code">${esc(code)}</div>
          <div class="dept">${esc(e.Department || "Staff")}</div>
        </div>
      `;
    }).join("");

    const w = window.open("", "_blank", isSingle ? "width=520,height=640" : "width=900,height=720");
    if (!w) return alert("Please allow popups to open Print / Save PDF preview.");

    w.document.write(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>${esc(titleText)}</title>
<style>
  *{box-sizing:border-box;}
  body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:0;padding:18px;background:#f8fafc;color:#0f172a;}
  .toolbar{display:flex;justify-content:center;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px;padding:10px 14px;background:#0f172a;color:#fff;border-radius:10px;}
  .toolbar button{padding:8px 14px;border:none;border-radius:8px;font-weight:800;cursor:pointer;font-size:13px;}
  .btn-print{background:#ea580c;color:#fff;}
  .btn-close{background:#334155;color:#fff;}
  .hint{font-size:12px;color:#cbd5e1;}
  .grid{display:flex;flex-wrap:wrap;justify-content:center;gap:14px;}
  .id-card{
    width:54mm;min-height:85.6mm;
    background:#fff;border:1.8px solid #0f172a;border-radius:4mm;
    padding:4mm 3.5mm;text-align:center;
    display:flex;flex-direction:column;align-items:center;justify-content:space-between;
    page-break-inside:avoid;break-inside:avoid;
    box-shadow:0 4px 14px rgba(15,23,42,.08);
  }
  .emblem{width:11mm;height:11mm;object-fit:contain;border-radius:2mm;}
  .school{font-size:6.2pt;font-weight:900;color:#b91c1c;line-height:1.25;letter-spacing:.2px;margin:1.5mm 0;}
  .photo{width:14mm;height:14mm;border-radius:50%;object-fit:cover;border:1.4px solid #0f172a;margin:1mm auto;}
  .photo.initial{display:flex;align-items:center;justify-content:center;background:#e0f2fe;color:#0369a1;font-weight:900;font-size:13pt;}
  .qr{width:34mm;height:34mm;border:1px solid #cbd5e1;border-radius:2mm;padding:1mm;background:#fff;margin:1.5mm auto;}
  .name{font-size:9.5pt;font-weight:900;color:#0f172a;line-height:1.15;margin-top:1mm;}
  .code{font-size:8pt;font-weight:800;color:#2563eb;margin-top:.5mm;}
  .dept{font-size:6.8pt;color:#475569;margin-top:.5mm;}
  @media print{
    body{background:#fff;padding:6mm;}
    .toolbar{display:none !important;}
    .id-card{box-shadow:none;}
  }
</style></head>
<body>
  <div class="toolbar">
    <button class="btn-print" onclick="window.print()">🖨️ Print / Save as PDF</button>
    <button class="btn-close" onclick="window.close()">✖ Close</button>
    <span class="hint">Tip: In Print dialog choose Destination → <strong>Save as PDF</strong></span>
  </div>
  <div class="grid">${cardsHtml}</div>
  <script>
    (function(){
      var imgs = Array.prototype.slice.call(document.images);
      if(!imgs.length){ setTimeout(function(){ window.print(); }, 250); return; }
      var done = 0;
      function check(){ done++; if(done >= imgs.length) setTimeout(function(){ window.print(); }, 250); }
      imgs.forEach(function(im){
        if(im.complete) check();
        else { im.addEventListener("load", check); im.addEventListener("error", check); }
      });
      setTimeout(function(){ if(done < imgs.length) window.print(); }, 2800);
    })();
  <\/script>
</body></html>`);
    w.document.close();
  }

  function openStaffDetailModal(code) {
    const e = findEmployeeSafe(code);
    const body = document.getElementById("staffDetailBody");
    const modal = document.getElementById("staffDetailModal");
    if (!e || !body || !modal) return;
    const pUrl = safeUrl(e.Photo_URL);
    const mob = String(e.Mobile || "").replace(/\D/g, "");
    const emailStr = String(e.Email || "").trim();
    const smsHref = typeof global.buildSmsUrl === "function" ? global.buildSmsUrl(mob, `Hello ${e.Full_Name || e.Emp_Code}, `) : "";
    const waHref = typeof global.buildWhatsAppUrl === "function" ? global.buildWhatsAppUrl(mob, `Hello ${e.Full_Name || e.Emp_Code}, `) : "";
    const absBlk = typeof global.checkConsecutiveAbsenceBlock === "function" ? global.checkConsecutiveAbsenceBlock(e.Emp_Code, todayStr()) : { blocked: false };
    const today = todayStr();
    const tLogs = (cloud().attendance || []).filter(r => String(r.Emp_Code || "").toUpperCase() === String(e.Emp_Code || "").toUpperCase() && normDate(r.Date) === today);
    const inLog = tLogs.find(r => String(r.Type || "").toUpperCase() === "IN");
    const outLog = tLogs.find(r => String(r.Type || "").toUpperCase() === "OUT");
    body.innerHTML = `
      <div style="display:flex;align-items:center;gap:14px;margin-bottom:12px;">
        ${pUrl
          ? `<img src="${esc(pUrl)}" class="avatar" style="width:74px;height:74px;cursor:pointer;border:3px solid var(--saffron);" alt="${esc(e.Full_Name || e.Emp_Code)}" title="Click to enlarge photo">`
          : `<div class="avatar" style="width:74px;height:74px;font-size:1.6rem;">${esc(String(e.Full_Name || "S")[0]).toUpperCase()}</div>`}
        <div>
          <div style="font-size:1.05rem;font-weight:900;color:var(--navy);">${esc(e.Full_Name || e.Emp_Code)}</div>
          <div style="font-size:0.8rem;font-weight:800;color:var(--red);">${esc(e.Emp_Code)} • ${esc(e.Department || "Staff")}</div>
          <div style="margin-top:4px;"><span class="pill pill-blue">${esc(e.Role || "Staff")}</span> <span class="pill ${String(e.Status || "Active").toLowerCase() === "active" ? "pill-green" : "pill-red"}">${esc(e.Status || "Active")}</span> ${absBlk.blocked ? `<span class="adm-badge-danger">🚫 Blocked ${absBlk.absentDays}d</span>` : ""}</div>
        </div>
      </div>
      <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:10px 12px;margin-bottom:12px;">
        <div><strong>Mobile:</strong> ${mob ? `<a href="tel:${mob}" style="color:#0369a1;font-weight:700;">📞 ${esc(mob)}</a> &nbsp; <a href="${esc(waHref)}" target="_blank" rel="noopener noreferrer" style="color:#15803d;font-weight:700;">💬 WhatsApp</a> &nbsp; <a href="${esc(smsHref)}" style="color:#7e22ce;font-weight:700;">📩 SMS</a>` : "Not added"}</div>
        <div><strong>Email:</strong> ${emailStr ? `<a href="mailto:${esc(emailStr)}" style="color:#2563eb;font-weight:700;">📧 ${esc(emailStr)}</a>` : "Not added"}</div>
        <div><strong>Today (${esc(today)}):</strong> ${inLog ? `IN <strong>${esc(inLog.Time)}</strong>` : "Not IN"} ${outLog ? `→ OUT <strong>${esc(outLog.Time)}</strong>` : ""}</div>
        <div><strong>Leaves Left:</strong> PL <strong>${esc(e.PL ?? 0)}</strong> • CL <strong>${esc(e.CL ?? 0)}</strong> • SL <strong>${esc(e.SL ?? 0)}</strong></div>
        <div><strong>Profile Photo:</strong> ${pUrl ? `<a href="${esc(pUrl)}" target="_blank" rel="noopener noreferrer" style="color:#2563eb;font-weight:700;">↗ Open in Google Drive</a>` : "Not uploaded yet"}</div>
      </div>
      ${absBlk.blocked ? `<button class="btn btn-green btn-block btn-sm" style="margin-bottom:8px;" id="sdmUnblockBtn">🔓 Unblock Attendance Punch (Admin Override)</button>` : ""}
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:8px;">
        <button class="btn btn-primary btn-sm" id="sdmEditBtn">✏️ Edit Profile</button>
        <button class="btn btn-outline btn-sm" id="sdmCalBtn">📆 Calendar</button>
        <button class="btn btn-outline btn-sm" id="sdmSalBtn">💰 Salary</button>
        <button class="btn btn-outline btn-sm" id="sdmResetDevBtn">🔓 Reset Device</button>
      </div>
      <div style="display:flex;gap:8px;">
        <button class="btn ${String(e.Status || "Active").toLowerCase() === "active" ? "btn-amber" : "btn-green"} btn-sm" style="flex:1;" id="sdmToggleStatusBtn">${String(e.Status || "Active").toLowerCase() === "active" ? "🚫 Deactivate" : "🔄 Reactivate"}</button>
        <button class="btn btn-danger btn-sm" style="flex:1;" id="sdmDelBtn">🗑️ Delete Staff</button>
      </div>
    `;
    modal.style.display = "flex";
    document.getElementById("sdmUnblockBtn")?.addEventListener("click", async () => {
      modal.style.display = "none";
      await unblockStaffPunch(e.Emp_Code);
    });
    document.getElementById("sdmEditBtn")?.addEventListener("click", () => {
      modal.style.display = "none";
      ADMIN_STATE.editingEmpCode = String(e.Emp_Code || "").toUpperCase();
      ADMIN_STATE.layers.staff = "form";
      renderAdmStaff();
      prefillStaffEdit(e.Emp_Code);
      if (typeof global.showPage === "function") global.showPage("adm-staff");
    });
    document.getElementById("sdmResetDevBtn")?.addEventListener("click", () => resetStaffDeviceLock(e.Emp_Code));
    document.getElementById("sdmToggleStatusBtn")?.addEventListener("click", async () => {
      modal.style.display = "none";
      const nextSt = String(e.Status || "Active").toLowerCase() === "active" ? "Inactive" : "Active";
      await toggleStaffStatusQuick(e.Emp_Code, nextSt);
    });
    document.getElementById("sdmDelBtn")?.addEventListener("click", async () => {
      modal.style.display = "none";
      await deleteStaffPermanently(e.Emp_Code);
    });
    document.getElementById("sdmCalBtn")?.addEventListener("click", () => {
      modal.style.display = "none";
      ADMIN_STATE.calendar.empCode = String(e.Emp_Code || "").toUpperCase();
      ADMIN_STATE.layers.dash = "calendar";
      renderAdmDashboard();
      if (typeof global.showPage === "function") global.showPage("adm-dash");
    });
    document.getElementById("sdmSalBtn")?.addEventListener("click", () => {
      modal.style.display = "none";
      ADMIN_STATE.layers.reports = "salary";
      renderAdmReports();
      if (typeof global.showPage === "function") global.showPage("adm-reports");
    });
  }

  async function unblockStaffPunch(empCode) {
    const code = String(empCode || "").toUpperCase().trim();
    const emp = findEmployeeSafe(code);
    if (!emp) return;
    const ok = await confirmCriticalAction(
      "Unblock Staff Attendance Punch",
      `Restore punch access for ${emp.Full_Name || code} (${code})? Absence streak counter resets from today.`,
      false
    );
    if (!ok) return;
    const res = await safePostCloud({ action: "UNBLOCK_STAFF_PUNCH", empId: code }, uniqueKey(`UNBLOCK_${code}`), false);
    if (res.ok) {
      emp.Punch_Unblock_Date = (res.data && res.data.unblockDate) || todayStr();
      logLocalAudit("UNBLOCK_ABSENT_PUNCH", `Unblocked ${code} on ${emp.Punch_Unblock_Date}`);
      notifyPopup("🔓 Punch Unblocked!", `<p><strong>${esc(emp.Full_Name || code)}</strong> (${esc(code)}) can punch attendance again immediately from today.</p>`);
      renderAdmDashboard();
      renderAdmStaff();
    } else {
      notifyToast(`❌ Unblock failed: ${res.error || "Unknown error"}`);
    }
  }

  function clearStaffForm() {
    ADMIN_STATE.editingEmpCode = "";
    renderAdmStaff();
    notifyToast("🧹 Ready to add a new staff member.");
  }

  function prefillStaffEdit(code) {
    const e = findEmployeeSafe(code);
    if (!e) return;
    if (document.getElementById("stCode")) document.getElementById("stCode").value = e.Emp_Code || "";
    if (document.getElementById("stName")) document.getElementById("stName").value = e.Full_Name || "";
    if (document.getElementById("stDept")) document.getElementById("stDept").value = e.Department || "";
    if (document.getElementById("stMob")) document.getElementById("stMob").value = e.Mobile || "";
    if (document.getElementById("stEmail")) document.getElementById("stEmail").value = e.Email || "";
    if (document.getElementById("stPin")) document.getElementById("stPin").value = e.PIN || "";
    if (document.getElementById("stRole")) document.getElementById("stRole").value = e.Role || "Staff";
    if (document.getElementById("stStatus")) document.getElementById("stStatus").value = e.Status || "Active";
    if (document.getElementById("stPL")) document.getElementById("stPL").value = e.PL ?? 0;
    if (document.getElementById("stCL")) document.getElementById("stCL").value = e.CL ?? 0;
    if (document.getElementById("stSL")) document.getElementById("stSL").value = e.SL ?? 0;
    const prev = document.getElementById("stPhotoPreview");
    const pUrl = safeUrl(e.Photo_URL);
    if (prev) {
      if (pUrl) {
        prev.src = pUrl;
        prev.style.display = "block";
        prev.setAttribute("data-photo-caption", `${e.Full_Name || e.Emp_Code} (${e.Emp_Code})`);
      } else {
        prev.src = "";
        prev.style.display = "none";
      }
    }
    notifyToast(`✏️ Loaded ${e.Full_Name}'s profile.`);
  }

  async function saveStaffMember() {
    const empId = document.getElementById("stCode").value.trim().toUpperCase();
    const fullName = document.getElementById("stName").value.trim();
    const department = document.getElementById("stDept").value.trim();
    const mobile = document.getElementById("stMob").value.trim();
    const email = document.getElementById("stEmail") ? document.getElementById("stEmail").value.trim() : "";
    const pin = document.getElementById("stPin").value.trim();
    const role = document.getElementById("stRole").value;
    const status = document.getElementById("stStatus").value;

    if (!empId || !fullName) return alert("Please enter both Employee Code and Full Name.");
    if (!/^[A-Z0-9_-]{2,20}$/.test(empId)) return alert("Employee Code must be 2–20 alphanumeric characters.");
    if (mobile && !/^\d{10}$/.test(mobile)) return alert("Please enter a valid 10-digit mobile number.");
    if (!/^\d{4,6}$/.test(pin)) return alert("Please enter a 4 to 6 digit numeric PIN (or click 🎲).");
    if (getSettings().STRICT_PIN_POLICY !== "OFF" && WEAK_PINS.has(pin)) {
      return alert("⚠️ Weak PIN blocked by SmartGuard Security Policy (e.g. 1234, 0000). Use a stronger PIN.");
    }

    const existing = findEmployeeSafe(empId);
    if (existing && status === "Inactive" && String(existing.Status || "Active") !== "Inactive") {
      const ok = await confirmCriticalAction("Deactivate Account", `Deactivate ${fullName} (${empId})? Login access will be revoked.`, true);
      if (!ok) return;
    }
    if ((!existing || String(existing.Role) !== "Admin") && role === "Admin") {
      const ok = await confirmCriticalAction("Grant Admin Privileges", `Assign ADMIN role to ${fullName} (${empId})?`, true);
      if (!ok) return;
    }

    const fileInput = document.getElementById("stPhoto");
    let photoBase64 = "";
    if (fileInput && fileInput.files && fileInput.files[0]) {
      const file = fileInput.files[0];
      if (!file.type.startsWith("image/")) return alert("Only image files (PNG, JPEG, WEBP) are allowed.");
      if (file.size > 5 * 1024 * 1024) return alert("Photo file size must be under 5 MB.");
      notifyToast("📸 Compressing photo...");
      photoBase64 = typeof global.compressImageFile === "function" ? await global.compressImageFile(file, 420, 0.72) : "";
    }

    const payload = {
      action: "UPSERT_EMPLOYEE",
      empId,
      fullName,
      department,
      mobile,
      email,
      pin,
      role,
      status,
      pl: Math.max(0, Number(document.getElementById("stPL").value || 0)),
      cl: Math.max(0, Number(document.getElementById("stCL").value || 0)),
      sl: Math.max(0, Number(document.getElementById("stSL").value || 0)),
      photoBase64
    };

    if (photoBase64 && typeof global.clearStaffPhotoVault === "function") {
      await global.clearStaffPhotoVault(empId);
    }

    const saveBtn = document.getElementById("stSaveBtn");
    const prevBtnTxt = saveBtn ? saveBtn.textContent : "";
    if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = "⏳ Saving to Cloud..."; }
    let res;
    try {
      res = await safePostCloud(payload, uniqueKey(`SAVE_EMP_${empId}`), false);
    } finally {
      if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = prevBtnTxt; }
    }
    if (res.ok) {
      const wasActive = existing ? String(existing.Status || "Active").toLowerCase() === "active" : false;
      const nowActive = String(status || "Active").toLowerCase() === "active";
      const finalPhotoUrl = res.photoUrl || (existing && existing.Photo_URL) || "";
      if (photoBase64 && typeof global.saveStaffPhotoVault === "function") {
        await global.saveStaffPhotoVault(empId, photoBase64, finalPhotoUrl, null);
      }
      if (!Array.isArray(cloud().employees)) cloud().employees = [];
      const record = {
        Emp_Code: empId, Full_Name: fullName, Department: department, Mobile: mobile,
        Email: email, Punch_Unblock_Date: (existing && existing.Punch_Unblock_Date) || "",
        PIN: pin, Role: role, Status: status, PL: payload.pl, CL: payload.cl, SL: payload.sl,
        Photo_URL: finalPhotoUrl
      };
      if (existing) Object.assign(existing, record);
      else cloud().employees.push(record);
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();

      // Context-accurate popup message!
      let popTitle = "✏️ Staff Profile Updated!";
      let popMsg = `<p><strong>${esc(fullName)}</strong> (${esc(empId)}) details updated.</p>`;
      if (!existing) {
        popTitle = "➕ New Staff Added!";
        popMsg = `<p><strong>${esc(fullName)}</strong> (${esc(empId)}) added as <strong>${esc(status)}</strong>.</p>`;
      } else if (wasActive && !nowActive) {
        popTitle = "🚫 Staff Deactivated (Inactive)!";
        popMsg = `<p><strong>${esc(fullName)}</strong> (${esc(empId)}) is now <strong>Inactive</strong>. Login &amp; punch are blocked; past records remain safe.</p>`;
      } else if (!wasActive && nowActive) {
        popTitle = "🔄 Staff Reactivated (Active)!";
        popMsg = `<p><strong>${esc(fullName)}</strong> (${esc(empId)}) is now <strong>Active</strong> again and can punch attendance.</p>`;
      }

      logLocalAudit("UPSERT_EMPLOYEE", `${empId} (${fullName}, Role=${role}, Status=${status})`);
      ADMIN_STATE.editingEmpCode = "";
      ADMIN_STATE.staffStatus = nowActive ? "Active" : "Inactive";
      notifyPopup(popTitle, popMsg);
      ADMIN_STATE.layers.staff = "directory";
      renderAdmStaff();
      renderAdmDashboard();
      renderAdmSettings();
    } else {
      notifyToast(`❌ Could not save staff: ${res.error || "Unknown error"}`);
    }
  }

  async function toggleStaffStatusQuick(code, nextStatus) {
    const emp = findEmployeeSafe(code);
    if (!emp) return;
    const isDeact = nextStatus === "Inactive";
    const ok = await confirmCriticalAction(
      isDeact ? "Deactivate Staff" : "Reactivate Staff",
      isDeact
        ? `Mark ${emp.Full_Name} (${emp.Emp_Code}) as INACTIVE? Login & punch will be blocked immediately (past attendance stays safe).`
        : `Reactivate ${emp.Full_Name} (${emp.Emp_Code}) as ACTIVE?`,
      isDeact
    );
    if (!ok) return;

    const prevStatus = emp.Status;
    emp.Status = nextStatus;
    if (typeof global.saveCloudCache === "function") global.saveCloudCache();
    renderAdmStaff();
    renderAdmDashboard();
    notifyToast(isDeact ? `⏳ Deactivating ${emp.Emp_Code}...` : `⏳ Activating ${emp.Emp_Code}...`);

    const res = await safePostCloud({ action: "UPDATE_EMPLOYEE", empId: emp.Emp_Code, status: nextStatus }, uniqueKey(`STAT_${emp.Emp_Code}_${nextStatus}`), false);
    if (res.ok) {
      logLocalAudit(isDeact ? "STAFF_DEACTIVATED" : "STAFF_ACTIVATED", `${emp.Emp_Code} (${emp.Full_Name})`);
      notifyPopup(
        isDeact ? "🚫 Staff Deactivated (Inactive)" : "🔄 Staff Reactivated (Active)",
        `<p><strong>${esc(emp.Full_Name)}</strong> (${esc(emp.Emp_Code)}) is now <strong>${esc(nextStatus)}</strong>.</p>`
      );
      if (ADMIN_STATE.editingEmpCode === String(emp.Emp_Code).toUpperCase()) {
        ADMIN_STATE.editingEmpCode = "";
        ADMIN_STATE.layers.staff = "directory";
      }
      renderAdmStaff();
    } else {
      emp.Status = prevStatus;
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      renderAdmStaff();
      renderAdmDashboard();
      notifyToast(`❌ Status update failed: ${res.error || "Unknown error"}`);
    }
  }

  async function deleteStaffPermanently(code) {
    const emp = findEmployeeSafe(code);
    if (!emp) return;
    const ok = await confirmCriticalAction(
      "Delete Staff Permanently",
      `Permanently DELETE ${emp.Full_Name} (${emp.Emp_Code}) from Employees, Salary Master & Device Lock? This cannot be undone!`,
      true
    );
    if (!ok) return;
    const deleteHistory = confirm(
      `Do you also want to DELETE all past Attendance_Logs for ${emp.Full_Name} (${emp.Emp_Code})?\n\n• Click OK = Delete staff + ALL past attendance\n• Click Cancel = Delete staff ONLY (keep past attendance for salary/audit records)`
    );

    notifyToast(`⏳ Permanently deleting ${emp.Emp_Code}...`);
    const res = await safePostCloud({ action: "DELETE_EMPLOYEE", empId: emp.Emp_Code, deleteHistory }, uniqueKey(`DEL_EMP_${emp.Emp_Code}`), false);
    if (res.ok) {
      const codeU = String(emp.Emp_Code || "").toUpperCase();
      cloud().employees = (cloud().employees || []).filter(e => String(e.Emp_Code || "").toUpperCase() !== codeU);
      cloud().salaryMaster = (cloud().salaryMaster || []).filter(s => String(s.Emp_Code || "").toUpperCase() !== codeU);
      cloud().deviceLocks = (cloud().deviceLocks || []).filter(d => String(d.Emp_Code || "").toUpperCase() !== codeU);
      if (deleteHistory) {
        cloud().attendance = (cloud().attendance || []).filter(a => String(a.Emp_Code || "").toUpperCase() !== codeU);
      }
      if (typeof global.clearStaffPhotoVault === "function") await global.clearStaffPhotoVault(codeU);
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      ADMIN_STATE.editingEmpCode = "";
      ADMIN_STATE.layers.staff = "directory";
      logLocalAudit("STAFF_DELETED", `${codeU} (${emp.Full_Name})`);
      notifyPopup(
        "🗑️ Staff Permanently Deleted",
        `<p><strong>${esc(emp.Full_Name)}</strong> (${esc(codeU)}) has been removed permanently.${deleteHistory ? " Past attendance logs were also deleted." : " Past attendance logs were preserved for audit."}</p>`
      );
      renderAdmStaff();
      renderAdmDashboard();
      renderAdmReports();
    } else {
      notifyToast(`❌ Delete failed: ${res.error || "Deploy latest Code.gs first"}`);
    }
  }

  async function resetStaffDeviceLock(code) {
    const empId = String(code || "").toUpperCase().trim();
    if (!empId) return;
    if (!confirm(`Reset registered phone lock for ${empId}? They will be able to bind a new phone on next punch.`)) return;
    const res = await safePostCloud({ action: "RESET_DEVICE_LOCK", empId }, uniqueKey(`RST_DEV_${empId}`), false);
    if (res.ok) {
      cloud().deviceLocks = (cloud().deviceLocks || []).filter(d => String(d.Emp_Code || "").toUpperCase() !== empId);
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      notifyToast(`🔓 Device lock reset for ${empId}.`);
      renderAdmStaff();
      renderAdmSettings();
    } else {
      notifyToast(`❌ ${res.error || "No active device lock found"}`);
    }
  }

  async function applyBulkLeaveQuotas() {
    const pl = Math.max(0, Number(document.getElementById("bqPL")?.value ?? 15));
    const cl = Math.max(0, Number(document.getElementById("bqCL")?.value ?? 8));
    const sl = Math.max(0, Number(document.getElementById("bqSL")?.value ?? 6));
    const ok = await confirmCriticalAction(
      "Bulk Update Leave Quotas",
      `Set PL=${pl}, CL=${cl}, SL=${sl} for ALL Active staff members?`,
      false
    );
    if (!ok) return;
    const res = await safePostCloud({ action: "BULK_SET_LEAVE_QUOTAS", pl, cl, sl }, uniqueKey("BULK_QUOTAS"), false);
    if (res.ok) {
      (cloud().employees || []).forEach(e => {
        if (String(e.Status || "Active").toLowerCase() === "active") {
          e.PL = pl; e.CL = cl; e.SL = sl;
        }
      });
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      notifyPopup("✅ Leave Quotas Updated!", `<p>Applied <strong>PL: ${pl}, CL: ${cl}, SL: ${sl}</strong> to all Active staff.</p>`);
      renderAdmStaff();
    } else {
      notifyToast(`❌ Bulk update failed: ${res.error || "Deploy latest Code.gs first"}`);
    }
  }

  // ------------------------------------------------------------------------
  // 5. MODULE 4: COMMUNICATIONS & HELP CENTER (3 LAYERS)
  // ------------------------------------------------------------------------
  function renderAdmBroadcast() {
    const box = document.getElementById("page-adm-broadcast");
    if (!box) return;

    const layer = ADMIN_STATE.layers.broadcast;
    const emps = cloud().employees || [];
    const depts = getDepartments();
    const msgs = (cloud().messages || []).slice().reverse();

    let contentHtml = "";
    if (layer === "compose") {
      const options =
        `<option value="ALL">📢 All Active Staff (Broadcast)</option>` +
        depts.map(d => `<option value="DEPT:${esc(d)}">🏢 Department: ${esc(d)}</option>`).join("") +
        emps.map(e => `<option value="${esc(e.Emp_Code)}">👤 ${esc(e.Full_Name)} (${esc(e.Emp_Code)})</option>`).join("");

      contentHtml = `
        <div class="card" style="max-width:720px;">
          <div class="card-header"><span>📢 Compose Direct Notice / Command</span></div>
          <label>Target Audience</label>
          <select id="msgTarget">${options}</select>
          <div class="row-2">
            <div>
              <label>Priority Level</label>
              <select id="msgPriority">
                <option value="INFO">ℹ️ General Info</option>
                <option value="COMMAND">⚡ Action Required / Command</option>
                <option value="ALERT">🚨 Urgent Security / Admin Alert</option>
              </select>
            </div>
            <div><label>Notice Title *</label><input id="msgTitle" maxlength="100" placeholder="Example: Update OUT punch correction"></div>
          </div>
          <label>Message Body *</label>
          <textarea id="msgBody" rows="4" maxlength="800" placeholder="Write the instruction or announcement here..."></textarea>
          <button type="button" class="btn btn-primary btn-block" id="msgSendBtn">🚀 Push Message to Staff Portal</button>
          <div class="row-2" style="margin-top:8px;">
            <button type="button" class="btn btn-green btn-sm" id="msgWaDirectBtn">💬 Send via WhatsApp (Free)</button>
            <button type="button" class="btn btn-outline btn-sm" id="msgSmsDirectBtn">📩 Send via SMS (Free)</button>
          </div>
          <div style="margin-top:10px;padding-top:10px;border-top:1px dashed #cbd5e1;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <span style="font-size:0.74rem;color:#475569;">📧 Free Gmail auto-alerts to absent staff with saved Email:</span>
            <button type="button" class="btn btn-dark btn-sm" id="msgSendAbsentEmailsBtn">📧 Send Absent Emails Now</button>
          </div>
        </div>
      `;
    } else if (layer === "history") {
      const q = ADMIN_STATE.historyQuery.trim().toLowerCase();
      const filteredMsgs = msgs.filter(m => {
        if (ADMIN_STATE.historyPriority !== "ALL" && String(m.Priority || "INFO").toUpperCase() !== ADMIN_STATE.historyPriority) return false;
        if (q && !`${m.Target || ""} ${m.Title || ""} ${m.Message || ""}`.toLowerCase().includes(q)) return false;
        return true;
      });
      contentHtml = `
        <div class="card">
          <div class="card-header"><span>📬 Dispatched Messages Archive (${filteredMsgs.length})</span></div>
          <div class="adm-toolbar">
            <input id="msgHistSearch" placeholder="🔍 Search recipient, title or text..." value="${esc(ADMIN_STATE.historyQuery)}">
            <select id="msgHistPrio">
              <option value="ALL" ${ADMIN_STATE.historyPriority === "ALL" ? "selected" : ""}>All Priorities</option>
              <option value="INFO" ${ADMIN_STATE.historyPriority === "INFO" ? "selected" : ""}>INFO</option>
              <option value="COMMAND" ${ADMIN_STATE.historyPriority === "COMMAND" ? "selected" : ""}>COMMAND</option>
              <option value="ALERT" ${ADMIN_STATE.historyPriority === "ALERT" ? "selected" : ""}>ALERT</option>
            </select>
          </div>
          ${
            filteredMsgs.length === 0
              ? `<p style="color:#64748b;font-size:0.84rem;">No messages match your filter.</p>`
              : filteredMsgs
                  .slice(0, 50)
                  .map(m => {
                    const prio = String(m.Priority || "INFO").toUpperCase();
                    const pill = prio === "ALERT" ? "pill-red" : prio === "COMMAND" ? "pill-amber" : "pill-blue";
                    return `
                      <div style="padding:10px 0;border-bottom:1px solid #f1f5f9;font-size:0.82rem;">
                        <span class="pill ${pill}">${esc(prio)}</span>
                        <strong>[${esc(m.Target || "ALL")}] ${esc(m.Title || "-")}</strong>
                        <p style="margin:4px 0 2px;color:#334155;">${esc(m.Message || "")}</p>
                        <div style="font-size:0.7rem;color:#94a3b8;">Sent: ${esc(m.Sent_At || "-")}</div>
                      </div>
                    `;
                  })
                  .join("")
          }
        </div>
      `;
    } else {
      contentHtml = `
        <div class="card" style="max-width:650px;">
          <div class="card-header"><span>💡 Ready-to-Send Administrative Templates</span></div>
          <div style="display:flex;flex-direction:column;gap:10px;">
            <button class="btn btn-outline" data-msg-tpl="late2">⏰ 2 Days Late Warning</button>
            <button class="btn btn-outline" data-msg-tpl="absent">🚨 Absent Today Alert</button>
            <button class="btn btn-outline" data-msg-tpl="blocked3">🚫 3-Day Absence Punch Blocked Notice</button>
            <button class="btn btn-outline" data-msg-tpl="missed">⏱️ Missed Punch Correction Reminder</button>
            <button class="btn btn-outline" data-msg-tpl="meeting">📅 Mandatory Staff Meeting Notice</button>
            <button class="btn btn-outline" data-msg-tpl="pin">🔐 Security PIN Upgrade Notice</button>
            <button class="btn btn-outline" data-msg-tpl="holiday">🎉 Upcoming School Holiday Circular</button>
          </div>
        </div>
      `;
    }

    box.innerHTML = `
      ${renderLayerBar("broadcast", [
        { id: "compose", label: "✍️ Compose & Push" },
        { id: "history", label: `📬 Sent History (${msgs.length})` },
        { id: "templates", label: "💡 Templates" }
      ])}
      ${contentHtml}
    `;

    box.onclick = ev => {
      const layerBtn = ev.target.closest("[data-set-layer]");
      if (layerBtn) {
        const [mod, id] = layerBtn.getAttribute("data-set-layer").split(":");
        ADMIN_STATE.layers[mod] = id;
        renderAdmBroadcast();
        return;
      }
      const tplBtn = ev.target.closest("[data-msg-tpl]");
      if (tplBtn) {
        const key = tplBtn.getAttribute("data-msg-tpl");
        ADMIN_STATE.layers.broadcast = "compose";
        renderAdmBroadcast();
        useMsgTemplate(key);
      }
    };

    const sendBtn = document.getElementById("msgSendBtn");
    if (sendBtn) sendBtn.addEventListener("click", sendAdminMessage);
    const waBtn = document.getElementById("msgWaDirectBtn");
    if (waBtn) waBtn.addEventListener("click", () => launchDirectPhoneMsg("wa"));
    const smsBtn = document.getElementById("msgSmsDirectBtn");
    if (smsBtn) smsBtn.addEventListener("click", () => launchDirectPhoneMsg("sms"));
    const emBtn = document.getElementById("msgSendAbsentEmailsBtn");
    if (emBtn) emBtn.addEventListener("click", triggerAbsentEmailsAdmin);
    const hSearch = document.getElementById("msgHistSearch");
    if (hSearch) {
      hSearch.addEventListener("input", ev => {
        ADMIN_STATE.historyQuery = ev.target.value;
        renderAdmBroadcast();
        restoreInputFocus("msgHistSearch");
      });
    }
    const hPrio = document.getElementById("msgHistPrio");
    if (hPrio) hPrio.addEventListener("change", ev => { ADMIN_STATE.historyPriority = ev.target.value; renderAdmBroadcast(); });
  }

  function useMsgTemplate(key) {
    const templates = {
      late2: { title: "Late Arrival Warning", body: "You have been arriving late for the last 2 days. Please reach school before shift start time and mark your IN punch on time." },
      absent: { title: "Absent Today Alert", body: "No attendance punch was recorded for you today. If you were present, submit a Missed Punch Request immediately; otherwise inform Administration." },
      blocked3: { title: "Punch Blocked — 3 Days Absent", body: "Your attendance punch is BLOCKED due to 3 consecutive unapproved absent working days. Please meet School Administration upon rejoining to unblock your punch." },
      missed: { title: "Missed Punch Correction", body: "Please submit a Missed Punch Request in Upasthiti to regularize your missed IN/OUT punch." },
      meeting: { title: "Staff Meeting Notice", body: "There is a mandatory staff briefing today at 4:00 PM in the Conference Hall. Please attend on time." },
      pin: { title: "PIN Security Reminder", body: "Please update your account PIN in the Profile section and avoid weak PINs such as 1234 or 0000." },
      late: { title: "Morning Punctuality Advisory", body: "Kindly record your morning IN punch before the school cutoff time." },
      holiday: { title: "School Holiday Announcement", body: "Please check the Holiday Calendar in the app for upcoming declared school holidays." }
    };
    const t = templates[key];
    if (!t) return;
    if (document.getElementById("msgTitle")) document.getElementById("msgTitle").value = t.title;
    if (document.getElementById("msgBody")) document.getElementById("msgBody").value = t.body;
  }

  function launchDirectPhoneMsg(channel) {
    const rawTarget = document.getElementById("msgTarget")?.value || "ALL";
    if (rawTarget === "ALL" || rawTarget.startsWith("DEPT:")) {
      return alert("Please select a single employee in 'Target Audience' to open direct WhatsApp / SMS to their phone number.");
    }
    const emp = findEmployeeSafe(rawTarget);
    if (!emp || !String(emp.Mobile || "").replace(/\D/g, "")) {
      return alert(`No mobile number saved for ${rawTarget}. Add it in Staff Master first.`);
    }
    const title = document.getElementById("msgTitle")?.value.trim() || "School Notice";
    const body = document.getElementById("msgBody")?.value.trim() || "";
    if (!body) return alert("Please enter a Message Body first.");
    const fullText = `${title}\n\nDear ${emp.Full_Name || emp.Emp_Code} (${emp.Emp_Code}),\n${body}\n\n— Shree Swaminarayan Gurukul International School - Bharuch`;
    const url = channel === "sms"
      ? (typeof global.buildSmsUrl === "function" ? global.buildSmsUrl(emp.Mobile, fullText) : "")
      : (typeof global.buildWhatsAppUrl === "function" ? global.buildWhatsAppUrl(emp.Mobile, fullText) : "");
    if (!url) return alert("Invalid mobile number.");
    if (channel === "sms") global.location.href = url;
    else global.open(url, "_blank", "noopener,noreferrer");
  }

  async function triggerAbsentEmailsAdmin() {
    const today = todayStr();
    const ok = await confirmCriticalAction("Send Free Absent Emails", `Send absent alert emails (via Google MailApp) to all active staff absent today (${today}) who have an Email saved?`, false);
    if (!ok) return;
    const btn = document.getElementById("msgSendAbsentEmailsBtn");
    if (btn) { btn.disabled = true; btn.textContent = "⏳ Sending..."; }
    try {
      const res = await safePostCloud({ action: "SEND_ABSENT_EMAILS", date: today }, uniqueKey("SEND_ABS_EMAIL"), false);
      if (res.ok) {
        const msg = (res.data && res.data.message) || "Absent email job completed.";
        notifyPopup("📧 Absent Emails Processed", `<p>${esc(msg)}</p>`);
      } else {
        notifyToast(`❌ Email failed: ${res.error || "Unknown error"}`);
      }
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "📧 Send Absent Emails Now"; }
    }
  }

  async function sendAdminMessage() {
    const rawTarget = document.getElementById("msgTarget").value;
    const priority = document.getElementById("msgPriority").value;
    const title = document.getElementById("msgTitle").value.trim();
    const message = document.getElementById("msgBody").value.trim();
    if (!title || !message) return alert("Please enter both Title and Message Body.");

    const sentAt = new Date().toLocaleString("en-IN");
    let targets = [rawTarget];
    if (rawTarget.startsWith("DEPT:")) {
      const deptName = rawTarget.slice(5);
      const deptEmps = (cloud().employees || []).filter(
        e => String(e.Department || "").trim() === deptName && String(e.Status || "Active").toLowerCase() === "active"
      );
      if (deptEmps.length === 0) return alert("No active employees found in this department.");
      targets = deptEmps.map(e => e.Emp_Code);
    }

    let sentCount = 0;
    for (const target of targets) {
      const res = await safePostCloud({ action: "SEND_ADMIN_MESSAGE", target, priority, title, message, sentAt }, uniqueKey(`MSG_${target}`));
      if (res.ok) {
        if (!Array.isArray(cloud().messages)) cloud().messages = [];
        cloud().messages.push({ Target: target, Priority: priority, Title: title, Message: message, Sent_At: sentAt });
        sentCount++;
      }
    }

    if (sentCount > 0) {
      logLocalAudit("SEND_MESSAGE", `To=${rawTarget} (${sentCount} delivered) Title="${title}"`);
      notifyPopup("✅ Message Dispatched!", `<p>Target: <strong>${esc(rawTarget)}</strong> (${sentCount} delivered)</p><p><strong>${esc(title)}</strong><br>${esc(message)}</p>`);
      ADMIN_STATE.layers.broadcast = "history";
      renderAdmBroadcast();
    } else {
      notifyToast("❌ Failed to send message.");
    }
  }

  // ------------------------------------------------------------------------
  // 6. MODULE 5: RULES, SHIFTS & Z+ SECURITY SWITCHBOARD (3 LAYERS)
  // ------------------------------------------------------------------------
  function renderAdmFeatures() {
    const box = document.getElementById("page-adm-features");
    if (!box) return;
    const s = getSettings();
    const layer = ADMIN_STATE.layers.features;

    let contentHtml = "";
    if (layer === "toggles") {
      contentHtml = `
        <div class="card" style="max-width:700px;">
          <div class="card-header"><span>🎛️ Global Attendance Module Switches</span></div>
          <div class="row-2">
            <div><label>📍 GPS Geo-Fence Rule</label><select id="ftGps"><option value="ON" ${s.GPS_RULE !== "OFF" ? "selected" : ""}>ON (Campus Required)</option><option value="OFF" ${s.GPS_RULE === "OFF" ? "selected" : ""}>OFF (Allow Anywhere)</option></select></div>
            <div><label>📸 Live Selfie Requirement</label><select id="ftSelfie"><option value="ON" ${s.SELFIE_RULE !== "OFF" ? "selected" : ""}>ON (Mandatory)</option><option value="OFF" ${s.SELFIE_RULE === "OFF" ? "selected" : ""}>OFF (Optional)</option></select></div>
            <div><label>📝 Leave Application Portal</label><select id="ftLeave"><option value="ON" ${s.LEAVE_FEATURE !== "OFF" ? "selected" : ""}>ON (Enabled)</option><option value="OFF" ${s.LEAVE_FEATURE === "OFF" ? "selected" : ""}>OFF (Disabled)</option></select></div>
            <div><label>⏱️ Missed Punch Correction</label><select id="ftCorr"><option value="ON" ${s.CORR_FEATURE !== "OFF" ? "selected" : ""}>ON (Enabled)</option><option value="OFF" ${s.CORR_FEATURE === "OFF" ? "selected" : ""}>OFF (Disabled)</option></select></div>
            <div><label>🤖 AI Face Match Mode</label><select id="ftFaceRule"><option value="STRICT" ${(s.FACE_MATCH_RULE || "STRICT") === "STRICT" ? "selected" : ""}>STRICT (Block / Optional Pending)</option><option value="PENDING_APPROVAL" ${s.FACE_MATCH_RULE === "PENDING_APPROVAL" ? "selected" : ""}>PENDING APPROVAL (Auto-send for Review)</option><option value="WARN" ${s.FACE_MATCH_RULE === "WARN" ? "selected" : ""}>WARN (Log AI Score Only)</option><option value="OFF" ${s.FACE_MATCH_RULE === "OFF" ? "selected" : ""}>OFF</option></select></div>
            <div><label>🎯 AI Max Distance (0.55–0.60 best)</label><input id="ftFaceMaxDist" type="number" min="0.40" max="0.72" step="0.01" value="${esc(s.FACE_MAX_DISTANCE ?? 0.58)}"></div>
            <div><label>⏳ Low-Score Fallback (Pending Approval)</label><select id="ftFaceFallback"><option value="ON" ${s.FACE_ALLOW_PENDING_FALLBACK !== "OFF" ? "selected" : ""}>ON (Never strand real staff)</option><option value="OFF" ${s.FACE_ALLOW_PENDING_FALLBACK === "OFF" ? "selected" : ""}>OFF (Strict block only)</option></select></div>
          </div>
          <button class="btn btn-primary btn-block" id="ftSaveModuleBtn">⚡ Save Module Toggles</button>
        </div>
      `;
    } else if (layer === "shifts") {
      const normHHMM = (v, fb) =>
        typeof global.normalizeTimeHHMM === "function"
          ? global.normalizeTimeHHMM(v, fb)
          : (() => {
              const str = String(v ?? "").replace(/^'/, "").trim();
              const m = str.match(/(\d{1,2}):(\d{2})(?::\d{2})?\s*(AM|PM)?/i);
              if (!m) return fb;
              let h = parseInt(m[1], 10);
              const mins = parseInt(m[2], 10);
              const ap = m[3] ? m[3].toUpperCase() : "";
              if (ap === "PM" && h < 12) h += 12;
              if (ap === "AM" && h === 12) h = 0;
              return h >= 0 && h <= 23 && mins >= 0 && mins <= 59
                ? `${String(h).padStart(2, "0")}:${String(mins).padStart(2, "0")}`
                : fb;
            })();
      const shiftStartVal = normHHMM(s.LATE_CUTOFF_TIME, "08:00");
      const shiftEndVal = normHHMM(s.SHIFT_END_TIME, "17:30");
      contentHtml = `
        <div class="card" style="max-width:700px;">
          <div class="card-header"><span>⏰ Shift Timing, Grace & Half-Day Rules</span></div>
          <div class="row-2">
            <div><label>Shift Start / Late Cutoff (HH:MM)</label><input id="ftLateCutoff" type="time" value="${esc(shiftStartVal)}"><small style="color:#64748b;font-size:0.71rem;">Saved value: <strong>${esc(shiftStartVal)}</strong></small></div>
            <div><label>Shift End (HH:MM)</label><input id="ftShiftEnd" type="time" value="${esc(shiftEndVal)}"><small style="color:#64748b;font-size:0.71rem;">Saved value: <strong>${esc(shiftEndVal)}</strong></small></div>
            <div><label>Min. Extra for OT (Minutes)</label><input id="ftOtMinMins" type="number" min="0" max="360" step="15" value="${esc(s.OT_MIN_EXTRA_MINS ?? 120)}"><small style="color:#64748b;font-size:0.71rem;">120 = 2h+ extra total work hrs</small></div>
            <div>
              <label>OT Round-Off Grace (Minutes)</label>
              <select id="ftOtGrace">
                <option value="0" ${Number(s.OT_GRACE_MINS ?? 0) === 0 ? "selected" : ""}>0 min (Exact — Strict 2h+)</option>
                <option value="5" ${Number(s.OT_GRACE_MINS ?? 0) === 5 ? "selected" : ""}>5 min (e.g. 1h 55m → 2h OT)</option>
                <option value="10" ${Number(s.OT_GRACE_MINS ?? 0) === 10 ? "selected" : ""}>10 min (e.g. 1h 50m → 2h OT)</option>
              </select>
            </div>
            <div><label>Grace Period (Minutes)</label><input id="ftGrace" type="number" min="0" max="60" value="${esc(s.GRACE_MINS ?? 0)}"></div>
            <div><label>Half-Day Threshold (Hours)</label><input id="ftHalfDay" type="number" min="1" max="8" step="0.5" value="${esc(s.HALF_DAY_HOURS ?? 4)}"></div>
            <div>
              <label>Weekend Rule</label>
              <select id="ftWeekend">
                <option value="SUN" ${(s.WEEKEND_RULE || "SUN") === "SUN" ? "selected" : ""}>Sundays Only</option>
                <option value="ALT_SAT" ${s.WEEKEND_RULE === "ALT_SAT" ? "selected" : ""}>Sundays + 2nd & 4th Saturdays</option>
                <option value="SAT_SUN" ${s.WEEKEND_RULE === "SAT_SUN" ? "selected" : ""}>Saturdays & Sundays</option>
              </select>
            </div>
          </div>
          <button class="btn btn-primary btn-block" id="ftSaveShiftBtn">💾 Save Shift Rules</button>
        </div>
      `;
    } else {
      contentHtml = `
        <div class="card" style="max-width:700px;">
          <div class="card-header"><span>🛡️ SmartGuard Multi-Layer Security Controls</span></div>
          <div class="row-2">
            <div>
              <label>🔐 Admin Auto-Lock Timeout</label>
              <select id="ftAutoLock">
                <option value="3" ${Number(s.AUTO_LOCK_MINS) === 3 ? "selected" : ""}>3 Minutes (Strict)</option>
                <option value="5" ${Number(s.AUTO_LOCK_MINS) === 5 ? "selected" : ""}>5 Minutes</option>
                <option value="10" ${Number(s.AUTO_LOCK_MINS ?? 10) === 10 ? "selected" : ""}>10 Minutes (Default)</option>
                <option value="15" ${Number(s.AUTO_LOCK_MINS) === 15 ? "selected" : ""}>15 Minutes</option>
                <option value="0" ${Number(s.AUTO_LOCK_MINS) === 0 ? "selected" : ""}>Disabled</option>
              </select>
            </div>
            <div><label>🛡️ Block Weak Staff PINs</label><select id="ftStrictPin"><option value="ON" ${s.STRICT_PIN_POLICY !== "OFF" ? "selected" : ""}>ON (Recommended)</option><option value="OFF" ${s.STRICT_PIN_POLICY === "OFF" ? "selected" : ""}>OFF</option></select></div>
            <div><label>⚠️ Critical Action PIN Confirm</label><select id="ftCritConfirm"><option value="ON" ${s.REQUIRE_ADMIN_CONFIRM !== "OFF" ? "selected" : ""}>ON (Recommended)</option><option value="OFF" ${s.REQUIRE_ADMIN_CONFIRM === "OFF" ? "selected" : ""}>OFF</option></select></div>
            <div><label>⏱️ Rapid Punch Cooldown (Mins)</label><input id="ftCooldown" type="number" min="0" max="30" value="${esc(s.PUNCH_COOLDOWN_MINS ?? 2)}"></div>
            <div><label>⏳ Repeat IN Lock (Mins)</label><input id="ftInCooldown" type="number" min="0" max="180" value="${esc(s.IN_REPEAT_COOLDOWN_MINS ?? 30)}"></div>
            <div><label>📱 Punch Device Lock (1 Phone = 1 Staff)</label><select id="ftDeviceLock"><option value="ON" ${s.ENABLE_SERVER_DEVICE_LOCK !== "OFF" ? "selected" : ""}>ON (Recommended)</option><option value="OFF" ${s.ENABLE_SERVER_DEVICE_LOCK === "OFF" ? "selected" : ""}>OFF</option></select></div>
            <div><label>🔐 Login Device Lock (Check at Sign-In)</label><select id="ftLoginDevLock"><option value="OFF" ${(s.ENABLE_LOGIN_DEVICE_LOCK || "OFF") !== "ON" ? "selected" : ""}>OFF (Allow multi-device login)</option><option value="ON" ${s.ENABLE_LOGIN_DEVICE_LOCK === "ON" ? "selected" : ""}>ON (1 Phone = 1 Login)</option></select></div>
            <div><label>🚫 Auto-Block After Unapproved Absence</label><select id="ftAbsBlockRule"><option value="ON" ${s.ABSENCE_BLOCK_RULE !== "OFF" ? "selected" : ""}>ON (Admin must unblock)</option><option value="OFF" ${s.ABSENCE_BLOCK_RULE === "OFF" ? "selected" : ""}>OFF</option></select></div>
            <div><label>📅 Consecutive Absent Days to Block</label><input id="ftAbsBlockDays" type="number" min="1" max="15" value="${esc(s.ABSENCE_BLOCK_DAYS ?? 3)}"></div>
          </div>
          <button class="btn btn-primary btn-block" id="ftSaveSecBtn">🛡️ Apply SmartGuard Rules</button>
        </div>
      `;
    }

    box.innerHTML = `
      ${renderLayerBar("features", [
        { id: "toggles", label: "🎛️ Feature Toggles" },
        { id: "shifts", label: "⏰ Shift Rules" },
        { id: "security", label: "🛡️ SmartGuard Rules" }
      ])}
      ${contentHtml}
    `;

    box.onclick = ev => {
      const layerBtn = ev.target.closest("[data-set-layer]");
      if (layerBtn) {
        const [mod, id] = layerBtn.getAttribute("data-set-layer").split(":");
        ADMIN_STATE.layers[mod] = id;
        renderAdmFeatures();
      }
    };

    const mBtn = document.getElementById("ftSaveModuleBtn");
    if (mBtn) mBtn.addEventListener("click", () => saveFeatureFlags("modules"));
    const shBtn = document.getElementById("ftSaveShiftBtn");
    if (shBtn) shBtn.addEventListener("click", () => saveFeatureFlags("shifts"));
    const scBtn = document.getElementById("ftSaveSecBtn");
    if (scBtn) scBtn.addEventListener("click", () => saveFeatureFlags("security"));
  }

  async function saveFeatureFlags(mode = "modules") {
    let payload = { action: "SAVE_SETTINGS" };
    if (mode === "modules") {
      const gpsVal = document.getElementById("ftGps").value;
      const selfieVal = document.getElementById("ftSelfie").value;
      if (gpsVal === "OFF" || selfieVal === "OFF") {
        const ok = await confirmCriticalAction(
          "Weakening Campus Security",
          `Disabling ${gpsVal === "OFF" ? "GPS Rule" : ""} ${selfieVal === "OFF" ? "Selfie Rule" : ""} reduces attendance verification. Proceed?`,
          true
        );
        if (!ok) return;
      }
      Object.assign(payload, {
        GPS_RULE: gpsVal,
        SELFIE_RULE: selfieVal,
        LEAVE_FEATURE: document.getElementById("ftLeave").value,
        CORR_FEATURE: document.getElementById("ftCorr").value,
        FACE_MATCH_RULE: document.getElementById("ftFaceRule") ? document.getElementById("ftFaceRule").value : "STRICT",
        FACE_MAX_DISTANCE: Number(document.getElementById("ftFaceMaxDist") ? document.getElementById("ftFaceMaxDist").value : 0.58),
        FACE_ALLOW_PENDING_FALLBACK: document.getElementById("ftFaceFallback") ? document.getElementById("ftFaceFallback").value : "ON"
      });
    } else if (mode === "shifts") {
      const nTime = (v, fb) => (typeof global.normalizeTimeHHMM === "function" ? global.normalizeTimeHHMM(v, fb) : (v || fb));
      Object.assign(payload, {
        LATE_CUTOFF_TIME: nTime(document.getElementById("ftLateCutoff").value, "08:00"),
        SHIFT_END_TIME: nTime(document.getElementById("ftShiftEnd") ? document.getElementById("ftShiftEnd").value : "", "17:30"),
        OT_MIN_EXTRA_MINS: Math.max(0, Number(document.getElementById("ftOtMinMins") ? document.getElementById("ftOtMinMins").value : 120)),
        OT_GRACE_MINS: Math.max(0, Number(document.getElementById("ftOtGrace") ? document.getElementById("ftOtGrace").value : 0)),
        GRACE_MINS: Math.max(0, Number(document.getElementById("ftGrace").value || 0)),
        HALF_DAY_HOURS: Math.max(1, Number(document.getElementById("ftHalfDay").value || 4)),
        WEEKEND_RULE: document.getElementById("ftWeekend").value
      });
    } else {
      Object.assign(payload, {
        AUTO_LOCK_MINS: Number(document.getElementById("ftAutoLock").value ?? 10),
        STRICT_PIN_POLICY: document.getElementById("ftStrictPin").value,
        REQUIRE_ADMIN_CONFIRM: document.getElementById("ftCritConfirm").value,
        PUNCH_COOLDOWN_MINS: Math.max(0, Number(document.getElementById("ftCooldown").value ?? 2)),
        IN_REPEAT_COOLDOWN_MINS: Math.max(0, Number(document.getElementById("ftInCooldown") ? document.getElementById("ftInCooldown").value : 30)),
        ENABLE_SERVER_DEVICE_LOCK: document.getElementById("ftDeviceLock") ? document.getElementById("ftDeviceLock").value : "ON",
        ENABLE_LOGIN_DEVICE_LOCK: document.getElementById("ftLoginDevLock") ? document.getElementById("ftLoginDevLock").value : "OFF",
        ABSENCE_BLOCK_RULE: document.getElementById("ftAbsBlockRule") ? document.getElementById("ftAbsBlockRule").value : "ON",
        ABSENCE_BLOCK_DAYS: Math.max(1, Math.min(15, Number(document.getElementById("ftAbsBlockDays") ? document.getElementById("ftAbsBlockDays").value : 3)))
      });
    }

    const res = await safePostCloud(payload, uniqueKey(`SAVE_SETTINGS_${mode.toUpperCase()}`));
    if (res.ok) {
      Object.assign(getSettings(), payload);
      resetIdleTimer();
      logLocalAudit("SAVE_SETTINGS_" + mode.toUpperCase(), JSON.stringify(payload));
      notifyPopup("✅ Policy Updated!", "<p>Settings saved and applied across all staff portals.</p>");
      renderAdmDashboard();
      renderAdmSettings();
    } else {
      notifyToast(`❌ Failed to save settings: ${res.error || "Unknown error"}`);
    }
  }

  // ------------------------------------------------------------------------
  // 7. MODULE 6: HIGH-CLASS HOLIDAY & YEAR CALENDAR MANAGER
  // ------------------------------------------------------------------------
  function normalizeHolidayEntry(h) {
    let dStr = normDate(h.Date);
    let title = String(h.Title || h.Name || "").trim();
    let shifted = false;
    // Detect legacy shifted sheet row where Date landed inside Title column
    if (!dStr && title) {
      const maybe = normDate(title);
      if (maybe && /^\d{4}-\d{2}-\d{2}$/.test(maybe)) {
        dStr = maybe;
        title = maybe.endsWith("-12-25") ? "Christmas" : "School Holiday";
        shifted = true;
      }
    }
    const cat = String(h.Category || "School Holiday").trim() || "School Holiday";
    return { raw: h, holId: String(h.Hol_ID || "").trim(), date: dStr, title: title || "School Holiday", category: cat, shifted };
  }

  function formatPrettyHolidayDate(dateStr) {
    if (!dateStr) return { short: "—", weekday: "" };
    const d = new Date(dateStr + "T00:00:00");
    if (Number.isNaN(d.getTime())) return { short: dateStr, weekday: "" };
    return {
      short: `${String(d.getDate()).padStart(2, "0")} ${MONTH_NAMES[d.getMonth()].slice(0, 3)} ${d.getFullYear()}`,
      weekday: WEEKDAYS[d.getDay()]
    };
  }

  function holidayCatBadge(cat) {
    const c = String(cat || "").toLowerCase();
    if (c.includes("national")) return `<span class="pill pill-blue">${esc(cat)}</span>`;
    if (c.includes("festival")) return `<span class="pill pill-amber">${esc(cat)}</span>`;
    if (c.includes("vacation")) return `<span class="pill pill-purple">${esc(cat)}</span>`;
    if (c.includes("optional")) return `<span class="pill pill-green">${esc(cat)}</span>`;
    return `<span class="pill pill-blue">${esc(cat)}</span>`;
  }

  function renderAdmHolidays() {
    const box = document.getElementById("page-adm-holidays");
    if (!box) return;

    const layer = ADMIN_STATE.layers.holidays;
    const allNorm = (cloud().holidays || [])
      .map(normalizeHolidayEntry)
      .sort((a, b) => String(a.date || "9999").localeCompare(String(b.date || "9999")));
    const years = getAvailableYears();
    const selYear = ADMIN_STATE.holidayYear;
    const today = todayStr();

    const yearList = selYear === 0 ? allNorm : allNorm.filter(h => h.date && h.date.startsWith(String(selYear)));
    const natCount = yearList.filter(h => h.category.toLowerCase().includes("national") || h.category.toLowerCase().includes("festival")).length;
    const vacCount = yearList.filter(h => h.category.toLowerCase().includes("vacation")).length;
    const shiftedCount = allNorm.filter(h => h.shifted).length;
    const upcoming = allNorm.find(h => h.date && h.date >= today) || null;
    const upcomingSub = (() => {
      if (!upcoming) return "None upcoming";
      const diff = Math.round((new Date(upcoming.date + "T00:00:00") - new Date(today + "T00:00:00")) / 86400000);
      const pretty = formatPrettyHolidayDate(upcoming.date).short;
      return diff === 0 ? `Today (${pretty})` : `In ${diff}d • ${pretty}`;
    })();

    const editing = ADMIN_STATE.holidayEdit;
    const q = String(ADMIN_STATE.holidayQuery || "").trim().toLowerCase();
    const catF = ADMIN_STATE.holidayCatFilter || "ALL";
    const visibleList = yearList.filter(h => {
      if (catF !== "ALL" && h.category !== catF) return false;
      if (q && !`${h.date} ${h.title} ${h.category}`.toLowerCase().includes(q)) return false;
      return true;
    });

    const kpiHtml = `
      <div class="stats-row" style="margin-bottom:14px;">
        <div class="stat-card" style="border-left-color:var(--blue);"><h3>${yearList.length}</h3><p>Total Holidays (${selYear === 0 ? "All" : selYear})</p></div>
        <div class="stat-card" style="border-left-color:var(--green);"><h3 style="font-size:1.1rem;">${esc(upcoming ? upcoming.title : "—")}</h3><p>${esc(upcomingSub)}</p></div>
        <div class="stat-card" style="border-left-color:var(--amber);"><h3>${natCount}</h3><p>National &amp; Festival</p></div>
        <div class="stat-card" style="border-left-color:var(--purple);"><h3>${vacCount}</h3><p>Vacation Days</p></div>
      </div>
      ${shiftedCount > 0 ? `<div class="card" style="background:#fef3c7;border-color:#f59e0b;color:#92400e;font-size:0.82rem;font-weight:700;padding:10px 14px;margin-bottom:12px;">⚠️ ${shiftedCount} old holiday row(s) had a date shifted into the Title column. Click <strong>Edit</strong> → <strong>Update</strong> (or run <em>🏫 Gurukul Payroll → Repair Holidays Sheet</em>) so payroll counts it properly as Paid Holiday!</div>` : ""}
    `;

    let contentHtml = "";
    if (layer === "manage") {
      const formFrom = editing ? editing.oldDate : today;
      const formTo = editing ? editing.oldDate : "";
      const formTitle = editing ? editing.title : "";
      const formCat = editing ? editing.category : "School Holiday";
      contentHtml = `
        ${kpiHtml}
        <div class="grid-2">
          <div class="card">
            <div class="card-header">
              <span>${editing ? "✏️ Edit School Holiday" : "➕ Add Holiday / Vacation Range"}</span>
              ${editing ? `<button type="button" class="btn btn-outline btn-sm" id="holCancelEditBtn">Cancel</button>` : ""}
            </div>
            <div class="row-2">
              <div>
                <label>${editing ? "Date *" : "From Date *"}</label>
                <input type="date" id="holDate" value="${esc(formFrom)}">
              </div>
              <div>
                <label>To Date ${editing ? "(single)" : "(optional range)"}</label>
                <input type="date" id="holToDate" value="${esc(formTo)}" ${editing ? "disabled" : ""}>
              </div>
            </div>
            <div id="holRangeHint" style="font-size:0.74rem;color:#0369a1;font-weight:700;margin:-4px 0 8px;"></div>
            <label>Holiday / Festival Name *</label>
            <input id="holTitle" value="${esc(formTitle)}" placeholder="Example: Diwali Vacation / Republic Day">
            <label>Category</label>
            <select id="holCategory">
              ${["National", "Festival", "School Vacation", "School Holiday", "Optional / Staff Only"]
                .map(c => `<option value="${c}" ${formCat === c ? "selected" : ""}>${c}</option>`)
                .join("")}
            </select>
            <button type="button" class="btn btn-primary btn-block" id="holSaveBtn">${editing ? "💾 Update Holiday" : "🎉 Save Holiday"}</button>
            <p style="font-size:0.72rem;color:#64748b;margin:8px 0 0;">
              💡 Declared holidays show as <strong>H (Paid Holiday)</strong> on Admin &amp; Staff calendars — no salary cut on these dates.
            </p>
          </div>
          <div class="card">
            <div class="card-header">
              <span>📋 Declared Holidays (${visibleList.length})</span>
              <select id="holYearSel" style="width:auto;margin:0;padding:5px 10px;font-size:0.78rem;">
                <option value="0" ${selYear === 0 ? "selected" : ""}>All Years</option>
                ${years.map(y => `<option value="${y}" ${selYear === y ? "selected" : ""}>Year ${y}</option>`).join("")}
              </select>
            </div>
            <div class="adm-toolbar" style="margin-bottom:8px;">
              <input id="holSearch" placeholder="🔍 Search holiday..." value="${esc(ADMIN_STATE.holidayQuery)}">
              <select id="holCatFilter">
                <option value="ALL" ${catF === "ALL" ? "selected" : ""}>All Categories</option>
                <option value="National" ${catF === "National" ? "selected" : ""}>National</option>
                <option value="Festival" ${catF === "Festival" ? "selected" : ""}>Festival</option>
                <option value="School Vacation" ${catF === "School Vacation" ? "selected" : ""}>School Vacation</option>
                <option value="School Holiday" ${catF === "School Holiday" ? "selected" : ""}>School Holiday</option>
                <option value="Optional / Staff Only" ${catF === "Optional / Staff Only" ? "selected" : ""}>Optional</option>
              </select>
            </div>
            <div class="table-wrap" style="max-height:420px;overflow-y:auto;">
              <table style="min-width:100%;">
                <thead><tr><th>Date</th><th>Holiday Name</th><th>Category</th><th>Action</th></tr></thead>
                <tbody>
                  ${
                    visibleList.length === 0
                      ? `<tr><td colspan="4" style="text-align:center;color:#64748b;padding:18px;">No holidays found for this filter.</td></tr>`
                      : visibleList
                          .map((h, i) => {
                            const fmt = formatPrettyHolidayDate(h.date);
                            const rawIdx = allNorm.indexOf(h);
                            return `
                              <tr ${h.shifted ? `style="background:#fffbeb;"` : ""}>
                                <td style="white-space:nowrap;">
                                  <strong>${esc(fmt.short)}</strong>
                                  <div style="font-size:0.7rem;color:#64748b;">${esc(fmt.weekday || "")} ${h.shifted ? `<span style="color:#b45309;font-weight:700;">• Shifted Row</span>` : ""}</div>
                                </td>
                                <td><strong>${esc(h.title)}</strong></td>
                                <td>${holidayCatBadge(h.category)}</td>
                                <td style="white-space:nowrap;">
                                  <button type="button" class="btn btn-outline btn-sm" data-edit-hol="${rawIdx}" title="Edit">✏️</button>
                                  <button type="button" class="btn btn-danger btn-sm" data-del-hol="${rawIdx}" title="Delete">🗑️</button>
                                </td>
                              </tr>
                            `;
                          })
                          .join("")
                  }
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `;
    } else {
      const y = selYear === 0 ? new Date().getFullYear() : selYear;
      const presets = [
        { date: `${y}-01-14`, title: "Makar Sankranti / Uttarayan", category: "Festival" },
        { date: `${y}-01-26`, title: "Republic Day", category: "National" },
        { date: `${y}-03-04`, title: "Holi / Dhuleti", category: "Festival" },
        { date: `${y}-03-27`, title: "Ram Navami / Swaminarayan Jayanti", category: "Festival" },
        { date: `${y}-08-15`, title: "Independence Day", category: "National" },
        { date: `${y}-08-28`, title: "Raksha Bandhan", category: "Festival" },
        { date: `${y}-09-04`, title: "Janmashtami", category: "Festival" },
        { date: `${y}-10-02`, title: "Gandhi Jayanti", category: "National" },
        { date: `${y}-10-20`, title: "Dussehra (Vijayadashami)", category: "Festival" },
        { date: `${y}-11-08`, title: "Diwali", category: "Festival" },
        { date: `${y}-11-09`, title: "Gujarati New Year (Bestu Varas)", category: "Festival" },
        { date: `${y}-12-25`, title: "Christmas", category: "National" }
      ];
      const missingFixed = presets.filter(p => p.category === "National" && !allNorm.some(h => h.date === p.date));
      contentHtml = `
        ${kpiHtml}
        <div class="card">
          <div class="card-header">
            <span>⚡ National &amp; Gujarat / Gurukul Holiday Presets (${y})</span>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
              <select id="holYearSel" style="width:auto;margin:0;padding:5px 10px;font-size:0.78rem;">
                ${years.map(yr => `<option value="${yr}" ${y === yr ? "selected" : ""}>Year ${yr}</option>`).join("")}
              </select>
              ${missingFixed.length > 0 ? `<button type="button" class="btn btn-primary btn-sm" id="holAddAllFixedBtn">+ Add All Fixed National (${missingFixed.length})</button>` : ""}
            </div>
          </div>
          <p style="font-size:0.8rem;color:#64748b;margin:0 0 10px;">
            Fixed national dates are ready for 1-click add. Festival dates can be adjusted right here before clicking <strong>+ Add</strong>!
          </p>
          <div class="table-wrap">
            <table style="min-width:100%;">
              <thead><tr><th>Date (Editable)</th><th>Holiday / Festival</th><th>Category</th><th>Action</th></tr></thead>
              <tbody>
                ${presets
                  .map((p, idx) => {
                    const exists = allNorm.some(h => h.date === p.date || h.title.toLowerCase() === p.title.toLowerCase());
                    return `
                      <tr>
                        <td><input type="date" id="holPreDate_${idx}" value="${p.date}" style="margin:0;padding:5px 8px;width:155px;font-size:0.8rem;" ${exists ? "disabled" : ""}></td>
                        <td><strong>${esc(p.title)}</strong></td>
                        <td>${holidayCatBadge(p.category)}</td>
                        <td>${exists ? `<span class="adm-badge-ok">✅ Added</span>` : `<button type="button" class="btn btn-outline btn-sm" data-preset-idx="${idx}" data-preset-title="${esc(p.title)}" data-preset-cat="${esc(p.category)}">+ Add</button>`}</td>
                      </tr>
                    `;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }

    box.innerHTML = `
      ${renderLayerBar("holidays", [
        { id: "manage", label: `🎉 Holidays (${allNorm.length})` },
        { id: "presets", label: "⚡ Gujarat & National Presets" }
      ])}
      ${contentHtml}
    `;

    // Store normalized list for safe O(1) button lookups
    ADMIN_STATE._holNormList = allNorm;

    box.onclick = async ev => {
      const layerBtn = ev.target.closest("[data-set-layer]");
      if (layerBtn) {
        const [mod, id] = layerBtn.getAttribute("data-set-layer").split(":");
        ADMIN_STATE.layers[mod] = id;
        renderAdmHolidays();
        return;
      }
      const editBtn = ev.target.closest("[data-edit-hol]");
      if (editBtn) {
        const h = (ADMIN_STATE._holNormList || [])[Number(editBtn.getAttribute("data-edit-hol"))];
        if (h) {
          ADMIN_STATE.holidayEdit = { holId: h.holId, oldDate: h.date, title: h.title, category: h.category };
          renderAdmHolidays();
          document.getElementById("holTitle")?.focus();
        }
        return;
      }
      const delBtn = ev.target.closest("[data-del-hol]");
      if (delBtn) {
        const h = (ADMIN_STATE._holNormList || [])[Number(delBtn.getAttribute("data-del-hol"))];
        if (h) await deleteSchoolHoliday(h);
        return;
      }
      const preBtn = ev.target.closest("[data-preset-idx]");
      if (preBtn) {
        const idx = preBtn.getAttribute("data-preset-idx");
        const dateInp = document.getElementById("holPreDate_" + idx);
        const dt = dateInp ? dateInp.value : "";
        const tt = preBtn.getAttribute("data-preset-title");
        const ct = preBtn.getAttribute("data-preset-cat") || "Festival";
        if (dt && tt) await saveHolidayRecord({ fromDate: dt, toDate: dt, title: tt, category: ct });
      }
    };

    const updateRangeHint = () => {
      const f = document.getElementById("holDate")?.value || "";
      const t = document.getElementById("holToDate")?.value || "";
      const hEl = document.getElementById("holRangeHint");
      if (!hEl) return;
      if (!f || !t || t === f) { hEl.textContent = ""; return; }
      if (t < f) { hEl.style.color = "#dc2626"; hEl.textContent = "⚠️ To Date must be on or after From Date."; return; }
      const days = Math.round((new Date(t + "T00:00:00") - new Date(f + "T00:00:00")) / 86400000) + 1;
      hEl.style.color = "#0369a1";
      hEl.textContent = `📅 ${days} day(s) will be added together as paid holiday/vacation.`;
    };

    document.getElementById("holDate")?.addEventListener("change", updateRangeHint);
    document.getElementById("holToDate")?.addEventListener("change", updateRangeHint);
    document.getElementById("holSaveBtn")?.addEventListener("click", addSchoolHoliday);
    document.getElementById("holCancelEditBtn")?.addEventListener("click", () => { ADMIN_STATE.holidayEdit = null; renderAdmHolidays(); });
    document.getElementById("holYearSel")?.addEventListener("change", ev => { ADMIN_STATE.holidayYear = Number(ev.target.value); renderAdmHolidays(); });
    document.getElementById("holCatFilter")?.addEventListener("change", ev => { ADMIN_STATE.holidayCatFilter = ev.target.value; renderAdmHolidays(); });
    document.getElementById("holSearch")?.addEventListener("input", ev => { ADMIN_STATE.holidayQuery = ev.target.value; renderAdmHolidays(); restoreInputFocus("holSearch"); });
    document.getElementById("holAddAllFixedBtn")?.addEventListener("click", async () => {
      const y = selYear === 0 ? new Date().getFullYear() : selYear;
      const fixed = [
        { date: `${y}-01-26`, title: "Republic Day", category: "National" },
        { date: `${y}-08-15`, title: "Independence Day", category: "National" },
        { date: `${y}-10-02`, title: "Gandhi Jayanti", category: "National" },
        { date: `${y}-12-25`, title: "Christmas", category: "National" }
      ];
      for (const p of fixed) {
        if (!allNorm.some(h => h.date === p.date)) {
          await saveHolidayRecord({ fromDate: p.date, toDate: p.date, title: p.title, category: p.category }, true);
        }
      }
      notifyToast(`✅ Fixed national holidays added for ${y}!`);
      renderAdmHolidays();
    });
  }

  async function saveHolidayRecord(opts, silent = false) {
    const fromDate = opts.fromDate || opts.date || "";
    const toDate = opts.toDate || fromDate;
    const title = String(opts.title || "").trim();
    const category = String(opts.category || "School Holiday").trim();
    const oldDate = opts.oldDate || "";
    const holId = opts.holId || "";

    const res = await safePostCloud(
      { action: "ADD_HOLIDAY", date: fromDate, fromDate, toDate, title, category, oldDate, holId },
      uniqueKey(`HOL_${fromDate}_${toDate}_${Date.now()}`),
      false
    );
    if (res.ok) {
      if (!Array.isArray(cloud().holidays)) cloud().holidays = [];
      if (holId || oldDate) {
        const hit = cloud().holidays.find(h => (holId && String(h.Hol_ID || "") === holId) || (oldDate && normDate(h.Date) === oldDate));
        if (hit) {
          hit.Date = fromDate;
          hit.Title = title;
          hit.Category = category;
        } else {
          cloud().holidays.push({ Hol_ID: res.data?.holId || `HOL-${Date.now()}`, Date: fromDate, Title: title, Category: category });
        }
      } else {
        const dates = (res.data && Array.isArray(res.data.dates)) ? res.data.dates : [fromDate];
        dates.forEach(dStr => {
          const ex = cloud().holidays.find(h => normDate(h.Date) === dStr);
          if (ex) { ex.Title = title; ex.Category = category; }
          else cloud().holidays.push({ Hol_ID: `HOL-${Date.now()}-${dStr}`, Date: dStr, Title: title, Category: category });
        });
      }
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      ADMIN_STATE.holidayEdit = null;
      logLocalAudit(oldDate ? "HOLIDAY_UPDATED" : "ADD_HOLIDAY", `${fromDate}${toDate !== fromDate ? " → " + toDate : ""}: ${title}`);
      if (!silent) {
        notifyToast(`✅ Holiday saved: ${title} (${fromDate}${toDate !== fromDate ? " → " + toDate : ""})`);
        renderAdmHolidays();
        renderAdmDashboard();
      }
    } else if (!silent) {
      notifyToast(`❌ Failed to save holiday: ${res.error || "Unknown error"}`);
    }
  }

  async function addSchoolHoliday() {
    const fromDate = document.getElementById("holDate")?.value || "";
    const toDate = document.getElementById("holToDate")?.value || fromDate;
    const title = document.getElementById("holTitle")?.value.trim() || "";
    const category = document.getElementById("holCategory")?.value || "School Holiday";
    if (!fromDate || !title) return alert("Please enter both Date and Holiday Name.");
    if (toDate && toDate < fromDate) return alert("To Date cannot be before From Date.");
    const editing = ADMIN_STATE.holidayEdit;
    await saveHolidayRecord({
      fromDate,
      toDate: editing ? fromDate : (toDate || fromDate),
      title,
      category,
      oldDate: editing ? editing.oldDate : "",
      holId: editing ? editing.holId : ""
    });
  }

  async function deleteSchoolHoliday(h) {
    const label = `${h.title} (${h.date || "shifted row"})`;
    const ok = await confirmCriticalAction("Delete Holiday", `Remove holiday: ${label}?`, false);
    if (!ok) return;
    const res = await safePostCloud(
      { action: "DELETE_HOLIDAY", holId: h.holId, date: h.date, title: h.raw?.Title || h.title },
      uniqueKey(`DEL_HOL_${h.holId || h.date || Date.now()}`),
      false
    );
    if (res.ok) {
      cloud().holidays = (cloud().holidays || []).filter(item => item !== h.raw);
      if (typeof global.saveCloudCache === "function") global.saveCloudCache();
      logLocalAudit("DELETE_HOLIDAY", label);
      notifyToast(`🗑️ Holiday deleted: ${h.title}`);
      renderAdmHolidays();
      renderAdmDashboard();
    } else {
      notifyToast(`❌ Could not delete holiday: ${res.error || "Backend handler required"}`);
    }
  }

  // ------------------------------------------------------------------------
  // 8. MODULE 7: ENTERPRISE REPORTS, ANNUAL MATRIX & EXPORTS (4 LAYERS)
  // ------------------------------------------------------------------------
  function isEmpActiveForPayroll(e) {
    return String((e && e.Status) || "Active").trim().toLowerCase() === "active";
  }

  function computePeriodSummary(prefix, deptFilter, queryFilter) {
    const q = String(queryFilter || "").trim().toLowerCase();
    const normDeptFilter = deptFilter && deptFilter !== "ALL" ? normDept(deptFilter) : "ALL";
    const includeInactive = Boolean(ADMIN_STATE.reportIncludeInactive);
    const emps = (cloud().employees || []).filter(e => {
      if (!includeInactive && !isEmpActiveForPayroll(e)) return false;
      const dept = normDept(e.Department || "");
      if (normDeptFilter !== "ALL" && dept !== normDeptFilter) return false;
      if (q && !`${e.Emp_Code || ""} ${e.Full_Name || ""} ${dept}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const logs = (cloud().attendance || []).filter(r => !prefix || normDate(r.Date).startsWith(prefix));
    const approvedLeaves = (cloud().leaves || []).filter(l => String(l.Status || "").trim().toUpperCase() === "APPROVED");
    const s = getSettings();
    const halfDayHrs = Number(s.HALF_DAY_HOURS || 4);
    const otMinMins = Math.max(0, Number(s.OT_MIN_EXTRA_MINS !== undefined && s.OT_MIN_EXTRA_MINS !== "" ? s.OT_MIN_EXTRA_MINS : 120));

    return emps.map(e => {
      const code = String(e.Emp_Code || "").toUpperCase().trim();
      const empLogs = logs.filter(r => normEmpCodeKey(r.Emp_Code) === code);
      const dayMap = new Map();
      empLogs.forEach(r => {
        const d = normDate(r.Date);
        if (!d) return;
        if (!dayMap.has(d)) dayMap.set(d, []);
        dayMap.get(d).push(r);
      });

      let presentDays = 0;
      let fullDays = 0;
      let lateDays = 0;
      let halfDays = 0;
      let totalWorkMins = 0;
      let totalStayMins = 0;
      let calcOtMins = 0;
      dayMap.forEach(dLogs => {
        presentDays++;
        const ins = dLogs.filter(r => String(r.Type || r.Action || "").trim().toUpperCase() === "IN")
          .sort((a, b) => (parseMinutesFromTimeStr(a.Time) ?? 9999) - (parseMinutesFromTimeStr(b.Time) ?? 9999));
        const outs = dLogs.filter(r => String(r.Type || r.Action || "").trim().toUpperCase() === "OUT")
          .sort((a, b) => (parseMinutesFromTimeStr(a.Time) ?? 9999) - (parseMinutesFromTimeStr(b.Time) ?? 9999));
        if (ins.length && isPunchLate(ins[0])) lateDays++;

        let dm = 0;
        let om = 0;
        let sm = 0;
        if (ins.length && outs.length && typeof global.computeDutyAndOt === "function") {
          const calc = global.computeDutyAndOt(ins[0].Time, outs[outs.length - 1].Time, s);
          dm = calc.dutyMins;
          om = calc.otMins;
          sm = calc.totalStayMins;
        } else {
          dm = computeWorkMinutesForLogs(dLogs);
          sm = dm;
        }
        totalWorkMins += dm;
        totalStayMins += sm;
        calcOtMins += om;
        const hasOut = outs.length > 0;
        if (hasOut && dm > 0 && dm < halfDayHrs * 60) halfDays++;
        else fullDays++;
      });

      const approvedOtHrs = empLogs
        .filter(r => String(r.OT_Status || "").trim().toUpperCase() === "APPROVED" && (parseFloat(r.OT_Hours || 0) * 60) >= otMinMins)
        .reduce((acc, r) => acc + (parseFloat(r.OT_Hours || 0) || 0), 0);

      // Count multi-day leaves accurately ONLY for days inside the selected month/year prefix!
      let leaveDays = 0;
      approvedLeaves
        .filter(l => normEmpCodeKey(l.Emp_Code) === code)
        .forEach(l => {
          const f = normDate(l.From_Date || l.From);
          const t = normDate(l.To_Date || l.To || f);
          if (!f || !t) return;
          const p1 = f.split("-").map(Number);
          const p2 = t.split("-").map(Number);
          const cur = new Date(p1[0], p1[1] - 1, p1[2]);
          const end = new Date(p2[0], p2[1] - 1, p2[2]);
          while (cur <= end) {
            const ds = `${cur.getFullYear()}-${String(cur.getMonth() + 1).padStart(2, "0")}-${String(cur.getDate()).padStart(2, "0")}`;
            if (!prefix || ds.startsWith(prefix)) leaveDays++;
            cur.setDate(cur.getDate() + 1);
          }
        });

      const payableDays = Number((fullDays + halfDays * 0.5 + leaveDays).toFixed(1));
      return {
        Emp_Code: code,
        Full_Name: properName(e.Full_Name || code),
        Department: normDept(e.Department || "-"),
        Present_Days: presentDays,
        Full_Days: fullDays,
        Late_Days: lateDays,
        Half_Days: halfDays,
        Total_Work_Hours: Number((totalWorkMins / 60).toFixed(1)),
        Total_Stay_Hours: Number((totalStayMins / 60).toFixed(1)),
        Approved_Leave_Days: leaveDays,
        Approved_OT_Hours: Number((approvedOtHrs > 0 ? approvedOtHrs : calcOtMins / 60).toFixed(2)),
        Payable_Days: payableDays
      };
    });
  }

  function renderAdmReports() {
    const box = document.getElementById("page-adm-reports");
    if (!box) return;

    const layer = ADMIN_STATE.layers.reports;
    const years = getAvailableYears();
    const depts = getDepartments();
    const prefix = ADMIN_STATE.reportMonth ? ymStr(ADMIN_STATE.reportYear, ADMIN_STATE.reportMonth) : String(ADMIN_STATE.reportYear);
    const periodLabel = ADMIN_STATE.reportMonth ? `${MONTH_NAMES[ADMIN_STATE.reportMonth - 1]} ${ADMIN_STATE.reportYear}` : `Full Year ${ADMIN_STATE.reportYear}`;

    const filterBar = `
      <div class="card">
        <div class="adm-toolbar" style="margin-bottom:0;">
          <select id="repYear">
            ${years.map(y => `<option value="${y}" ${ADMIN_STATE.reportYear === y ? "selected" : ""}>Year: ${y}</option>`).join("")}
          </select>
          <select id="repMonth">
            <option value="0" ${ADMIN_STATE.reportMonth === 0 ? "selected" : ""}>Full Year (All 12 Months)</option>
            ${MONTH_NAMES.map((m, i) => `<option value="${i + 1}" ${ADMIN_STATE.reportMonth === i + 1 ? "selected" : ""}>${esc(m)}</option>`).join("")}
          </select>
          <select id="repDept">
            <option value="ALL">All Departments</option>
            ${depts.map(d => `<option value="${esc(d)}" ${ADMIN_STATE.reportDept === d ? "selected" : ""}>${esc(d)}</option>`).join("")}
          </select>
          <input id="repSearch" placeholder="🔍 Search Employee..." value="${esc(ADMIN_STATE.reportQuery)}">
          <label style="display:flex;align-items:center;gap:5px;font-size:0.78rem;margin:0;cursor:pointer;white-space:nowrap;">
            <input id="repIncInactive" type="checkbox" ${ADMIN_STATE.reportIncludeInactive ? "checked" : ""} style="width:auto;margin:0;"> Include Inactive
          </label>
        </div>
      </div>
    `;

    let contentHtml = "";
    if (layer === "monthly") {
      const summary = computePeriodSummary(prefix, ADMIN_STATE.reportDept, ADMIN_STATE.reportQuery);
      contentHtml = `
        ${filterBar}
        <div class="card">
          <div class="card-header">
            <span>📊 Attendance & Payroll Matrix (${esc(periodLabel)})</span>
            <button class="btn btn-green btn-sm" id="repQuickCsv">⬇️ Export Matrix CSV</button>
          </div>
          <p style="font-size:0.74rem;color:#475569;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:7px 10px;margin:0 0 10px;">
            <strong>Payable Days Formula:</strong> <code>Full Days + (Half-Days × 0.5) + Approved Leaves</code> &nbsp;•&nbsp; Total Present = Full Days + Half-Days &nbsp;•&nbsp; <strong>OT (2h+)</strong> = total worked hours beyond shift duration (kept separate from Work Hrs).
          </p>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Code</th><th>Name</th><th>Dept</th><th>Full</th><th>Half-Day</th><th>Total Present</th><th>Late</th><th>Work Hrs</th><th>Leaves</th><th>OT (2h+)</th><th>Payable Days</th></tr></thead>
              <tbody>
                ${
                  summary.length === 0
                    ? `<tr><td colspan="11" style="text-align:center;color:#64748b;">No matching records.</td></tr>`
                    : summary
                        .map(
                          s => `
                            <tr>
                              <td style="white-space:nowrap;"><strong>${esc(s.Emp_Code)}</strong></td>
                              <td class="staff-name-cap" style="white-space:nowrap;">${esc(s.Full_Name)}</td>
                              <td style="white-space:nowrap;">${esc(s.Department)}</td>
                              <td><span class="pill pill-green">${s.Full_Days}</span></td>
                              <td><span class="pill ${s.Half_Days > 0 ? "pill-amber" : "pill-blue"}">${s.Half_Days}</span></td>
                              <td><strong>${s.Present_Days}</strong></td>
                              <td><span class="pill ${s.Late_Days > 0 ? "pill-amber" : "pill-blue"}">${s.Late_Days}</span></td>
                              <td style="white-space:nowrap;"><strong>${s.Total_Work_Hours}h</strong></td>
                              <td>${s.Approved_Leave_Days}</td>
                              <td style="white-space:nowrap;">${s.Approved_OT_Hours > 0 ? `<span class="pill pill-purple">+${s.Approved_OT_Hours}h</span>` : "—"}</td>
                              <td><strong>${s.Payable_Days}</strong></td>
                            </tr>
                          `
                        )
                        .join("")
                }
              </tbody>
            </table>
          </div>
        </div>
      `;
    } else if (layer === "annual") {
      const rq = (ADMIN_STATE.reportQuery || "").trim().toLowerCase();
      const normRepDept = ADMIN_STATE.reportDept !== "ALL" ? normDept(ADMIN_STATE.reportDept) : "ALL";
      const includeInactive = Boolean(ADMIN_STATE.reportIncludeInactive);
      const emps = (cloud().employees || []).filter(e => {
        if (!includeInactive && !isEmpActiveForPayroll(e)) return false;
        const d = normDept(e.Department || "");
        if (normRepDept !== "ALL" && d !== normRepDept) return false;
        if (rq && !`${e.Emp_Code || ""} ${e.Full_Name || ""} ${d}`.toLowerCase().includes(rq)) return false;
        return true;
      });
      const yLogs = (cloud().attendance || []).filter(r => normDate(r.Date).startsWith(String(ADMIN_STATE.reportYear)));
      contentHtml = `
        ${filterBar}
        <div class="card">
          <div class="card-header"><span>📆 ${ADMIN_STATE.reportYear} Full-Year 12-Month Breakdown (Present Days per Month)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Code</th><th>Name</th>${SHORT_MONTHS.map(m => `<th>${m}</th>`).join("")}<th>Total</th></tr></thead>
              <tbody>
                ${
                  emps.length === 0
                    ? `<tr><td colspan="15" style="text-align:center;color:#64748b;">No employees found.</td></tr>`
                    : emps
                        .map(e => {
                          const code = String(e.Emp_Code || "").toUpperCase().trim();
                          let yearTotal = 0;
                          const cols = SHORT_MONTHS.map((_, i) => {
                            const pfx = ymStr(ADMIN_STATE.reportYear, i + 1);
                            const days = new Set(yLogs.filter(r => normEmpCodeKey(r.Emp_Code) === code && normDate(r.Date).startsWith(pfx)).map(r => normDate(r.Date))).size;
                            yearTotal += days;
                            return `<td>${days || "-"}</td>`;
                          }).join("");
                          return `<tr><td style="white-space:nowrap;"><strong>${esc(code)}</strong></td><td class="staff-name-cap" style="white-space:nowrap;">${esc(properName(e.Full_Name || "-"))}</td>${cols}<td><strong>${yearTotal}</strong></td></tr>`;
                        })
                        .join("")
                }
              </tbody>
            </table>
          </div>
        </div>
      `;
    } else if (layer === "punctuality") {
      const summary = computePeriodSummary(prefix, ADMIN_STATE.reportDept, ADMIN_STATE.reportQuery).sort((a, b) => b.Late_Days - a.Late_Days);
      contentHtml = `
        ${filterBar}
        <div class="card">
          <div class="card-header"><span>⏱️ Punctuality & Latecomer Ranking (${esc(periodLabel)})</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Code</th><th>Name</th><th>Department</th><th>Present Days</th><th>Late Days</th><th>On-Time Rate</th></tr></thead>
              <tbody>
                ${summary
                  .map(s => {
                    const rate = s.Present_Days ? Math.round(((s.Present_Days - s.Late_Days) / s.Present_Days) * 100) : 100;
                    return `<tr><td><strong>${esc(s.Emp_Code)}</strong></td><td>${esc(s.Full_Name)}</td><td>${esc(s.Department)}</td><td>${s.Present_Days}</td><td><span class="pill ${s.Late_Days > 0 ? "pill-red" : "pill-green"}">${s.Late_Days}</span></td><td><strong>${rate}%</strong></td></tr>`;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>
        </div>
      `;
    } else if (layer === "salary") {
      contentHtml = renderLiveSalaryLedgerHtml(filterBar, periodLabel);
    } else {
      contentHtml = `
        ${filterBar}
        <div class="card" style="max-width:700px;">
          <div class="card-header"><span>⬇️ Secure Excel (CSV) Export Center</span></div>
          <p style="font-size:0.82rem;color:#64748b;margin-bottom:12px;">All CSV exports include UTF-8 BOM encoding and Formula Injection Protection.</p>
          <div class="row-2" style="margin-bottom:10px;">
            <button class="btn btn-green" id="expAttBtn">⬇️ Raw Attendance Logs (${esc(periodLabel)})</button>
            <button class="btn btn-primary" id="expMonthlyBtn">⬇️ Summary Payroll Matrix (${esc(periodLabel)})</button>
          </div>
          <div class="row-2">
            <button class="btn btn-dark" id="expStaffBtn">⬇️ Full Staff Directory</button>
            <button class="btn btn-outline" id="expAuditBtn">⬇️ Security Audit Logs</button>
          </div>
        </div>
      `;
    }

    box.innerHTML = `
      ${renderLayerBar("reports", [
        { id: "monthly", label: "📊 Payroll Matrix" },
        { id: "annual", label: "📆 12-Month Grid" },
        { id: "punctuality", label: "⏱️ Punctuality" },
        { id: "exports", label: "⬇️ Exports" },
        { id: "salary", label: "💰 Salary Ledger" }
      ])}
      ${contentHtml}
    `;

    box.onclick = ev => {
      const layerBtn = ev.target.closest("[data-set-layer]");
      if (layerBtn) {
        const [mod, id] = layerBtn.getAttribute("data-set-layer").split(":");
        ADMIN_STATE.layers[mod] = id;
        renderAdmReports();
      }
    };

    const bindVal = (id, fn) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener("change", ev => { fn(ev.target.value); renderAdmReports(); });
    };
    bindVal("repYear", v => { ADMIN_STATE.reportYear = Number(v); });
    bindVal("repMonth", v => { ADMIN_STATE.reportMonth = Number(v); });
    bindVal("repDept", v => { ADMIN_STATE.reportDept = v; });

    const rSearch = document.getElementById("repSearch");
    if (rSearch) {
      rSearch.addEventListener("input", ev => {
        ADMIN_STATE.reportQuery = ev.target.value;
        renderAdmReports();
        restoreInputFocus("repSearch");
      });
    }
    const rInc = document.getElementById("repIncInactive");
    if (rInc) {
      rInc.addEventListener("change", ev => {
        ADMIN_STATE.reportIncludeInactive = Boolean(ev.target.checked);
        renderAdmReports();
      });
    }

    const bindClick = (id, fn) => { const el = document.getElementById(id); if (el) el.addEventListener("click", fn); };
    bindClick("repQuickCsv", exportMonthlySummaryCSV);
    bindClick("expAttBtn", exportAttendanceCSV);
    bindClick("expMonthlyBtn", exportMonthlySummaryCSV);
    bindClick("expStaffBtn", exportStaffCSV);
    bindClick("expAuditBtn", exportAuditCSV);
    bindClick("salSaveAllBtn", saveInAppSalaryMaster);
    bindClick("salExportCsvBtn", exportSalaryLedgerCSV);
  }

  function computeSalaryLedgerRows() {
    const year = ADMIN_STATE.reportYear;
    const month = ADMIN_STATE.reportMonth > 0 ? ADMIN_STATE.reportMonth : new Date().getMonth() + 1;
    const targetYM = ymStr(year, month);
    const daysInMonth = new Date(year, month, 0).getDate();
    const today = todayStr();
    const idxData = buildDayIndex();

    const salMap = new Map();
    (cloud().salaryMaster || []).forEach(r => {
      const c = String(r.Emp_Code || "").toUpperCase().trim();
      if (c) salMap.set(c, r);
    });

    const normRepDeptSal = ADMIN_STATE.reportDept !== "ALL" ? normDept(ADMIN_STATE.reportDept) : "ALL";
    const sCfg = getSettings();
    const otMinMinsSal = Math.max(0, Number(sCfg.OT_MIN_EXTRA_MINS !== undefined && sCfg.OT_MIN_EXTRA_MINS !== "" ? sCfg.OT_MIN_EXTRA_MINS : 120));
    const includeInactiveSal = Boolean(ADMIN_STATE.reportIncludeInactive);
    const emps = (cloud().employees || []).filter(e => {
      if (!includeInactiveSal && !isEmpActiveForPayroll(e)) return false;
      const dept = normDept(e.Department || "");
      if (normRepDeptSal !== "ALL" && dept !== normRepDeptSal) return false;
      const q = (ADMIN_STATE.reportQuery || "").trim().toLowerCase();
      if (q && !`${e.Emp_Code || ""} ${e.Full_Name || ""} ${dept}`.toLowerCase().includes(q)) return false;
      return true;
    });

    const rows = emps.map(e => {
      const code = String(e.Emp_Code || "").toUpperCase().trim();
      const sal = salMap.get(code) || {};
      const monthlySalary = Math.max(0, Number(sal.Monthly_Salary || 0));
      const basisDays = Number(sal.Basis_Days || 26) === 30 ? 30 : 26;
      const otRate = Math.max(0, Number(sal.OT_Rate_Per_Hr || 0));
      const advanceDed = Math.max(0, Number(sal.Advance_Deduction || 0));

      let presentFull = 0, lateCount = 0, halfDays = 0, paidLeaves = 0, holidays = 0, weekends = 0, absentDays = 0, workMins = 0, otHrs = 0;
      for (let d = 1; d <= daysInMonth; d++) {
        const ds = `${targetYM}-${String(d).padStart(2, "0")}`;
        if (ds > today) continue;
        const st = getEmployeeDayStatus(ds, code, idxData);
        if (st.code === "P" || st.code === "L") {
          presentFull++;
          if (st.code === "L") lateCount++;
        } else if (st.code === "HD") {
          halfDays++;
        } else if (st.code === "LV") {
          paidLeaves++;
        } else if (st.code === "H") {
          holidays++;
        } else if (st.code === "W") {
          weekends++;
        } else if (st.code === "A") {
          absentDays++;
        }
        workMins += st.workMins || 0;
        (st.logs || []).forEach(r => {
          const val = Number(r.OT_Hours || 0);
          if (String(r.OT_Status || "").trim().toUpperCase() === "APPROVED" && val * 60 >= otMinMinsSal) otHrs += val;
        });
      }

      const perDay = basisDays > 0 ? Number((monthlySalary / basisDays).toFixed(2)) : 0;
      const payableDays = basisDays === 26
        ? presentFull + halfDays * 0.5 + paidLeaves + holidays
        : presentFull + halfDays * 0.5 + paidLeaves + holidays + weekends;
      const otAmount = Number((otHrs * otRate).toFixed(2));
      const netSalary = Math.max(0, Math.round(perDay * payableDays + otAmount - advanceDed));

      return {
        code, name: properName(e.Full_Name || code), dept: normDept(e.Department || "Staff"),
        monthlySalary, basisDays, perDay,
        presentFull, lateCount, halfDays, paidLeaves, holidays, weekends, absentDays,
        payableDays: Number(payableDays.toFixed(1)),
        totalHours: Number((workMins / 60).toFixed(1)),
        otHrs: Number(otHrs.toFixed(2)),
        otRate, otAmount, advanceDed, netSalary, targetYM
      };
    });
    return { targetYM, rows };
  }

  function renderLiveSalaryLedgerHtml(filterBar) {
    const { targetYM, rows } = computeSalaryLedgerRows();
    const totalGross = rows.reduce((sum, r) => sum + r.monthlySalary, 0);
    const totalNet = rows.reduce((sum, r) => sum + r.netSalary, 0);
    const totalOtAmt = rows.reduce((sum, r) => sum + r.otAmount, 0);

    return `
      ${filterBar}
      <div class="stats-row">
        <div class="stat-card" style="border-left-color:#2563eb;"><h3>₹${totalGross.toLocaleString("en-IN")}</h3><p>Total Base Salary</p></div>
        <div class="stat-card" style="border-left-color:#16a34a;"><h3>₹${totalNet.toLocaleString("en-IN")}</h3><p>Net Payable (${esc(targetYM)})</p></div>
        <div class="stat-card" style="border-left-color:#f59e0b;"><h3>₹${Math.round(totalOtAmt).toLocaleString("en-IN")}</h3><p>Total OT Amount</p></div>
        <div class="stat-card" style="border-left-color:#0f172a;"><h3>${rows.length}</h3><p>Staff in Ledger</p></div>
      </div>

      <div class="card">
        <div class="card-header">
          <span>💰 Live Monthly Salary Ledger (${esc(targetYM)})</span>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button type="button" class="btn btn-primary btn-sm" id="salSaveAllBtn">💾 Save Salaries to Cloud</button>
            <button type="button" class="btn btn-green btn-sm" id="salExportCsvBtn">⬇️ Export Salary CSV</button>
          </div>
        </div>
        <p style="font-size:0.78rem;color:#64748b;margin:0 0 10px;">
          Enter <strong>Monthly Salary</strong>, <strong>Basis (26 or 30 days)</strong>, <strong>OT Rate/Hr</strong>, and <strong>Advance Deduction</strong> below, then click <strong>Save Salaries to Cloud</strong>. Payables auto-calculate from attendance, leaves & holidays.
        </p>
        <div class="table-wrap">
          <table style="min-width:100%;">
            <thead>
              <tr>
                <th>Code</th><th>Name</th><th>Monthly ₹</th><th>Basis</th><th>Per Day</th>
                <th>P</th><th>L</th><th>HD</th><th>LV</th><th>H</th><th>A</th>
                <th>Pay Days</th><th>Hrs</th><th>OT Hrs</th><th>OT Rate</th><th>Adv Ded</th><th>Net Salary</th>
              </tr>
            </thead>
            <tbody>
              ${rows.map(r => `
                <tr data-sal-row="${esc(r.code)}" data-sal-name="${esc(r.name)}" data-sal-dept="${esc(r.dept)}">
                  <td><strong>${esc(r.code)}</strong></td>
                  <td>${esc(r.name)}</td>
                  <td><input class="sal-inp-base" type="number" min="0" value="${r.monthlySalary}" style="width:92px;padding:4px;margin:0;"></td>
                  <td>
                    <select class="sal-inp-basis" style="width:66px;padding:4px;margin:0;">
                      <option value="26" ${r.basisDays === 26 ? "selected" : ""}>26d</option>
                      <option value="30" ${r.basisDays === 30 ? "selected" : ""}>30d</option>
                    </select>
                  </td>
                  <td>₹${r.perDay}</td>
                  <td>${r.presentFull}</td>
                  <td>${r.lateCount}</td>
                  <td>${r.halfDays}</td>
                  <td>${r.paidLeaves}</td>
                  <td>${r.holidays}</td>
                  <td>${r.absentDays}</td>
                  <td><strong>${r.payableDays}</strong></td>
                  <td>${r.totalHours}h</td>
                  <td>${r.otHrs}</td>
                  <td><input class="sal-inp-ot" type="number" min="0" value="${r.otRate}" style="width:70px;padding:4px;margin:0;"></td>
                  <td><input class="sal-inp-adv" type="number" min="0" value="${r.advanceDed}" style="width:78px;padding:4px;margin:0;"></td>
                  <td style="background:#dcfce7;color:#166534;font-weight:900;">₹${r.netSalary.toLocaleString("en-IN")}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  async function saveInAppSalaryMaster() {
    const trList = Array.from(document.querySelectorAll("tr[data-sal-row]"));
    if (trList.length === 0) return;
    const records = trList.map(tr => ({
      empId: tr.getAttribute("data-sal-row"),
      fullName: tr.getAttribute("data-sal-name"),
      department: tr.getAttribute("data-sal-dept"),
      monthlySalary: Math.max(0, Number(tr.querySelector(".sal-inp-base")?.value || 0)),
      basisDays: Number(tr.querySelector(".sal-inp-basis")?.value || 26) === 30 ? 30 : 26,
      otRate: Math.max(0, Number(tr.querySelector(".sal-inp-ot")?.value || 0)),
      advanceDed: Math.max(0, Number(tr.querySelector(".sal-inp-adv")?.value || 0))
    }));
    const res = await safePostCloud({ action: "SAVE_SALARY_MASTER", records }, uniqueKey("SAVE_SAL_MASTER"));
    if (res.ok) {
      cloud().salaryMaster = records.map(r => ({
        Emp_Code: r.empId, Full_Name: r.fullName, Department: r.department,
        Monthly_Salary: r.monthlySalary, Basis_Days: r.basisDays,
        OT_Rate_Per_Hr: r.otRate, Advance_Deduction: r.advanceDed
      }));
      logLocalAudit("SAVE_SALARY_MASTER", `Updated ${records.length} staff salary profiles`);
      notifyPopup("✅ Salaries Saved!", `<p>Saved salary profiles for <strong>${records.length} staff</strong> and recalculated Net Payable amounts.</p>`);
      renderAdmReports();
    } else {
      notifyToast(`❌ Failed to save salaries: ${res.error || "Unknown error"}`);
    }
  }

  function exportSalaryLedgerCSV() {
    const { targetYM, rows } = computeSalaryLedgerRows();
    const csvRows = [
      ["Month", "Emp_Code", "Full_Name", "Department", "Monthly_Salary", "Basis_Days", "Per_Day_Rate", "Present", "Late", "Half_Days", "Paid_Leaves", "Holidays", "Weekends", "Absent", "Payable_Days", "Total_Hours", "OT_Hours", "OT_Rate", "OT_Amount", "Advance_Ded", "Net_Salary"],
      ...rows.map(r => [r.targetYM, r.code, r.name, r.dept, r.monthlySalary, r.basisDays, r.perDay, r.presentFull, r.lateCount, r.halfDays, r.paidLeaves, r.holidays, r.weekends, r.absentDays, r.payableDays, r.totalHours, r.otHrs, r.otRate, r.otAmount, r.advanceDed, r.netSalary])
    ];
    downloadCSV(`Gurukul_Salary_Ledger_${targetYM}.csv`, csvRows);
  }

  function csvSafeCell(val) {
    let s = String(val ?? "");
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  }

  function downloadCSV(filename, rows) {
    const csvBody = rows.map(r => r.map(csvSafeCell).join(",")).join("\n");
    const blob = new Blob(["\uFEFF" + csvBody], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    logLocalAudit("EXPORT_CSV", filename);
  }

  function exportAttendanceCSV() {
    const prefix = ADMIN_STATE.reportMonth ? ymStr(ADMIN_STATE.reportYear, ADMIN_STATE.reportMonth) : String(ADMIN_STATE.reportYear);
    const includeInactive = Boolean(ADMIN_STATE.reportIncludeInactive);
    const activeSet = new Set(
      (cloud().employees || [])
        .filter(e => includeInactive || isEmpActiveForPayroll(e))
        .map(e => normEmpCodeKey(e.Emp_Code))
    );
    const normDeptFilter = ADMIN_STATE.reportDept !== "ALL" ? normDept(ADMIN_STATE.reportDept) : "ALL";
    const logs = (cloud().attendance || []).filter(r => {
      if (prefix && !normDate(r.Date).startsWith(prefix)) return false;
      if (!includeInactive && !activeSet.has(normEmpCodeKey(r.Emp_Code))) return false;
      if (normDeptFilter !== "ALL" && normDept(r.Department || "") !== normDeptFilter) return false;
      return true;
    });
    const rows = [["Date", "Emp_Code", "Name", "Department", "Type", "Time", "Distance_m", "OT_Hours", "OT_Status"]];
    logs.forEach(r =>
      rows.push([r.Date || "", r.Emp_Code || "", r.Full_Name || r.Emp_Name || "", r.Department || "", r.Type || r.Action || "", r.Time || "", r.GPS_Dist_m || r.Distance || "", r.OT_Hours || "", r.OT_Status || ""])
    );
    downloadCSV(`Gurukul_Attendance_${prefix}.csv`, rows);
  }

  function exportMonthlySummaryCSV() {
    const prefix = ADMIN_STATE.reportMonth ? ymStr(ADMIN_STATE.reportYear, ADMIN_STATE.reportMonth) : String(ADMIN_STATE.reportYear);
    const summary = computePeriodSummary(prefix, ADMIN_STATE.reportDept, ADMIN_STATE.reportQuery);
    const rows = [["Period", "Emp_Code", "Full_Name", "Department", "Present_Days", "Late_Days", "Half_Days", "Total_Work_Hours", "Approved_Leave_Days", "Approved_OT_Hours", "Payable_Days"]];
    summary.forEach(s =>
      rows.push([prefix, s.Emp_Code, s.Full_Name, s.Department, s.Present_Days, s.Late_Days, s.Half_Days, s.Total_Work_Hours, s.Approved_Leave_Days, s.Approved_OT_Hours, s.Payable_Days])
    );
    downloadCSV(`Gurukul_Summary_${prefix}.csv`, rows);
  }

  function exportStaffCSV() {
    const includeInactive = Boolean(ADMIN_STATE.reportIncludeInactive);
    const emps = (cloud().employees || []).filter(e => includeInactive || isEmpActiveForPayroll(e));
    const rows = [["Emp_Code", "Full_Name", "Department", "Mobile", "Role", "Status", "PL", "CL", "SL"]];
    emps.forEach(e =>
      rows.push([e.Emp_Code || "", e.Full_Name || "", e.Department || "", e.Mobile || "", e.Role || "", e.Status || "", e.PL ?? 0, e.CL ?? 0, e.SL ?? 0])
    );
    downloadCSV(`Gurukul_Staff_Directory_${todayStr()}.csv`, rows);
  }

  function exportAuditCSV() {
    const audits = cloud().auditLogs || [];
    const rows = [["Timestamp", "User", "Action", "Details"]];
    audits.forEach(a => rows.push([a.Timestamp || a.Time || "", a.User || a.Emp_Code || "", a.Action || "", a.Details || a.Remark || ""]));
    downloadCSV(`Gurukul_Security_Audit_${todayStr()}.csv`, rows);
  }

  // ------------------------------------------------------------------------
  // 9. MODULE 8: GEO-FENCE, Z+ POSTURE & AUDIT LOGS (3 LAYERS)
  // ------------------------------------------------------------------------
  function renderAdmSettings() {
    const box = document.getElementById("page-adm-settings");
    if (!box) return;

    const layer = ADMIN_STATE.layers.settings;
    const s = getSettings();
    const emps = cloud().employees || [];
    const weakStaff = emps.filter(e => String(e.Status || "Active").toLowerCase() === "active" && WEAK_PINS.has(String(e.PIN || "")));

    let secScore = 100;
    if (s.GPS_RULE === "OFF") secScore -= 25;
    if (s.SELFIE_RULE === "OFF") secScore -= 25;
    if (Number(s.AUTO_LOCK_MINS ?? 10) === 0) secScore -= 15;
    if (s.STRICT_PIN_POLICY === "OFF") secScore -= 15;
    if (weakStaff.length > 0) secScore -= Math.min(20, weakStaff.length * 5);
    secScore = Math.max(0, secScore);

    let contentHtml = "";
    if (layer === "posture") {
      const checks = [
        { name: "Campus GPS Geo-Fence", ok: s.GPS_RULE !== "OFF" },
        { name: "Mandatory Live Selfie", ok: s.SELFIE_RULE !== "OFF" },
        { name: "Idle Session Auto-Lock", ok: Number(s.AUTO_LOCK_MINS ?? 10) > 0 },
        { name: "Strict Weak-PIN Blocker", ok: s.STRICT_PIN_POLICY !== "OFF" },
        { name: "Critical Action Confirmation", ok: s.REQUIRE_ADMIN_CONFIRM !== "OFF" },
        { name: "Zero Weak Staff PINs", ok: weakStaff.length === 0 }
      ];
      contentHtml = `
        <div class="card">
          <div class="card-header">
            <span>🛡️ SmartGuard Security Score: ${secScore}/100</span>
            <span class="pill ${secScore >= 85 ? "pill-green" : secScore >= 60 ? "pill-amber" : "pill-red"}">${secScore >= 85 ? "HARDENED" : secScore >= 60 ? "MODERATE" : "AT RISK"}</span>
          </div>
          <div class="adm-prog-wrap" style="margin-bottom:14px;"><div class="adm-prog-bar" style="width:${secScore}%;background:${secScore >= 85 ? "var(--green)" : secScore >= 60 ? "var(--amber)" : "var(--danger)"};"></div></div>
          <div class="table-wrap">
            <table style="min-width:100%;">
              <thead><tr><th>Security Control</th><th>Status</th></tr></thead>
              <tbody>
                ${checks.map(c => `<tr><td>${esc(c.name)}</td><td><span class="${c.ok ? "adm-badge-ok" : "adm-badge-danger"}">${c.ok ? "ACTIVE" : "NEEDS ATTENTION"}</span></td></tr>`).join("")}
              </tbody>
            </table>
          </div>
        </div>
      `;
    } else if (layer === "geofence") {
      const hasCoords = s.SCHOOL_LAT && s.SCHOOL_LNG;
      const mapsUrl = hasCoords ? `https://maps.google.com/?q=${encodeURIComponent(s.SCHOOL_LAT)},${encodeURIComponent(s.SCHOOL_LNG)}` : "";
      contentHtml = `
        <div class="card">
          <div class="card-header">
            <span>📍 Campus Geo-Fence Coordinates & Radius</span>
            ${mapsUrl ? `<a href="${esc(mapsUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-outline btn-sm">🗺️ Verify on Google Maps</a>` : ""}
          </div>
          <div class="row-3">
            <div><label>School Latitude (-90 to 90)</label><input id="setLat" value="${esc(s.SCHOOL_LAT || "")}" placeholder="21.7051"></div>
            <div><label>School Longitude (-180 to 180)</label><input id="setLng" value="${esc(s.SCHOOL_LNG || "")}" placeholder="72.9959"></div>
            <div><label>Staff Mobile Radius (m)</label><input id="setRad" type="number" min="15" max="5000" value="${esc(s.GPS_RADIUS || 40)}"></div>
          </div>
          <div class="row-2" style="margin-bottom:10px;">
            <div><label>QR / Shared Kiosk Radius (m)</label><input id="setQrRad" type="number" min="10" max="500" value="${esc(s.QR_GPS_RADIUS || s.GPS_RADIUS || 50)}"></div>
            <div style="font-size:0.76rem;color:#64748b;display:flex;align-items:center;">Campus radius for Shared Kiosk & QR + Face punches (matches main GPS radius if kept in sync).</div>
          </div>
          <div class="row-2" style="margin-bottom:12px;">
            <button class="btn btn-outline" id="gpsCurrBtn">📍 Use Current Location</button>
            <button class="btn btn-primary" id="gpsSaveBtn">💾 Save Geo-Fence</button>
          </div>
          <button class="btn btn-dark btn-sm" id="gpsTestBtn">🧪 Test My Current Distance from Campus</button>
          <div id="gpsTestResult" style="margin-top:8px;font-size:0.82rem;color:#334155;"></div>
        </div>
      `;
    } else {
      const q = ADMIN_STATE.auditQuery.trim().toLowerCase();
      const audits = (cloud().auditLogs || [])
        .slice(-150)
        .reverse()
        .filter(a => !q || `${a.Timestamp || a.Time || ""} ${a.User || a.Emp_Code || ""} ${a.Action || ""} ${a.Details || a.Remark || ""}`.toLowerCase().includes(q));
      contentHtml = `
        <div class="card">
          <div class="card-header">
            <span>🕵️ Security Audit Trail (${audits.length})</span>
            <button class="btn btn-outline btn-sm" id="auditExpBtn">⬇️ Export Audit CSV</button>
          </div>
          <div class="adm-toolbar">
            <input id="auditSearch" placeholder="🔍 Filter by user, action or details..." value="${esc(ADMIN_STATE.auditQuery)}">
          </div>
          ${
            audits.length === 0
              ? `<p style="color:#64748b;font-size:0.84rem;">No audit logs match your filter.</p>`
              : `
                <div class="table-wrap" style="max-height:380px;overflow-y:auto;">
                  <table style="min-width:100%;">
                    <thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Details</th></tr></thead>
                    <tbody>
                      ${audits.map(a => `<tr><td>${esc(a.Timestamp || a.Time || "-")}</td><td><strong>${esc(a.User || a.Emp_Code || "-")}</strong></td><td><span class="pill pill-blue">${esc(a.Action || "-")}</span></td><td>${esc(a.Details || a.Remark || "-")}</td></tr>`).join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>

        <div class="card" style="border-left:5px solid #dc2626;">
          <div class="card-header">
            <span>🗄️ Safe Backup & Archive Old Data (Admin Only)</span>
            <span class="pill pill-red">PIN Protected</span>
          </div>
          <p style="font-size:0.8rem;color:#475569;margin:0 0 10px;">
            Keep the live app and Google Sheet fast by archiving records older than 6 months. A complete <strong>CSV backup downloads automatically BEFORE</strong> any row is moved to <code>Archive_Attendance</code> / <code>Archive_Movement</code>.
          </p>
          <div class="row-2">
            <div>
              <label>Archive Records Older Than</label>
              <select id="archMonthsSel">
                <option value="3">3 Months</option>
                <option value="6" selected>6 Months (Recommended)</option>
                <option value="12">12 Months</option>
              </select>
            </div>
            <div style="display:flex;align-items:flex-end;">
              <button type="button" class="btn btn-danger btn-block" id="archRunBtn">🔐 Backup CSV & Archive Old Logs</button>
            </div>
          </div>
        </div>
      `;
    }

    box.innerHTML = `
      ${renderLayerBar("settings", [
        { id: "posture", label: `🛡️ Security Score (${secScore}%)` },
        { id: "geofence", label: "📍 Campus Geo-Fence" },
        { id: "audit", label: "🕵️ Audit Trail" }
      ])}
      ${contentHtml}
    `;

    box.onclick = ev => {
      const layerBtn = ev.target.closest("[data-set-layer]");
      if (layerBtn) {
        const [mod, id] = layerBtn.getAttribute("data-set-layer").split(":");
        ADMIN_STATE.layers[mod] = id;
        renderAdmSettings();
      }
    };

    const gCurr = document.getElementById("gpsCurrBtn");
    if (gCurr) gCurr.addEventListener("click", fillCurrentGpsForSchool);
    const gSave = document.getElementById("gpsSaveBtn");
    if (gSave) gSave.addEventListener("click", saveGpsSettings);
    const gTest = document.getElementById("gpsTestBtn");
    if (gTest) gTest.addEventListener("click", testCurrentDistanceFromCampus);
    const aExp = document.getElementById("auditExpBtn");
    if (aExp) aExp.addEventListener("click", exportAuditCSV);
    const aSearch = document.getElementById("auditSearch");
    if (aSearch) {
      aSearch.addEventListener("input", ev => {
        ADMIN_STATE.auditQuery = ev.target.value;
        renderAdmSettings();
        restoreInputFocus("auditSearch");
      });
    }
    const archBtn = document.getElementById("archRunBtn");
    if (archBtn) archBtn.addEventListener("click", runSafeArchiveOldData);
  }

  async function runSafeArchiveOldData() {
    const months = Math.max(1, Number(document.getElementById("archMonthsSel")?.value || 6));
    const cutoff = new Date();
    cutoff.setMonth(cutoff.getMonth() - months);
    const cutoffStr = `${cutoff.getFullYear()}-${String(cutoff.getMonth() + 1).padStart(2, "0")}-${String(cutoff.getDate()).padStart(2, "0")}`;

    const oldLogs = (cloud().attendance || []).filter(r => {
      const d = normDate(r.Date);
      return d && d < cutoffStr;
    });

    const ok = await confirmCriticalAction(
      "Backup & Archive Old Logs",
      `Archive ${oldLogs.length} attendance record(s) (and old movement logs) before ${cutoffStr}? A CSV backup will download automatically before archiving.`,
      true
    );
    if (!ok) return;

    if (oldLogs.length > 0) {
      const rows = [
        ["ID", "Date", "Emp_Code", "Full_Name", "Department", "Type", "Time", "GPS_Dist_m", "GPS_Coords", "OT_Hours", "OT_Status", "Photo_URL", "Source", "Remark"],
        ...oldLogs.map(r => [r.ID || "", r.Date || "", r.Emp_Code || "", r.Full_Name || "", r.Department || "", r.Type || "", r.Time || "", r.GPS_Dist_m ?? "", r.GPS_Coords || "", r.OT_Hours ?? 0, r.OT_Status || "", r.Photo_URL || "", r.Source || "", r.Remark || ""])
      ];
      downloadCSV(`Gurukul_BACKUP_Before_${cutoffStr}.csv`, rows);
    }

    const res = await safePostCloud({ action: "ARCHIVE_OLD_LOGS", months }, uniqueKey("ARCHIVE_LOGS"));
    if (res.ok) {
      cloud().attendance = (cloud().attendance || []).filter(r => {
        const d = normDate(r.Date);
        return !d || d >= cutoffStr;
      });
      logLocalAudit("ARCHIVE_OLD_LOGS", `Archived logs older than ${cutoffStr}`);
      notifyPopup("✅ Backup & Archive Complete!", `<p>CSV backup downloaded and old rows before <strong>${esc(cutoffStr)}</strong> moved safely to Archive tabs.</p>`);
      renderAdminAll();
    } else {
      notifyToast(`❌ Archive failed: ${res.error || "Unknown error"}`);
    }
  }

  async function fillCurrentGpsForSchool() {
    if (typeof global.getGpsPos !== "function") return alert("GPS helper unavailable.");
    const pos = await global.getGpsPos();
    if (!pos || !pos.ok) return alert("Could not get GPS location. Please allow Location permission.");
    document.getElementById("setLat").value = pos.lat.toFixed(6);
    document.getElementById("setLng").value = pos.lng.toFixed(6);
    notifyToast("📍 Current GPS coordinates populated.");
  }

  async function testCurrentDistanceFromCampus() {
    const out = document.getElementById("gpsTestResult");
    const lat = Number(document.getElementById("setLat").value);
    const lng = Number(document.getElementById("setLng").value);
    const rad = Number(document.getElementById("setRad").value || 40);
    if (Number.isNaN(lat) || Number.isNaN(lng)) return alert("Enter valid School Latitude & Longitude first.");
    if (typeof global.getGpsPos !== "function") return alert("GPS helper unavailable.");
    const pos = await global.getGpsPos();
    if (!pos || !pos.ok) return alert("Could not get current GPS location.");
    const dist = haversineMeters(lat, lng, pos.lat, pos.lng);
    if (out) {
      out.innerHTML = dist <= rad
        ? `<span class="adm-badge-ok">✅ INSIDE FENCE</span> Distance from campus center: <strong>${dist}m</strong> (Allowed: ${rad}m)`
        : `<span class="adm-badge-danger">❌ OUTSIDE FENCE</span> Distance from campus center: <strong>${dist}m</strong> (Allowed: ${rad}m)`;
    }
  }

  async function saveGpsSettings() {
    const latStr = document.getElementById("setLat").value.trim();
    const lngStr = document.getElementById("setLng").value.trim();
    const radNum = Number(document.getElementById("setRad").value || 40);
    const lat = Number(latStr);
    const lng = Number(lngStr);

    if (!latStr || Number.isNaN(lat) || lat < -90 || lat > 90) return alert("Latitude must be between -90 and 90.");
    if (!lngStr || Number.isNaN(lng) || lng < -180 || lng > 180) return alert("Longitude must be between -180 and 180.");
    if (Number.isNaN(radNum) || radNum < 15 || radNum > 5000) return alert("GPS Radius must be between 15 and 5000 meters.");

    const ok = await confirmCriticalAction(
      "Update Campus Geo-Fence",
      `Apply campus coordinates (${lat.toFixed(6)}, ${lng.toFixed(6)}) with ${radNum}m radius?`,
      true
    );
    if (!ok) return;

    const payload = {
      action: "SAVE_SETTINGS",
      SCHOOL_LAT: lat.toFixed(6),
      SCHOOL_LNG: lng.toFixed(6),
      GPS_RADIUS: radNum,
      QR_GPS_RADIUS: Math.max(10, Math.min(500, Number(document.getElementById("setQrRad")?.value || 40)))
    };

    const res = await safePostCloud(payload, uniqueKey("SAVE_GPS_SETTINGS"));
    if (res.ok) {
      Object.assign(getSettings(), payload);
      logLocalAudit("SAVE_GPS", `Lat=${payload.SCHOOL_LAT}, Lng=${payload.SCHOOL_LNG}, Radius=${radNum}m`);
      notifyPopup("✅ Geo-Fence Updated!", `<p>Allowed campus radius set to <strong>${radNum} meters</strong>.</p>`);
      renderAdmSettings();
    } else {
      notifyToast(`❌ Failed to save GPS settings: ${res.error || "Unknown error"}`);
    }
  }

  // Expose public API globally for seamless integration
  global.initAdminPortal = initAdminPortal;
  global.renderAdminAll = renderAdminAll;
  global.renderAdmDashboard = renderAdmDashboard;
  global.renderAdmApprovals = renderAdmApprovals;
  global.renderAdmStaff = renderAdmStaff;
  global.renderAdmBroadcast = renderAdmBroadcast;
  global.renderAdmFeatures = renderAdmFeatures;
  global.renderAdmHolidays = renderAdmHolidays;
  global.renderAdmReports = renderAdmReports;
  global.renderAdmSettings = renderAdmSettings;
  global.decideLeave = decideLeave;
  global.decideOT = decideOT;
  global.decideMissedPunch = decideMissedPunch;
  global.prefillStaffEdit = prefillStaffEdit;
  global.saveStaffMember = saveStaffMember;
  global.useMsgTemplate = useMsgTemplate;
  global.sendAdminMessage = sendAdminMessage;
  global.saveFeatureFlags = saveFeatureFlags;
  global.addSchoolHoliday = addSchoolHoliday;
  global.exportAttendanceCSV = exportAttendanceCSV;
  global.exportStaffCSV = exportStaffCSV;
  global.fillCurrentGpsForSchool = fillCurrentGpsForSchool;
  global.saveGpsSettings = saveGpsSettings;
  global.lockAdminPortal = lockAdminPortal;
})(window);
