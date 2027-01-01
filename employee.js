/**
 * ==========================================================================
 * SHREE SWAMINARAYAN GURUKUL INTERNATIONAL SCHOOL • BHARUCH
 * Gurukul Attendo — Z+ Hardened Employee Self-Service Portal (employee.js)
 * ==========================================================================
 * Enterprise Staff Features (100% Pure English UI):
 *  - Smart Punch Terminal: Live Clock, Shift Status & Working Hours,
 *    Admin Priority Notices, Live GPS Pre-Check, Selfie Camera with
 *    Blank-Lens Detector & Anti-Tamper Watermark, Rapid-Punch Guard
 *  - Full-Year & Monthly Interactive Calendar (Current + Past Years):
 *    12-Month Overview Grid, Day-by-Day Drilldown Inspector, OT Tracker,
 *    and Personal Monthly CSV Export
 *  - Leave Portal: PL/CL/SL Balance, Date/Balance Validation & History
 *  - Missed Punch Portal: Request Submission + Live Status History Table
 *  - Profile & Security: Confirmed Strong PIN Change + Yearly Holidays
 * ==========================================================================
 */

(function (global) {
  "use strict";

  const WEAK_PINS = new Set([
    "0000", "1111", "2222", "3333", "4444", "5555", "6666", "7777", "8888", "9999",
    "1234", "4321", "1122", "1212", "2580", "0852", "123456", "000000", "111111"
  ]);

  const MONTH_NAMES = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December"
  ];
  const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

  const EMP_STATE = {
    camStream: null,
    cameraActive: false,
    clockTimer: null,
    isPunching: false,
    calLayer: "monthly", // monthly | yearly
    calYear: new Date().getFullYear(),
    calMonth: new Date().getMonth() + 1,
    calSelectedDate: "",
    holidayYear: new Date().getFullYear(),
    stylesInjected: false,
    moveWatchId: null,
    isOutside: false,
    exitStartedAt: 0,
    exitTimeStr: "",
    maxExitDist: 0,
    lastPingAt: 0,
    outsideStreak: 0,
    insideStreak: 0,
    highAlertSpoken: false,
    wakeLock: null,
    liveDist: null,
    liveAccuracy: null
  };

  const MOVE_STATE_KEY = "GURUKUL_EMP_MOVE_STATE_V1";

  function loadMoveState() {
    try {
      const raw = localStorage.getItem(MOVE_STATE_KEY);
      if (!raw) return;
      const st = JSON.parse(raw);
      if (st && st.date === todayStr() && st.empCode === (global.CURRENT_USER && global.CURRENT_USER.Emp_Code)) {
        EMP_STATE.isOutside = Boolean(st.isOutside);
        EMP_STATE.exitStartedAt = Number(st.exitStartedAt || 0);
        EMP_STATE.exitTimeStr = String(st.exitTimeStr || "");
        EMP_STATE.maxExitDist = Number(st.maxExitDist || 0);
        EMP_STATE.highAlertSpoken = Boolean(st.highAlertSpoken);
      }
    } catch (_) {}
  }

  function saveMoveState() {
    try {
      const user = global.CURRENT_USER;
      if (!user) return;
      localStorage.setItem(MOVE_STATE_KEY, JSON.stringify({
        date: todayStr(),
        empCode: user.Emp_Code,
        isOutside: EMP_STATE.isOutside,
        exitStartedAt: EMP_STATE.exitStartedAt,
        exitTimeStr: EMP_STATE.exitTimeStr,
        maxExitDist: EMP_STATE.maxExitDist,
        highAlertSpoken: EMP_STATE.highAlertSpoken
      }));
    } catch (_) {}
  }

  function isEmpOnDutyToday(user) {
    if (!user) return false;
    const today = todayStr();
    const code = String(user.Emp_Code || "").toUpperCase();
    const logs = (cloud().attendance || []).filter(
      r => String(r.Emp_Code || "").toUpperCase() === code && normDate(r.Date) === today
    );
    const hasIn = logs.some(r => String(r.Type || r.Action || "").toUpperCase() === "IN");
    const hasOut = logs.some(r => String(r.Type || r.Action || "").toUpperCase() === "OUT");
    return hasIn && !hasOut;
  }

  function updateMoveGuardBanner() {
    const el = document.getElementById("empMoveGuardBar");
    if (!el) return;
    const s = getSettings();
    if (s.MOVEMENT_TRACKING_RULE === "OFF") {
      el.style.background = "#f1f5f9";
      el.style.borderColor = "#cbd5e1";
      el.style.color = "#475569";
      el.textContent = "🛡️ Campus Movement Guard: OFF by Admin";
      return;
    }
    const maxRadius = Number(s.GPS_RADIUS || 40);
    const alertMins = Math.max(1, Number(s.MOVEMENT_ALERT_MINS || 15));
    const onDuty = isEmpOnDutyToday(global.CURRENT_USER);
    if (!onDuty) {
      // Clear any stale exit state when employee is Off Duty or Day Done
      if (EMP_STATE.isOutside) {
        EMP_STATE.isOutside = false;
        EMP_STATE.exitStartedAt = 0;
        EMP_STATE.exitTimeStr = "";
        EMP_STATE.maxExitDist = 0;
        saveMoveState();
      }
      el.style.background = "#f8fafc";
      el.style.borderColor = "#cbd5e1";
      el.style.color = "#334155";
      if (EMP_STATE.liveDist !== null && EMP_STATE.liveDist > 5000) {
        el.innerHTML = `💡 Guard Standby • Location looks far (<strong>${EMP_STATE.liveDist}m</strong>) — Check VPN / use mobile GPS`;
      } else if (EMP_STATE.liveDist !== null) {
        el.innerHTML = `🛡️ Campus Guard: Standby (starts after Punch IN) • Live: <strong>${EMP_STATE.liveDist}m</strong> / ${maxRadius}m`;
      } else {
        el.textContent = `🛡️ Campus Guard: Standby (monitoring starts after Punch IN)`;
      }
      return;
    }
    if (EMP_STATE.isOutside && EMP_STATE.exitStartedAt > 0) {
      const minsOut = Math.max(0, Math.round((Date.now() - EMP_STATE.exitStartedAt) / 60000));
      const isHigh = minsOut >= alertMins;
      el.style.background = isHigh ? "#fee2e2" : "#fef3c7";
      el.style.borderColor = isHigh ? "#dc2626" : "#f59e0b";
      el.style.color = isHigh ? "#991b1b" : "#92400e";
      el.innerHTML = `${isHigh ? "🚨 HIGH ALERT" : "⚠️ OUTSIDE CAMPUS"} — Exited at <strong>${esc(EMP_STATE.exitTimeStr)}</strong> • Away: <strong>${minsOut} min</strong> • Dist: <strong>${EMP_STATE.liveDist ?? EMP_STATE.maxExitDist}m</strong> / ${maxRadius}m`;
    } else if (EMP_STATE.liveDist !== null) {
      if (EMP_STATE.liveDist > 5000) {
        el.style.background = "#fef3c7";
        el.style.borderColor = "#f59e0b";
        el.style.color = "#92400e";
        el.innerHTML = `💡 Location looks far (<strong>${EMP_STATE.liveDist}m</strong> / ${maxRadius}m) — Desktop IP/VPN detected; use mobile GPS`;
      } else if (EMP_STATE.liveDist > maxRadius) {
        el.style.background = "#fee2e2";
        el.style.borderColor = "#dc2626";
        el.style.color = "#991b1b";
        el.innerHTML = `⚠️ Live Campus Guard: <strong>OUTSIDE</strong> (${EMP_STATE.liveDist}m / ${maxRadius}m allowed)`;
      } else {
        el.style.background = "#dcfce7";
        el.style.borderColor = "#22c55e";
        el.style.color = "#166534";
        el.innerHTML = `🛡️ Live Campus Guard: <strong>INSIDE</strong> (${EMP_STATE.liveDist}m / ${maxRadius}m allowed • Alert at ${alertMins} min outside)`;
      }
    } else {
      el.style.background = "#e0f2fe";
      el.style.borderColor = "#38bdf8";
      el.style.color = "#0369a1";
      el.textContent = `🛡️ Live Campus Guard: Active — Monitoring ${maxRadius}m boundary (app open mode)`;
    }
  }

  function startCampusMovementMonitor() {
    const s = getSettings();
    if (s.MOVEMENT_TRACKING_RULE === "OFF" || s.GPS_RULE === "OFF") return;
    if (!navigator.geolocation || typeof global.distMeters !== "function") return;
    loadMoveState();
    if (EMP_STATE.moveWatchId !== null) {
      navigator.geolocation.clearWatch(EMP_STATE.moveWatchId);
      EMP_STATE.moveWatchId = null;
    }

    EMP_STATE.moveWatchId = navigator.geolocation.watchPosition(
      pos => {
        const user = global.CURRENT_USER;
        if (!user) return;
        const cfg = getSettings();
        if (cfg.MOVEMENT_TRACKING_RULE === "OFF" || cfg.GPS_RULE === "OFF") return;
        const sLat = parseFloat(cfg.SCHOOL_LAT);
        const sLng = parseFloat(cfg.SCHOOL_LNG);
        if (Number.isNaN(sLat) || Number.isNaN(sLng)) return;
        const acc = Math.round(pos.coords.accuracy || 0);
        if (acc > 220) return; // Ignore coarse indoor/tower spikes

        const maxRadius = Number(cfg.GPS_RADIUS || 40);
        const alertMins = Math.max(1, Number(cfg.MOVEMENT_ALERT_MINS || 15));
        const dist = global.distMeters(sLat, sLng, pos.coords.latitude, pos.coords.longitude);
        const coords = `${pos.coords.latitude.toFixed(5)},${pos.coords.longitude.toFixed(5)}`;
        EMP_STATE.liveDist = dist;
        EMP_STATE.liveAccuracy = acc;

        // Only raise Campus Exit / HIGH ALERT while employee is actually ON DUTY (IN done, OUT not done)!
        if (!isEmpOnDutyToday(user)) {
          updateMoveGuardBanner();
          return;
        }
        // Ignore obvious coarse desktop IP / VPN teleport spikes (>10km with poor accuracy)
        if (dist > 10000 && acc > 80) {
          updateMoveGuardBanner();
          return;
        }

        if (dist > maxRadius) {
          EMP_STATE.outsideStreak++;
          EMP_STATE.insideStreak = 0;
          if (!EMP_STATE.isOutside && (EMP_STATE.outsideStreak >= 2 || acc <= 60)) {
            EMP_STATE.isOutside = true;
            EMP_STATE.exitStartedAt = Date.now();
            EMP_STATE.exitTimeStr = currentTimeStr();
            EMP_STATE.maxExitDist = dist;
            EMP_STATE.lastPingAt = Date.now();
            EMP_STATE.highAlertSpoken = false;
            saveMoveState();
            if (typeof global.speakEnglish === "function") {
              global.speakEnglish(`Warning: You have exited the ${maxRadius} meter campus zone. Exit time has been recorded.`);
            }
            safePost({
              action: "LOG_CAMPUS_EXIT",
              empId: user.Emp_Code,
              empName: user.Full_Name,
              department: user.Department || "Staff",
              date: todayStr(),
              time: EMP_STATE.exitTimeStr,
              distance: dist,
              gps: coords,
              source: "LIVE_GPS",
              note: `Exited ${maxRadius}m radius (${dist}m)`
            }, `MOVE_EXIT_${user.Emp_Code}_${Date.now()}`);
          } else if (EMP_STATE.isOutside) {
            if (dist > EMP_STATE.maxExitDist) EMP_STATE.maxExitDist = dist;
            const minsOut = Math.max(0, Math.round((Date.now() - EMP_STATE.exitStartedAt) / 60000));
            if (minsOut >= alertMins && !EMP_STATE.highAlertSpoken) {
              EMP_STATE.highAlertSpoken = true;
              if (typeof global.playAlertTone === "function") global.playAlertTone();
              if (typeof global.speakEnglish === "function") {
                global.speakEnglish(`Alert: You have been outside campus for ${minsOut} minutes.`);
              }
            }
            saveMoveState();
            if (Date.now() - EMP_STATE.lastPingAt >= 60000) {
              EMP_STATE.lastPingAt = Date.now();
              safePost({
                action: "MOVEMENT_PING",
                empId: user.Emp_Code,
                date: todayStr(),
                time: currentTimeStr(),
                durationMins: minsOut,
                distance: EMP_STATE.maxExitDist,
                gps: coords
              }, `MOVE_PING_${user.Emp_Code}_${Date.now()}`);
            }
          }
        } else {
          EMP_STATE.insideStreak++;
          EMP_STATE.outsideStreak = 0;
          if (EMP_STATE.isOutside && (EMP_STATE.insideStreak >= 2 || acc <= 60)) {
            const minsOut = Math.max(1, Math.round((Date.now() - EMP_STATE.exitStartedAt) / 60000));
            const retTime = currentTimeStr();
            EMP_STATE.isOutside = false;
            EMP_STATE.exitStartedAt = 0;
            EMP_STATE.highAlertSpoken = false;
            saveMoveState();
            if (typeof global.speakEnglish === "function") {
              global.speakEnglish(`Welcome back inside campus. Total time outside was ${minsOut} minutes.`);
            }
            safePost({
              action: "LOG_CAMPUS_RETURN",
              empId: user.Emp_Code,
              date: todayStr(),
              time: retTime,
              durationMins: minsOut,
              distance: dist,
              gps: coords,
              note: `Returned to campus after ${minsOut} min`
            }, `MOVE_RET_${user.Emp_Code}_${Date.now()}`);
          }
        }
        if (typeof global.preloadFaceApiModels === "function") global.preloadFaceApiModels();
    updateMoveGuardBanner();
      },
      () => {},
      { enableHighAccuracy: true, maximumAge: 10000, timeout: 15000 }
    );
  }

  async function toggleEmpWakeLock() {
    const btn = document.getElementById("empWakeLockBtn");
    if (!("wakeLock" in navigator)) {
      return notifyToast("Screen Wake Lock is not supported in this browser.", "warn");
    }
    try {
      if (EMP_STATE.wakeLock) {
        await EMP_STATE.wakeLock.release();
        EMP_STATE.wakeLock = null;
        if (btn) btn.textContent = "🔋 Keep Screen ON";
        notifyToast("Screen auto-sleep restored.", "info");
      } else {
        EMP_STATE.wakeLock = await navigator.wakeLock.request("screen");
        EMP_STATE.wakeLock.addEventListener("release", () => {
          EMP_STATE.wakeLock = null;
          const b = document.getElementById("empWakeLockBtn");
          if (b) b.textContent = "🔋 Keep Screen ON";
        });
        if (btn) btn.textContent = "🟢 Screen Locked ON";
        notifyToast("Live Guard will keep screen awake while on duty.", "success");
      }
    } catch (_) {
      notifyToast("Could not enable Wake Lock.", "warn");
    }
  }

  // ------------------------------------------------------------------------
  // 0. SAFE HELPERS & CALCULATIONS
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

  function safeUrl(url) {
    if (typeof global.sanitizeMediaUrl === "function") return global.sanitizeMediaUrl(url);
    const s = String(url || "").trim();
    return /^(https?:\/\/|data:image\/(png|jpeg|jpg|webp|gif);base64,)/i.test(s) ? s : "";
  }

  function cloud() {
    if (!global.CLOUD) global.CLOUD = {};
    return global.CLOUD;
  }

  function getSettings() {
    return cloud().settings || {};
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

  function renderLateEarlyBadge(timeStr, typeStr, inTimeStrOpt) {
    if (typeof global.getLateEarlyBadgeInfo !== "function") return "";
    const info = global.getLateEarlyBadgeInfo(timeStr, typeStr, inTimeStrOpt);
    if (!info) return "";
    const cls =
      info.status === "LATE" ? "pill-red"
      : info.status === "EARLY_EXIT" ? "pill-amber"
      : info.status === "LATE_EXIT" ? "pill-blue"
      : info.status === "EXTRA_OUT" ? "pill-purple"
      : "pill-green";
    return `<span class="pill ${cls}" style="font-size:.66rem;">${esc(info.symbol)} ${esc(info.label)}</span>`;
  }

  function buildOneRowSummary(dayLogs) {
    const ins = dayLogs
      .filter(r => String(r.Type || r.Action || "").trim().toUpperCase() === "IN")
      .slice()
      .sort((a, b) => (parseMinutesFromTimeStr(a.Time) ?? 9999) - (parseMinutesFromTimeStr(b.Time) ?? 9999));
    const outs = dayLogs
      .filter(r => String(r.Type || r.Action || "").trim().toUpperCase() === "OUT")
      .slice()
      .sort((a, b) => (parseMinutesFromTimeStr(a.Time) ?? 9999) - (parseMinutesFromTimeStr(b.Time) ?? 9999));
    const firstIn = ins[0] || null;
    const lastOut = outs.length ? outs[outs.length - 1] : null;
    let dutyMins = 0;
    let otMins = 0;
    if (firstIn && lastOut && typeof global.computeDutyAndOt === "function") {
      const c = global.computeDutyAndOt(firstIn.Time, lastOut.Time, getSettings());
      dutyMins = c.dutyMins;
      otMins = c.otMins;
    } else if (firstIn && lastOut) {
      const m1 = parseMinutesFromTimeStr(firstIn.Time);
      const m2 = parseMinutesFromTimeStr(lastOut.Time);
      if (m1 !== null && m2 !== null && m2 > m1) dutyMins = m2 - m1;
    }
    const fmt = m => (m > 0 ? `${Math.floor(m / 60)}h ${m % 60}m` : "—");
    const inTimingBadge = firstIn ? (renderLateEarlyBadge(firstIn.Time, "IN") || "—") : "—";
    const outTimingBadge = lastOut ? (renderLateEarlyBadge(lastOut.Time, "OUT", firstIn ? firstIn.Time : "") || "—") : "—";
    const timingParts = [];
    if (inTimingBadge !== "—") timingParts.push(inTimingBadge);
    if (outTimingBadge !== "—") timingParts.push(outTimingBadge);
    const halfDayHrs = Number((getSettings() || {}).HALF_DAY_HOURS || 4);
    const inMinsVal = firstIn ? parseMinutesFromTimeStr(firstIn.Time) : null;
    const cutoffMinsVal = parseMinutesFromTimeStr((getSettings() || {}).LATE_CUTOFF_TIME || "08:00");
    const graceMinsVal = Number((getSettings() || {}).GRACE_MINS || 0);
    const isLateRow = Boolean(inMinsVal !== null && cutoffMinsVal !== null && inMinsVal > cutoffMinsVal + graceMinsVal);
    const statusLabel = !firstIn && !lastOut
      ? "Absent"
      : !lastOut
        ? "Pending"
        : (dutyMins > 0 && dutyMins < halfDayHrs * 60)
          ? "Half Day"
          : isLateRow
            ? "Late"
            : "Present";
    const statusClass = statusLabel === "Present"
      ? "pill-green"
      : statusLabel === "Late" || statusLabel === "Absent"
        ? "pill-red"
        : "pill-amber";
    const gFmt = r => {
      const d = r ? (r.GPS_Dist_m ?? r.Distance) : "";
      return d !== undefined && d !== "" ? `${d}m` : "OK";
    };
    const gpsParts = [];
    if (firstIn) gpsParts.push(`IN: ${gFmt(firstIn)}`);
    if (lastOut) gpsParts.push(`OUT: ${gFmt(lastOut)}`);
    const photoBtns = [];
    if (firstIn && safeUrl(firstIn.Photo_URL)) photoBtns.push(`<button class="btn btn-outline btn-sm" data-emp-photo="${esc(safeUrl(firstIn.Photo_URL))}">👁️ View IN</button>`);
    if (lastOut && safeUrl(lastOut.Photo_URL)) photoBtns.push(`<button class="btn btn-outline btn-sm" data-emp-photo="${esc(safeUrl(lastOut.Photo_URL))}">👁️ View OUT</button>`);
    const syncTag = dayLogs.some(r => r._syncState === "syncing")
      ? `<span class="pill pill-blue" style="font-size:.64rem;">⏳ Syncing</span>`
      : dayLogs.some(r => r._syncState === "offline")
        ? `<span class="pill pill-amber" style="font-size:.64rem;">📴 Queued</span>`
        : dayLogs.some(r => r._syncState === "error")
          ? `<span class="pill pill-red" style="font-size:.64rem;">⚠️ Failed</span>`
          : "";
    return {
      firstIn, lastOut, dutyMins, otMins,
      statusLabel, statusClass,
      inTimingHtml: inTimingBadge,
      outTimingHtml: outTimingBadge,
      dutyText: fmt(dutyMins),
      otText: otMins > 0 ? `+${fmt(otMins)}` : "—",
      timingHtml: timingParts.length ? timingParts.join(" ") : "—",
      gpsText: gpsParts.length ? gpsParts.join(" | ") : "—",
      photosHtml: photoBtns.length ? photoBtns.join(" ") : "—",
      syncTag,
      dupCount: Math.max(0, ins.length - 1) + Math.max(0, outs.length - 1)
    };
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

  function computeWorkMinutes(dayLogs) {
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

  function isPunchLate(row) {
    const type = String(row.Type || row.Action || "").toUpperCase();
    if (!type.includes("IN")) return false;
    const s = getSettings();
    const cutoffMins = parseMinutesFromTimeStr(s.LATE_CUTOFF_TIME || "08:00");
    const grace = Number(s.GRACE_MINS || 0);
    const pMins = parseMinutesFromTimeStr(row.Time);
    if (cutoffMins === null || pMins === null) return false;
    return pMins > cutoffMins + grace;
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
        const wk = Math.ceil(d.getDate() / 7);
        return wk === 2 || wk === 4;
      }
      return false;
    }
    return day === 0;
  }

  function calcDaysInclusive(fromStr, toStr) {
    const f = normDate(fromStr);
    const t = normDate(toStr || fromStr);
    if (!f || !t) return 0;
    const d1 = new Date(f + "T00:00:00");
    const d2 = new Date(t + "T00:00:00");
    if (Number.isNaN(d1.getTime()) || Number.isNaN(d2.getTime()) || d2 < d1) return 0;
    return Math.round((d2 - d1) / 86400000) + 1;
  }

  function getAvailableYearsForUser(empCode) {
    const years = new Set([new Date().getFullYear(), new Date().getFullYear() - 1]);
    const code = String(empCode || "").toUpperCase();
    (cloud().attendance || []).forEach(r => {
      if (String(r.Emp_Code || "").toUpperCase() === code) {
        const d = normDate(r.Date);
        if (d) years.add(Number(d.slice(0, 4)));
      }
    });
    (cloud().holidays || []).forEach(h => {
      const d = normDate(h.Date);
      if (d) years.add(Number(d.slice(0, 4)));
    });
    return Array.from(years).filter(y => !Number.isNaN(y) && y > 2000).sort((a, b) => b - a);
  }

  function notifyToast(msg, lvl) {
    if (typeof global.showToastMessage === "function") global.showToastMessage(msg, lvl);
  }

  function notifyPopup(title, html, img) {
    if (typeof global.showPopup === "function") {
      global.showPopup(title, html, img);
    } else {
      alert(title.replace(/<[^>]*>/g, "") + "\n" + html.replace(/<[^>]*>/g, ""));
    }
  }

  async function safePost(payload, lockKey) {
    if (typeof global.postCloud !== "function") return { ok: false, error: "postCloud unavailable" };
    return global.postCloud(payload, lockKey);
  }

  function injectEmpStyles() {
    if (EMP_STATE.stylesInjected || document.getElementById("emp-zplus-styles")) {
      EMP_STATE.stylesInjected = true;
      return;
    }
    const style = document.createElement("style");
    style.id = "emp-zplus-styles";
    style.textContent = `
      .emp-layer-bar{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;padding:6px;background:#f1f5f9;border-radius:12px;border:1px solid var(--border,#e2e8f0);}
      .emp-layer-btn{padding:7px 14px;border-radius:8px;border:none;background:transparent;cursor:pointer;font-size:.8rem;font-weight:700;color:#475569;}
      .emp-layer-btn.active{background:var(--navy,#0f172a);color:#fff;}
      .emp-cal-grid{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:6px;margin-top:8px;}
      .emp-cal-cell{border:1px solid #e2e8f0;border-radius:9px;padding:6px;min-height:60px;cursor:pointer;display:flex;flex-direction:column;justify-content:space-between;background:#fff;}
      .emp-cal-cell:hover{border-color:#0f172a;}
      .emp-cal-cell.selected{outline:2px solid #2563eb;border-color:#2563eb;}
      .emp-year-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(205px,1fr));gap:10px;}
      .emp-mini-cal{border:1px solid #e2e8f0;border-radius:10px;padding:10px;background:#fff;cursor:pointer;}
      .emp-mini-cal:hover{border-color:#2563eb;}
      .emp-mini-dots{display:grid;grid-template-columns:repeat(7,1fr);gap:3px;margin-top:6px;}
      .emp-dot{height:12px;border-radius:3px;font-size:.55rem;display:flex;align-items:center;justify-content:center;font-weight:700;}
      .est-P{background:#dcfce7;color:#166534;}
      .est-L{background:#ffedd5;color:#9a3412;}
      .est-HD{background:#fef9c3;color:#854d0e;}
      .est-LV{background:#dbeafe;color:#1e40af;}
      .est-H{background:#f3e8ff;color:#6b21a8;}
      .est-A{background:#fee2e2;color:#991b1b;}
      .est-W{background:#f1f5f9;color:#64748b;}
      .est-F{background:#f8fafc;color:#94a3b8;}
      .emp-cam-wrap{position:relative;display:inline-block;margin:0 auto;}
      .emp-face-guide{position:absolute;inset:12px 22px;border:2px dashed rgba(6,182,212,.75);border-radius:50%;pointer-events:none;}
    `;
    document.head.appendChild(style);
    EMP_STATE.stylesInjected = true;
  }

  // ------------------------------------------------------------------------
  // 1. INITIALIZE EMPLOYEE PORTAL
  // ------------------------------------------------------------------------
  function initEmployeePortal() {
    injectEmpStyles();
    const user = global.CURRENT_USER;
    if (!user) return;

    const s = getSettings();
    const leaveOn = s.LEAVE_FEATURE !== "OFF";
    const corrOn = s.CORR_FEATURE !== "OFF";

    const sbMenu = document.getElementById("sbMenu");
    if (sbMenu) {
      sbMenu.innerHTML = `
        <button class="sb-item active" data-page="emp-punch" onclick="showPage('emp-punch', this)">📍 My Punch (Attendance)</button>
        <button class="sb-item" data-page="emp-calendar" onclick="showPage('emp-calendar', this)">📅 Calendar & OT Status</button>
        ${leaveOn ? `<button class="sb-item" data-page="emp-leaves" onclick="showPage('emp-leaves', this)">📝 My Leaves (PL/CL/SL)</button>` : ""}
        ${corrOn ? `<button class="sb-item" data-page="emp-correction" onclick="showPage('emp-correction', this)">⏱️ Missed Punch Request</button>` : ""}
        <button class="sb-item" data-page="emp-profile" onclick="showPage('emp-profile', this)">🔐 Profile, PIN & Holidays</button>
      `;
    }

    const bNav = document.getElementById("bottomNav");
    if (bNav) {
      bNav.innerHTML = `
        <button class="bn-btn active" onclick="showPage('emp-punch', this)"><span>📍</span><span>Punch</span></button>
        <button class="bn-btn" onclick="showPage('emp-calendar', this)"><span>📅</span><span>Calendar</span></button>
        ${leaveOn ? `<button class="bn-btn" onclick="showPage('emp-leaves', this)"><span>📝</span><span>Leaves</span></button>` : ""}
        <button class="bn-btn" onclick="showPage('emp-profile', this)"><span>🔐</span><span>Profile</span></button>
      `;
    }

    const roleBadge = document.getElementById("sbRoleBadge");
    if (roleBadge) roleBadge.textContent = `STAFF: ${user.Emp_Code}`;
    const topSub = document.getElementById("topbarSub");
    const dispName = typeof global.toProperCase === "function" ? global.toProperCase(user.Full_Name || user.Emp_Code) : (user.Full_Name || user.Emp_Code);
    const dispDept = typeof global.normalizeDeptName === "function" ? global.normalizeDeptName(user.Department || "Staff") : (user.Department || "Staff");
    if (topSub) topSub.textContent = `${dispName} • ${dispDept}`;

    renderEmployeeAll();
    if (typeof global.showPage === "function") global.showPage("emp-punch");
    startEmpClock();
    startCampusMovementMonitor();
    if (!global.__empMoveVisBound) {
      global.__empMoveVisBound = true;
      document.addEventListener("visibilitychange", () => {
        if (!document.hidden && global.CURRENT_ROLE === "EMPLOYEE") {
          startCampusMovementMonitor();
          if (typeof global.preloadFaceApiModels === "function") global.preloadFaceApiModels();
    updateMoveGuardBanner();
        }
      });
    }
  }

  function renderEmployeeAll() {
    if (!global.CURRENT_USER) return;
    if (typeof global.findEmployee === "function") {
      const freshUser = global.findEmployee(global.CURRENT_USER.Emp_Code);
      if (freshUser) {
        global.CURRENT_USER = freshUser;
        if (cloud()) cloud().currentUser = freshUser;
      }
    }
    renderEmpPunchPage();
    renderEmpCalendarPage();
    renderEmpLeavesPage();
    renderEmpCorrectionPage();
    renderEmpProfilePage();
  }

  function startEmpClock() {
    clearInterval(EMP_STATE.clockTimer);
    const update = () => {
      const el = document.getElementById("empLiveClock");
      if (el) el.textContent = new Date().toLocaleTimeString("en-IN", { hour12: true });
      const dt = document.getElementById("empLiveDate");
      if (dt) {
        dt.textContent = new Date().toLocaleDateString("en-IN", {
          weekday: "long",
          day: "2-digit",
          month: "long",
          year: "numeric"
        });
      }
    };
    update();
    EMP_STATE.clockTimer = setInterval(update, 1000);
  }

  // ------------------------------------------------------------------------
  // 2. PAGE 1: SMART PUNCH TERMINAL + NOTICES + WORKING HOURS
  // ------------------------------------------------------------------------
  function attachEmpStreamIfActive() {
    const video = document.getElementById("empVideo");
    const ph = document.getElementById("empCamPlaceholder");
    if (!video || !EMP_STATE.camStream || !EMP_STATE.cameraActive) return;
    video.srcObject = EMP_STATE.camStream;
    video.style.display = "block";
    if (ph) ph.style.display = "none";
    video.play().catch(() => {});
  }

  function renderEmpPunchPage() {
    const box = document.getElementById("page-emp-punch");
    if (!box) return;
    const user = global.CURRENT_USER;
    if (!user) return;
    const s = getSettings();
    const today = todayStr();
    const gpsRuleOn = s.GPS_RULE !== "OFF";
    const selfieRuleOn = s.SELFIE_RULE !== "OFF";

    const myTodayLogs = (cloud().attendance || []).filter(
      r => String(r.Emp_Code || "").toUpperCase() === String(user.Emp_Code).toUpperCase() && normDate(r.Date) === today
    );

    const workMins = computeWorkMinutes(myTodayLogs);
    const workText = `${Math.floor(workMins / 60)}h ${workMins % 60}m`;

    const myMsgs = typeof global.getMyMessages === "function" ? global.getMyMessages(user.Emp_Code).slice(0, 4) : [];
    const dismissKey = `UPASTHITI_DISMISSED_NOTICES_${String(user.Emp_Code || "").toUpperCase()}`;
    let dismissedSet = new Set();
    try {
      const arr = JSON.parse(localStorage.getItem(dismissKey) || "[]");
      if (Array.isArray(arr)) dismissedSet = new Set(arr);
    } catch (_) {}
    const msgIdOf = m => String(m.Msg_ID || `${m.Sent_At || ""}|${m.Title || ""}`);
    const visibleMsgs = myMsgs.filter(m => !dismissedSet.has(msgIdOf(m)));
    const noticesHtml = visibleMsgs.length
      ? `
        <div class="card" style="border-left:5px solid var(--saffron,#f59e0b);background:var(--bg-warm,#fffbeb);">
          <div class="card-header" style="margin-bottom:8px;padding-bottom:6px;">
            <span>📢 Admin Notices & Directives (${visibleMsgs.length})</span>
            ${visibleMsgs.length > 1 ? `<button type="button" class="btn btn-outline btn-sm" id="empDismissAllNoticesBtn" style="font-size:0.7rem;padding:3px 8px;">✓ Dismiss All</button>` : ""}
          </div>
          ${visibleMsgs
            .map(m => {
              const prio = String(m.Priority || "INFO").toUpperCase();
              const pill = prio === "ALERT" ? "pill-red" : prio === "COMMAND" ? "pill-amber" : "pill-blue";
              const mid = msgIdOf(m);
              return `
                <div style="padding:8px 0;border-bottom:1px dashed var(--border-warm,#fde68a);font-size:0.82rem;display:flex;justify-content:space-between;align-items:flex-start;gap:8px;">
                  <div style="min-width:0;flex:1;">
                    <span class="pill ${pill}" style="font-size:0.65rem;">${esc(prio)}</span>
                    <strong style="color:var(--red,#dc2626);">${esc(m.Title || "Notice")}:</strong> ${esc(m.Message || "")}
                    <div style="font-size:0.68rem;color:var(--text-muted);margin-top:2px;">${esc(m.Sent_At || "")}</div>
                  </div>
                  <button type="button" class="btn btn-outline btn-sm" data-dismiss-notice="${esc(mid)}" style="font-size:0.68rem;padding:2px 7px;min-height:26px;flex-shrink:0;" title="Dismiss notice">✕</button>
                </div>
              `;
            })
            .join("")}
        </div>
      `
      : "";

    const inLogs = myTodayLogs.filter(r => String(r.Type || r.Action || "").toUpperCase() === "IN");
    const inLog = inLogs[0] || null;
    const outLog = myTodayLogs.find(r => String(r.Type || r.Action || "").toUpperCase() === "OUT") || null;
    const hasIn = Boolean(inLog);
    const hasOut = Boolean(outLog);
    const inCooldownMins = Math.max(0, Number(s.IN_REPEAT_COOLDOWN_MINS ?? 30));
    const latestInInfo = (() => {
      if (!inLogs.length) return { lastInLog: null, locked: false, minsLeft: 0, unlockTimeStr: "" };
      let lastInLog = inLogs[inLogs.length - 1];
      let lastMins = null;
      inLogs.forEach(r => {
        const m = parseMinutesFromTimeStr(r.Time);
        if (m !== null && (lastMins === null || m >= lastMins)) {
          lastMins = m;
          lastInLog = r;
        }
      });
      if (inCooldownMins <= 0 || lastMins === null) {
        return { lastInLog, locked: false, minsLeft: 0, unlockTimeStr: "" };
      }
      const now = new Date();
      const nowMins = now.getHours() * 60 + now.getMinutes();
      const elapsed = nowMins - lastMins;
      const locked = elapsed >= 0 && elapsed < inCooldownMins;
      const minsLeft = locked ? Math.ceil(inCooldownMins - elapsed) : 0;
      const unlockTotal = (lastMins + inCooldownMins) % (24 * 60);
      const uh = Math.floor(unlockTotal / 60);
      const um = unlockTotal % 60;
      const ap = uh >= 12 ? "PM" : "AM";
      const uh12 = uh % 12 || 12;
      const unlockTimeStr = `${String(uh12).padStart(2, "0")}:${String(um).padStart(2, "0")} ${ap}`;
      return { lastInLog, locked, minsLeft, unlockTimeStr };
    })();
    const shiftStart = typeof global.normalizeTimeHHMM === "function" ? global.normalizeTimeHHMM(s.LATE_CUTOFF_TIME, "08:00") : (s.LATE_CUTOFF_TIME || "08:00");
    const shiftEnd = typeof global.normalizeTimeHHMM === "function" ? global.normalizeTimeHHMM(s.SHIFT_END_TIME, "17:30") : (s.SHIFT_END_TIME || "17:30");
    const outCalc = (inLog && outLog && typeof global.computeDutyAndOt === "function")
      ? global.computeDutyAndOt(inLog.Time, outLog.Time, s)
      : { dutyMins: workMins, otMins: 0 };
    const dutyWorkText = outCalc.dutyMins > 0 ? `${Math.floor(outCalc.dutyMins / 60)}h ${outCalc.dutyMins % 60}m` : workText;
    const extraText = outCalc.otMins > 0 ? ` • OT: +${Math.floor(outCalc.otMins / 60)}h ${outCalc.otMins % 60}m` : "";
    const liveDutyText = (() => {
      if (hasOut) return `Worked: ${dutyWorkText}${extraText}`;
      if (hasIn && inLog) {
        const im = parseMinutesFromTimeStr(inLog.Time);
        const now = new Date();
        const nm = now.getHours() * 60 + now.getMinutes();
        if (im !== null && nm >= im) {
          const el = nm - im;
          return `Live: ${Math.floor(el / 60)}h ${el % 60}m`;
        }
      }
      return `Worked: ${workText}`;
    })();
    const absBlockBanner = (() => {
      const chk = typeof global.checkConsecutiveAbsenceBlock === "function"
        ? global.checkConsecutiveAbsenceBlock(user.Emp_Code, today)
        : { blocked: false, absentDays: 0 };
      if (!chk.blocked) return "";
      return `<div class="card" style="background:#fef2f2;border:2px solid #dc2626;color:#991b1b;padding:12px 14px;margin-bottom:10px;text-align:center;">
        <div style="font-weight:900;font-size:0.9rem;">🚫 Attendance Punch Blocked</div>
        <div style="font-size:0.79rem;margin-top:3px;">You have <strong>${chk.absentDays} consecutive unapproved absent working days</strong>. Please contact School Administration to unblock your punch.</div>
      </div>`;
    })();
    const statusText = hasOut
      ? `Completed (IN ${inLog ? inLog.Time : "-"} → OUT ${outLog.Time})`
      : hasIn
        ? `Checked IN at ${inLog.Time}`
        : "Not checked in yet today";

    box.innerHTML = `
      ${absBlockBanner}
      ${noticesHtml}
      <div class="grid-2">
        <div class="card" style="text-align:center;">
          <div class="card-header">
            <span>📍 Smart Attendance Terminal</span>
            <span class="pill pill-blue">${esc(user.Emp_Code)}</span>
          </div>
          <div id="empLiveClock" class="kiosk-clock">--:--:--</div>
          <div id="empLiveDate" style="font-size:0.82rem;color:var(--text-muted);font-weight:600;margin-bottom:6px;"></div>
          <div style="font-size:0.74rem;color:#475569;font-weight:700;margin-bottom:8px;">Shift Timing: <strong>${esc(shiftStart)}</strong> to <strong>${esc(shiftEnd)}</strong></div>

          <div style="display:flex;justify-content:center;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
            <span class="pill ${hasOut ? "pill-blue" : hasIn ? "pill-amber" : "pill-amber"}">${hasOut ? "🏁 Day Done" : hasIn ? "⏳ Pending OUT" : "⚪ Off Duty"} • ${esc(statusText)}</span>
            <span class="pill pill-blue">⏱️ ${esc(liveDutyText)}</span>
          </div>

          <div style="margin:10px auto;">
            <div class="emp-cam-wrap">
              <video id="empVideo" class="camera-frame" autoplay playsinline muted style="display:none;margin:0 auto;max-width:270px;border-radius:16px;"></video>
              <div id="empFaceGuide" class="emp-face-guide" style="display:none;"></div>
            </div>
            <div id="empCamPlaceholder" style="padding:26px 14px;background:#f8fafc;border:2px dashed #cbd5e1;border-radius:16px;max-width:280px;margin:0 auto;font-size:0.82rem;color:#64748b;">
              ${selfieRuleOn ? "📸 Live selfie camera is mandatory for punching" : "📸 Camera is optional (turn ON to attach a selfie)"}
            </div>
            <div style="margin-top:8px;display:flex;justify-content:center;gap:8px;flex-wrap:wrap;">
              <button type="button" class="btn btn-outline btn-sm" id="empCamToggleBtn">📷 Camera ON / OFF</button>
              ${gpsRuleOn ? `<button type="button" class="btn btn-outline btn-sm" id="empGpsCheckBtn">📡 Check GPS (${esc(s.GPS_RADIUS || 40)}m)</button>` : ""}
              <button type="button" class="btn btn-outline btn-sm" id="empVoiceToggleBtn" title="Male Voice Alert ON/OFF">${typeof global.isVoiceMuted === "function" && global.isVoiceMuted() ? "🔇 Voice OFF" : "🔊 Voice ON"}</button>
            </div>
            <div id="empMoveGuardBar" style="margin-top:8px;padding:8px 12px;border-radius:10px;border:1.5px solid #38bdf8;background:#e0f2fe;color:#0369a1;font-size:0.75rem;font-weight:700;">🛡️ Live Campus Guard: Initializing...</div>
            <div id="empGpsPreview" style="font-size:0.78rem;font-weight:700;margin-top:8px;color:#475569;"></div>
            <div id="empFenceAlertBox" style="display:none;margin-top:8px;padding:10px 12px;border-radius:12px;background:#fef2f2;border:1.5px solid #ef4444;color:#991b1b;font-size:0.8rem;font-weight:700;text-align:left;"></div>
          </div>

          <div style="margin-top:8px;display:flex;justify-content:center;">
            <button type="button" class="btn btn-outline btn-sm" id="empWakeLockBtn" title="Keep screen awake for continuous live GPS monitoring">${EMP_STATE.wakeLock ? "🟢 Screen Locked ON" : "🔋 Keep Screen ON"}</button>
          </div>

          <div class="row-2" style="margin-top:14px;">
            <button class="btn btn-green" data-emp-punch="IN" ${latestInInfo.locked ? "disabled style='opacity:0.55;cursor:not-allowed;'" : ""}>${latestInInfo.locked ? `⏳ IN Locked (${latestInInfo.minsLeft}m left)` : hasIn ? "🔁 PUNCH IN AGAIN" : "✅ PUNCH IN"}</button>
            <button class="btn btn-danger" data-emp-punch="OUT" ${!hasIn || hasOut ? "disabled style='opacity:0.55;cursor:not-allowed;'" : ""}>${hasOut ? `✅ OUT (${esc(outLog.Time)})` : "🚪 PUNCH OUT"}</button>
          </div>
          ${
            latestInInfo.locked
              ? `<div style="margin-top:8px;font-size:0.75rem;color:#b45309;font-weight:700;">⏳ Checked IN at ${esc(latestInInfo.lastInLog.Time)}. Re-punch IN unlocks after ${inCooldownMins} min (at <strong>${esc(latestInInfo.unlockTimeStr)}</strong>).</div>`
              : ""
          }
          <p style="font-size:0.72rem;color:var(--text-muted);margin-top:10px;">
            ${gpsRuleOn ? `Security Rule: IN unlocks after <strong>${inCooldownMins} min</strong> • 1 OUT per day within <strong>${esc(s.GPS_RADIUS || 40)}m</strong>.` : `IN unlocks after <strong>${inCooldownMins} min</strong> • 1 OUT per day.`}
            ${user.Photo_URL ? " • Face verified against profile photo." : " • Upload profile photo in Admin for face verification."}
          </p>
        </div>

        <div class="card">
          <div class="card-header">
            <span>🕒 Today's Attendance Summary</span>
            <span class="pill pill-blue">Work: ${dutyWorkText}${extraText}</span>
          </div>
          ${
            myTodayLogs.length === 0
              ? `<p style="color:#64748b;font-size:0.85rem;padding:12px 0;">No attendance records logged today.</p>`
              : (() => {
                  const row = buildOneRowSummary(myTodayLogs);
                  return `
                    <div class="emp-summary-desktop">
                      <div style="display:flex;justify-content:flex-end;align-items:center;gap:6px;margin-bottom:6px;">
                        <span style="font-size:0.7rem;color:#64748b;font-weight:700;">Slide row:</span>
                        <button type="button" class="tbl-slide-btn" onclick="document.getElementById('empTodayTblWrap')?.scrollBy({left:-220,behavior:'smooth'})">◀</button>
                        <button type="button" class="tbl-slide-btn" onclick="document.getElementById('empTodayTblWrap')?.scrollBy({left:220,behavior:'smooth'})">▶</button>
                      </div>
                      <div class="table-wrap" id="empTodayTblWrap">
                        <table>
                          <thead><tr><th>Status</th><th>IN Time</th><th>OUT Time</th><th>IN Timing</th><th>OUT Timing</th><th>Work Hrs</th><th>OT (2h+)</th><th>GPS (m)</th><th>Photos</th></tr></thead>
                          <tbody>
                            <tr>
                              <td style="white-space:nowrap;"><span class="pill ${row.statusClass}">${esc(row.statusLabel)}</span></td>
                              <td style="white-space:nowrap;"><strong>${esc(row.firstIn ? row.firstIn.Time : "—")}</strong></td>
                              <td style="white-space:nowrap;"><strong>${esc(row.lastOut ? row.lastOut.Time : "—")}</strong></td>
                              <td style="white-space:nowrap;">${row.inTimingHtml} ${row.syncTag}</td>
                              <td style="white-space:nowrap;">${row.outTimingHtml}</td>
                              <td style="white-space:nowrap;"><strong>${esc(row.dutyText)}</strong></td>
                              <td style="white-space:nowrap;">${row.otText !== "—" ? `<span class="pill pill-purple">${esc(row.otText)}</span>` : "—"}</td>
                              <td style="font-size:.74rem;white-space:nowrap;">${esc(row.gpsText)}</td>
                              <td style="white-space:nowrap;">${row.photosHtml}</td>
                            </tr>
                          </tbody>
                        </table>
                      </div>
                    </div>
                    <div class="emp-summary-mobile">
                      <div class="emp-sum-grid">
                        <div class="emp-sum-tile"><small>Status</small><span class="pill ${row.statusClass}">${esc(row.statusLabel)}</span></div>
                        <div class="emp-sum-tile"><small>Work Hrs</small><strong>${esc(row.lastOut ? row.dutyText : liveDutyText.replace("Live: ", ""))}</strong></div>
                        <div class="emp-sum-tile"><small>IN Time</small><strong>${esc(row.firstIn ? row.firstIn.Time : "—")}</strong></div>
                        <div class="emp-sum-tile"><small>OUT Time</small><strong>${esc(row.lastOut ? row.lastOut.Time : "—")}</strong></div>
                        <div class="emp-sum-tile"><small>IN Timing</small><div>${row.inTimingHtml} ${row.syncTag}</div></div>
                        <div class="emp-sum-tile"><small>OUT Timing</small><div>${row.outTimingHtml}</div></div>
                      </div>
                      <div class="emp-sum-meta">
                        <div><strong>OT (2h+):</strong> ${row.otText !== "—" ? `<span class="pill pill-purple">${esc(row.otText)}</span>` : "—"} &nbsp;•&nbsp; <strong>GPS:</strong> ${esc(row.gpsText)}</div>
                        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;"><strong>Photos:</strong> ${row.photosHtml}</div>
                      </div>
                    </div>
                  `;
                })()
          }
        </div>
      </div>
    `;

    attachEmpStreamIfActive();
    const guide = document.getElementById("empFaceGuide");
    if (guide) guide.style.display = EMP_STATE.cameraActive ? "block" : "none";

    box.onclick = async ev => {
      const disBtn = ev.target.closest("[data-dismiss-notice]");
      if (disBtn) {
        dismissedSet.add(disBtn.getAttribute("data-dismiss-notice"));
        try { localStorage.setItem(dismissKey, JSON.stringify(Array.from(dismissedSet).slice(-100))); } catch (_) {}
        renderEmpPunchPage();
        return;
      }
      if (ev.target.closest("#empDismissAllNoticesBtn")) {
        visibleMsgs.forEach(m => dismissedSet.add(msgIdOf(m)));
        try { localStorage.setItem(dismissKey, JSON.stringify(Array.from(dismissedSet).slice(-100))); } catch (_) {}
        renderEmpPunchPage();
        return;
      }
      const punchBtn = ev.target.closest("[data-emp-punch]");
      if (punchBtn) {
        await submitEmpPunch(punchBtn.getAttribute("data-emp-punch"));
        return;
      }
      const photoBtn = ev.target.closest("[data-emp-photo]");
      if (photoBtn && typeof global.viewPhoto === "function") {
        const u = safeUrl(photoBtn.getAttribute("data-emp-photo"));
        if (u) global.viewPhoto(u);
      }
    };

    const camBtn = document.getElementById("empCamToggleBtn");
    if (camBtn) camBtn.addEventListener("click", toggleEmpCamera);
    const gpsBtn = document.getElementById("empGpsCheckBtn");
    if (gpsBtn) gpsBtn.addEventListener("click", checkEmpGpsStatus);
    const voiceBtn = document.getElementById("empVoiceToggleBtn");
    if (voiceBtn) {
      voiceBtn.addEventListener("click", () => {
        if (typeof global.toggleVoiceMute === "function") {
          const muted = global.toggleVoiceMute();
          voiceBtn.textContent = muted ? "🔇 Voice OFF" : "🔊 Voice ON";
          if (!muted && typeof global.speakEnglish === "function") {
            global.speakEnglish("Voice alerts are now enabled.", true);
          }
        }
      });
    }
    const wakeBtn = document.getElementById("empWakeLockBtn");
    if (wakeBtn) wakeBtn.addEventListener("click", toggleEmpWakeLock);
    if (typeof global.preloadFaceApiModels === "function") global.preloadFaceApiModels();
    updateMoveGuardBanner();

    // Auto-refresh PUNCH IN button state so it re-enables automatically after 30 minutes
    if (EMP_STATE.inUnlockTimer) {
      clearInterval(EMP_STATE.inUnlockTimer);
      EMP_STATE.inUnlockTimer = null;
    }
    if (latestInInfo.locked) {
      EMP_STATE.inUnlockTimer = setInterval(() => {
        if (!EMP_STATE.isPunching && document.getElementById("page-emp-punch")?.classList.contains("active")) {
          renderEmpPunchPage();
        }
      }, 20000);
    }
  }

  function showFenceVoiceWarning(distance, maxRadius, customHindiMsg) {
    const alertBox = document.getElementById("empFenceAlertBox");
    const r = Number(maxRadius || 40);
    const msg =
      customHindiMsg ||
      (typeof global.speakOutOfFenceAlert === "function"
        ? global.speakOutOfFenceAlert(distance, r)
        : `You are outside the ${r} meter campus zone. Punch blocked. Please move inside ${r} meters to mark attendance.`);
    if (alertBox) {
      alertBox.style.display = "block";
      alertBox.innerHTML = `
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
          <span>🔊 ${esc(msg)}</span>
          <button type="button" class="btn btn-danger btn-sm" id="empReplayVoiceBtn">🔊 Replay Voice</button>
        </div>
      `;
      const replay = document.getElementById("empReplayVoiceBtn");
      if (replay) {
        replay.addEventListener("click", () => {
          if (typeof global.speakEnglish === "function") global.speakEnglish(msg, true);
        });
      }
    }
  }

  async function checkEmpGpsStatus() {
    const out = document.getElementById("empGpsPreview");
    const alertBox = document.getElementById("empFenceAlertBox");
    if (alertBox) alertBox.style.display = "none";
    if (out) out.textContent = "📡 Checking live campus GPS distance...";
    if (typeof global.verifyCampusFence !== "function") return;
    const fence = await global.verifyCampusFence();
    if (!out) return;
    if (fence.allowed) {
      out.style.color = "#15803d";
      out.textContent = `✅ Inside ${fence.maxRadius}m Campus Fence (${fence.distance}m, ±${fence.accuracy || 0}m)`;
      if (typeof global.speakEnglish === "function") {
        global.speakEnglish(`GPS verified. You are inside the ${fence.maxRadius} meter campus zone. Ready to punch.`);
      }
    } else if (fence.status === "LOW_ACCURACY") {
      out.style.color = "#b45309";
      out.textContent = `⚠️ Weak GPS accuracy (±${fence.accuracy}m). Move outdoors for clear signal.`;
    } else {
      out.style.color = "#dc2626";
      out.innerHTML = fence.distance >= 0
        ? `❌ Outside ${fence.maxRadius}m Campus (${fence.distance}m away)${fence.distance > 5000 ? `<div style="font-size:0.72rem;color:#b45309;margin-top:3px;">💡 Distance is very large — Turn OFF VPN &amp; test on a mobile phone with GPS ON (or check SCHOOL_LAT/LNG in Admin → Geo-Fence).</div>` : ""}`
        : "⚠️ GPS unavailable or turned off.";
      if (fence.distance >= 0) showFenceVoiceWarning(fence.distance, fence.maxRadius);
    }
  }

  async function toggleEmpCamera() {
    const video = document.getElementById("empVideo");
    const ph = document.getElementById("empCamPlaceholder");
    const guide = document.getElementById("empFaceGuide");
    if (!video) return;

    if (EMP_STATE.camStream) {
      EMP_STATE.camStream.getTracks().forEach(t => t.stop());
      EMP_STATE.camStream = null;
      EMP_STATE.cameraActive = false;
      video.style.display = "none";
      if (guide) guide.style.display = "none";
      if (ph) ph.style.display = "block";
      return;
    }

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      return alert("Live Camera API is unavailable. Please open the app over HTTPS.");
    }

    try {
      EMP_STATE.camStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "user" }, width: { ideal: 480 }, height: { ideal: 480 } },
        audio: false
      });
      EMP_STATE.cameraActive = true;
      video.srcObject = EMP_STATE.camStream;
      await video.play();
      video.style.display = "block";
      if (guide) guide.style.display = "block";
      if (ph) ph.style.display = "none";
      // Safe speedup: pre-warm AI face model & cached profile photo as soon as camera turns ON
      if (typeof global.preloadFaceApiModels === "function") {
        try { global.preloadFaceApiModels(); } catch (_) {}
      }
      if (global.CURRENT_USER && global.CURRENT_USER.Photo_URL && typeof global.fetchRemoteStaffPhotoToVault === "function") {
        try { global.fetchRemoteStaffPhotoToVault(global.CURRENT_USER.Photo_URL, global.CURRENT_USER.Emp_Code); } catch (_) {}
      }
    } catch (e) {
      EMP_STATE.cameraActive = false;
      alert("Could not start camera. Please allow Camera Permission in your browser settings.");
    }
  }

  function isEmpFrameClear(video) {
    try {
      const c = document.createElement("canvas");
      c.width = 64;
      c.height = 64;
      const ctx = c.getContext("2d");
      ctx.drawImage(video, 0, 0, 64, 64);
      const data = ctx.getImageData(0, 0, 64, 64).data;
      let sum = 0, sumSq = 0, n = 0;
      for (let i = 0; i < data.length; i += 16) {
        const luma = 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
        sum += luma;
        sumSq += luma * luma;
        n++;
      }
      if (!n) return false;
      const mean = sum / n;
      const stdDev = Math.sqrt(Math.max(0, sumSq / n - mean * mean));
      return stdDev >= 16 && mean > 10;
    } catch (_) {
      return true;
    }
  }

  async function submitEmpPunch(punchType) {
    if (EMP_STATE.isPunching) return;
    const user = global.CURRENT_USER;
    if (!user) return;

    const s = getSettings();
    const gpsRuleOn = s.GPS_RULE !== "OFF";
    const selfieRuleOn = s.SELFIE_RULE !== "OFF";
    const today = todayStr();

    // 0. 3-Day Unapproved Absence Auto-Block Check
    const absBlock = typeof global.checkConsecutiveAbsenceBlock === "function"
      ? global.checkConsecutiveAbsenceBlock(user.Emp_Code, today)
      : { blocked: false, absentDays: 0, threshold: 3 };
    if (absBlock.blocked) {
      const msg = `Punch blocked due to ${absBlock.absentDays} consecutive unapproved absent working days. Please contact Administration to unblock.`;
      if (typeof global.speakEnglish === "function") global.speakEnglish(msg);
      if (typeof global.playAlertTone === "function") global.playAlertTone();
      return notifyPopup("🚫 Punch Blocked — Contact Admin", `<p style="color:#991b1b;font-weight:700;">${esc(msg)}</p><p style="font-size:0.78rem;color:#475569;">Once you meet Administration, they can unblock your punch with 1 click.</p>`);
    }

    // 1. Disable Break/Exit, enforce 30-min IN cooldown & once-per-day OUT lock
    if (punchType === "TEMP_EXIT" || punchType === "BREAK") {
      return notifyToast("ℹ️ Break / Exit punch option is disabled.", "warn");
    }
    const todayLogs = (cloud().attendance || []).filter(
      r => String(r.Emp_Code || "").toUpperCase() === String(user.Emp_Code).toUpperCase() && normDate(r.Date) === today
    );
    const inLogsToday = todayLogs.filter(r => String(r.Type || r.Action || "").toUpperCase() === "IN");
    const existingIn = inLogsToday[0] || null;
    const existingOut = todayLogs.find(r => String(r.Type || r.Action || "").toUpperCase() === "OUT");
    if (punchType === "IN" && inLogsToday.length > 0) {
      const inCooldown = Math.max(0, Number(s.IN_REPEAT_COOLDOWN_MINS ?? 30));
      let lastIn = inLogsToday[inLogsToday.length - 1];
      let lastMins = null;
      inLogsToday.forEach(r => {
        const m = parseMinutesFromTimeStr(r.Time);
        if (m !== null && (lastMins === null || m >= lastMins)) {
          lastMins = m;
          lastIn = r;
        }
      });
      const nowObj = new Date();
      const nowMins = nowObj.getHours() * 60 + nowObj.getMinutes();
      if (inCooldown > 0 && lastMins !== null && nowMins - lastMins >= 0 && nowMins - lastMins < inCooldown) {
        const waitMins = Math.ceil(inCooldown - (nowMins - lastMins));
        if (typeof global.speakEnglish === "function") {
          global.speakEnglish(`Already checked in at ${lastIn.Time}. Please try again after ${waitMins} minutes.`);
        }
        return notifyToast(`⏳ IN locked for ${inCooldown} min (${waitMins} min left). Last IN: ${lastIn.Time}.`, "warn");
      }
    }
    if (punchType === "OUT" && !existingIn) {
      if (typeof global.speakEnglish === "function") global.speakEnglish("Please punch in first.");
      return notifyToast("⚠️ Please punch IN first before punching OUT.", "warn");
    }
    if (punchType === "OUT" && existingOut) {
      if (typeof global.speakEnglish === "function") global.speakEnglish(`Already checked out today at ${existingOut.Time}.`);
      return notifyToast(`✅ Already checked OUT today at ${existingOut.Time}. Only 1 OUT punch allowed.`, "warn");
    }

    // 2. Selfie verification
    const video = document.getElementById("empVideo");
    const cameraOpen = Boolean(video && EMP_STATE.cameraActive && video.readyState >= 2 && video.videoWidth > 0);
    if (selfieRuleOn && !cameraOpen) {
      return alert("📸 Selfie is mandatory. Please turn ON the camera first.");
    }
    if (cameraOpen && !isEmpFrameClear(video)) {
      return alert("⚠️ Camera lens appears covered or too dark. Please ensure clear lighting.");
    }

    // 3. GPS Geofence Check (Strict default 50m + Hindi Voice Alert)
    let fence = { allowed: true, distance: 0, coords: "GPS_RULE_OFF", maxRadius: Number(s.GPS_RADIUS || 40) };
    if (gpsRuleOn && typeof global.verifyCampusFence === "function") {
      notifyToast("📍 Verifying campus GPS location...", "info");
      fence = await global.verifyCampusFence();
      if (!fence.allowed) {
        if (typeof global.playAlertTone === "function") global.playAlertTone();
        if (fence.status === "GPS_UNAVAILABLE" || fence.coords === "GPS_OFF") {
          showFenceVoiceWarning(-1, fence.maxRadius, "Your GPS is turned off or unavailable. Please enable location services.");
          return notifyToast("⚠️ GPS is OFF or unavailable. Please turn ON Location.", "error");
        }
        if (fence.status === "LOW_ACCURACY") {
          showFenceVoiceWarning(-1, fence.maxRadius, "GPS signal is too weak. Please step outdoors and try again.");
          return notifyToast(`⚠️ Weak GPS accuracy (±${fence.accuracy}m). Move outdoors.`, "warn");
        }
        if (fence.status === "SETTINGS_MISSING") {
          return alert("⚠️ Campus GPS coordinates are not configured by Admin yet.");
        }
        showFenceVoiceWarning(fence.distance, fence.maxRadius);
        return notifyToast(`❌ Outside ${fence.maxRadius}m Zone (${fence.distance}m away)`, "error");
      }
    }

    // Hide any prior warning banner
    const alertBox = document.getElementById("empFenceAlertBox");
    if (alertBox) alertBox.style.display = "none";

    // Instant camera shutter click + white flash!
    if (cameraOpen) {
      if (typeof global.playShutterClick === "function") global.playShutterClick();
      if (typeof global.triggerCameraFlash === "function") global.triggerCameraFlash();
    }

    const nowTime = currentTimeStr();
    const stamp = `${user.Emp_Code} • ${today} ${nowTime} • ${fence.distance}m`;
    // 1. Capture CLEAN RAW image FIRST (NO watermark text!) for real AI 128D face matching
    const rawSelfieBase64 =
      cameraOpen && typeof global.captureVideoSelfie === "function"
        ? global.captureVideoSelfie(video, 480, 0.85, "")
        : "";
    // 2. Capture watermarked image for Drive storage & audit display
    const selfieBase64 =
      cameraOpen && typeof global.captureVideoSelfie === "function"
        ? global.captureVideoSelfie(video, 360, 0.72, stamp)
        : "";

    // Real AI Face Match + Light Liveness Check on RAW (unwatermarked) selfie
    const faceRule = String(s.FACE_MATCH_RULE || "STRICT").toUpperCase();
    const maxDist = Math.min(0.75, Math.max(0.35, Number(s.FACE_MAX_DISTANCE || 0.58)));
    const allowPendingFallback = String(s.FACE_ALLOW_PENDING_FALLBACK || "ON").toUpperCase() !== "OFF";
    let faceInfo = { comparable: false, passed: false, score: null, distance: null, maxDistance: maxDist };
    let facePendingApproval = false;

    if (rawSelfieBase64 && faceRule !== "OFF" && typeof global.computeFaceMatchScore === "function") {
      notifyToast("🤖 AI Face Match & Liveness check...", "info");
      faceInfo = await global.computeFaceMatchScore(rawSelfieBase64, user.Photo_URL || "", user.Emp_Code);
      const isPass = Boolean(faceInfo.comparable && faceInfo.passed);
      if (!isPass) {
        if (faceRule === "PENDING_APPROVAL") {
          facePendingApproval = true;
        } else if (faceRule === "STRICT") {
          const reasonMsg = !faceInfo.comparable
            ? (faceInfo.livenessMsg || (user.Photo_URL
              ? "Could not verify face against profile photo. Check internet and try again."
              : "No registered profile photo found. Ask Admin to upload your face photo first."))
            : `AI Face mismatch (score ${faceInfo.score}%, dist ${faceInfo.distance} > ${faceInfo.maxDistance}).`;
          if (allowPendingFallback && faceInfo.reason !== "NO_FACE" && faceInfo.reason !== "FACE_TOO_FAR") {
            const sendPending = confirm(
              `⚠️ ${reasonMsg}\n\nClick OK to save this punch with your live selfie for "Pending Admin Approval", or Cancel to retry in better lighting.`
            );
            if (!sendPending) {
              if (typeof global.playAlertTone === "function") global.playAlertTone();
              showFenceVoiceWarning(-1, fence.maxRadius, reasonMsg);
              return notifyToast(`❌ ${reasonMsg}`, "error");
            }
            facePendingApproval = true;
          } else {
            if (typeof global.playAlertTone === "function") global.playAlertTone();
            showFenceVoiceWarning(-1, fence.maxRadius, reasonMsg);
            return notifyToast(`❌ ${reasonMsg}`, "error");
          }
        }
      }
    }

    const mapsLink =
      fence.coords && fence.coords.includes(",")
        ? `https://www.google.com/maps?q=${fence.coords}`
        : "";

    const lateBadgeHtml = renderLateEarlyBadge(nowTime, punchType);
    const faceMeta = faceInfo.comparable
      ? `AI:${faceInfo.score}% (d=${faceInfo.distance})`
      : (faceInfo.reason ? `AI:${faceInfo.reason}` : "");
    const faceNote = facePendingApproval
      ? `FACE_PENDING_APPROVAL${faceMeta ? " | " + faceMeta : ""}`
      : faceMeta;
    const payload = {
      action: "ATTENDANCE_PUNCH",
      empId: user.Emp_Code,
      empName: user.Full_Name,
      department: user.Department || "Staff",
      type: punchType,
      date: today,
      time: nowTime,
      gps: fence.coords,
      mapsLink: mapsLink,
      distance: fence.distance,
      photoBase64: selfieBase64,
      faceMatchScore: faceInfo.comparable ? faceInfo.score : "",
      faceDistance: faceInfo.distance ?? "",
      remark: faceNote,
      source: "EMPLOYEE_PORTAL"
    };

    // Wait for server confirmation BEFORE showing "Punch Done!" (zero ghost/fake entries!)
    EMP_STATE.isPunching = true;
    notifyToast(`⏳ Verifying & saving ${punchType} punch...`, "info");
    try {
      const res = await safePost(payload, `EMP_PUNCH_${user.Emp_Code}_${punchType}_${today}`);
      if (!res.ok) {
        if (typeof global.playAlertTone === "function") global.playAlertTone();
        const errMsg = res.error || "Server rejected punch.";
        showFenceVoiceWarning(-1, fence.maxRadius, errMsg);
        return notifyToast(`❌ ${errMsg}`, "error");
      }

      if (!Array.isArray(cloud().attendance)) cloud().attendance = [];
      cloud().attendance.push({
        ID: "ATT-" + Date.now(),
        Date: payload.date,
        Emp_Code: user.Emp_Code,
        Full_Name: user.Full_Name,
        Department: payload.department,
        Type: punchType,
        Time: payload.time,
        GPS_Dist_m: fence.distance,
        GPS_Coords: fence.coords,
        Photo_URL: res.photoUrl || selfieBase64 || "",
        Source: "EMPLOYEE_PORTAL",
        Remark: faceNote,
        _syncState: res.offline ? "offline" : "synced"
      });

      if (selfieBase64 && typeof global.savePunchPhotoVault === "function") {
        global.savePunchPhotoVault(`${today}|${user.Emp_Code}|${punchType}|${payload.time}`, selfieBase64);
      }

      const doneMsg = facePendingApproval
        ? `Punch submitted for pending admin approval for ${user.Full_Name}.`
        : punchType === "IN"
          ? `Face verified. Punch in done for ${user.Full_Name}.`
          : `Face verified. Punch out done for ${user.Full_Name}.`;
      if (typeof global.speakEnglish === "function") global.speakEnglish(doneMsg);

      notifyPopup(
        facePendingApproval ? `⏳ ${punchType} Pending Admin Approval` : `✅ ${punchType} Verified & Done!`,
        `<p><strong>${esc(user.Full_Name)}</strong> (${esc(user.Emp_Code)})</p>
         <p>Time: <strong>${esc(payload.time)}</strong> ${lateBadgeHtml} | Distance: <strong>${esc(fence.distance)}m</strong></p>
         ${faceInfo.comparable ? `<p style="font-size:0.78rem;color:${facePendingApproval ? "#b45309" : "#15803d"};">AI Face Match: <strong>${faceInfo.score}%</strong> (dist ${faceInfo.distance})</p>` : ""}
         ${facePendingApproval ? `<p style="font-size:0.76rem;color:#b45309;font-weight:700;">⏳ Saved with live selfie for Admin Face Review.</p>` : ""}
         <p style="font-size:0.75rem;color:${res.offline ? "#b45309" : "#15803d"};">${res.offline ? "📴 Offline mode — queued safely on device." : "☁️ Confirmed & saved to Google Sheet."}</p>`,
        selfieBase64
      );
      renderEmpPunchPage();
      renderEmpCalendarPage();
    } finally {
      EMP_STATE.isPunching = false;
    }
  }

  // ------------------------------------------------------------------------
  // 3. PAGE 2: FULL-YEAR & MONTHLY CALENDAR + OT + PERSONAL CSV EXPORT
  // ------------------------------------------------------------------------
  function normEmpCodeSafe(val) {
    const c = String(val || "").toUpperCase().trim();
    if (!c) return "";
    return /^\d+$/.test(c) ? `EMP${c}` : c;
  }

  function buildEmpDayStatusMap(empCode) {
    const code = normEmpCodeSafe(empCode);
    const attMap = new Map();
    (cloud().attendance || []).forEach(r => {
      if (normEmpCodeSafe(r.Emp_Code) !== code) return;
      const d = normDate(r.Date);
      if (!d) return;
      if (!attMap.has(d)) attMap.set(d, []);
      attMap.get(d).push(r);
    });

    const holMap = new Map();
    (cloud().holidays || []).forEach(h => {
      const d = normDate(h.Date);
      if (d) holMap.set(d, h.Title || h.Name || "Holiday");
    });

    const leaveMap = new Map();
    (cloud().leaves || []).forEach(l => {
      if (normEmpCodeSafe(l.Emp_Code) !== code || String(l.Status || "").trim().toUpperCase() !== "APPROVED") return;
      const f = normDate(l.From_Date || l.From);
      const t = normDate(l.To_Date || l.To || f);
      if (!f) return;
      const cur = new Date(f + "T00:00:00");
      const end = new Date((t || f) + "T00:00:00");
      let guard = 0;
      while (cur <= end && guard < 90) {
        const ds = `${cur.getFullYear()}-${String(cur.getMonth() + 1).padStart(2, "0")}-${String(cur.getDate()).padStart(2, "0")}`;
        leaveMap.set(ds, l.Type || l.Leave_Type || "Leave");
        cur.setDate(cur.getDate() + 1);
        guard++;
      }
    });

    return { attMap, holMap, leaveMap };
  }

  function getDayStatusForUser(dateStr, maps) {
    const today = todayStr();
    const halfDayHrs = Number(getSettings().HALF_DAY_HOURS || 4);
    const logs = maps.attMap.get(dateStr) || [];
    if (logs.length > 0) {
      const workMins = computeWorkMinutes(logs);
      const hasIn = logs.some(r => String(r.Type || r.Action || "").trim().toUpperCase().includes("IN"));
      const hasOut = logs.some(r => String(r.Type || r.Action || "").trim().toUpperCase().includes("OUT"));
      if (hasIn && !hasOut) return { code: "PD", label: "Pending", logs, workMins };
      if (hasOut && workMins > 0 && workMins < halfDayHrs * 60) return { code: "HD", label: "Half Day", logs, workMins };
      if (logs.some(isPunchLate)) return { code: "L", label: "Late", logs, workMins };
      return { code: "P", label: "Present", logs, workMins };
    }
    if (maps.holMap.has(dateStr)) return { code: "H", label: maps.holMap.get(dateStr), logs: [], workMins: 0 };
    if (maps.leaveMap.has(dateStr)) return { code: "LV", label: maps.leaveMap.get(dateStr), logs: [], workMins: 0 };
    if (isWeekendDate(dateStr)) return { code: "W", label: "Weekend", logs: [], workMins: 0 };
    if (dateStr > today) return { code: "F", label: "Upcoming", logs: [], workMins: 0 };
    return { code: "A", label: "Absent", logs: [], workMins: 0 };
  }

  function renderEmpCalendarPage() {
    const box = document.getElementById("page-emp-calendar");
    if (!box) return;
    const user = global.CURRENT_USER;
    if (!user) return;

    const year = EMP_STATE.calYear;
    const month = EMP_STATE.calMonth;
    const monthPrefix = `${year}-${String(month).padStart(2, "0")}`;
    const years = getAvailableYearsForUser(user.Emp_Code);
    const maps = buildEmpDayStatusMap(user.Emp_Code);
    const s = getSettings();
    const otMinMins = Math.max(0, Number(s.OT_MIN_EXTRA_MINS !== undefined && s.OT_MIN_EXTRA_MINS !== "" ? s.OT_MIN_EXTRA_MINS : 120));

    const daysInMonth = new Date(year, month, 0).getDate();
    const firstWeekday = new Date(year, month - 1, 1).getDay();

    const myCodeNorm = normEmpCodeSafe(user.Emp_Code);
    const myMonthLogs = (cloud().attendance || []).filter(
      r => normEmpCodeSafe(r.Emp_Code) === myCodeNorm && normDate(r.Date).startsWith(monthPrefix)
    );

    let presentCount = 0, pendingCount = 0, lateCount = 0, holCount = 0, approvedOT = 0, pendingOT = 0;
    const presentDaysList = [];
    const lateDaysList = [];
    const holDaysList = [];
    for (let d = 1; d <= daysInMonth; d++) {
      const ds = `${monthPrefix}-${String(d).padStart(2, "0")}`;
      const st = getDayStatusForUser(ds, maps);
      if (st.code === "P" || st.code === "L" || st.code === "HD" || st.code === "PD") {
        presentCount++;
        presentDaysList.push({ ds, st });
      }
      if (st.code === "PD") pendingCount++;
      if (st.code === "L" || (st.logs && st.logs.some(isPunchLate))) {
        if (st.code === "L") lateCount++;
        if (st.logs && st.logs.some(isPunchLate)) lateDaysList.push({ ds, st });
      }
      if (st.code === "H") {
        holCount++;
        holDaysList.push({ ds, title: st.label });
      }
    }

    // Only show 2h+ qualified OT records
    const otLogs = myMonthLogs.filter(r => {
      const hrs = parseFloat(r.OT_Hours || 0) || 0;
      const st = String(r.OT_Status || "").trim().toUpperCase();
      return (hrs > 0 && hrs * 60 >= otMinMins) || st === "APPROVED" || st === "REJECTED";
    });
    otLogs.forEach(r => {
      const hrs = parseFloat(r.OT_Hours || 0) || 0;
      const st = String(r.OT_Status || "").trim().toUpperCase();
      if (st === "APPROVED") approvedOT += hrs;
      else if (st === "PENDING") pendingOT += hrs;
    });

    const activeKpi = EMP_STATE.calKpiView || "";
    const kpiDetailHtml = (() => {
      if (activeKpi === "present") {
        return `<div class="card" id="empCalKpiPanel">
          <div class="card-header"><span>✅ Present / Pending Days — ${esc(MONTH_NAMES[month - 1])} (${presentDaysList.length})</span><button type="button" class="btn btn-outline btn-sm" data-emp-kpi-close="1">✕ Close</button></div>
          ${presentDaysList.length === 0 ? `<p style="color:#64748b;font-size:.82rem;margin:0;">No attendance days yet this month.</p>` : `<div class="table-wrap"><table style="min-width:100%;"><thead><tr><th>Date</th><th>Status</th><th>IN</th><th>OUT</th><th>Work Hrs</th></tr></thead><tbody>${presentDaysList.map(x => { const rw = buildOneRowSummary(x.st.logs); return `<tr data-emp-cal-date="${x.ds}" style="cursor:pointer;"><td><strong>${x.ds}</strong></td><td><span class="pill ${rw.statusClass}">${esc(rw.statusLabel)}</span></td><td>${esc(rw.firstIn ? rw.firstIn.Time : "—")}</td><td>${esc(rw.lastOut ? rw.lastOut.Time : "—")}</td><td>${esc(rw.dutyText)}</td></tr>`; }).join("")}</tbody></table></div>`}
        </div>`;
      }
      if (activeKpi === "late") {
        return `<div class="card" id="empCalKpiPanel">
          <div class="card-header"><span>⏰ Late Arrivals — ${esc(MONTH_NAMES[month - 1])} (${lateDaysList.length})</span><button type="button" class="btn btn-outline btn-sm" data-emp-kpi-close="1">✕ Close</button></div>
          ${lateDaysList.length === 0 ? `<p style="color:#16a34a;font-size:.82rem;font-weight:700;margin:0;">🎉 Zero late arrivals this month!</p>` : `<div class="table-wrap"><table style="min-width:100%;"><thead><tr><th>Date</th><th>IN Time</th><th>Timing</th><th>Status</th></tr></thead><tbody>${lateDaysList.map(x => { const rw = buildOneRowSummary(x.st.logs); return `<tr data-emp-cal-date="${x.ds}" style="cursor:pointer;"><td><strong>${x.ds}</strong></td><td>${esc(rw.firstIn ? rw.firstIn.Time : "—")}</td><td>${rw.inTimingHtml}</td><td><span class="pill ${rw.statusClass}">${esc(rw.statusLabel)}</span></td></tr>`; }).join("")}</tbody></table></div>`}
        </div>`;
      }
      if (activeKpi === "holiday") {
        return `<div class="card" id="empCalKpiPanel">
          <div class="card-header"><span>🎉 Holidays in ${esc(MONTH_NAMES[month - 1])} (${holDaysList.length})</span><button type="button" class="btn btn-outline btn-sm" data-emp-kpi-close="1">✕ Close</button></div>
          ${holDaysList.length === 0 ? `<p style="color:#64748b;font-size:.82rem;margin:0;">No holidays declared in ${esc(MONTH_NAMES[month - 1])}.</p>` : holDaysList.map(h => `<div style="padding:6px 0;border-bottom:1px dashed #e2e8f0;font-size:.84rem;"><strong>${esc(h.ds)}</strong> — ${esc(h.title)}</div>`).join("")}
        </div>`;
      }
      return "";
    })();

    let layerContent = "";
    if (EMP_STATE.calLayer === "monthly") {
      const cells = [];
      for (let i = 0; i < firstWeekday; i++) cells.push(`<div class="emp-cal-cell" style="visibility:hidden;border:none;background:transparent;cursor:default;"></div>`);
      for (let d = 1; d <= daysInMonth; d++) {
        const ds = `${monthPrefix}-${String(d).padStart(2, "0")}`;
        const st = getDayStatusForUser(ds, maps);
        const selCls = EMP_STATE.calSelectedDate === ds ? "selected" : "";
        const sub = st.workMins > 0 ? `${(st.workMins / 60).toFixed(1)}h` : st.code === "F" ? "" : st.label;
        const badgeCode = st.code === "F" ? "" : st.code;
        const pdStyle = st.code === "PD" ? "background:#fef3c7;border-color:#f59e0b;color:#92400e;" : "";
        cells.push(`
          <div class="emp-cal-cell est-${st.code} ${selCls}" style="${pdStyle}" data-emp-cal-date="${ds}">
            <div style="display:flex;justify-content:space-between;font-size:.8rem;">
              <strong>${d}</strong>
              <span style="font-size:.66rem;font-weight:800;">${esc(badgeCode)}</span>
            </div>
            <div style="font-size:.62rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(sub)}</div>
          </div>
        `);
      }

      let dayDetailHtml = `<p style="font-size:.82rem;color:#64748b;margin:0;">Tap any day on the calendar to inspect your punch timestamps, working duration, and photos.</p>`;
      if (EMP_STATE.calSelectedDate) {
        const ds = EMP_STATE.calSelectedDate;
        const st = getDayStatusForUser(ds, maps);
        const row = buildOneRowSummary(st.logs);
        dayDetailHtml = `
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;flex-wrap:wrap;gap:6px;">
            <strong>📅 ${esc(ds)} — ${esc(st.label)}</strong>
            <div style="display:flex;gap:6px;">
              ${row.dutyMins > 0 ? `<span class="pill pill-blue">Work: ${esc(row.dutyText)}</span>` : ""}
              ${row.otMins > 0 ? `<span class="pill pill-purple">OT: ${esc(row.otText)}</span>` : ""}
            </div>
          </div>
          ${
            st.logs.length === 0
              ? `<p style="font-size:.82rem;color:#64748b;margin:0;">No punches recorded on ${esc(ds)}.</p>`
              : `
                <div class="emp-summary-desktop">
                  <div style="display:flex;justify-content:flex-end;align-items:center;gap:6px;margin-bottom:6px;">
                    <span style="font-size:0.7rem;color:#64748b;font-weight:700;">Slide row:</span>
                    <button type="button" class="tbl-slide-btn" onclick="document.getElementById('empCalTblWrap')?.scrollBy({left:-220,behavior:'smooth'})">◀</button>
                    <button type="button" class="tbl-slide-btn" onclick="document.getElementById('empCalTblWrap')?.scrollBy({left:220,behavior:'smooth'})">▶</button>
                  </div>
                  <div class="table-wrap" id="empCalTblWrap">
                    <table>
                      <thead><tr><th>Status</th><th>IN Time</th><th>OUT Time</th><th>IN Timing</th><th>OUT Timing</th><th>Work Hrs</th><th>OT (2h+)</th><th>GPS (m)</th><th>Photos</th></tr></thead>
                      <tbody>
                        <tr>
                          <td style="white-space:nowrap;"><span class="pill ${row.statusClass}">${esc(row.statusLabel)}</span></td>
                          <td style="white-space:nowrap;"><strong>${esc(row.firstIn ? row.firstIn.Time : "—")}</strong></td>
                          <td style="white-space:nowrap;"><strong>${esc(row.lastOut ? row.lastOut.Time : "—")}</strong></td>
                          <td style="white-space:nowrap;">${row.inTimingHtml}</td>
                          <td style="white-space:nowrap;">${row.outTimingHtml}</td>
                          <td style="white-space:nowrap;"><strong>${esc(row.dutyText)}</strong></td>
                          <td style="white-space:nowrap;">${row.otText !== "—" ? `<span class="pill pill-purple">${esc(row.otText)}</span>` : "—"}</td>
                          <td style="font-size:.74rem;white-space:nowrap;">${esc(row.gpsText)}</td>
                          <td style="white-space:nowrap;">${row.photosHtml}</td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                </div>
                <div class="emp-summary-mobile">
                  <div class="emp-sum-grid">
                    <div class="emp-sum-tile"><small>Status</small><span class="pill ${row.statusClass}">${esc(row.statusLabel)}</span></div>
                    <div class="emp-sum-tile"><small>Work Hrs</small><strong>${esc(row.dutyText)}</strong></div>
                    <div class="emp-sum-tile"><small>IN Time</small><strong>${esc(row.firstIn ? row.firstIn.Time : "—")}</strong></div>
                    <div class="emp-sum-tile"><small>OUT Time</small><strong>${esc(row.lastOut ? row.lastOut.Time : "—")}</strong></div>
                    <div class="emp-sum-tile"><small>IN Timing</small><div>${row.inTimingHtml}</div></div>
                    <div class="emp-sum-tile"><small>OUT Timing</small><div>${row.outTimingHtml}</div></div>
                  </div>
                  <div class="emp-sum-meta">
                    <div><strong>OT (2h+):</strong> ${row.otText !== "—" ? `<span class="pill pill-purple">${esc(row.otText)}</span>` : "—"} &nbsp;•&nbsp; <strong>GPS:</strong> ${esc(row.gpsText)}</div>
                    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;"><strong>Photos:</strong> ${row.photosHtml}</div>
                  </div>
                </div>
              `
          }
        `;
      }

      layerContent = `
        <div class="card">
          <div class="card-header">
            <span>📅 ${esc(MONTH_NAMES[month - 1])} ${year} Attendance Calendar</span>
            <button class="btn btn-outline btn-sm" id="empExpCsvBtn">⬇️ Export Month CSV</button>
          </div>
          <div style="font-size:0.73rem;color:var(--text-muted);margin-bottom:6px;line-height:1.5;">
            🟢 P = Present | ⏳ PD = Pending OUT | 🟠 L = Late | 🟡 HD = Half-Day | 🔵 LV = Leave | 🟣 H = Holiday | ⚪ W = Weekend | 🔴 A = Absent
          </div>
          <div class="emp-cal-grid">
            ${WEEKDAYS.map(w => `<div class="cal-head">${w}</div>`).join("")}
            ${cells.join("")}
          </div>
        </div>
        <div class="card" id="empCalDayDetailCard">${dayDetailHtml}</div>
      `;
    } else if (EMP_STATE.calLayer === "ot") {
      layerContent = `
        <div class="card" id="empCalOtCard">
          <div class="card-header"><span>⏳ Overtime (OT) Sanction Log (${esc(MONTH_NAMES[month - 1])} ${year})</span><span class="pill pill-purple">Rule: 2h+ Extra Only</span></div>
          ${
            otLogs.length === 0
              ? `<p style="color:#64748b;font-size:0.84rem;">No overtime records (2h+ extra) found for this month.</p>`
              : `
                <div class="table-wrap">
                  <table style="min-width:100%;">
                    <thead><tr><th>Date</th><th>OT Hours</th><th>Status</th><th>Remark</th></tr></thead>
                    <tbody>
                      ${otLogs
                        .map(r => {
                          const st = String(r.OT_Status || "PENDING").trim().toUpperCase();
                          const pill = st === "APPROVED" ? "pill-green" : st === "REJECTED" ? "pill-red" : "pill-amber";
                          return `<tr><td>${esc(r.Date)}</td><td><strong>${esc(r.OT_Hours || 0)} hrs</strong></td><td><span class="pill ${pill}">${esc(st)}</span></td><td>${esc(r.Remark || "-")}</td></tr>`;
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
      const yearCards = MONTH_NAMES.map((mName, mIdx) => {
        const mNum = mIdx + 1;
        const mDays = new Date(year, mNum, 0).getDate();
        const fDay = new Date(year, mIdx, 1).getDay();
        const mPfx = `${year}-${String(mNum).padStart(2, "0")}`;
        let pCnt = 0, aCnt = 0;
        const dots = [];
        for (let b = 0; b < fDay; b++) dots.push(`<div class="emp-dot"></div>`);
        for (let d = 1; d <= mDays; d++) {
          const ds = `${mPfx}-${String(d).padStart(2, "0")}`;
          const st = getDayStatusForUser(ds, maps);
          if (st.code === "P" || st.code === "L" || st.code === "HD") pCnt++;
          if (st.code === "A") aCnt++;
          dots.push(`<div class="emp-dot est-${st.code}" title="${esc(ds)}: ${esc(st.label)}">${d}</div>`);
        }
        return `
          <div class="emp-mini-cal" data-emp-jump-month="${mNum}">
            <div style="display:flex;justify-content:space-between;font-size:.82rem;font-weight:800;">
              <span>${esc(mName)} ${year}</span>
              <span style="font-size:.7rem;color:#475569;">P:${pCnt} A:${aCnt}</span>
            </div>
            <div class="emp-mini-dots">${dots.join("")}</div>
          </div>
        `;
      }).join("");

      layerContent = `
        <div class="card">
          <div class="card-header"><span>🗓️ Full ${year} Yearly Attendance Overview (Tap any month)</span></div>
          <div class="emp-year-grid">${yearCards}</div>
        </div>
      `;
    }

    box.innerHTML = `
      <div class="emp-layer-bar">
        <button class="emp-layer-btn ${EMP_STATE.calLayer === "monthly" ? "active" : ""}" data-emp-cal-layer="monthly">📅 Monthly Calendar</button>
        <button class="emp-layer-btn ${EMP_STATE.calLayer === "yearly" ? "active" : ""}" data-emp-cal-layer="yearly">🗓️ Full Year (${year})</button>
        <button class="emp-layer-btn ${EMP_STATE.calLayer === "ot" ? "active" : ""}" data-emp-cal-layer="ot">⏳ OT Status (${otLogs.length})</button>
      </div>

      <div class="card">
        <div class="row-2">
          <div>
            <label>Select Year (Current & Past Years)</label>
            <select id="empCalYear">
              ${years.map(y => `<option value="${y}" ${year === y ? "selected" : ""}>${y}</option>`).join("")}
            </select>
          </div>
          <div>
            <label>Select Month</label>
            <select id="empCalMonth">
              ${MONTH_NAMES.map((m, i) => `<option value="${i + 1}" ${month === i + 1 ? "selected" : ""}>${esc(m)}</option>`).join("")}
            </select>
          </div>
        </div>
      </div>

      <div class="stats-row">
        <div class="stat-card" role="button" tabindex="0" data-emp-cal-kpi="present" style="border-left-color:var(--green);cursor:pointer;" title="Tap to view all Present/Pending days"><h3>${presentCount}</h3><p>Present${pendingCount > 0 ? ` (${pendingCount} Pending)` : ""} (${esc(MONTH_NAMES[month - 1])})</p><div style="font-size:.66rem;color:#15803d;font-weight:700;margin-top:3px;">View days →</div></div>
        <div class="stat-card" role="button" tabindex="0" data-emp-cal-kpi="late" style="border-left-color:#f97316;cursor:pointer;" title="Tap to view Late days"><h3>${lateCount}</h3><p>Late Days</p><div style="font-size:.66rem;color:#c2410c;font-weight:700;margin-top:3px;">View late →</div></div>
        <div class="stat-card" role="button" tabindex="0" data-emp-cal-kpi="holiday" style="border-left-color:var(--gold,#eab308);cursor:pointer;" title="Tap to view Holidays"><h3>${holCount}</h3><p>Holidays</p><div style="font-size:.66rem;color:#a16207;font-weight:700;margin-top:3px;">View holidays →</div></div>
        <div class="stat-card" role="button" tabindex="0" data-emp-cal-kpi="ot" style="border-left-color:var(--blue);cursor:pointer;" title="Tap to open OT Status tab"><h3>${approvedOT.toFixed(1)}h / ${pendingOT.toFixed(1)}h</h3><p>OT (Approved / Pending)</p><div style="font-size:.66rem;color:#0369a1;font-weight:700;margin-top:3px;">Open OT tab →</div></div>
      </div>

      ${kpiDetailHtml}
      ${layerContent}
    `;

    box.onclick = ev => {
      const kpiEl = ev.target.closest("[data-emp-cal-kpi]");
      if (kpiEl) {
        const k = kpiEl.getAttribute("data-emp-cal-kpi");
        if (k === "ot") {
          EMP_STATE.calLayer = "ot";
          EMP_STATE.calKpiView = "";
        } else {
          EMP_STATE.calKpiView = EMP_STATE.calKpiView === k ? "" : k;
        }
        renderEmpCalendarPage();
        setTimeout(() => {
          const targetId = k === "ot" ? "empCalOtCard" : "empCalKpiPanel";
          document.getElementById(targetId)?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }, 40);
        return;
      }
      if (ev.target.closest("[data-emp-kpi-close]")) {
        EMP_STATE.calKpiView = "";
        renderEmpCalendarPage();
        return;
      }
      const lBtn = ev.target.closest("[data-emp-cal-layer]");
      if (lBtn) {
        EMP_STATE.calLayer = lBtn.getAttribute("data-emp-cal-layer");
        EMP_STATE.calKpiView = "";
        renderEmpCalendarPage();
        return;
      }
      const dEl = ev.target.closest("[data-emp-cal-date]");
      if (dEl) {
        EMP_STATE.calSelectedDate = dEl.getAttribute("data-emp-cal-date");
        EMP_STATE.calLayer = "monthly";
        renderEmpCalendarPage();
        setTimeout(() => {
          document.getElementById("empCalDayDetailCard")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }, 40);
        return;
      }
      const mEl = ev.target.closest("[data-emp-jump-month]");
      if (mEl) {
        EMP_STATE.calMonth = Number(mEl.getAttribute("data-emp-jump-month"));
        EMP_STATE.calLayer = "monthly";
        EMP_STATE.calSelectedDate = "";
        renderEmpCalendarPage();
        return;
      }
      const pBtn = ev.target.closest("[data-emp-photo]");
      if (pBtn && typeof global.viewPhoto === "function") {
        const u = safeUrl(pBtn.getAttribute("data-emp-photo"));
        if (u) global.viewPhoto(u);
      }
    };

    document.getElementById("empCalYear").addEventListener("change", ev => {
      EMP_STATE.calYear = Number(ev.target.value);
      EMP_STATE.calSelectedDate = "";
      renderEmpCalendarPage();
    });
    document.getElementById("empCalMonth").addEventListener("change", ev => {
      EMP_STATE.calMonth = Number(ev.target.value);
      EMP_STATE.calSelectedDate = "";
      renderEmpCalendarPage();
    });
    const expBtn = document.getElementById("empExpCsvBtn");
    if (expBtn) expBtn.addEventListener("click", () => exportMyMonthCsv(monthPrefix));
  }

  function exportMyMonthCsv(monthPrefix) {
    const user = global.CURRENT_USER;
    if (!user) return;
    const logs = (cloud().attendance || []).filter(
      r => String(r.Emp_Code || "").toUpperCase() === String(user.Emp_Code).toUpperCase() && normDate(r.Date).startsWith(monthPrefix)
    );
    const csvCell = v => {
      let s = String(v ?? "");
      if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
      return `"${s.replace(/"/g, '""')}"`;
    };
    const rows = [["Date", "Emp_Code", "Name", "Type", "Time", "Distance_m", "OT_Hours", "OT_Status"]];
    logs.forEach(r =>
      rows.push([r.Date || "", r.Emp_Code || "", r.Full_Name || user.Full_Name, r.Type || r.Action || "", r.Time || "", r.GPS_Dist_m ?? r.Distance ?? "", r.OT_Hours || "", r.OT_Status || ""])
    );
    const blob = new Blob(["\uFEFF" + rows.map(r => r.map(csvCell).join(",")).join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `Attendance_${user.Emp_Code}_${monthPrefix}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    notifyToast(`⬇️ Downloaded attendance CSV for ${monthPrefix}`, "success");
  }

  // ------------------------------------------------------------------------
  // 4. PAGE 3: MY LEAVES (BALANCE + VALIDATION + HISTORY)
  // ------------------------------------------------------------------------
  // Auto-detects legacy shifted Leaves rows where To_Date was deleted (Reason="PENDING", Status="2026-12-29 15:08:52")
  function normalizeLeaveRow(l) {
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
  }

  function renderEmpLeavesPage() {
    const box = document.getElementById("page-emp-leaves");
    if (!box) return;
    const user = global.CURRENT_USER;
    if (!user) return;

    if (getSettings().LEAVE_FEATURE === "OFF") {
      box.innerHTML = `<div class="card"><p style="color:var(--danger);font-weight:700;">Leave application portal is currently disabled by Admin.</p></div>`;
      return;
    }

    const myLeaves = (cloud().leaves || [])
      .filter(l => String(l.Emp_Code || "").toUpperCase() === String(user.Emp_Code).toUpperCase())
      .slice()
      .reverse();

    box.innerHTML = `
      <div class="stats-row">
        <div class="stat-card" style="border-left-color:var(--green);"><h3>${esc(user.PL ?? 0)}</h3><p>PL Balance (Privilege)</p></div>
        <div class="stat-card" style="border-left-color:var(--blue);"><h3>${esc(user.CL ?? 0)}</h3><p>CL Balance (Casual)</p></div>
        <div class="stat-card" style="border-left-color:var(--purple);"><h3>${esc(user.SL ?? 0)}</h3><p>SL Balance (Sick)</p></div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-header"><span>📝 Apply for Leave</span></div>
          <label>Leave Type</label>
          <select id="lvType">
            <option value="CL">CL (Casual Leave)</option>
            <option value="PL">PL (Privilege Leave)</option>
            <option value="SL">SL (Sick Leave)</option>
            <option value="LWP">LWP (Leave Without Pay)</option>
          </select>
          <div class="row-2">
            <div><label>From Date</label><input type="date" id="lvFrom" value="${esc(todayStr())}"></div>
            <div><label>To Date</label><input type="date" id="lvTo" value="${esc(todayStr())}"></div>
          </div>
          <div id="lvDaysPreview" style="font-size:0.78rem;font-weight:700;color:#2563eb;margin-bottom:8px;">Duration: 1 day(s)</div>
          <label>Reason</label>
          <textarea id="lvReason" rows="2" maxlength="300" placeholder="Enter a clear reason for your leave..."></textarea>
          <button class="btn btn-primary btn-block" id="lvSubmitBtn">📨 Submit Leave Request</button>
        </div>

        <div class="card">
          <div class="card-header"><span>📋 My Leave History (${myLeaves.length})</span></div>
          ${
            myLeaves.length === 0
              ? `<p style="color:#64748b;font-size:0.84rem;">No leave applications submitted yet.</p>`
              : `
                <div class="table-wrap">
                  <table style="min-width:100%;">
                    <thead><tr><th>Type</th><th>Dates</th><th>Reason</th><th>Status</th><th>Action</th></tr></thead>
                    <tbody>
                      ${myLeaves
                        .map((l, i) => {
                          const nl = normalizeLeaveRow(l);
                          const st = nl.status;
                          const pill = st === "APPROVED" ? "pill-green" : st === "REJECTED" ? "pill-red" : st === "CANCELLED" ? "pill-purple" : "pill-amber";
                          const lid = String(l.Leave_ID || "").trim();
                          return `<tr><td><strong>${esc(l.Type || l.Leave_Type || "-")}</strong></td><td style="white-space:nowrap;">${esc(nl.fromD || "-")} → ${esc(nl.toD || "-")}</td><td>${esc(nl.reason || "-")}</td><td><span class="pill ${pill}">${esc(st)}</span></td><td>${st === "PENDING" ? `<button type="button" class="btn btn-outline btn-sm" style="color:#dc2626;border-color:#fca5a5;" data-cancel-leave="${esc(lid)}" data-cancel-from="${esc(nl.fromD)}">↩️ Pull Back</button>` : "—"}</td></tr>`;
                        })
                        .join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>
      </div>
    `;

    const updatePreview = () => {
      const f = document.getElementById("lvFrom").value;
      const t = document.getElementById("lvTo").value;
      const days = calcDaysInclusive(f, t);
      const prev = document.getElementById("lvDaysPreview");
      if (prev) {
        prev.style.color = days > 0 ? "#2563eb" : "#dc2626";
        prev.textContent = days > 0 ? `Duration: ${days} day(s)` : "⚠️ To Date cannot be earlier than From Date";
      }
    };
    document.getElementById("lvFrom").addEventListener("change", updatePreview);
    document.getElementById("lvTo").addEventListener("change", updatePreview);
    document.getElementById("lvSubmitBtn").addEventListener("click", submitEmpLeave);
    box.onclick = async ev => {
      const cBtn = ev.target.closest("[data-cancel-leave]");
      if (!cBtn) return;
      const lid = cBtn.getAttribute("data-cancel-leave") || "";
      const fromD = cBtn.getAttribute("data-cancel-from") || "";
      await cancelEmpLeave(lid, fromD, cBtn);
    };
  }

  async function cancelEmpLeave(leaveId, fromDate, btnEl) {
    const user = getFreshEmpUser();
    if (!user) return;
    if (!confirm(`Pull back (cancel) your PENDING leave for ${fromDate}?`)) return;
    const prevTxt = btnEl ? btnEl.textContent : "";
    if (btnEl) { btnEl.disabled = true; btnEl.textContent = "⏳..."; }
    const res = await safePost(
      { action: "CANCEL_LEAVE", empId: user.Emp_Code, leaveId, fromDate },
      `CANCEL_LV_${user.Emp_Code}_${leaveId || fromDate}_${Date.now()}`
    );
    if (btnEl) { btnEl.disabled = false; btnEl.textContent = prevTxt; }
    if (!res.ok) return alert(`❌ Could not pull back leave: ${res.error || "Unknown error"}`);

    const target = (cloud().leaves || []).find(l => {
      const sameEmp = String(l.Emp_Code || "").toUpperCase().trim() === String(user.Emp_Code || "").toUpperCase().trim();
      if (!sameEmp) return false;
      if (leaveId && String(l.Leave_ID || "").trim() === leaveId) return true;
      return !leaveId && normDate(l.From_Date || l.From) === normDate(fromDate);
    });
    if (target) {
      const nl = normalizeLeaveRow(target);
      if (nl.isShifted) target.Reason = "CANCELLED";
      else target.Status = "CANCELLED";
    }
    if (typeof global.saveCloudCache === "function") global.saveCloudCache();
    notifyPopup("↩️ Leave Pulled Back", `<p>Your pending leave for <strong>${esc(fromDate)}</strong> has been cancelled.</p>`);
    renderEmpLeavesPage();
  }

  function getFreshEmpUser() {
    const u = global.CURRENT_USER;
    if (!u) return null;
    const code = String(u.Emp_Code || "").toUpperCase().trim();
    const live = (cloud().employees || []).find(e => String(e.Emp_Code || "").toUpperCase().trim() === code);
    return live || u;
  }

  function format24To12Time(hhmm) {
    const m = String(hhmm || "").trim().match(/^(\d{1,2}):(\d{2})$/);
    if (!m) return String(hhmm || "").trim();
    const h = parseInt(m[1], 10);
    const ap = h >= 12 ? "PM" : "AM";
    return `${String(h % 12 || 12).padStart(2, "0")}:${m[2]} ${ap}`;
  }

  async function submitEmpLeave() {
    const user = getFreshEmpUser();
    if (!user) return;
    const type = document.getElementById("lvType").value;
    const from = document.getElementById("lvFrom").value;
    const to = document.getElementById("lvTo").value;
    const reason = document.getElementById("lvReason").value.trim();

    if (!from || !to || !reason) return alert("Please enter dates and reason for leave.");
    const days = calcDaysInclusive(from, to);
    if (days <= 0) return alert("⚠️ To Date cannot be earlier than From Date.");

    // 1. Strict live balance check for CL / PL / SL (LWP stays allowed anytime!)
    if (type !== "LWP") {
      const bal = Number(user[type] ?? 0);
      if (days > bal) {
        return alert(`❌ Insufficient ${type} Balance!\n\nRequested: ${days} day(s)\nAvailable ${type}: ${bal} day(s)\n\nPlease select LWP (Leave Without Pay) or ask Admin to update your leave quota.`);
      }
    }

    // 2. Block duplicate / overlapping PENDING or APPROVED leave for same employee
    const dup = (cloud().leaves || []).find(l => {
      const code = String(l.Emp_Code || "").toUpperCase().trim();
      const st = String(l.Status || "PENDING").toUpperCase().trim();
      if (code !== String(user.Emp_Code || "").toUpperCase().trim()) return false;
      if (st !== "PENDING" && st !== "APPROVED") return false;
      const rf = normDate(l.From_Date || l.From);
      const rt = normDate(l.To_Date || l.To || rf);
      return rf && rt && from <= rt && to >= rf;
    });
    if (dup) {
      return alert(`⚠️ Leave already exists (${String(dup.Status || "PENDING").toUpperCase().trim()}) for ${normDate(dup.From_Date || dup.From)} to ${normDate(dup.To_Date || dup.To || dup.From_Date)}.`);
    }

    const payload = {
      action: "APPLY_LEAVE",
      empId: user.Emp_Code,
      empName: user.Full_Name,
      leaveType: type,
      fromDate: from,
      toDate: to,
      reason
    };

    const btn = document.getElementById("lvSubmitBtn");
    const prevTxt = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = "⏳ Submitting..."; }
    let res;
    try {
      res = await safePost(payload, `LEAVE_${user.Emp_Code}_${from}_${Date.now()}`);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = prevTxt; }
    }
    if (!res.ok) return alert(`❌ Could not submit leave: ${res.error || "Unknown error"}`);

    if (!Array.isArray(cloud().leaves)) cloud().leaves = [];
    const leaveId = (res.data && res.data.leaveId) || `LV-LOCAL-${Date.now()}`;
    cloud().leaves.push({
      Leave_ID: leaveId,
      Emp_Code: user.Emp_Code,
      Emp_Name: user.Full_Name,
      Type: type,
      From_Date: from,
      To_Date: to,
      Reason: reason,
      Status: "PENDING"
    });
    if (typeof global.saveCloudCache === "function") global.saveCloudCache();

    notifyPopup(
      res.offline ? "📴 Saved Offline (Queued)" : "✅ Leave Application Sent!",
      res.offline
        ? `<p>${esc(type)} (${days} day(s)): <strong>${esc(from)} to ${esc(to)}</strong></p><p style="color:#b45309;font-weight:700;">Internet is offline — it will reach Admin automatically once online.</p>`
        : `<p>${esc(type)} (${days} day(s)): <strong>${esc(from)} to ${esc(to)}</strong></p><p style="color:#15803d;">☁️ Saved to Google Sheet &amp; sent to Admin Approvals.</p>`
    );
    renderEmpLeavesPage();
  }

  // ------------------------------------------------------------------------
  // 5. PAGE 4: MISSED PUNCH / CORRECTION REQUEST + HISTORY
  // ------------------------------------------------------------------------
  function renderEmpCorrectionPage() {
    const box = document.getElementById("page-emp-correction");
    if (!box) return;
    const user = global.CURRENT_USER;
    if (!user) return;

    if (getSettings().CORR_FEATURE === "OFF") {
      box.innerHTML = `<div class="card"><p style="color:var(--danger);font-weight:700;">Missed punch correction feature is currently disabled by Admin.</p></div>`;
      return;
    }

    const myMissed = (cloud().missedPunch || [])
      .filter(m => String(m.Emp_Code || "").toUpperCase() === String(user.Emp_Code).toUpperCase())
      .slice()
      .reverse();

    box.innerHTML = `
      <div class="grid-2">
        <div class="card">
          <div class="card-header"><span>⏱️ Missed Punch Correction Request</span></div>
          <p style="font-size:0.8rem;color:var(--text-muted);margin-bottom:12px;">
            Forgot to mark an IN or OUT punch? Submit the exact date and time below for Admin approval.
          </p>
          <div class="row-2">
            <div><label>Date</label><input type="date" id="corrDate" max="${esc(todayStr())}" value="${esc(todayStr())}"></div>
            <div>
              <label>Missed Punch Type</label>
              <select id="corrType"><option value="IN">PUNCH IN</option><option value="OUT">PUNCH OUT</option></select>
            </div>
          </div>
          <label>Exact Time</label>
          <input type="time" id="corrTime">
          <label>Reason</label>
          <textarea id="corrReason" rows="2" maxlength="300" placeholder="Example: Phone battery drained / Network issue..."></textarea>
          <button class="btn btn-dark btn-block" id="corrSubmitBtn">📤 Send Correction Request</button>
        </div>

        <div class="card">
          <div class="card-header"><span>📋 My Correction Requests (${myMissed.length})</span></div>
          ${
            myMissed.length === 0
              ? `<p style="color:#64748b;font-size:0.84rem;">No missed punch correction requests submitted yet.</p>`
              : `
                <div class="table-wrap">
                  <table style="min-width:100%;">
                    <thead><tr><th>Date</th><th>Type</th><th>Time</th><th>Reason</th><th>Status</th></tr></thead>
                    <tbody>
                      ${myMissed
                        .map(m => {
                          const st = String(m.Status || "PENDING").toUpperCase();
                          const pill = st === "APPROVED" ? "pill-green" : st === "REJECTED" ? "pill-red" : "pill-amber";
                          return `<tr><td>${esc(m.Date || "-")}</td><td><span class="pill pill-blue">${esc(m.Type || "-")}</span></td><td><strong>${esc(m.Time || "-")}</strong></td><td>${esc(m.Reason || "-")}</td><td><span class="pill ${pill}">${esc(st)}</span></td></tr>`;
                        })
                        .join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>
      </div>
    `;

    document.getElementById("corrSubmitBtn").addEventListener("click", submitMissedPunch);
  }

  async function submitMissedPunch() {
    const user = getFreshEmpUser();
    if (!user) return;
    const date = document.getElementById("corrDate").value;
    const type = document.getElementById("corrType").value;
    const rawTime = document.getElementById("corrTime").value;
    const reason = document.getElementById("corrReason").value.trim();

    if (!date || !rawTime || !reason) return alert("Please enter date, exact time, and reason.");
    if (date > todayStr()) return alert("⚠️ You cannot submit a missed punch request for a future date.");

    // Block duplicate PENDING request for same date & punch type
    const dupMp = (cloud().missedPunch || []).find(
      m =>
        String(m.Emp_Code || "").toUpperCase().trim() === String(user.Emp_Code || "").toUpperCase().trim() &&
        normDate(m.Date) === date &&
        String(m.Type || "").toUpperCase().trim() === String(type).toUpperCase().trim() &&
        String(m.Status || "PENDING").toUpperCase().trim() === "PENDING"
    );
    if (dupMp) {
      return alert(`⚠️ A PENDING ${type} correction request already exists for ${date}.`);
    }

    const time = format24To12Time(rawTime);
    const payload = {
      action: "MISSED_PUNCH_REQUEST",
      empId: user.Emp_Code,
      empName: user.Full_Name,
      date,
      type,
      time,
      reason
    };

    const btn = document.getElementById("corrSubmitBtn");
    const prevTxt = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = "⏳ Submitting..."; }
    let res;
    try {
      res = await safePost(payload, `CORR_${user.Emp_Code}_${date}_${type}_${Date.now()}`);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = prevTxt; }
    }
    if (!res.ok) return alert(`❌ Failed to submit request: ${res.error || "Unknown error"}`);

    if (!Array.isArray(cloud().missedPunch)) cloud().missedPunch = [];
    const reqId = (res.data && res.data.reqId) || `CORR-LOCAL-${Date.now()}`;
    cloud().missedPunch.push({
      Req_ID: reqId,
      Date: date,
      Emp_Code: user.Emp_Code,
      Emp_Name: user.Full_Name,
      Type: type,
      Time: time,
      Reason: reason,
      Status: "PENDING"
    });
    if (typeof global.saveCloudCache === "function") global.saveCloudCache();

    notifyPopup(
      res.offline ? "📴 Saved Offline (Queued)" : "✅ Request Submitted!",
      res.offline
        ? `<p>Correction for <strong>${esc(date)} (${esc(type)} - ${esc(time)})</strong> queued offline. It will reach Admin once online.</p>`
        : `<p>Your correction request for <strong>${esc(date)} (${esc(type)} - ${esc(time)})</strong> has been sent to Admin.</p>`
    );
    renderEmpCorrectionPage();
  }

  // ------------------------------------------------------------------------
  // 6. PAGE 5: PROFILE, STRONG PIN CHANGE & YEARLY HOLIDAYS
  // ------------------------------------------------------------------------
  function renderEmpProfilePage() {
    const box = document.getElementById("page-emp-profile");
    if (!box) return;
    const user = global.CURRENT_USER;
    if (!user) return;

    const pUrl = safeUrl(user.Photo_URL);
    const initial = esc(String(user.Full_Name || "S")[0]).toUpperCase();
    const years = getAvailableYearsForUser(user.Emp_Code);
    const holidays = (cloud().holidays || [])
      .filter(h => String(h.Date || "").startsWith(String(EMP_STATE.holidayYear)))
      .slice()
      .sort((a, b) => String(a.Date || "").localeCompare(String(b.Date || "")));
    const telemetry = typeof global.getDeviceTelemetry === "function" ? global.getDeviceTelemetry() : null;

    box.innerHTML = `
      <div class="grid-2">
        <div class="card">
          <div class="card-header"><span>🔐 My Profile & PIN Security</span></div>
          <div style="display:flex;align-items:center;gap:14px;margin-bottom:14px;">
            ${
              pUrl
                ? `<img src="${esc(pUrl)}" class="avatar" style="width:68px;height:68px;cursor:pointer;" alt="${esc(user.Full_Name || "My Profile Photo")}" title="Tap to enlarge photo">`
                : `<div class="avatar" style="width:64px;height:64px;font-size:1.3rem;">${initial}</div>`
            }
            <div>
              <h3 style="font-size:1.1rem;color:var(--navy);margin:0;">${esc(user.Full_Name)}</h3>
              <p style="font-size:0.8rem;color:var(--text-muted);margin:2px 0;">${esc(user.Emp_Code)} • ${esc(user.Department || "Staff")}</p>
              <p style="font-size:0.78rem;color:var(--text-muted);margin:0;">Mobile: ${esc(user.Mobile || "-")}</p>
            </div>
          </div>
          ${telemetry ? `<div style="font-size:0.74rem;color:#475569;margin-bottom:10px;">Device ID: <strong>${esc(telemetry.deviceId)}</strong></div>` : ""}
          <hr style="border:none;border-top:1px dashed var(--border);margin:12px 0;">
          <label>Current PIN</label>
          <input type="password" inputmode="numeric" id="oldPin" maxlength="6" placeholder="Enter current PIN">
          <label>New Security PIN (4–6 digits)</label>
          <input type="password" inputmode="numeric" id="newPin" maxlength="6" placeholder="Enter strong new PIN">
          <label>Confirm New PIN</label>
          <input type="password" inputmode="numeric" id="confirmNewPin" maxlength="6" placeholder="Re-enter new PIN">
          <button class="btn btn-primary btn-block" id="pinSaveBtn">🔒 Update Security PIN</button>
        </div>

        <div class="card">
          <div class="card-header">
            <span>🎉 School Holidays (${EMP_STATE.holidayYear})</span>
            <select id="empHolYear" style="width:auto;margin:0;">
              ${years.map(y => `<option value="${y}" ${EMP_STATE.holidayYear === y ? "selected" : ""}>${y}</option>`).join("")}
            </select>
          </div>
          ${
            holidays.length === 0
              ? `<p style="color:#64748b;font-size:0.84rem;">No holidays listed for ${EMP_STATE.holidayYear}.</p>`
              : `
                <div class="table-wrap" style="max-height:360px;overflow-y:auto;">
                  <table style="min-width:100%;">
                    <thead><tr><th>Date</th><th>Holiday / Festival</th></tr></thead>
                    <tbody>
                      ${holidays.map(h => `<tr><td><strong>${esc(h.Date || "-")}</strong></td><td>${esc(h.Title || h.Name || "-")}</td></tr>`).join("")}
                    </tbody>
                  </table>
                </div>
              `
          }
        </div>
      </div>
    `;

    document.getElementById("pinSaveBtn").addEventListener("click", submitPinChange);
    document.getElementById("empHolYear").addEventListener("change", ev => {
      EMP_STATE.holidayYear = Number(ev.target.value);
      renderEmpProfilePage();
    });
  }

  async function submitPinChange() {
    const user = global.CURRENT_USER;
    if (!user) return;
    const oldPin = document.getElementById("oldPin").value.trim();
    const newPin = document.getElementById("newPin").value.trim();
    const confirmPin = document.getElementById("confirmNewPin").value.trim();

    if (!oldPin || !newPin || !confirmPin) return alert("Please fill in all PIN fields.");
    if (String(oldPin) !== String(user.PIN)) return alert("❌ Incorrect current PIN!");
    if (!/^\d{4,6}$/.test(newPin)) return alert("New PIN must be 4 to 6 numeric digits.");
    if (newPin !== confirmPin) return alert("❌ New PIN and Confirm PIN do not match.");
    if (newPin === oldPin) return alert("New PIN must be different from your current PIN.");
    if (getSettings().STRICT_PIN_POLICY !== "OFF" && WEAK_PINS.has(newPin)) {
      return alert("⚠️ Weak PIN blocked (e.g. 1234, 0000). Please choose a stronger PIN.");
    }

    const res = await safePost(
      { action: "CHANGE_PIN", empId: user.Emp_Code, oldPin, newPin },
      `PIN_${user.Emp_Code}_${Date.now()}`
    );
    if (!res.ok) return alert(`❌ Failed to update PIN: ${res.error || "Unknown error"}`);

    global.CURRENT_USER.PIN = newPin;
    const empRow = typeof global.findEmployee === "function" ? global.findEmployee(user.Emp_Code) : null;
    if (empRow) empRow.PIN = newPin;

    notifyPopup("✅ PIN Updated!", "<p>Your account security PIN has been updated successfully.</p>");
    document.getElementById("oldPin").value = "";
    document.getElementById("newPin").value = "";
    document.getElementById("confirmNewPin").value = "";
  }

  // Expose public API globally
  global.initEmployeePortal = initEmployeePortal;
  global.renderEmployeeAll = renderEmployeeAll;
  global.renderEmpPunchPage = renderEmpPunchPage;
  global.renderEmpCalendarPage = renderEmpCalendarPage;
  global.renderEmpLeavesPage = renderEmpLeavesPage;
  global.renderEmpCorrectionPage = renderEmpCorrectionPage;
  global.renderEmpProfilePage = renderEmpProfilePage;
  global.toggleEmpCamera = toggleEmpCamera;
  global.submitEmpPunch = submitEmpPunch;
  global.submitEmpLeave = submitEmpLeave;
  global.submitMissedPunch = submitMissedPunch;
  global.submitPinChange = submitPinChange;
})(window);
