/* StyleLane Inventory Management — Shared Frontend Utilities */

const SL = (() => {
  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function money(val) {
    const num = Number(val || 0);
    return "$" + num.toLocaleString("en-US", { minimumFractionDigits: 0, maximumFractionDigits: 0 });
  }

  function moneyExact(val) {
    const num = Number(val || 0);
    return "$" + num.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function fmtNum(val) {
    return Number(val || 0).toLocaleString("en-US");
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString("en-US", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function statusLabel(st) {
    const map = {
      out_of_stock: "Out of Stock",
      low_stock: "Low Stock",
      healthy: "Healthy",
      in_transit: "In Transit",
      "In Transit": "In Transit",
    };
    return map[st] || st;
  }

  function statusClass(st) {
    return String(st || "").toLowerCase().replace(/\s+/g, "_");
  }

  function toast(message, type = "info", duration = 4200) {
    const stack = document.getElementById("toastStack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.innerHTML = `<div style="flex:1">${esc(message)}</div>`;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateX(12px)";
      el.style.transition = "all 0.2s ease";
      setTimeout(() => el.remove(), 220);
    }, duration);
  }

  async function api(url, options = {}) {
    const cfg = {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    };
    const res = await fetch(url, cfg);
    let data = {};
    try {
      data = await res.json();
    } catch (_) {
      data = { ok: false, error: `Unexpected server response (${res.status}).` };
    }
    if (res.status === 401 && !url.includes("/api/auth/login")) {
      window.location.href = "/login";
      throw new Error("Session expired.");
    }
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || `Request failed (${res.status}).`);
    }
    return data;
  }

  function openModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.add("open");
  }

  function closeModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.remove("open");
  }

  function debounce(fn, ms = 250) {
    let t;
    return (...args) => {
      clearTimeout(t);
      t = setTimeout(() => fn(...args), ms);
    };
  }

  async function refreshAlertBadge() {
    const badge = document.getElementById("navAlertBadge");
    if (!badge) return;
    try {
      const data = await api("/api/alerts?resolved=false");
      const n = data.summary?.open ?? 0;
      badge.textContent = n;
      badge.classList.toggle("hidden", n === 0);
    } catch (_) {}
  }

  function initShell() {
    // Close modals when clicking backdrop or [data-close-modal]
    document.querySelectorAll(".modal-backdrop").forEach((bd) => {
      bd.addEventListener("click", (e) => {
        if (e.target === bd) bd.classList.remove("open");
      });
    });
    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const modal = btn.closest(".modal-backdrop");
        if (modal) modal.classList.remove("open");
      });
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        document.querySelectorAll(".modal-backdrop.open").forEach((m) => m.classList.remove("open"));
      }
    });

    // Mobile sidebar drawer
    const toggle = document.getElementById("menuToggle");
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebarBackdrop");
    if (toggle && sidebar && backdrop) {
      const closeNav = () => {
        sidebar.classList.remove("open");
        backdrop.classList.remove("open");
      };
      toggle.addEventListener("click", () => {
        sidebar.classList.toggle("open");
        backdrop.classList.toggle("open");
      });
      backdrop.addEventListener("click", closeNav);
    }
  }

  document.addEventListener("DOMContentLoaded", initShell);

  return {
    esc,
    money,
    moneyExact,
    fmtNum,
    fmtDate,
    statusLabel,
    statusClass,
    toast,
    api,
    openModal,
    closeModal,
    debounce,
    refreshAlertBadge,
  };
})();
