const els = {
  total: document.getElementById("total"),
  high: document.getElementById("high"),
  medium: document.getElementById("medium"),
  low: document.getElementById("low"),
  rows: document.getElementById("alert-rows"),
  attackers: document.getElementById("attackers"),
  coverage: document.getElementById("coverage-list"),
  search: document.getElementById("search"),
  filter: document.getElementById("severity-filter"),
  refresh: document.getElementById("refresh"),
  refreshLabel: document.querySelector(".refresh-label"),
  updated: document.getElementById("last-updated"),
  statCards: document.querySelectorAll(".stat-card"),
  toast: document.getElementById("toast"),
  guide: document.getElementById("guide-button"),
  modal: document.getElementById("detail-modal"),
  modalKicker: document.getElementById("modal-kicker"),
  modalTitle: document.getElementById("modal-title"),
  modalSubtitle: document.getElementById("modal-subtitle"),
  modalBody: document.getElementById("modal-body"),
  modalSecondary: document.getElementById("modal-secondary"),
};

const state = {
  alerts: [],
  search: "",
  severity: "ALL",
  refreshing: false,
};

const DETECTOR_INFO = {
  "Port Scan": {
    severity: "MEDIUM",
    summary: "Detects a source touching many different destination ports in a short window.",
    points: [
      "Counts unique destination ports per source IP.",
      "Uses a 10 second window by default.",
      "Default threshold: 10 unique ports."
    ],
    example: "One host connects to ports 20–31 on the same target."
  },
  "Ping Sweep": {
    severity: "LOW",
    summary: "Detects ICMP echo requests sent across many hosts, a common host-discovery step.",
    points: [
      "Counts unique destination IPs from ICMP packets.",
      "Uses a 10 second window by default.",
      "Default threshold: 5 different hosts."
    ],
    example: "One host pings 198.51.100.1 through .5."
  },
  "SYN Flood": {
    severity: "HIGH",
    summary: "Detects abnormal volumes of TCP SYN packets toward a single destination.",
    points: [
      "Counts SYN packets without ACK for each source to destination pair.",
      "Uses a 5 second window by default.",
      "Default threshold: 20 SYN packets."
    ],
    example: "One host sends repeated half-open connection attempts to a target."
  },
  "SSH Brute Force": {
    severity: "HIGH",
    summary: "Detects repeated connection attempts against the SSH service.",
    points: [
      "Counts TCP SYN packets to port 22.",
      "Uses a 30 second window by default.",
      "Default threshold: 5 attempts."
    ],
    example: "One host repeatedly tries to open SSH sessions on the same server."
  },
  "ARP Spoof": {
    severity: "HIGH",
    summary: "Detects suspicious changes in IP-to-MAC address mappings on the local network.",
    points: [
      "Learns a trusted MAC after 3 consistent ARP observations.",
      "Compares later ARP replies against the learned baseline.",
      "Ignores conflicting replies before a mapping is trusted."
    ],
    example: "An IP that normally maps to one MAC suddenly advertises a different MAC."
  }
};

/* Utilities */

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[char]);
}

function formatTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatLabel(value) {
  return String(value)
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

function formatValue(value) {
  if (Array.isArray(value)) return value.join(", ");
  if (value && typeof value === "object") return JSON.stringify(value);
  return String(value);
}

async function getJson(url) {
  const separator = url.includes("?") ? "&" : "?";
  const freshUrl = `${url}${separator}_t=${Date.now()}`;
  const response = await fetch(freshUrl, { cache: "no-store" });
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  return response.json();
}

let toastTimer = null;

function showToast(message, isError = false) {
  if (!els.toast) return;
  els.toast.textContent = message;
  els.toast.style.background = isError ? "#b42318" : "";
  els.toast.classList.add("show");
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.remove("show"), 2600);
}

/* Modal */

function openModal({ kicker, title, subtitle, bodyHtml, secondaryLabel, onSecondary }) {
  els.modalKicker.textContent = kicker;
  els.modalTitle.textContent = title;
  els.modalSubtitle.textContent = subtitle || "";
  els.modalBody.innerHTML = bodyHtml;

  if (secondaryLabel && typeof onSecondary === "function") {
    els.modalSecondary.textContent = secondaryLabel;
    els.modalSecondary.hidden = false;
    els.modalSecondary.onclick = onSecondary;
  } else {
    els.modalSecondary.hidden = true;
    els.modalSecondary.onclick = null;
  }

  els.modal.hidden = false;
  document.body.classList.add("modal-open");
  els.modal.querySelector(".icon-button")?.focus();
}

function closeModal() {
  els.modal.hidden = true;
  document.body.classList.remove("modal-open");
}

function definition(label, value, full = false) {
  return `<div class="definition${full ? " full" : ""}"><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd></div>`;
}

function openAlertModal(alert) {
  const extras = Object.entries(alert.extra || {}).filter(
    ([, value]) => value !== null && value !== undefined && value !== ""
  );

  const extraHtml = extras.length
    ? `<div class="info-section"><h3>Detection signals</h3><ul>${extras
        .map(([key, value]) => `<li><strong>${formatLabel(key)}:</strong> ${escapeHtml(formatValue(value))}</li>`)
        .join("")}</ul></div>`
    : "";

  const bodyHtml = `
    <dl class="definition-grid">
      ${definition("Alert ID", `#${alert.id}`)}
      ${definition("Severity", alert.severity)}
      ${definition("Detection", alert.attack_type)}
      ${definition("Packets counted", alert.packet_count)}
      ${definition("Source IP", alert.source_ip)}
      ${definition("Destination IP", alert.destination_ip)}
      ${definition("Recorded at", formatTime(alert.timestamp), true)}
      ${definition("Description", alert.description, true)}
    </dl>
    ${extraHtml}
    <div class="modal-note">This alert is stored in the local SQLite database and is available through the REST API.</div>
  `;

  openModal({
    kicker: "Alert record",
    title: alert.attack_type,
    subtitle: `Logged ${formatTime(alert.timestamp)}`,
    bodyHtml,
    secondaryLabel: `Filter ${alert.source_ip}`,
    onSecondary: () => {
      setSearch(alert.source_ip);
      closeModal();
    },
  });
}

function openDetectorInfo(name) {
  const info = DETECTOR_INFO[name];
  if (!info) return;

  const bodyHtml = `
    <p>${escapeHtml(info.summary)}</p>
    <div class="info-section">
      <h3>How it works</h3>
      <ul>${info.points.map((point) => `<li>${escapeHtml(point)}</li>`).join("")}</ul>
    </div>
    <div class="info-section">
      <h3>Example</h3>
      <p>${escapeHtml(info.example)}</p>
    </div>
    <div class="modal-note">Thresholds are configurable in <code>.env</code>. This detector reports severity ${escapeHtml(info.severity)}.</div>
  `;

  openModal({
    kicker: "Detection rule",
    title: name,
    subtitle: "Rule-based detector overview",
    bodyHtml,
    secondaryLabel: `Show ${name} alerts`,
    onSecondary: () => {
      setSearch(name);
      closeModal();
    },
  });
}

function openGuide() {
  const bodyHtml = `
    <div class="info-section" style="margin-top:0;padding-top:0;border-top:0">
      <h3>Using this dashboard</h3>
      <ul>
        <li>Click any alert row to open the complete record.</li>
        <li>Use the search box to filter by IP address, detection, or description.</li>
        <li>Click a statistic card (Total, High, Medium or Low) to filter the table instantly.</li>
        <li>Use the severity dropdown as an alternative way to filter by severity.</li>
        <li>Click a source IP in “Top sources” to filter the table to that host.</li>
        <li>Click a detector in “Detection coverage” to learn its rule.</li>
        <li>Press Refresh to load the latest alerts immediately.</li>
      </ul>
    </div>
    <div class="modal-note">The launcher runs demo mode. To capture real traffic, run <code>main.py --mode live</code> with the required privileges.</div>
  `;

  openModal({
    kicker: "Quick guide",
    title: "How to use Sentinel NIDS",
    subtitle: "Dashboard interaction reference",
    bodyHtml,
  });
}

/* Rendering */

function renderStats(stats) {
  els.total.textContent = stats.total_alerts ?? 0;
  els.high.textContent = stats.high_alerts ?? 0;
  els.medium.textContent = stats.medium_alerts ?? 0;
  els.low.textContent = stats.low_alerts ?? 0;
}

function filteredAlerts() {
  const query = state.search.trim().toLowerCase();
  return state.alerts.filter((alert) => {
    const severityMatch = state.severity === "ALL" || alert.severity === state.severity;
    const haystack = [
      alert.source_ip,
      alert.destination_ip,
      alert.attack_type,
      alert.description,
    ].join(" ").toLowerCase();
    return severityMatch && (!query || haystack.includes(query));
  });
}

function renderAlerts() {
  const alerts = filteredAlerts();

  if (!alerts.length) {
    els.rows.innerHTML = `
      <tr>
        <td colspan="6" class="empty-state">
          <span class="empty-icon" aria-hidden="true">◌</span>
          <strong>No matching alerts</strong>
          <span>Try another search or run <code>python main.py</code>.</span>
        </td>
      </tr>`;
    return;
  }

  els.rows.innerHTML = alerts.map((alert) => `
    <tr class="clickable-row" data-id="${escapeHtml(alert.id)}" tabindex="0" role="button"
        aria-label="View ${escapeHtml(alert.attack_type)} alert from ${escapeHtml(alert.source_ip)}">
      <td class="mono">${escapeHtml(formatTime(alert.timestamp))}</td>
      <td><span class="badge ${escapeHtml(alert.severity)}">${escapeHtml(alert.severity)}</span></td>
      <td>${escapeHtml(alert.attack_type)}</td>
      <td class="mono">${escapeHtml(alert.source_ip)}</td>
      <td class="mono">${escapeHtml(alert.destination_ip)}</td>
      <td class="detail-cell">
        <span class="detail-text">${escapeHtml(alert.description)}</span>
        <button class="row-view" type="button">View</button>
      </td>
    </tr>`).join("");
}

function renderAttackers(data) {
  const attackers = data.attackers ?? [];
  if (!attackers.length) {
    els.attackers.innerHTML = '<li class="empty-inline">No source data yet.</li>';
    return;
  }
  els.attackers.innerHTML = attackers.map((item) => `
    <li>
      <button class="source-button" type="button" data-source="${escapeHtml(item.source_ip)}"
              aria-label="Filter alerts from ${escapeHtml(item.source_ip)}">
        <span class="source-ip">${escapeHtml(item.source_ip)}</span>
        <span class="source-count">${item.alert_count} alert${item.alert_count === 1 ? "" : "s"}</span>
      </button>
    </li>`).join("");
}

function syncSeverityControls() {
  els.filter.value = state.severity;
  els.statCards.forEach((card) => {
    const active = card.dataset.filter === state.severity;
    card.classList.toggle("active", active);
    card.setAttribute("aria-pressed", String(active));
  });
}

function setSeverity(value, notify = false) {
  state.severity = value;
  syncSeverityControls();
  renderAlerts();

  if (notify) {
    const labels = {
      ALL: "Showing all alerts",
      HIGH: "Showing high severity alerts",
      MEDIUM: "Showing medium severity alerts",
      LOW: "Showing low severity alerts",
    };
    showToast(labels[value] || "Filter updated");
  }
}

function setSearch(value) {
  state.search = value;
  els.search.value = value;
  state.severity = "ALL";
  syncSeverityControls();
  renderAlerts();
}

/* Data */

async function refresh({ manual = false } = {}) {
  if (state.refreshing) return;
  state.refreshing = true;

  els.refresh.disabled = true;
  els.refresh.classList.add("loading");
  els.refreshLabel.textContent = "Refreshing…";

  try {
    const [stats, alerts, attackers] = await Promise.all([
      getJson("/api/stats"),
      getJson("/api/alerts?limit=100"),
      getJson("/api/top-attackers?limit=8"),
    ]);

    state.alerts = alerts.alerts ?? [];
    renderStats(stats);
    renderAlerts();
    renderAttackers(attackers);
    els.updated.textContent = new Date().toLocaleTimeString();

    if (manual) {
      showToast(`Refreshed · ${state.alerts.length} alerts loaded`);
      els.statCards.forEach((card) => {
        card.classList.remove("flash");
        void card.offsetWidth;
        card.classList.add("flash");
      });
    }
  } catch (error) {
    console.error("Dashboard refresh failed", error);
    els.updated.textContent = "Refresh failed";
    showToast("Refresh failed — please retry", true);
  } finally {
    state.refreshing = false;
    els.refresh.disabled = false;
    els.refresh.classList.remove("loading");
    els.refreshLabel.textContent = "Refresh";
  }
}

/* Events */

els.search.addEventListener("input", (event) => {
  state.search = event.target.value;
  renderAlerts();
});

els.filter.addEventListener("change", (event) => {
  setSeverity(event.target.value, true);
});

els.statCards.forEach((card) => {
  card.addEventListener("click", () => {
    state.search = "";
    els.search.value = "";
    setSeverity(card.dataset.filter, true);
  });
});

els.refresh.addEventListener("click", () => refresh({ manual: true }));
els.guide.addEventListener("click", openGuide);

els.rows.addEventListener("click", (event) => {
  const row = event.target.closest("tr[data-id]");
  if (!row) return;
  const alert = state.alerts.find((item) => String(item.id) === row.dataset.id);
  if (alert) openAlertModal(alert);
});

els.rows.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" && event.key !== " ") return;
  const row = event.target.closest("tr[data-id]");
  if (!row) return;
  event.preventDefault();
  const alert = state.alerts.find((item) => String(item.id) === row.dataset.id);
  if (alert) openAlertModal(alert);
});

els.attackers.addEventListener("click", (event) => {
  const button = event.target.closest("[data-source]");
  if (button) setSearch(button.dataset.source);
});

els.coverage.addEventListener("click", (event) => {
  const button = event.target.closest("[data-detector]");
  if (button) openDetectorInfo(button.dataset.detector);
});

document.querySelectorAll("[data-close-modal]").forEach((element) => {
  element.addEventListener("click", closeModal);
});

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !els.modal.hidden) closeModal();
});

syncSeverityControls();
refresh();
setInterval(() => refresh(), 5000);
