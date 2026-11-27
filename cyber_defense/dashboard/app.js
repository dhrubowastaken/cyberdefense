/**
 * CyberDefense Multi-Tenant SOC Controller
 * ========================================
 * Manages Admin authentication, Connected Client selection, empty state ("No client is connected"),
 * per-client SOC state & WebSocket streams, and Business/Admin many-to-many management.
 */

const state = {
  admin: null,
  clients: [],
  activeBusinessId: null,
  alerts: [],
  firewallRules: [],
  entities: [],
  agentMessages: [],
  currentFilter: "all",
  eventCount: 0,
  pendingTier3: null,
};

const elements = {
  authGate: document.getElementById("authGate"),
  dashboardShell: document.getElementById("dashboardShell"),
  authForm: document.getElementById("authForm"),
  authUsername: document.getElementById("authUsername"),
  authPassword: document.getElementById("authPassword"),
  authError: document.getElementById("authError"),
  authSubmitBtn: document.getElementById("authSubmitBtn"),

  adminUsernameLabel: document.getElementById("adminUsernameLabel"),
  logoutBtn: document.getElementById("logoutBtn"),
  openAccessModalBtn: document.getElementById("openAccessModalBtn"),
  emptyManageAccessBtn: document.getElementById("emptyManageAccessBtn"),
  resetClientBtn: document.getElementById("resetClientBtn"),

  connectedClientsBadge: document.getElementById("connectedClientsBadge"),
  clientsList: document.getElementById("clientsList"),
  offlineClientsSummary: document.getElementById("offlineClientsSummary"),
  noClientsView: document.getElementById("noClientsView"),
  clientWorkspace: document.getElementById("clientWorkspace"),
  activeClientName: document.getElementById("activeClientName"),

  defconValue: document.getElementById("defconValue"),
  defconSub: document.getElementById("defconSub"),
  pendingAlertsCount: document.getElementById("pendingAlertsCount"),
  criticalAlertsCount: document.getElementById("criticalAlertsCount"),
  containmentCount: document.getElementById("containmentCount"),
  riskyEntitiesCount: document.getElementById("riskyEntitiesCount"),
  totalAlertsSub: document.getElementById("totalAlertsSub"),
  llmProviderLabel: document.getElementById("llmProviderLabel"),
  lockdownBanner: document.getElementById("lockdownBanner"),
  restoreSystemBtn: document.getElementById("restoreSystemBtn"),

  alertsList: document.getElementById("alertsList"),
  emptyAlertsState: document.getElementById("emptyAlertsState"),
  alertCountBadge: document.getElementById("alertCountBadge"),
  filterTabs: document.querySelectorAll(".filter-tabs .tab-btn[data-filter]"),

  firewallBody: document.getElementById("firewallBody"),
  entitiesBody: document.getElementById("entitiesBody"),
  agentFeedList: document.getElementById("agentFeedList"),

  logTerminal: document.getElementById("logTerminal"),
  clearTerminalBtn: document.getElementById("clearTerminalBtn"),
  streamFpsTag: document.getElementById("streamFpsTag"),

  accessModal: document.getElementById("accessModal"),
  closeAccessModalBtn: document.getElementById("closeAccessModalBtn"),
  closeAccessFooterBtn: document.getElementById("closeAccessFooterBtn"),
  createScopedAdminForm: document.getElementById("createScopedAdminForm"),
  createAdminBizSelect: document.getElementById("createAdminBizSelect"),
  newAdminUsername: document.getElementById("newAdminUsername"),
  newAdminDisplayName: document.getElementById("newAdminDisplayName"),
  newAdminPassword: document.getElementById("newAdminPassword"),
  grantAccessForm: document.getElementById("grantAccessForm"),
  grantBizSelect: document.getElementById("grantBizSelect"),
  grantAdminUsername: document.getElementById("grantAdminUsername"),
  accessMatrixList: document.getElementById("accessMatrixList"),

  tier3Modal: document.getElementById("tier3Modal"),
  closeTier3Btn: document.getElementById("closeTier3Btn"),
  cancelTier3Btn: document.getElementById("cancelTier3Btn"),
  confirmTier3Btn: document.getElementById("confirmTier3Btn"),
  tier3ActionName: document.getElementById("tier3ActionName"),
  tier3TargetName: document.getElementById("tier3TargetName"),
  tier3ReasonInput: document.getElementById("tier3ReasonInput"),

  toastContainer: document.getElementById("toastContainer"),
};

document.addEventListener("DOMContentLoaded", async () => {
  setupEventListeners();
  setInterval(updateLiveCountdowns, 1000);
  await bootstrapSession();
});

function updateLiveCountdowns() {
  document.querySelectorAll("[data-countdown-expires]").forEach((container) => {
    const exp = container.dataset.countdownExpires;
    const valEl = container.querySelector(".countdown-val");
    if (!exp || !valEl) return;
    const secs = Math.max(0, Math.ceil((new Date(exp).getTime() - Date.now()) / 1000));
    valEl.textContent = `${secs}s`;
  });
}

async function bootstrapSession() {
  const me = await window.SocApi.getMe();
  if (me.ok && me.data?.admin) {
    enterAuthenticatedShell(me.data.admin);
  } else {
    showAuthGate();
  }
}

function showAuthGate() {
  state.admin = null;
  state.clients = [];
  state.activeBusinessId = null;
  window.SocApi.disconnectWebSocket();
  elements.dashboardShell.style.display = "none";
  elements.authGate.style.display = "flex";
}

async function enterAuthenticatedShell(admin) {
  state.admin = admin;
  elements.adminUsernameLabel.textContent = admin.username;
  elements.authGate.style.display = "none";
  elements.dashboardShell.style.display = "flex";
  window.SocApi.connectWebSocket(handleWebSocketMessage, setLinkStatus);
  await refreshClientsAndSelection();
}

function setLinkStatus(stateName, label) {
  const pill = document.getElementById("wsStatusPill");
  const text = document.getElementById("wsStatusLabel");
  if (pill) pill.dataset.state = stateName;
  if (text) text.textContent = label;
}

async function refreshClientsAndSelection() {
  const res = await window.SocApi.fetchClients();
  state.clients = res.clients || [];
  const connectedClients = state.clients.filter((c) => c.connected);

  if (!connectedClients.length) {
    state.activeBusinessId = null;
  } else if (!connectedClients.some((c) => c.id === state.activeBusinessId)) {
    state.activeBusinessId = connectedClients[0].id;
  }

  renderClientBar();

  if (state.activeBusinessId) {
    elements.noClientsView.style.display = "none";
    elements.clientWorkspace.style.display = "flex";
    elements.resetClientBtn.style.display = "inline-flex";
    const activeClient = connectedClients.find((c) => c.id === state.activeBusinessId);
    elements.activeClientName.textContent = (activeClient?.name || state.activeBusinessId).toUpperCase();
    await loadActiveClientWorkspace();
  } else {
    elements.clientWorkspace.style.display = "none";
    elements.resetClientBtn.style.display = "none";
    elements.noClientsView.style.display = "flex";
  }
}

function renderClientBar() {
  window.SocRender.renderClientSelector(
    state.clients,
    state.activeBusinessId,
    elements.clientsList,
    elements.connectedClientsBadge,
    elements.offlineClientsSummary
  );
}

async function selectClient(businessId) {
  state.activeBusinessId = businessId;
  state.eventCount = 0;
  elements.streamFpsTag.textContent = "0 ev";
  elements.logTerminal.innerHTML = `<div class="log-line log-system">[SYS] Switched view to client '${window.SocRender.esc(businessId)}'.</div>`;
  await refreshClientsAndSelection();
}

async function loadActiveClientWorkspace() {
  const bid = state.activeBusinessId;
  if (!bid) return;
  await Promise.all([
    refreshStatus(),
    refreshAlerts(),
    refreshFirewallRules(),
    refreshEntities(),
    refreshAgentActivity(),
  ]);
}

function handleWebSocketMessage(msg) {
  const { type, business_id: bizId, data } = msg;

  if (type === "client_status_changed") {
    showToast(
      data?.connected
        ? `Client connected: ${data.business_name || bizId}`
        : `Client disconnected: ${data?.business_name || bizId}`,
      data?.connected ? "success" : "danger"
    );
    refreshClientsAndSelection();
    return;
  }

  // Refresh client pill counts on alerts for any authorized business
  if (type === "alert_generated" && bizId && bizId !== state.activeBusinessId) {
    showToast(`[${bizId}] Detective flagged ${data.attack_type}`, "info");
    window.SocApi.fetchClients().then((res) => {
      state.clients = res.clients || [];
      renderClientBar();
    });
    return;
  }

  if (!state.activeBusinessId || bizId !== state.activeBusinessId) {
    return;
  }

  if (type === "log_event") {
    state.eventCount++;
    elements.streamFpsTag.textContent = `${state.eventCount} ev`;
    window.SocRender.renderStreamedLog(data, elements.logTerminal);
  } else if (type === "alert_generated") {
    showToast(`Detective flagged ${data.attack_type}`, "danger");
    refreshAlertsAndStatus();
  } else if (type === "alert_investigated") {
    showToast(`Supervisor ranked incident: ${data.investigation_report?.title || data.id}`, "info");
    refreshAlertsAndStatus();
  } else if (type === "agent_message") {
    state.agentMessages.push(data);
    window.SocRender.renderAgentFeed(state.agentMessages, elements.agentFeedList);
  } else if (type === "action_executed" || type === "containment_updated") {
    if (type === "action_executed" && data?.message) {
      showToast(`Mitigated · ${data.message}`, "success");
    }
    refreshContainmentAndStatus();
  }
}

async function refreshAlertsAndStatus() {
  await Promise.all([refreshAlerts(), refreshEntities(), refreshStatus()]);
  const res = await window.SocApi.fetchClients();
  state.clients = res.clients || [];
  renderClientBar();
}

async function refreshContainmentAndStatus() {
  await Promise.all([refreshFirewallRules(), refreshEntities(), refreshStatus()]);
}

async function refreshStatus() {
  if (!state.activeBusinessId) return;
  const data = await window.SocApi.fetchStatus(state.activeBusinessId);
  if (!data) return;

  const providerLabel = data.llm_provider === "ollama" ? "OLLAMA (OPEN-SOURCE)" : (data.llm_provider || "OPEN-AI").toUpperCase();
  elements.llmProviderLabel.textContent = `LLM: ${providerLabel}`;
  elements.pendingAlertsCount.textContent = Math.max(0, data.total_alerts - data.actioned_alerts);
  elements.criticalAlertsCount.textContent = data.critical_alerts;
  elements.totalAlertsSub.textContent = `${data.total_alerts} Total Alerts Flagged`;
  elements.containmentCount.textContent = data.active_firewall_rules;
  elements.riskyEntitiesCount.textContent = data.high_risk_entities || 0;
  elements.lockdownBanner.style.display = data.system_shutdown ? "flex" : "none";

  const defconCard = document.getElementById("defconCard");
  const defconFlag = document.getElementById("defconFlag");
  const applyDefcon = (level, color, sub, flag) => {
    elements.defconValue.textContent = `DEFCON ${level}`;
    elements.defconValue.style.color = color;
    elements.defconSub.textContent = sub;
    if (defconCard) defconCard.dataset.level = String(level);
    if (defconFlag) defconFlag.textContent = flag;
  };

  if (data.system_shutdown) {
    applyDefcon(1, "var(--accent-crimson)", "EMERGENCY SYSTEM SHUTDOWN ACTIVE", "LOCKDOWN");
  } else if (data.critical_alerts > 0) {
    applyDefcon(1, "var(--accent-crimson)", "HOST PENETRATED / ACTIVE EXFIL", "CRITICAL");
  } else if (data.high_alerts > 0) {
    applyDefcon(2, "var(--accent-amber)", "ACTIVE INTRUSION ATTEMPTS", "HOSTILE");
  } else if (data.total_alerts > 0) {
    applyDefcon(3, "var(--accent-cyan)", "RECONNAISSANCE DETECTED", "ELEVATED");
  } else {
    applyDefcon(5, "var(--accent-emerald)", "SYSTEM NORMAL · 5 AGENTS READY", "NOMINAL");
  }
}

async function refreshAlerts() {
  if (!state.activeBusinessId) return;
  state.alerts = await window.SocApi.fetchAlerts(state.activeBusinessId);
  window.SocRender.renderAlerts(state, elements);
}

async function refreshFirewallRules() {
  if (!state.activeBusinessId) return;
  state.firewallRules = await window.SocApi.fetchFirewallRules(state.activeBusinessId);
  window.SocRender.renderFirewallRules(state.firewallRules, elements.firewallBody);
}

async function refreshEntities() {
  if (!state.activeBusinessId) return;
  state.entities = await window.SocApi.fetchEntities(state.activeBusinessId);
  window.SocRender.renderEntities(state.entities, elements.entitiesBody);
}

async function refreshAgentActivity() {
  if (!state.activeBusinessId) return;
  const data = await window.SocApi.fetchAgentActivity(state.activeBusinessId);
  state.agentMessages = data.messages || [];
  window.SocRender.renderAgentFeed(state.agentMessages, elements.agentFeedList);
}

async function openAccessModal() {
  const data = await window.SocApi.fetchAccessMatrix();
  window.SocRender.renderAccessMatrix(data, elements.accessMatrixList, elements.grantBizSelect, elements.createAdminBizSelect);
  elements.accessModal.classList.add("open");
}

async function executeAction(alertId, actionType, target, isOverride = false, confirmedHighImpact = false, reason = "") {
  if (!state.activeBusinessId) return;
  const isTier3 = actionType === "ISOLATE_HOST" || actionType === "SYSTEM_SHUTDOWN";
  if (isTier3 && !confirmedHighImpact) {
    state.pendingTier3 = { alertId, actionType, target, isOverride };
    elements.tier3ActionName.textContent = actionType;
    elements.tier3TargetName.textContent = target || "production-enclave";
    elements.tier3Modal.classList.add("open");
    return;
  }

  const res = await window.SocApi.executeAlertAction(state.activeBusinessId, alertId, {
    action_type: actionType,
    target: target || "",
    reason: reason || (isOverride ? "Analyst overrode AI recommendation" : "Analyst approved AI recommendation"),
    is_override: isOverride,
    confirmed_high_impact: confirmedHighImpact,
  });

  if (res.ok) {
    showToast(`${isOverride ? "Override" : "Action"} ${actionType} executed`, "success");
    await Promise.all([refreshAlerts(), refreshFirewallRules(), refreshEntities(), refreshStatus()]);
  } else {
    showToast(res.data?.detail || "Action execution failed", "danger");
  }
}

window.unblockIp = async function (ip) {
  if (!state.activeBusinessId) return;
  const res = await window.SocApi.unblockIp(state.activeBusinessId, ip);
  if (res.ok) {
    showToast(`IP ${ip} unblocked`, "info");
    await refreshContainmentAndStatus();
  }
};

window.releaseHold = async function (ip) {
  if (!state.activeBusinessId) return;
  const res = await window.SocApi.releaseHold(state.activeBusinessId, ip);
  if (res.ok) {
    showToast(`Security hold released for ${ip}`, "info");
    await Promise.all([refreshAlerts(), refreshContainmentAndStatus()]);
  }
};

window.unsuspendAccount = async function (username) {
  if (!state.activeBusinessId) return;
  const res = await window.SocApi.unsuspendAccount(state.activeBusinessId, username);
  if (res.ok) {
    showToast(`Account '${username}' restored`, "info");
    await refreshContainmentAndStatus();
  }
};

window.restoreSystemLockdown = async function () {
  if (!state.activeBusinessId) return;
  const res = await window.SocApi.restoreSystem(state.activeBusinessId);
  if (res.ok) {
    showToast("Emergency lockdown lifted", "success");
    await refreshContainmentAndStatus();
  }
};

function setupEventListeners() {
  // Admin sign-in submission
  elements.authForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    elements.authError.style.display = "none";
    const username = elements.authUsername.value.trim();
    const password = elements.authPassword.value;

    const res = await window.SocApi.login(username, password);

    if (res.ok && res.data?.admin) {
      elements.authPassword.value = "";
      await enterAuthenticatedShell(res.data.admin);
    } else {
      elements.authError.textContent = res.data?.detail || "Authentication failed";
      elements.authError.style.display = "block";
    }
  });

  elements.logoutBtn.addEventListener("click", async () => {
    await window.SocApi.logout();
    showAuthGate();
  });

  // Client switcher clicks
  elements.clientsList.addEventListener("click", async (e) => {
    const chip = e.target.closest("button[data-client-id]");
    if (!chip) return;
    await selectClient(chip.dataset.clientId);
  });

  // Alert actions & override
  elements.alertsList.addEventListener("click", async (e) => {
    const actBtn = e.target.closest("button[data-act-btn]");
    if (actBtn) {
      await executeAction(actBtn.dataset.alertId, actBtn.dataset.action, actBtn.dataset.target, false, false);
      return;
    }

    const overrideBtn = e.target.closest("button[data-override-btn]");
    if (overrideBtn) {
      const alertId = overrideBtn.dataset.alertId;
      const selectEl = document.getElementById(`override-sel-${alertId}`);
      const chosenAction = selectEl ? selectEl.value : "BLOCK_IP";
      await executeAction(alertId, chosenAction, overrideBtn.dataset.defaultTarget, true, false);
    }
  });

  // Side panel tabs
  document.querySelectorAll(".side-tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".side-tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".side-tab-pane").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      const pane = document.getElementById(`pane-${btn.dataset.sideTab}`);
      if (pane) pane.classList.add("active");
    });
  });

  // Access modal wiring
  elements.openAccessModalBtn.addEventListener("click", openAccessModal);
  elements.emptyManageAccessBtn.addEventListener("click", openAccessModal);
  elements.closeAccessModalBtn.addEventListener("click", () => elements.accessModal.classList.remove("open"));
  elements.closeAccessFooterBtn.addEventListener("click", () => elements.accessModal.classList.remove("open"));

  elements.createScopedAdminForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const bizId = elements.createAdminBizSelect.value;
    const username = elements.newAdminUsername.value.trim();
    const displayName = elements.newAdminDisplayName.value.trim();
    const password = elements.newAdminPassword.value;
    if (!bizId) return;
    const res = await window.SocApi.createScopedAdmin(bizId, username, password, displayName);
    if (res.ok) {
      showToast(`Created admin '${res.data.admin.username}' for '${bizId}'`, "success");
      elements.createScopedAdminForm.reset();
      await openAccessModal();
    } else {
      showToast(res.data?.detail || "Could not create business admin", "danger");
    }
  });

  elements.grantAccessForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const bizId = elements.grantBizSelect.value;
    const username = elements.grantAdminUsername.value.trim();
    if (!bizId || !username) return;
    const res = await window.SocApi.grantAccess(username, bizId);
    if (res.ok) {
      showToast(`Granted ${username} access to ${bizId}`, "success");
      elements.grantAccessForm.reset();
      await openAccessModal();
    } else {
      showToast(res.data?.detail || "Failed to grant access", "danger");
    }
  });

  elements.accessMatrixList.addEventListener("click", async (e) => {
    const revBtn = e.target.closest("button[data-revoke-user]");
    if (!revBtn) return;
    const res = await window.SocApi.revokeAccess(revBtn.dataset.revokeUser, revBtn.dataset.revokeBiz);
    if (res.ok) {
      showToast(`Revoked ${revBtn.dataset.revokeUser} from ${revBtn.dataset.revokeBiz}`, "info");
      await openAccessModal();
      await refreshClientsAndSelection();
    } else {
      showToast(res.data?.detail || "Failed to revoke access", "danger");
    }
  });

  // Tier 3 confirmation modal wiring
  elements.closeTier3Btn.addEventListener("click", () => elements.tier3Modal.classList.remove("open"));
  elements.cancelTier3Btn.addEventListener("click", () => elements.tier3Modal.classList.remove("open"));
  elements.confirmTier3Btn.addEventListener("click", async () => {
    const pending = state.pendingTier3;
    const reason = elements.tier3ReasonInput.value.trim();
    if (!pending) return;
    elements.tier3Modal.classList.remove("open");
    state.pendingTier3 = null;
    await executeAction(pending.alertId, pending.actionType, pending.target, pending.isOverride, true, reason);
  });

  elements.restoreSystemBtn.addEventListener("click", window.restoreSystemLockdown);

  elements.filterTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      elements.filterTabs.forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      state.currentFilter = tab.dataset.filter;
      window.SocRender.renderAlerts(state, elements);
    });
  });

  elements.clearTerminalBtn.addEventListener("click", () => {
    elements.logTerminal.innerHTML = '<div class="log-line log-system">[SYS] Telemetry terminal cleared.</div>';
    state.eventCount = 0;
    elements.streamFpsTag.textContent = "0 ev";
  });

  elements.resetClientBtn.addEventListener("click", async () => {
    if (!state.activeBusinessId) return;
    if (!confirm(`Reset all alerts, containment rules, and baselines for '${state.activeBusinessId}'?`)) return;
    await window.SocApi.resetClient(state.activeBusinessId);
    state.alerts = [];
    state.firewallRules = [];
    state.entities = [];
    state.agentMessages = [];
    state.eventCount = 0;
    window.SocRender.renderAlerts(state, elements);
    window.SocRender.renderFirewallRules([], elements.firewallBody);
    window.SocRender.renderEntities([], elements.entitiesBody);
    window.SocRender.renderAgentFeed([], elements.agentFeedList);
    await loadActiveClientWorkspace();
    elements.logTerminal.innerHTML = '<div class="log-line log-system">[SYS] Client state reset to baseline.</div>';
    showToast("Client state reset", "info");
  });
}

function showToast(message, type = "info") {
  const toast = document.createElement("div");
  toast.className = `toast ${type}`;
  toast.innerHTML = `<span>${window.SocRender.esc(message)}</span>`;
  elements.toastContainer.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = "0";
    setTimeout(() => toast.remove(), 300);
  }, 4200);
}
