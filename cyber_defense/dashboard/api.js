/**
 * CyberDefense Multi-Tenant SOC API & WebSocket Client
 * ====================================================
 * Scoped REST helpers and /ws/dashboard WebSocket client with session cookies.
 */

(function () {
  let activeWs = null;
  let shouldReconnect = false;
  let reconnectTimer = null;

  async function requestJson(url, options = {}) {
    const res = await fetch(url, { credentials: "same-origin", ...options });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  window.SocApi = {
    async getMe() {
      return requestJson("/api/auth/me");
    },

    async login(username, password) {
      return requestJson("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
    },

    async logout() {
      return requestJson("/api/auth/logout", { method: "POST" });
    },

    async fetchClients() {
      const res = await requestJson("/api/clients");
      return res.ok ? res.data : { clients: [], connected_count: 0 };
    },

    async fetchStatus(businessId) {
      const res = await requestJson(`/api/clients/${encodeURIComponent(businessId)}/status`);
      return res.ok ? res.data : null;
    },

    async fetchAlerts(businessId) {
      const res = await requestJson(`/api/clients/${encodeURIComponent(businessId)}/alerts`);
      return res.ok ? res.data : [];
    },

    async fetchFirewallRules(businessId) {
      const res = await requestJson(`/api/clients/${encodeURIComponent(businessId)}/firewall/rules`);
      return res.ok ? res.data : [];
    },

    async fetchEntities(businessId) {
      const res = await requestJson(`/api/clients/${encodeURIComponent(businessId)}/entities`);
      return res.ok ? res.data : [];
    },

    async fetchAgentActivity(businessId) {
      const res = await requestJson(`/api/clients/${encodeURIComponent(businessId)}/agents/activity`);
      return res.ok ? res.data : { agents: [], messages: [] };
    },

    async executeAlertAction(businessId, alertId, payload) {
      return requestJson(`/api/clients/${encodeURIComponent(businessId)}/alerts/${encodeURIComponent(alertId)}/action`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
    },

    async unblockIp(businessId, ip) {
      return requestJson(`/api/clients/${encodeURIComponent(businessId)}/firewall/unblock/${encodeURIComponent(ip)}`, {
        method: "POST",
      });
    },

    async releaseHold(businessId, ip) {
      return requestJson(`/api/clients/${encodeURIComponent(businessId)}/containment/release-hold/${encodeURIComponent(ip)}`, {
        method: "POST",
      });
    },

    async unsuspendAccount(businessId, username) {
      return requestJson(`/api/clients/${encodeURIComponent(businessId)}/accounts/unsuspend/${encodeURIComponent(username)}`, {
        method: "POST",
      });
    },

    async restoreSystem(businessId) {
      return requestJson(`/api/clients/${encodeURIComponent(businessId)}/containment/restore-system`, {
        method: "POST",
      });
    },

    async resetClient(businessId) {
      return requestJson(`/api/clients/${encodeURIComponent(businessId)}/reset`, { method: "POST" });
    },

    async fetchAccessMatrix() {
      const res = await requestJson("/api/admin/access");
      return res.ok ? res.data : { admins: [], matrix: [] };
    },

    async createScopedAdmin(businessId, username, password, displayName) {
      return requestJson(`/api/clients/${encodeURIComponent(businessId)}/admins`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, display_name: displayName }),
      });
    },

    async grantAccess(username, businessId) {
      return requestJson("/api/admin/access/grant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, business_id: businessId }),
      });
    },

    async revokeAccess(username, businessId) {
      return requestJson("/api/admin/access/revoke", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, business_id: businessId }),
      });
    },

    connectWebSocket(onMessage, onStateChange) {
      shouldReconnect = true;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (activeWs && (activeWs.readyState === WebSocket.OPEN || activeWs.readyState === WebSocket.CONNECTING)) {
        return activeWs;
      }

      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const ws = new WebSocket(`${protocol}//${window.location.host}/ws/dashboard`);
      activeWs = ws;
      onStateChange("connecting", "LINK HANDSHAKE");

      ws.onopen = () => onStateChange("live", "LINK ACTIVE");
      ws.onmessage = (evt) => {
        try {
          onMessage(JSON.parse(evt.data));
        } catch (err) {
          console.error("WebSocket JSON parse error:", err);
        }
      };
      ws.onclose = () => {
        if (activeWs === ws) activeWs = null;
        if (!shouldReconnect) {
          onStateChange("down", "SIGNED OUT");
          return;
        }
        onStateChange("down", "LINK DOWN · RETRY 3S");
        reconnectTimer = setTimeout(() => window.SocApi.connectWebSocket(onMessage, onStateChange), 3000);
      };
      return ws;
    },

    disconnectWebSocket() {
      shouldReconnect = false;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (activeWs) {
        activeWs.close();
        activeWs = null;
      }
    },
  };
})();
