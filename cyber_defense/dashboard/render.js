/**
 * CyberDefense Multi-Tenant SOC Renderers
 * =======================================
 * Renders connected client chips, scoped alerts, UEBA entities, containment rules,
 * agent chat messages, live telemetry, and admin-business access matrix.
 */

(function () {
  function esc(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderExplainabilityGrid(alert, inv) {
    const behavior = alert.behavior_assessment;
    const intel = alert.threat_intel;

    const behaviorText = behavior
      ? `${behavior.is_normal ? "NORMAL" : "ANOMALOUS"} (${Math.round(behavior.anomaly_score * 100)}%) — ${behavior.baseline_summary}`
      : inv?.behavior_summary || "Evaluating user baseline...";

    const intelText = intel
      ? `${intel.reputation} (${Math.round(intel.reputation_score * 100)}%) — ${intel.summary}`
      : inv?.threat_intel_summary || "Checking IOC feeds...";

    return `
      <div class="explain-grid">
        <div class="explain-item">
          <span class="explain-label">UEBA BEHAVIOR AGENT</span>
          <p class="explain-text">${esc(behaviorText)}</p>
        </div>
        <div class="explain-item">
          <span class="explain-label">THREAT INTEL AGENT</span>
          <p class="explain-text">${esc(intelText)}</p>
        </div>
      </div>
    `;
  }

  function formatRemainingSeconds(expiresIso) {
    if (!expiresIso) return 0;
    const ms = new Date(expiresIso).getTime() - Date.now();
    return Math.max(0, Math.ceil(ms / 1000));
  }

  function renderActionSection(alert, inv, isFp, isAlreadyBlocked, isActioned, activeBlockRule) {
    if (isFp) {
      return `
        <div class="fp-auto-dismissed-banner">
          <div class="fp-banner-title">TIER 1 AUTO-TRIAGE · VERIFIED BENIGN (FALSE POSITIVE)</div>
          <div class="fp-banner-desc">
            Behavior Agent and Threat Intel confirmed this matches normal operational baselines for <code>${esc(alert.source_ip)}</code>. Auto-dismissed to reduce analyst alert fatigue.
          </div>
        </div>
      `;
    }

    if (isAlreadyBlocked) {
      return `
        <div class="already-blocked-banner">
          <div class="already-blocked-title">ACTIVE CONTAINMENT · IP ALREADY BLOCKED</div>
          <div class="already-blocked-desc">
            Source IP <code>${esc(alert.source_ip)}</code> is already blocked ${activeBlockRule ? `(Rule: ${esc(activeBlockRule.rule_id)})` : ""}. Traffic is dropped at perimeter.
          </div>
        </div>
      `;
    }

    if (isActioned) {
      return `
        <div class="action-taken-badge">
          MITIGATED: ${esc(alert.admin_action)} ${alert.actioned_at ? `(${new Date(alert.actioned_at).toLocaleTimeString()})` : ""}
        </div>
      `;
    }

    const actions = inv?.recommended_actions || [
      { action: "BLOCK_IP", suggested_target: alert.source_ip, approval_tier: "TIER_2_ANALYST", requires_confirmation: false },
    ];

    const buttonsHtml = actions
      .map((rec) => {
        const tierLabel = rec.approval_tier === "TIER_3_CRITICAL" ? "TIER 3 · CONFIRM" : "TIER 2";
        const btnClass =
          rec.action === "BLOCK_IP" || rec.action === "SYSTEM_SHUTDOWN"
            ? "act-btn-block"
            : rec.action === "ISOLATE_HOST" || rec.action === "SUSPEND_ACCOUNT"
            ? "act-btn-isolate"
            : rec.action === "DISMISS"
            ? "act-btn-dismiss"
            : "act-btn-reset";

        return `
          <button type="button"
            class="act-btn ${btnClass}"
            data-act-btn="true"
            data-alert-id="${esc(alert.id)}"
            data-action="${esc(rec.action)}"
            data-target="${esc(rec.suggested_target || alert.source_ip)}"
            data-tier="${esc(rec.approval_tier || "TIER_2_ANALYST")}">
            <span>${esc(rec.action.replace(/_/g, " "))}</span>
            <span class="tier-pill">${tierLabel}</span>
          </button>
        `;
      })
      .join("");

    const overrideHtml = `
      <div class="override-bar">
        <span class="override-label">ANALYST OVERRIDE:</span>
        <select class="override-select" id="override-sel-${esc(alert.id)}">
          <option value="BLOCK_IP">Block IP (Tier 2)</option>
          <option value="SUSPEND_ACCOUNT">Suspend Account (Tier 2)</option>
          <option value="FORCE_PASSWORD_RESET">Reset Password (Tier 2)</option>
          <option value="ISOLATE_HOST">Isolate Host (Tier 3 Confirm)</option>
          <option value="SYSTEM_SHUTDOWN">Emergency System Shutdown (Tier 3 Confirm)</option>
          <option value="RATE_LIMIT">Rate Limit (Tier 1)</option>
          <option value="DISMISS">Dismiss as Safe (Tier 1)</option>
        </select>
        <button type="button" class="btn btn-outline btn-sm" data-override-btn="true" data-alert-id="${esc(alert.id)}" data-default-target="${esc(alert.source_ip)}">
          Override &amp; Execute
        </button>
      </div>
    `;

    const holdBannerHtml = alert.auto_block_at
      ? `<div class="hold-countdown-banner" data-countdown-expires="${esc(alert.auto_block_at)}">
          <span><strong>SOFT HOLD ACTIVE</strong> · Source throttled pending admin decision &middot; Auto-blocking in <strong class="countdown-val">${formatRemainingSeconds(alert.auto_block_at)}s</strong></span>
        </div>`
      : "";

    return `${holdBannerHtml}<div class="action-buttons-group">${buttonsHtml}</div>${overrideHtml}`;
  }

  window.SocRender = {
    esc,

    renderClientSelector(clients, activeBusinessId, listEl, countEl, offlineSummaryEl) {
      const connected = (clients || []).filter((c) => c.connected);
      const offline = (clients || []).filter((c) => !c.connected);

      countEl.textContent = `${connected.length} connected`;
      if (!connected.length) {
        listEl.innerHTML = `<span class="clients-none-pill">No client connected</span>`;
      } else {
        listEl.innerHTML = connected
          .map((c) => {
            const isActive = c.id === activeBusinessId;
            return `
              <button type="button"
                class="client-chip ${isActive ? "active" : ""}"
                data-client-id="${esc(c.id)}">
                <span class="client-dot online" aria-hidden="true"></span>
                <span class="client-name">${esc(c.name)}</span>
                <span class="client-id-tag">${esc(c.id)}</span>
                ${c.total_alerts > 0 ? `<span class="client-alert-pip">${c.total_alerts}</span>` : ""}
              </button>
            `;
          })
          .join("");
      }

      if (offlineSummaryEl) {
        offlineSummaryEl.textContent = offline.length
          ? `Offline authorized: ${offline.map((c) => c.id).join(", ")}`
          : "";
      }
    },

    renderAccessMatrix(matrixData, accessMatrixListEl, grantBizSelectEl, createAdminBizSelectEl) {
      const matrix = matrixData.matrix || [];
      if (!matrix.length) {
        accessMatrixListEl.innerHTML = `<p class="modal-subtitle">No businesses assigned to your account yet.</p>`;
        grantBizSelectEl.innerHTML = "";
        if (createAdminBizSelectEl) createAdminBizSelectEl.innerHTML = "";
        return;
      }

      const optionsHtml = matrix
        .map((b) => `<option value="${esc(b.id)}">${esc(b.name)} (${esc(b.id)})</option>`)
        .join("");
      grantBizSelectEl.innerHTML = optionsHtml;
      if (createAdminBizSelectEl) createAdminBizSelectEl.innerHTML = optionsHtml;

      accessMatrixListEl.innerHTML = matrix
        .map((biz) => {
          const adminPills = biz.admins
            .map(
              (a) => `
              <span class="access-admin-chip">
                ${esc(a.username)}
                <button type="button" class="access-revoke-x" data-revoke-user="${esc(a.username)}" data-revoke-biz="${esc(biz.id)}" title="Revoke access">&times;</button>
              </span>
            `
            )
            .join("");

          return `
            <div class="access-row">
              <div>
                <strong>${esc(biz.name)}</strong> <code class="access-biz-id">${esc(biz.id)}</code>
              </div>
              <div class="access-admins-wrap">${adminPills}</div>
            </div>
          `;
        })
        .join("");
    },

    renderAlerts(state, elements) {
      const sk = document.getElementById("alertsSkeleton");
      if (sk) sk.remove();

      const filtered = state.alerts.filter((alert) => {
        if (state.currentFilter === "pending") {
          return alert.status === "PENDING" || alert.status === "REVIEWED" || alert.status === "INVESTIGATING";
        }
        if (state.currentFilter === "critical") {
          return alert.severity === "CRITICAL" || alert.severity === "HIGH";
        }
        if (state.currentFilter === "false_positive") {
          return Boolean(alert.investigation_report?.is_false_positive || alert.investigation_report?.verdict === "FALSE_POSITIVE");
        }
        if (state.currentFilter === "actioned") {
          return alert.status === "ACTIONED" || alert.status === "RESOLVED";
        }
        return true;
      });

      elements.alertCountBadge.textContent = `${filtered.length} alerts`;

      if (filtered.length === 0) {
        elements.emptyAlertsState.style.display = "block";
        elements.alertsList.innerHTML = "";
        elements.alertsList.appendChild(elements.emptyAlertsState);
        return;
      }

      elements.emptyAlertsState.style.display = "none";
      elements.alertsList.innerHTML = "";

      filtered.forEach((alert) => {
        const inv = alert.investigation_report;
        const isFp = Boolean(inv?.is_false_positive || inv?.verdict === "FALSE_POSITIVE");
        const activeBlockRule = state.firewallRules.find(
          (r) => r.type === "BLOCK_IP" && r.target === alert.source_ip && r.status !== "REMOVED"
        );
        const isAlreadyBlocked = Boolean(
          alert.admin_action === "ALREADY_BLOCKED" ||
          inv?.verdict === "PRE_MITIGATED" ||
          (activeBlockRule && !String(alert.admin_action || "").includes("BLOCK_IP"))
        );
        const isActioned = alert.status === "ACTIONED" || alert.status === "RESOLVED" || alert.status === "DISMISSED";

        const priorityScore = alert.priority_score ?? inv?.priority_score ?? 50;
        const rankBadge =
          alert.priority_rank > 0
            ? `<span class="rank-badge">RANK #${alert.priority_rank} · URGENCY ${priorityScore}/100</span>`
            : `<span class="rank-badge rank-done">URGENCY ${priorityScore}/100</span>`;

        const card = document.createElement("div");
        card.className = `alert-card ${alert.severity.toLowerCase()} ${isFp ? "false-positive" : ""}`;

        card.innerHTML = `
          <div class="alert-card-header">
            <div class="badge-row">
              ${rankBadge}
              <span class="sev-badge sev-${esc(alert.severity)}">${esc(alert.severity)}</span>
              ${alert.status === "INVESTIGATING" ? `<span class="badge-hold">TEMP HOLD · LLM ANALYZING</span>` : ""}
              ${isFp ? `<span class="badge-fp">FALSE POSITIVE · AUTO-DISMISSED</span>` : ""}
              ${isAlreadyBlocked ? `<span class="badge-fp badge-premitigated">PRE-MITIGATED</span>` : ""}
              <span class="mitre-badge">${esc(alert.attack_type)} · ${esc(alert.mitre_id)}</span>
            </div>
            <span class="alert-timestamp">${new Date(alert.timestamp).toLocaleTimeString()}</span>
          </div>

          <div class="alert-headline">${esc(inv?.title || alert.rule_summary)}</div>

          <div class="alert-meta-bar">
            <span><strong>SRC IP</strong> ${esc(alert.source_ip || "N/A")}</span>
            <span><strong>TARGET</strong> ${esc(alert.target || "N/A")}</span>
            <span><strong>STATUS</strong> ${esc(alert.status)}</span>
          </div>

          <div class="tier1-flag"><span class="t1-label">DETECTIVE AGENT</span>${esc(alert.rule_summary)}</div>

          ${
            inv
              ? `
            <div class="llm-investigation-box">
              <div class="llm-investigation-header">
                <span class="llm-tag">SUPERVISOR &amp; MULTI-AGENT REPORT (${esc(inv.model_used || "open-ai")})</span>
              </div>
              ${alert.priority_reason ? `<div class="llm-mitre"><strong>Why Urgency ${priorityScore}:</strong> ${esc(alert.priority_reason)}</div>` : ""}
              ${renderExplainabilityGrid(alert, inv)}
              <p class="llm-summary">${esc(inv.executive_summary)}</p>
              <div class="llm-justification"><strong>Severity Reasoning:</strong> ${esc(inv.severity_justification)}</div>
              ${renderActionSection(alert, inv, isFp, isAlreadyBlocked, isActioned, activeBlockRule)}
            </div>
          `
              : `<div class="llm-pending">Supervisor coordinating Detective, UEBA, ThreatIntel &amp; Responder agents&hellip;</div>`
          }
        `;

        elements.alertsList.appendChild(card);
      });
    },

    renderFirewallRules(rules, firewallBody) {
      if (!rules.length) {
        firewallBody.innerHTML = `<tr><td colspan="4" class="empty-table-msg">No active firewall blocks, account locks, or host isolations</td></tr>`;
        return;
      }

      firewallBody.innerHTML = rules
        .map((rule) => {
          let actionBtn = `<span class="rule-active">Active</span>`;
          if (rule.type === "BLOCK_IP") {
            actionBtn = `<button class="btn btn-ghost btn-sm" onclick="unblockIp('${esc(rule.target)}')">Unblock</button>`;
          } else if (rule.type === "TEMP_HOLD" || rule.type === "SOFT_HOLD") {
            actionBtn = `<button class="btn btn-ghost btn-sm" onclick="releaseHold('${esc(rule.target)}')">Release</button>`;
          } else if (rule.type === "SUSPEND_ACCOUNT") {
            actionBtn = `<button class="btn btn-ghost btn-sm" onclick="unsuspendAccount('${esc(rule.target)}')">Restore</button>`;
          } else if (rule.type === "SYSTEM_SHUTDOWN") {
            actionBtn = `<button class="btn btn-ghost btn-sm" onclick="restoreSystemLockdown()">Restore</button>`;
          }

          const typeNote =
            rule.type === "SOFT_HOLD" && rule.expires_at
              ? ` <span data-countdown-expires="${esc(rule.expires_at)}">(<span class="countdown-val">${formatRemainingSeconds(rule.expires_at)}s</span>)</span>`
              : "";

          return `
            <tr>
              <td class="rule-id">${esc(rule.rule_id)}</td>
              <td><span class="type-chip">${esc(rule.type)}${typeNote}</span></td>
              <td><strong>${esc(rule.target)}</strong></td>
              <td>${actionBtn}</td>
            </tr>
          `;
        })
        .join("");
    },

    renderEntities(entities, entitiesBody) {
      const flagged = (entities || []).filter((e) => e.risk_score > 0 || e.status !== "HEALTHY");
      if (!flagged.length) {
        entitiesBody.innerHTML = `<tr><td colspan="4" class="empty-table-msg">No elevated or compromised assets detected yet</td></tr>`;
        return;
      }

      entitiesBody.innerHTML = flagged
        .map((entity) => `
          <tr>
            <td><strong>${esc(entity.entity_id)}</strong></td>
            <td><span class="type-chip">${esc(entity.entity_type)}</span></td>
            <td class="risk-score-${entity.risk_score >= 70 ? "high" : "med"}">${entity.risk_score}/100</td>
            <td><span class="entity-status entity-${esc(entity.status)}">${esc(entity.status)}</span></td>
          </tr>
        `)
        .join("");
    },

    renderAgentFeed(messages, feedContainer) {
      if (!messages.length) {
        feedContainer.innerHTML = `<div class="empty-table-msg">Waiting for inter-agent collaboration messages...</div>`;
        return;
      }

      feedContainer.innerHTML = messages
        .slice(-25)
        .reverse()
        .map((m) => `
          <div class="agent-msg-item">
            <div class="agent-msg-head">
              <span class="agent-sender">${esc(m.sender)} &rarr; ${esc(m.recipient)}</span>
              <span class="agent-time">${new Date(m.timestamp).toLocaleTimeString()}</span>
            </div>
            <div class="agent-msg-body">${esc(m.summary)}</div>
          </div>
        `)
        .join("");
    },

    renderStreamedLog(event, logTerminal) {
      const line = document.createElement("div");
      line.className = "log-line";

      let colorClass = "log-conn";
      if (event.event_type === "AUTH_LOGIN") colorClass = "log-auth";
      if (event.event_type === "PRIV_CHANGE") colorClass = "log-priv";
      if (event.event_type === "DATA_TRANSFER") colorClass = "log-data";

      line.innerHTML = `
        <span>${new Date(event.timestamp).toLocaleTimeString()}</span>
        <span class="${colorClass}">[${esc(event.event_type)}]</span>
        <span>${esc(event.source_ip)}:${event.source_port} -&gt; ${esc(event.dest_ip)}:${event.dest_port}</span>
        <span class="log-meta">| ${esc(event.user)} | ${esc(event.status)} | ${esc(event.details)}</span>
      `;

      logTerminal.appendChild(line);
      logTerminal.scrollTop = logTerminal.scrollHeight;
    },
  };
})();
