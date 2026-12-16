(function () {
  const byId = (id) => document.getElementById(id);

  function fmt(value) {
    if (value === null || value === undefined || value === "") return "-";
    return String(value);
  }

  function statusBadge(status, connected) {
    const cls = connected || status === "connected" ? "safe" : status === "disabled" || status === "not_configured" ? "warn" : "crit";
    return `<span class="badge ${cls}">${fmt(status)}</span>`;
  }

  function renderElasticSummary(data) {
    const target = byId("elastic-summary");
    if (!target) return;
    const status = data.status || {};
    const links = data.links || {};
    target.innerHTML = `
      <div class="elastic-card"><small>Statut</small><strong>${statusBadge(status.status, status.connected)}</strong></div>
      <div class="elastic-card"><small>Cluster</small><strong>${fmt(status.cluster_name)}</strong></div>
      <div class="elastic-card"><small>Version</small><strong>${fmt(status.version)}</strong></div>
      <div class="elastic-card"><small>Exports</small><strong>${fmt(status.export_count || 0)}</strong></div>
      <div class="elastic-card"><small>URL</small><code>${fmt(status.url)}</code></div>
      <div class="elastic-card"><small>Kibana</small><code>${fmt(status.kibana_url)}</code></div>
      <div class="elastic-card"><small>Index prefix</small><strong>${fmt(status.index_prefix)}</strong></div>
      <div class="elastic-card"><small>Dernier export</small><strong>${status.last_export_at ? new Date(status.last_export_at).toLocaleString("fr-FR") : "-"}</strong></div>
      <div class="elastic-card" style="grid-column:1/-1">
        <small>Acces rapide</small>
        <div style="display:flex;gap:10px;flex-wrap:wrap">
          ${links.kibana ? `<a class="btn ghost" href="${links.kibana}" target="_blank" rel="noopener">Ouvrir Kibana</a>` : ""}
          ${links.alerts ? `<a class="btn ghost" href="${links.alerts}" target="_blank" rel="noopener">Discover alertes</a>` : ""}
          ${links.incidents ? `<a class="btn ghost" href="${links.incidents}" target="_blank" rel="noopener">Discover incidents</a>` : ""}
          ${links.isolations ? `<a class="btn ghost" href="${links.isolations}" target="_blank" rel="noopener">Discover isolations</a>` : ""}
        </div>
        ${status.last_error ? `<div class="connector-error" style="margin-top:12px">${status.last_error}</div>` : ""}
      </div>`;
  }

  function renderElasticIndices(indices) {
    const target = byId("elastic-indices");
    if (!target) return;
    if (!indices || !indices.length) {
      target.innerHTML = '<div class="empty-state">Aucun index Akwaba trouve. Lance une simulation ou exporte l historique.</div>';
      return;
    }
    target.innerHTML = indices.map((idx) => `
      <div class="elastic-index-card">
        <small>${fmt(idx.health)} / ${fmt(idx.status)}</small>
        <code>${fmt(idx.index)}</code>
        <div class="elastic-index-stats">
          <span>Docs: <strong>${fmt(idx["docs.count"])}</strong></span>
          <span>Taille: <strong>${fmt(idx["store.size"])}</strong></span>
          <span>Pri: <strong>${fmt(idx.pri)}</strong></span>
          <span>Rep: <strong>${fmt(idx.rep)}</strong></span>
        </div>
      </div>`).join("");
  }

  async function renderDashboardSpec() {
    const target = byId("elastic-dashboard-spec");
    if (!target) return;
    try {
      const response = await fetch("/api/elastic/dashboard-spec");
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      target.innerHTML = `
        <div class="elastic-spec-card">
          <div><small>Nom</small><strong>${data.title}</strong></div>
          <div><small>Data views</small><code>${data.data_views.join("<br>")}</code></div>
          <div><small>Timestamp</small><code>${data.timestamp_field}</code></div>
        </div>
        ${(data.visualizations || []).map((v) => `
          <div class="elastic-spec-card">
            <div><small>Visualisation</small><strong>${v.name}</strong></div>
            <div><small>Type</small><code>${v.type}</code></div>
            <div><small>Source</small><code>${v.index}</code><br><small>${fmt(v.field || v.x || v.fields?.join(", "))}</small></div>
          </div>`).join("")}`;
    } catch (error) {
      target.innerHTML = `<div class="empty-state">Impossible de charger le plan Kibana : ${error.message}</div>`;
    }
  }


  function listRows(items) {
    if (!items || !items.length) return '<div class="empty-state">Aucune donnee</div>';
    return `<div class="elastic-list">${items.map((item) => `<div class="elastic-list-row"><code>${fmt(item.value)}</code><strong>${fmt(item.count)}</strong></div>`).join("")}</div>`;
  }

  function renderElasticStats(data) {
    const target = byId("elastic-stats");
    if (!target) return;
    target.innerHTML = `
      <div class="elastic-card"><small>Alertes indexees</small><strong>${fmt(data.alerts_total)}</strong></div>
      <div class="elastic-card"><small>Incidents indexes</small><strong>${fmt(data.incidents_total)}</strong></div>
      <div class="elastic-card"><small>Isolations indexees</small><strong>${fmt(data.isolations_total)}</strong></div>
      <div class="elastic-card"><small>Priorite max / moyenne</small><strong>${fmt(data.max_priority)} / ${fmt(data.avg_priority)}</strong></div>
      <div class="elastic-card elastic-stat-wide"><small>Top IP sources</small>${listRows(data.top_sources)}</div>
      <div class="elastic-card elastic-stat-wide"><small>Top signatures</small>${listRows(data.top_signatures)}</div>
      <div class="elastic-card"><small>Gravite</small>${listRows(data.gravity)}</div>
      <div class="elastic-card"><small>Incidents par statut</small>${listRows(data.incident_status)}</div>
      <div class="elastic-card"><small>Actions quarantaine</small>${listRows(data.isolation_actions)}</div>
      <div class="elastic-card"><small>Alertes isolees</small>${listRows(data.isolated)}</div>
    `;
  }

  window.loadElasticStats = async function () {
    const target = byId("elastic-stats");
    const period = byId("elastic-stats-period")?.value || "24h";
    if (target) target.innerHTML = '<div class="empty-state">Calcul des statistiques Elastic...</div>';
    try {
      const response = await fetch(`/api/elastic/stats?period=${encodeURIComponent(period)}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      renderElasticStats(await response.json());
    } catch (error) {
      if (target) target.innerHTML = `<div class="empty-state">Statistiques Elastic indisponibles : ${error.message}</div>`;
    }
  };

  window.loadElasticAnalytics = async function (force = false) {
    const summary = byId("elastic-summary");
    if (force && summary) summary.innerHTML = '<div class="empty-state">Verification Elastic en cours...</div>';
    try {
      const response = await fetch("/api/elastic/status");
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      renderElasticSummary(data);
      renderElasticIndices(data.indices || []);
      await renderDashboardSpec();
      await window.loadElasticStats();
      if (window.lucide) lucide.createIcons();
    } catch (error) {
      if (summary) summary.innerHTML = `<div class="empty-state">Elastic indisponible : ${error.message}</div>`;
    }
  };

  window.resyncElasticHistory = async function () {
    const summary = byId("elastic-summary");
    if (summary) summary.insertAdjacentHTML("beforeend", '<div class="elastic-resync-result" id="elastic-resync-result">Export historique en cours...</div>');
    const resultBox = byId("elastic-resync-result");
    try {
      const response = await fetch("/api/elastic/resync", { method: "POST" });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
      const c = data.counts || {};
      if (resultBox) resultBox.innerHTML = `Historique exporte : <strong>${c.alerts || 0}</strong> alertes, <strong>${c.incidents || 0}</strong> incidents, <strong>${c.isolations || 0}</strong> isolations. Erreurs : <strong>${c.errors || 0}</strong>.`;
      await window.loadElasticAnalytics(false);
    } catch (error) {
      if (resultBox) resultBox.innerHTML = `Export impossible : ${error.message}`;
    }
  };

  window.openAlertInKibana = async function (alertId) {
    try {
      const response = await fetch(`/api/elastic/alerts/${alertId}/link`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      if (data.url) window.open(data.url, "_blank", "noopener");
    } catch (error) {
      alert(`Lien Kibana indisponible : ${error.message}`);
    }
  };

  function addKibanaButtons() {
    document.querySelectorAll("#alert-tbody tr.alert-row").forEach((row) => {
      if (row.querySelector(".elastic-kibana-btn")) return;
      const id = row.id?.replace("alert-row-", "");
      const actions = row.querySelector("td:last-child div");
      if (!id || !actions) return;
      actions.insertAdjacentHTML("beforeend", `<button class="btn ghost elastic-kibana-btn" style="padding:4px 7px" onclick="event.stopPropagation();openAlertInKibana(${id})">Kibana</button>`);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    const tbody = byId("alert-tbody");
    if (tbody) new MutationObserver(addKibanaButtons).observe(tbody, { childList: true, subtree: true });
    addKibanaButtons();
  });
})();
