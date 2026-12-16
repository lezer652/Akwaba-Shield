(function () {
  const byId = (id) => document.getElementById(id);

  function setError(message = "") {
    const el = byId("action-modal-error");
    if (el) el.textContent = message;
  }

  function openActionModal({ type, target, title, subtitle, label, placeholder, value = "", submit = "Valider" }) {
    byId("action-modal-type").value = type;
    byId("action-modal-target").value = target;
    byId("action-modal-title").textContent = title;
    byId("action-modal-subtitle").textContent = subtitle || "";
    byId("action-modal-label").textContent = label || "Raison";
    byId("action-modal-text").placeholder = placeholder || "";
    byId("action-modal-text").value = value || "";
    byId("action-modal-submit").textContent = submit;
    setError("");
    byId("action-modal-backdrop").classList.add("open");
    document.body.classList.add("action-modal-open");
    setTimeout(() => byId("action-modal-text").focus(), 30);
    if (window.lucide) lucide.createIcons();
  }

  window.closeActionModal = function () {
    byId("action-modal-backdrop").classList.remove("open");
    document.body.classList.remove("action-modal-open");
    setError("");
  };

  window.createIncident = function (alertId) {
    openActionModal({
      type: "incident",
      target: alertId,
      title: "Créer un incident",
      subtitle: `Alerte #${alertId}`,
      label: "Titre de l'incident",
      placeholder: "Exemple : Reconnaissance réseau depuis poste suspect",
      submit: "Créer"
    });
  };

  window.isolateAlert = function (alertId) {
    openActionModal({
      type: "isolate",
      target: alertId,
      title: "Isoler la machine",
      subtitle: `Alerte #${alertId}`,
      label: "Justification de quarantaine",
      placeholder: "Exemple : scan Nmap critique, risque de propagation, validation SOC",
      value: "Isolation manuelle depuis le dashboard Akwaba Shield",
      submit: "Isoler"
    });
  };

  window.releaseMachine = function (ip) {
    if (!ip) return;
    openActionModal({
      type: "release",
      target: ip,
      title: "Libérer la machine",
      subtitle: ip,
      label: "Raison de libération",
      placeholder: "Exemple : poste analysé, scan légitime confirmé, plus aucun trafic suspect",
      submit: "Libérer"
    });
  };

  window.submitActionModal = async function (event) {
    event.preventDefault();
    const type = byId("action-modal-type").value;
    const target = byId("action-modal-target").value;
    const text = byId("action-modal-text").value.trim();
    const submit = byId("action-modal-submit");

    if (type === "release" && text.length < 8) {
      setError("La raison est obligatoire et doit contenir au moins 8 caractères.");
      return;
    }
    if (type === "isolate" && text.length < 8) {
      setError("La justification doit contenir au moins 8 caractères.");
      return;
    }

    submit.disabled = true;
    const originalLabel = submit.textContent;
    submit.textContent = "Traitement...";
    setError("");

    try {
      if (type === "incident") {
        const response = await fetch("/api/incidents", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ alert_id: Number(target), title: text })
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Création impossible");
        closeActionModal();
        if (window.loadIncidents) loadIncidents();
        return;
      }

      if (type === "isolate") {
        const response = await fetch(`/api/alerts/${target}/isolate`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ reason: text })
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || data.reason || data.message || "Isolation impossible");
        closeActionModal();
        if (window.refreshAlerts) await refreshAlerts();
        if (window.loadIsolations) await loadIsolations();
        if (window.loadDashboardStats) loadDashboardStats();
        if (window.loadHealth) loadHealth(false);
        return;
      }

      if (type === "release") {
        const response = await fetch(`/api/isolations/${encodeURIComponent(target)}/release`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ reason: text })
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.reason || data.error || data.message || "Libération impossible");
        closeActionModal();
        if (window.loadIsolations) await loadIsolations();
        if (window.refreshAlerts) await refreshAlerts();
        if (window.loadDashboardStats) loadDashboardStats();
        if (window.loadHealth) loadHealth(false);
        return;
      }
    } catch (error) {
      setError(error.message);
    } finally {
      submit.disabled = false;
      submit.textContent = originalLabel;
    }
  };

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && byId("action-modal-backdrop")?.classList.contains("open")) {
      closeActionModal();
    }
  });
})();
