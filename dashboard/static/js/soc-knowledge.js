(function () {
  const byId = id => document.getElementById(id);

  function setError(message = "") {
    const error = byId("soc-form-error");
    error.textContent = message;
    error.classList.toggle("visible", Boolean(message));
  }

  function addStep(value = "") {
    const list = byId("soc-playbook-list");
    const row = document.createElement("div");
    row.className = "soc-step";
    row.innerHTML = `
      <span class="soc-step-number"></span>
      <input type="text" value="${escapeSoc(value)}" placeholder="Action opérationnelle">
      <button type="button" class="icon-btn" title="Retirer" aria-label="Retirer cette étape">
        <i data-lucide="x"></i>
      </button>`;
    row.querySelector("button").addEventListener("click", () => {
      row.remove();
      renumberSteps();
    });
    list.appendChild(row);
    renumberSteps();
    if (window.lucide) lucide.createIcons();
  }

  function renumberSteps() {
    document.querySelectorAll("#soc-playbook-list .soc-step-number")
      .forEach((node, index) => { node.textContent = `${index + 1}.`; });
  }

  function closeEditor() {
    byId("soc-editor-backdrop").classList.remove("open");
    document.body.classList.remove("soc-editor-open");
    setError();
  }

  window.editKnowledge = function (id = null) {
    const current = id
      ? (window.socKnowledge || []).find(item => item.id === id)
      : null;
    if (id && !current) return;

    byId("soc-form").reset();
    byId("soc-original-id").value = id || "";
    byId("soc-editor-title").textContent = id ? "Modifier la fiche SOC" : "Nouvelle fiche SOC";
    byId("soc-title").value = current?.title || "";
    byId("soc-signatures").value = (current?.signature_patterns || []).join("\n");
    byId("soc-confidence").value = current?.confidence || "medium";
    byId("soc-explanation").value = current?.explanation || "";
    byId("soc-risk").value = current?.risk || "";
    byId("soc-false-positive").value = current?.known_false_positive || "";
    byId("soc-action").value = current?.recommended_action || "";
    byId("soc-playbook-list").innerHTML = "";
    (current?.playbook?.length ? current.playbook : [""]).forEach(addStep);
    setError();
    byId("soc-editor-backdrop").classList.add("open");
    document.body.classList.add("soc-editor-open");
    setTimeout(() => byId("soc-title").focus(), 50);
  };

  window.closeKnowledgeEditor = closeEditor;
  window.addKnowledgeStep = () => addStep("");

  window.saveKnowledge = async function (event) {
    event.preventDefault();
    setError();
    const id = byId("soc-original-id").value;
    const payload = {
      title: byId("soc-title").value.trim(),
      signature_patterns: byId("soc-signatures").value.split("\n").map(v => v.trim()).filter(Boolean),
      confidence: byId("soc-confidence").value,
      explanation: byId("soc-explanation").value.trim(),
      risk: byId("soc-risk").value.trim(),
      known_false_positive: byId("soc-false-positive").value.trim(),
      recommended_action: byId("soc-action").value.trim(),
      playbook: [...document.querySelectorAll("#soc-playbook-list input")]
        .map(input => input.value.trim()).filter(Boolean)
    };

    if (!payload.title || !payload.signature_patterns.length) {
      setError("Le titre et au moins une signature sont obligatoires.");
      return;
    }

    const button = byId("soc-save");
    button.disabled = true;
    try {
      const response = await fetch(
        id ? `/api/soc-knowledge/${encodeURIComponent(id)}` : "/api/soc-knowledge",
        {
          method: id ? "PUT" : "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify(payload)
        }
      );
      const result = await response.json().catch(() => ({}));
      if (!response.ok) {
        setError(result.error || "Enregistrement impossible.");
        return;
      }
      closeEditor();
      await loadKnowledge();
    } finally {
      button.disabled = false;
    }
  };

  window.deleteKnowledge = async function (id) {
    const current = (window.socKnowledge || []).find(item => item.id === id);
    byId("soc-delete-name").textContent = current?.title || id;
    byId("soc-delete-id").value = id;
    byId("soc-delete-backdrop").classList.add("open");
    document.body.classList.add("soc-editor-open");
  };

  window.closeKnowledgeDelete = function () {
    byId("soc-delete-backdrop").classList.remove("open");
    document.body.classList.remove("soc-editor-open");
  };

  window.confirmKnowledgeDelete = async function () {
    const id = byId("soc-delete-id").value;
    const response = await fetch(`/api/soc-knowledge/${encodeURIComponent(id)}`, {method: "DELETE"});
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      byId("soc-delete-error").textContent = result.error || "Suppression impossible.";
      return;
    }
    closeKnowledgeDelete();
    await loadKnowledge();
  };

  document.addEventListener("keydown", event => {
    if (event.key === "Escape") {
      closeEditor();
      closeKnowledgeDelete();
    }
  });
})();
