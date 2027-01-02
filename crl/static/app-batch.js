window.createBatchPage = function (pages, deps) {
  "use strict";

  const {
    adminFetchJSON, adminTokenHas, artifactHideAbsent, artifactSearch, artifactsList,
    fetchJSON, generateIdempotencyKey
  } = deps;

  const {
    aebBatchReasonCopy, aebBatchStatusLabel, aebItemStatusLabel, aebStepStatusLabel,
    escHtml, isValidArtifactId
  } = window.CRLAppCore;

  // ---- Artifact Evidence Batch Completion (Phase C) -----------------------
  //
  // The browser only ever: selects artifacts, previews a batch plan (server
  // computed, zero write), confirms a batch (one POST to
  // /api/v1/artifact-evidence-batches), polls the batch resource, and requests
  // a cancel.  It NEVER loops POST /api/v1/operations to simulate a batch —
  // the Worker coordinator windows child Operations.  All external text is
  // escaped with the production escHtml; the Admin Token stays in
  // memory/sessionStorage and never enters the DOM, URL, body or idempotency
  // key.

  var aebToolbar = document.getElementById("aeb-toolbar");
  var aebSelectedCountEl = document.getElementById("aeb-selected-count");
  var aebSelectAllBtn = document.getElementById("aeb-select-all");
  var aebClearBtn = document.getElementById("aeb-clear-selection");
  var aebFillGapsBtn = document.getElementById("aeb-fill-gaps");
  var aebRefreshBtn = document.getElementById("aeb-refresh-evidence");
  var aebToolbarStatus = document.getElementById("aeb-toolbar-status");
  var aebPanel = document.getElementById("aeb-panel");
  var aebPanelClose = document.getElementById("aeb-panel-close");
  var aebPanelTitle = document.getElementById("aeb-panel-title");
  var aebPreviewSummary = document.getElementById("aeb-preview-summary");
  var aebPreviewItems = document.getElementById("aeb-preview-items");
  var aebConfirmBtn = document.getElementById("aeb-confirm");
  var aebCancelBatchBtn = document.getElementById("aeb-cancel-batch");
  var aebStatus = document.getElementById("aeb-status");
  var aebProgress = document.getElementById("aeb-progress");
  var aebProgressItems = document.getElementById("aeb-progress-items");

  var AEB_ID_RE = /^aeb-[0-9a-f]{64}$/;
  var AEB_SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
  var AEB_TERMINAL_STATUSES = [
    "succeeded", "completed_with_failures", "blocked", "cancelled", "failed",
  ];

  var aebSelection = {
    ids: Object.create(null),
    generation: 0,
    previewMode: null,
    preview: null,
    batch: null,
    batchItems: null,
    idempotencyKey: null,
    submitted: false,
    polling: null,
  };

  function batchStepLabel(step) {
    var label = step.action || step.operationType;
    if (step.observationGroup === "sbom") return label + " (SBOM)";
    if (step.observationGroup === "vuln") return label + " (Vulnerability)";
    return label;
  }

  function aebSelectionHas(id) {
    return !!aebSelection.ids[id];
  }

  function nextAebGeneration() {
    aebSelection.generation += 1;
    return aebSelection.generation;
  }

  function isAebCurrent(gen) {
    return aebSelection.generation === gen;
  }

  function aebStopPolling() {
    if (aebSelection.polling && aebSelection.polling.stop) {
      aebSelection.polling.stop();
    }
    aebSelection.polling = null;
  }

  function aebSelectedIds() {
    return Object.keys(aebSelection.ids).filter(function (id) {
      return aebSelection.ids[id];
    }).sort();
  }

  function aebShownArtifactIds() {
    var hideAbsent = !!(artifactHideAbsent && artifactHideAbsent.checked);
    var out = [];
    (pages.artifacts.listedArtifacts() || []).forEach(function (art) {
      if (!art) return;
      if (hideAbsent && art.registryPresence === "absent") return;
      if (isValidArtifactId(art.id)) out.push(art.id);
    });
    return out.sort();
  }

  function aebSetSelection(ids) {
    var next = Object.create(null);
    (ids || []).forEach(function (id) {
      if (isValidArtifactId(id)) next[id] = true;
    });
    aebSelection.ids = next;
    pages.artifacts.renderArtifacts(pages.artifacts.listedArtifacts() || []);
    updateAebToolbar();
  }

  function aebToggleSelection(id, checked) {
    if (!isValidArtifactId(id)) return;
    if (checked) aebSelection.ids[id] = true;
    else delete aebSelection.ids[id];
    pages.artifacts.renderArtifacts(pages.artifacts.listedArtifacts() || []);
    updateAebToolbar();
  }

  function updateAebToolbar() {
    if (!aebToolbar) return;
    var count = aebSelectedIds().length;
    if (aebSelectedCountEl) {
      aebSelectedCountEl.textContent = "Selected: " + count;
    }
    var enabled = count > 0 && adminTokenHas();
    if (aebFillGapsBtn) aebFillGapsBtn.disabled = !enabled;
    if (aebRefreshBtn) aebRefreshBtn.disabled = !enabled;
    if (aebSelectAllBtn) {
      aebSelectAllBtn.textContent =
        "Select all shown (" + aebShownArtifactIds().length + ")";
    }
    if (aebToolbarStatus) {
      aebToolbarStatus.textContent = enabled
        ? "" : (count === 0
          ? "Select artifacts to complete missing evidence."
          : "Connect an admin token to run a batch.");
    }
  }

  function aebClearSelection() {
    aebStopPolling();
    aebSelection.ids = Object.create(null);
    aebSelection.preview = null;
    aebSelection.previewMode = null;
    aebSelection.batch = null;
    aebSelection.batchItems = null;
    aebSelection.idempotencyKey = null;
    aebSelection.submitted = false;
    pages.artifacts.renderArtifacts(pages.artifacts.listedArtifacts() || []);
    updateAebToolbar();
  }

  function aebSelectAllShown() {
    var shown = aebShownArtifactIds();
    var next = Object.create(null);
    shown.forEach(function (id) { next[id] = true; });
    aebSelection.ids = next;
    pages.artifacts.renderArtifacts(pages.artifacts.listedArtifacts() || []);
    updateAebToolbar();
  }

  function aebClearStatus() {
    if (aebStatus) aebStatus.innerHTML = "";
  }

  function aebRenderStatus(message, code) {
    if (!aebStatus) return;
    var html = '<div class="error-state"><p>' + escHtml(message) + "</p>";
    if (code) {
      html += "<p>Code: <code>" + escHtml(code) + "</code></p>";
    }
    html += "</div>";
    aebStatus.innerHTML = html;
  }

  function showAebPanel(mode, count) {
    if (artifactsList) artifactsList.className = "hidden";
    if (aebPanel) aebPanel.className = "";
    if (aebToolbar) aebToolbar.className = "aeb-toolbar hidden";
    if (aebPanelTitle) {
      aebPanelTitle.textContent = (mode === "refresh-crl-evidence"
        ? "Force refresh CRL evidence" : "Complete missing evidence") +
        " — " + count + " artifact" + (count === 1 ? "" : "s");
    }
    if (aebConfirmBtn) {
      aebConfirmBtn.textContent =
        "Start completion for " + count + " artifact" + (count === 1 ? "" : "s");
      aebConfirmBtn.disabled = true;
      aebConfirmBtn.className = "btn";
    }
    if (aebCancelBatchBtn) aebCancelBatchBtn.className = "btn btn-danger hidden";
    if (aebProgress) aebProgress.className = "detail-card hidden";
    if (aebProgressItems) aebProgressItems.className = "detail-card hidden";
    aebClearStatus();
  }

  function openAebPreview(mode) {
    if (mode !== "fill-gaps" && mode !== "refresh-crl-evidence") return;
    var ids = aebSelectedIds();
    if (ids.length === 0 || !adminTokenHas()) {
      updateAebToolbar();
      return;
    }
    var gen = nextAebGeneration();
    aebStopPolling();
    aebSelection.previewMode = mode;
    aebSelection.preview = null;
    aebSelection.batch = null;
    aebSelection.batchItems = null;
    aebSelection.idempotencyKey = null;
    aebSelection.submitted = false;
    showAebPanel(mode, ids.length);
    if (aebPreviewSummary) {
      aebPreviewSummary.innerHTML =
        '<div class="empty-state"><p>Computing plan&hellip;</p></div>';
    }
    if (aebPreviewItems) aebPreviewItems.innerHTML = "";
    aebClearStatus();
    adminFetchJSON("/api/v1/artifact-evidence-batches/preview", "POST", {
      mode: mode,
      artifactIds: ids,
    }).then(function (result) {
      if (!isAebCurrent(gen)) return;
      aebSelection.preview = result.data;
      renderAebPreview(result.data);
    }).catch(function (err) {
      if (!isAebCurrent(gen)) return;
      aebRenderStatus(err.message, err.code);
      if (aebConfirmBtn) aebConfirmBtn.disabled = true;
    });
  }

  function renderAebPreview(data) {
    if (!data || typeof data !== "object") {
      aebRenderStatus("Invalid plan response", "bad_response");
      return;
    }
    if (typeof data.planDigest !== "string" ||
        !AEB_SHA256_DIGEST_RE.test(data.planDigest)) {
      aebRenderStatus("Invalid plan digest", "bad_response");
      return;
    }
    if (data.batchBlockedReason) {
      aebRenderStatus(
        "This batch cannot run: " + aebBatchReasonCopy(data.batchBlockedReason),
        data.batchBlockedReason);
      if (aebConfirmBtn) aebConfirmBtn.disabled = true;
      return;
    }
    var summary = "";
    summary += "<p><strong>" + escHtml(String(data.eligibleCount)) +
      " eligible</strong>, " + escHtml(String(data.skippedCount)) +
      " skipped, " + escHtml(String(data.blockedCount)) + " blocked, " +
      escHtml(String(data.notFillableCount)) +
      " not fillable (of " + escHtml(String(data.selectedCount)) +
      " selected).</p>";
    var ops = data.operationCounts || {};
    summary += "<p>Planned operations: " +
      escHtml(String(ops.generateArtifactSbom || 0)) + " SBOM, " +
      escHtml(String(ops.scanArtifactVulnerabilities || 0)) + " vulnerability scan, " +
      escHtml(String(ops.attestCrlObservation || 0)) + " attest.</p>";
    if (data.mode === "refresh-crl-evidence") {
      summary += "<p class=\"obs-note\">Force refresh regenerates every CRL " +
        "observation and then attests it. Historical evidence is retained.</p>";
    }
    summary += "<p class=\"obs-note\">Provenance and vendor signatures are " +
      "never generated by CRL and cannot be completed by a batch.</p>";
    if (aebPreviewSummary) aebPreviewSummary.innerHTML = summary;

    var items = data.items || [];
    var html = "<h4 class=\"subheading\">Plan per artifact</h4>";
    if (!items.length) {
      html += "<p class=\"obs-note\">No artifacts in the plan.</p>";
    }
    html += "<table class=\"aeb-table\"><thead><tr><th>Artifact</th>" +
      "<th>Presence</th><th>Status</th><th>Steps</th></tr></thead><tbody>";
    items.forEach(function (item) {
      var steps = (item.steps || []).map(function (s) {
        return escHtml(batchStepLabel(s)) + ": " + escHtml(aebStepStatusLabel(s.status));
      }).join("<br>");
      var reason = item.reasonCode ? " (" + escHtml(item.reasonCode) + ")" : "";
      html += "<tr><td><code class=\"break-all\">" + escHtml(item.artifactId) +
        "</code><br><small>" + escHtml(item.repositoryUri || "") +
        "</small></td><td>" + escHtml(item.presence || "unknown") + "</td>" +
        "<td>" + escHtml(aebItemStatusLabel(item.itemStatus)) +
        escHtml(reason) + "</td><td>" + (steps ||
        '<span class="obs-note">&mdash;</span>') + "</td></tr>";
    });
    html += "</tbody></table>";
    aebPreviewItems.innerHTML = html;

    if (aebConfirmBtn) {
      aebConfirmBtn.disabled = false;
      aebConfirmBtn.textContent =
        "Start completion for " + data.selectedCount + " artifact" +
        (data.selectedCount === 1 ? "" : "s");
    }
  }

  function confirmAebBatch() {
    if (!aebSelection.preview || aebSelection.submitted) return;
    if (!adminTokenHas()) {
      aebRenderStatus("Admin token required", "admin_token_required");
      return;
    }
    var gen = aebSelection.generation;
    aebSelection.submitted = true;
    aebSelection.idempotencyKey =
      aebSelection.idempotencyKey || generateIdempotencyKey();
    if (aebConfirmBtn) aebConfirmBtn.disabled = true;
    aebClearStatus();
    adminFetchJSON("/api/v1/artifact-evidence-batches", "POST", {
      mode: aebSelection.preview.mode,
      artifactIds: aebSelectedIds(),
      planDigest: aebSelection.preview.planDigest,
    }, { idempotencyKey: aebSelection.idempotencyKey })
      .then(function (result) {
        if (!isAebCurrent(gen)) return;
        aebSelection.submitted = false;
        aebSelection.batch = result.data;
        if (result.data && AEB_ID_RE.test(result.data.batchId)) {
          aebStartPolling(result.data.batchId);
        } else {
          aebRenderStatus("Batch create returned an invalid id", "bad_response");
        }
      })
      .catch(function (err) {
        if (!isAebCurrent(gen)) return;
        aebSelection.submitted = false;
        aebRenderStatus(err.message, err.code);
        if (err.code === "batch_plan_changed") {
          if (aebConfirmBtn) aebConfirmBtn.disabled = true;
          if (aebPreviewSummary) {
            aebPreviewSummary.innerHTML = '<div class="error-state"><p>' +
              escHtml(aebBatchReasonCopy("batch_plan_changed")) +
              "</p><p>Close and re-select to re-preview.</p></div>";
          }
        } else if (aebConfirmBtn) {
          aebConfirmBtn.disabled = false;
        }
      });
  }

  function aebStartPolling(batchId) {
    aebStopPolling();
    if (aebConfirmBtn) aebConfirmBtn.className = "btn hidden";
    if (aebCancelBatchBtn) aebCancelBatchBtn.className = "btn btn-danger";
    var gen = aebSelection.generation;
    var ticks = 0;
    var timer = null;

    function stop() {
      if (timer) { clearTimeout(timer); timer = null; }
      aebSelection.polling = null;
    }

    function renderPartial(batch, items) {
      if (!isAebCurrent(gen)) return;
      if (batch) aebSelection.batch = batch;
      if (items) aebSelection.batchItems = items;
      renderAebProgress(
        aebSelection.batch, aebSelection.batchItems || []);
    }

    function poll() {
      if (!isAebCurrent(gen)) { stop(); return; }
      ticks += 1;
      var url = "/api/v1/artifact-evidence-batches/" +
        encodeURIComponent(batchId);
      Promise.all([fetchJSON(url), fetchJSON(url + "/items")])
        .then(function (results) {
          if (!isAebCurrent(gen)) return;
          aebSelection.batch = results[0];
          aebSelection.batchItems = results[1] ? results[1].items : [];
          renderAebProgress(aebSelection.batch, aebSelection.batchItems);
          var status = results[0] && results[0].status;
          var terminal = AEB_TERMINAL_STATUSES.indexOf(status) !== -1;
          if (terminal) {
            stop();
            aebOnBatchTerminal(status);
            return;
          }
          if (ticks > 600) {
            stop();
            aebRenderStatus(
              "Status unknown after repeated polls; reload the page to refresh.",
              "poll_timeout");
            return;
          }
          timer = setTimeout(poll, 2000);
        })
        .catch(function () {
          if (!isAebCurrent(gen)) return;
          if (ticks > 600) {
            stop();
            aebRenderStatus(
              "Status unknown after repeated polls; reload the page to refresh.",
              "poll_timeout");
            return;
          }
          timer = setTimeout(poll, 2000);
        });
    }

    aebSelection.polling = { stop: stop };
    renderPartial();
    poll();
  }

  function aebOnBatchTerminal(status) {
    if (aebCancelBatchBtn) aebCancelBatchBtn.className = "btn btn-danger hidden";
    if (aebConfirmBtn) aebConfirmBtn.className = "btn hidden";
    if (aebStatus) {
      aebStatus.innerHTML = "";
    }
    renderAebProgress(aebSelection.batch, aebSelection.batchItems || []);
  }

  function renderAebProgress(batch, items) {
    if (!batch) return;
    if (aebProgress) aebProgress.className = "detail-card";
    var c = (batch.counts || {});
    var html = "<p><strong>Status:</strong> " +
      escHtml(aebBatchStatusLabel(batch.status)) + "</p>";
    html += "<p>Total: " + escHtml(String(c.total || 0)) +
      " &middot; Succeeded: " + escHtml(String(c.succeeded || 0)) +
      " &middot; Partial: " + escHtml(String(c.partial || 0)) +
      " &middot; Running: " + escHtml(String(c.running || 0)) +
      " &middot; Queued: " + escHtml(String(c.queued || 0)) +
      " &middot; Skipped: " + escHtml(String(c.skipped || 0)) +
      " &middot; Blocked: " + escHtml(String(c.blocked || 0)) +
      " &middot; Failed: " + escHtml(String(c.failed || 0)) +
      " &middot; Cancelled: " + escHtml(String(c.cancelled || 0)) + "</p>";
    if (batch.cancelRequestedAt) {
      html += "<p class=\"obs-note\">Cancel requested. Queued operations are " +
        "being cancelled; running ones complete; already-succeeded evidence " +
        "is kept.</p>";
    }
    if (aebProgress) aebProgress.innerHTML = html;

    if (aebProgressItems) aebProgressItems.className = "detail-card";
    var itemsHtml = "<h4 class=\"subheading\">Batch progress</h4>";
    if (!items || !items.length) {
      itemsHtml += "<p class=\"obs-note\">No items yet.</p>";
    } else {
      itemsHtml += "<table class=\"aeb-table\"><thead><tr>" +
        "<th>Artifact</th><th>Status</th><th>Steps</th></tr></thead><tbody>";
      items.forEach(function (item) {
        var reason = item.reasonCode ? " (" + escHtml(item.reasonCode) + ")" : "";
        var stepHtml = (item.steps || []).map(function (s) {
          var op = s.links && s.links.operation
            ? " <a href=\"" + escHtml(s.links.operation) + "\" " +
              "class=\"op-link\">op</a>" : "";
          return escHtml(batchStepLabel(s)) + ": " +
            escHtml(aebStepStatusLabel(s.status)) + op;
        }).join("<br>");
        itemsHtml += "<tr><td><code class=\"break-all\">" +
          escHtml(item.artifactId) + "</code></td><td>" +
          escHtml(aebItemStatusLabel(item.status)) + escHtml(reason) +
          "</td><td>" + (stepHtml || '<span class="obs-note">&mdash;</span>') +
          "</td></tr>";
      });
      itemsHtml += "</tbody></table>";
    }
    if (aebProgressItems) aebProgressItems.innerHTML = itemsHtml;
  }

  function cancelAebBatch() {
    if (!aebSelection.batch || !AEB_ID_RE.test(aebSelection.batch.id)) return;
    var gen = aebSelection.generation;
    adminFetchJSON("/api/v1/artifact-evidence-batches/" +
      encodeURIComponent(aebSelection.batch.id) + "/cancel", "POST", {})
      .then(function () {
        // The ongoing poll reflects the cancelling state.
      })
      .catch(function (err) {
        if (isAebCurrent(gen)) aebRenderStatus(err.message, err.code);
      });
  }

  function closeAebPanel() {
    aebStopPolling();
    nextAebGeneration();
    aebSelection.preview = null;
    aebSelection.previewMode = null;
    aebSelection.batch = null;
    aebSelection.batchItems = null;
    aebSelection.submitted = false;
    if (aebPanel) aebPanel.className = "hidden";
    if (artifactsList) artifactsList.className = "card-list";
    if (aebToolbar) aebToolbar.className = "aeb-toolbar";
    updateAebToolbar();
  }

  // Restore a unique active Batch when entering/reloading the Artifacts page
  // (AEB-SR-04).  The server is the single source of truth: we query the Batch
  // list, and only when exactly one queued/planning/running/cancelling Batch
  // exists do we restore its detail, items, progress and cancel button with a
  // bounded poll.  The callbacks are generation-bound so a stale restore can
  // never pollute a newer selection/preview, and every timer is released on a
  // terminal state, close, navigation or timeout.
  function aebRestoreActiveBatch() {
    if (!adminTokenHas()) return;
    var gen = nextAebGeneration();
    aebStopPolling();
    fetchJSON("/api/v1/artifact-evidence-batches")
      .then(function (list) {
        if (!isAebCurrent(gen)) return;
        var active = [];
        (list.items || []).forEach(function (b) {
          if (b && ["queued", "planning", "running", "cancelling"]
              .indexOf(b.status) !== -1) {
            active.push(b);
          }
        });
        if (active.length !== 1) return; // none or ambiguous — never guess
        var bid = active[0].id;
        if (!AEB_ID_RE.test(bid)) return;
        aebSelection.preview = null;
        aebSelection.previewMode = null;
        aebSelection.batch = null;
        aebSelection.batchItems = null;
        aebSelection.idempotencyKey = null;
        aebSelection.submitted = false;
        if (artifactsList) artifactsList.className = "hidden";
        if (aebPanel) aebPanel.className = "";
        if (aebToolbar) aebToolbar.className = "aeb-toolbar hidden";
        if (aebPanelTitle) {
          aebPanelTitle.textContent = "Active batch (restored from server)";
        }
        if (aebConfirmBtn) aebConfirmBtn.className = "btn hidden";
        aebStartPolling(bid);
      })
      .catch(function () {
        // List not reachable / no batch — leave the Artifacts list visible.
      });
  }

  function wireAebEvents() {
    if (!aebToolbar) return;
    if (aebSelectAllBtn) aebSelectAllBtn.addEventListener("click", aebSelectAllShown);
    if (aebClearBtn) aebClearBtn.addEventListener("click", aebClearSelection);
    if (aebFillGapsBtn) aebFillGapsBtn.addEventListener("click", function () {
      openAebPreview("fill-gaps");
    });
    if (aebRefreshBtn) aebRefreshBtn.addEventListener("click", function () {
      openAebPreview("refresh-crl-evidence");
    });
    if (aebConfirmBtn) aebConfirmBtn.addEventListener("click", confirmAebBatch);
    if (aebCancelBatchBtn) aebCancelBatchBtn.addEventListener("click", cancelAebBatch);
    if (aebPanelClose) aebPanelClose.addEventListener("click", closeAebPanel);
    if (artifactsList && artifactsList.addEventListener) {
      artifactsList.addEventListener("change", function (e) {
        var t = e.target;
        if (!t || !t.getAttribute || t.getAttribute("data-aeb-check") === null) return;
        var id = t.getAttribute("data-aeb-check");
        aebToggleSelection(id, !!t.checked);
      });
    }
    // Filter changes clear the selection (a different set of cards is shown);
    // sorting changes alone would retain it.
    if (artifactSearch && artifactSearch.addEventListener) {
      artifactSearch.addEventListener("input", aebClearSelection);
    }
    if (artifactHideAbsent && artifactHideAbsent.addEventListener) {
      artifactHideAbsent.addEventListener("change", aebClearSelection);
    }
  }

  wireAebEvents();
  updateAebToolbar();


  function leaveBatchView() {
    aebStopPolling();
    nextAebGeneration();
  }

  function aebIsPolling() { return !!aebSelection.polling; }
  function aebGeneration() { return aebSelection.generation; }

  return {
    aebClearSelection, aebGeneration, aebIsPolling, aebRestoreActiveBatch,
    aebSelectAllShown, aebSelectedIds, aebSelectionHas, aebSetSelection,
    aebShownArtifactIds, aebToggleSelection, cancelAebBatch, closeAebPanel,
    confirmAebBatch, leaveBatchView, openAebPreview, renderAebPreview,
    renderAebProgress, updateAebToolbar
  };
};
