/**
 * Cyber Supply Chain Security — UI Controller (Slice 4)
 *
 * Zero dependencies.  No npm, no CDN, no frameworks.
 * Applications / Revisions / Builds / Artifacts / Sync Status / Data Quality /
 * Evidence / Trust read-only pages.
 */
(function () {
  "use strict";

  var crlCore = window.CRLAppCore;
  if (!crlCore) {
    throw new Error("CRLAppCore is not loaded");
  }
  var safeExternalUrl = crlCore.safeExternalUrl;
  var escHtml = crlCore.escHtml;
  var extLink = crlCore.extLink;
  var formatBytes = crlCore.formatBytes;
  var badge = crlCore.badge;
  var signatureProfileLabel = crlCore.signatureProfileLabel;
  var signatureBadgeClass = crlCore.signatureBadgeClass;
  var signatureBadge = crlCore.signatureBadge;
  var isOperationTerminal = crlCore.isOperationTerminal;
  var isOperationActive = crlCore.isOperationActive;
  var validateOperationSelfLink = crlCore.validateOperationSelfLink;
  var operationStatusBadgeClass = crlCore.operationStatusBadgeClass;
  var operationStatusLabel = crlCore.operationStatusLabel;
  var operationErrorCopy = crlCore.operationErrorCopy;
  var crlObservationSummary = crlCore.crlObservationSummary;
  var crlObservationAttestationLine = crlCore.crlObservationAttestationLine;
  var crlObservationAttestationCopy = crlCore.crlObservationAttestationCopy;
  var evidenceLevelClass = crlCore.evidenceLevelClass;
  var pathStatusClass = crlCore.pathStatusClass;
  var statusBadgeClassEvidence = crlCore.statusBadgeClassEvidence;
  var statusBadgeClassTrust = crlCore.statusBadgeClassTrust;
  var _predicateLabel = crlCore._predicateLabel;
  var linkStatusBadgeClass = crlCore.linkStatusBadgeClass;
  var linkSourceLabel = crlCore.linkSourceLabel;
  var shortDigest = crlCore.shortDigest;
  var RULE_KIND_OPTIONS = crlCore.RULE_KIND_OPTIONS;
  var ruleKindFields = crlCore.ruleKindFields;
  var ruleFieldOptions = crlCore.ruleFieldOptions;
  var ruleFieldLabel = crlCore.ruleFieldLabel;
  var emptyRuleForKind = crlCore.emptyRuleForKind;
  var normalizeRuleForForm = crlCore.normalizeRuleForForm;
  var ruleToSubmit = crlCore.ruleToSubmit;
  var validateRulesClient = crlCore.validateRulesClient;
  var renderRuleEditor = crlCore.renderRuleEditor;
  var serializeRulesForSubmit = crlCore.serializeRulesForSubmit;
  var renderDependencyWarning = crlCore.renderDependencyWarning;
  var isValidArtifactId = crlCore.isValidArtifactId;
  var isValidOperationId = crlCore.isValidOperationId;
  var applicationLabel = crlCore.applicationLabel;
  var isSimpleApplicationSlug = crlCore.isSimpleApplicationSlug;
  var managementErrorText = crlCore.managementErrorText;
  var aebItemStatusLabel = crlCore.aebItemStatusLabel;
  var aebStepStatusLabel = crlCore.aebStepStatusLabel;
  var aebBatchStatusLabel = crlCore.aebBatchStatusLabel;
  var aebBatchReasonCopy = crlCore.aebBatchReasonCopy;
  var policyDecisionBadge = crlCore.policyDecisionBadge;
  var policyDecisionCopy = crlCore.policyDecisionCopy;

  // ---- DOM refs ---------------------------------------------------------

  var healthText = document.getElementById("health-text");
  var healthIndicator = document.querySelector(".status-indicator");
  var summaryGrid = document.getElementById("summary-grid");
  var emptyState = document.getElementById("empty-state");
  var errorState = document.getElementById("error-state");
  var errorMessage = document.getElementById("error-message");

  // Views.
  var viewDashboard = document.getElementById("view-dashboard");
  var viewApplications = document.getElementById("view-applications");
  var viewRepositories = document.getElementById("view-repositories");
  var viewRevisions = document.getElementById("view-revisions");
  var viewArtifacts = document.getElementById("view-artifacts");
  var viewBuilds = document.getElementById("view-builds");
  var viewSyncStatus = document.getElementById("view-sync-status");
  var viewDataQuality = document.getElementById("view-data-quality");
  var viewEvidence = document.getElementById("view-evidence");
  var viewTrust = document.getElementById("view-trust");
  var viewSourceLinks = document.getElementById("view-source-links");
  var viewPolicy = document.getElementById("view-policy");
  var viewTrustedVendors = document.getElementById("view-trusted-vendors");

  // Lists.
  var applicationsList = document.getElementById("applications-list");
  var applicationCreateForm = document.getElementById("application-create-form");
  var applicationCreateSlug = document.getElementById("application-create-slug");
  var applicationWriteStatus = document.getElementById("application-write-status");
  var repositoriesList = document.getElementById("repositories-list");
  var repositoryFilterUri = document.getElementById("repository-filter-uri");
  var repositoryFilterPath = document.getElementById("repository-filter-path");
  var repositoryFilterApplication = document.getElementById("repository-filter-application");
  var repositoryFilterStatus = document.getElementById("repository-filter-status");
  var repositoryLimit = document.getElementById("repository-limit");
  var repositoryFilterApply = document.getElementById("repository-filter-apply");
  var repositoryFilterReset = document.getElementById("repository-filter-reset");
  var repositoryWriteStatus = document.getElementById("repository-write-status");
  var repositoryPrev = document.getElementById("repository-prev");
  var repositoryNext = document.getElementById("repository-next");
  var repositoryPageInfo = document.getElementById("repository-page-info");
  var revisionsList = document.getElementById("revisions-list");
  var artifactsList = document.getElementById("artifacts-list");
  var artifactSearch = document.getElementById("artifact-search");
  var artifactHideAbsent = document.getElementById("artifact-hide-absent");
  var buildsList = document.getElementById("builds-list");
  var syncStatusList = document.getElementById("sync-status-list");
  var dqIssuesList = document.getElementById("dq-issues-list");
  var evidenceList = document.getElementById("evidence-list");
  var trustList = document.getElementById("trust-list");
  var sourceLinksList = document.getElementById("source-links-list");
  var policyMeta = document.getElementById("policy-meta");
  var policyList = document.getElementById("policy-list");
  var trustedVendorsList = document.getElementById("trusted-vendors-list");

  var artifactEvidencePanel = document.getElementById("artifact-evidence-panel");
  var artifactEvidenceBack = document.getElementById("artifact-evidence-back");
  var artifactEvidenceTitle = document.getElementById("artifact-evidence-title");
  var artifactEvidenceIdentity = document.getElementById("artifact-evidence-identity");
  var artifactEvidenceScope = document.getElementById("artifact-evidence-scope");
  var artifactEvidenceGaps = document.getElementById("artifact-evidence-gaps");
  var artifactEvidencePerEvidence = document.getElementById("artifact-evidence-per-evidence");
  var artifactEvidenceOperations = document.getElementById("artifact-evidence-operations");
  var artifactEvidenceStatus = document.getElementById("artifact-evidence-status");

  // External-Origin Phase 6: Origin path detail panel (read-only).
  var artifactOriginPathsPanel = document.getElementById("artifact-origin-paths-panel");
  var artifactOriginPathsBack = document.getElementById("artifact-origin-paths-back");
  var artifactOriginPathsTitle = document.getElementById("artifact-origin-paths-title");
  var artifactOriginPathsSummary = document.getElementById("artifact-origin-paths-summary");
  var artifactOriginPathsList = document.getElementById("artifact-origin-paths-list");

  // Search inputs.
  var revisionSearch = document.getElementById("revision-search");
  var artifactSearch = document.getElementById("artifact-search");
  var buildSearch = document.getElementById("build-search");
  var dqSearch = document.getElementById("dq-search");
  var evidenceSearch = document.getElementById("evidence-search");
  var trustSearch = document.getElementById("trust-search");
  var sourceLinksSearch = document.getElementById("source-links-search");
  var policySearch = document.getElementById("policy-search");

  // Phase G4: admin token bar + management panels.
  var adminTokenInput = document.getElementById("admin-token-input");
  var adminTokenPersist = document.getElementById("admin-token-persist");
  var adminTokenSetButton = document.getElementById("admin-token-set");
  var adminTokenClearButton = document.getElementById("admin-token-clear");
  var adminTokenStatus = document.getElementById("admin-token-status");




  // ---- fetch helpers ----------------------------------------------------

  function fetchJSON(url) {
    return fetch(url, { cache: "no-store" }).then(function (res) {
      if (!res.ok) {
        throw new Error("HTTP " + res.status + " from " + url);
      }
      return res.json();
    });
  }

  // ---- Phase G4: admin token session ------------------------------------
  //
  // The token lives only in JavaScript memory by default.  A fixed
  // sessionStorage key may optionally persist it for the lifetime of the
  // tab; localStorage/cookies/IndexedDB/URL/history/hidden inputs/DOM
  // attributes are never used.  The token is never written into JSON bodies,
  // idempotency keys, query strings or logs, and is never echoed back into
  // the DOM.

  var ADMIN_TOKEN_STORAGE_KEY = "crl.adminToken.v1";
  var adminTokenStore = { token: "", persist: false };

  function adminTokenHas() {
    return typeof adminTokenStore.token === "string" && adminTokenStore.token.length > 0;
  }

  function setAdminTokenSession(token, persist) {
    adminTokenStore.token = typeof token === "string" ? token : "";
    adminTokenStore.persist = !!persist;
    if (typeof sessionStorage !== "undefined") {
      try {
        if (adminTokenStore.persist && adminTokenStore.token) {
          sessionStorage.setItem(ADMIN_TOKEN_STORAGE_KEY, adminTokenStore.token);
        } else {
          sessionStorage.removeItem(ADMIN_TOKEN_STORAGE_KEY);
        }
      } catch (e) { /* storage unavailable — memory only */ }
    }
    pevTokenEpoch += 1;
    if (assessmentReadState && assessmentCurrent(assessmentReadState)) {
      openArtifactEvidenceCompletion(assessmentReadState.artifactId);
    }
  }

  function clearAdminTokenSession() {
    setAdminTokenSession("", false);
  }

  function adminTokenRestore() {
    if (typeof sessionStorage === "undefined") return;
    var stored = null;
    try {
      stored = sessionStorage.getItem(ADMIN_TOKEN_STORAGE_KEY);
    } catch (e) { stored = null; }
    if (stored) {
      adminTokenStore.token = stored;
      adminTokenStore.persist = true;
    }
  }

  // Shared write helper for every Phase G4 management Operation.  The body,
  // method and error handling are centralized so no button ever hand-builds
  // headers or duplicates error mapping.  Errors carry a stable server
  // error.code and a sanitized message; the token is never included.
  function adminFetchJSON(url, method, bodyObj, opts) {
    opts = opts || {};
    var token = opts.token !== undefined ? opts.token : adminTokenStore.token;
    var headers = { "Content-Type": "application/json" };
    if (opts.idempotencyKey) {
      headers["Idempotency-Key"] = opts.idempotencyKey;
    }
    if (token) {
      headers["X-CRL-Admin-Token"] = token;
    }
    var init = {
      method: method,
      headers: headers,
      credentials: "omit",
      cache: "no-store",
    };
    if (bodyObj !== undefined) {
      init.body = JSON.stringify(bodyObj);
    }
    return fetch(url, init).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        if (text) {
          try { data = JSON.parse(text); } catch (e) { data = null; }
        }
        return { status: res.status, ok: res.ok, data: data };
      });
    }).then(function (result) {
      if (!result.ok) {
        var errBody = (result.data && result.data.error) || {};
        var err = new Error(
          errBody.message || ("HTTP " + result.status + " from " + url)
        );
        err.code = errBody.code || ("http_" + result.status);
        err.status = result.status;
        throw err;
      }
      return result;
    });
  }

  // ---- Phase G4: Operation submission + polling -------------------------
  //
  // Every fresh, explicit save generates a new bounded idempotency key via
  // crypto.randomUUID()/getRandomValues (never Math.random()).  A Retry after
  // an uncertain network result reuses the SAME key and the same canonical
  // payload; only after the user actually edits the form is a new key
  // generated.  Polling only ever follows the fixed relative Operation self
  // link, with a single bounded timer.

  function generateIdempotencyKey() {
    var c = (typeof window !== "undefined" && window.crypto)
      ? window.crypto
      : (typeof crypto !== "undefined" ? crypto : null);
    if (c && typeof c.randomUUID === "function") {
      return c.randomUUID();
    }
    if (c && typeof c.getRandomValues === "function") {
      var bytes = new Uint8Array(16);
      c.getRandomValues(bytes);
      var hex = "";
      for (var i = 0; i < bytes.length; i++) {
        hex += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
      }
      return hex;
    }
    throw new Error("crypto.randomUUID/getRandomValues is not available");
  }

  // Render one Operation's status summary (all external text escaped).
  function renderOperationStatus(op) {
    if (!op) return "";
    var html = '<div class="operation-status"><div class="detail-card">';
    html += "<h3>Operation " + escHtml(op.status ? operationStatusLabel(op.status) : "—");
    html += " " + badge(op.status || "unknown", operationStatusBadgeClass(op.status)) + "</h3>";
    html += "<dl>";
    if (op.id) html += "<dt>Operation ID</dt><dd><code>" + escHtml(op.id) + "</code></dd>";
    if (op.operationType) html += "<dt>Type</dt><dd>" + escHtml(op.operationType) + "</dd>";
    if (op.createdAt) html += "<dt>Created</dt><dd>" + escHtml(op.createdAt) + "</dd>";
    if (op.finishedAt) html += "<dt>Finished</dt><dd>" + escHtml(op.finishedAt) + "</dd>";
    if (op.error && op.error.code) {
      html += "<dt>Error Code</dt><dd><code>" + escHtml(op.error.code) + "</code></dd>";
    }
    if (op.error && op.error.message) {
      html += "<dt>Error</dt><dd>" + escHtml(op.error.message) + "</dd>";
    }
    if (op.error && op.error.code) {
      var explanation = operationErrorCopy(op.error.code);
      if (explanation) {
        html += "<dt>Guidance</dt><dd class='obs-note'>" + escHtml(explanation) + "</dd>";
      }
    }
    html += "</dl></div></div>";
    return html;
  }

  // Bounded polling over a fixed relative self link.  Returns a stop()
  // function; a single timer drives the loop (2s interval, at most 60 polls).
  function startOperationPolling(selfLink, handlers) {
    handlers = handlers || {};
    var stopped = false;
    var timer = null;
    var pollCount = 0;
    var MAX_POLLS = 60;
    var INTERVAL_MS = 2000;

    function scheduleNext() {
      if (stopped) return;
      timer = setTimeout(tick, INTERVAL_MS);
    }

    function tick() {
      if (stopped) return;
      if (pollCount >= MAX_POLLS) {
        if (handlers.onTimeout) handlers.onTimeout();
        return;
      }
      pollCount += 1;
      fetchJSON(selfLink).then(function (op) {
        if (stopped) return;
        if (handlers.onUpdate) handlers.onUpdate(op);
        if (isOperationTerminal(op.status)) {
          if (handlers.onDone) handlers.onDone(op);
          stopped = true;
          return;
        }
        scheduleNext();
      }).catch(function () {
        if (stopped) return;
        scheduleNext();
      });
    }

    if (!validateOperationSelfLink(selfLink)) {
      if (handlers.onInvalid) handlers.onInvalid();
      return { stop: function () { stopped = true; } };
    }
    tick();
    return {
      stop: function () {
        stopped = true;
        if (timer) { clearTimeout(timer); timer = null; }
      },
    };
  }

  // Submit one Operation and return the operation + idempotency key used.
  // A fresh key is generated for each new explicit save; callers that retry
  // reuse the SAME key by passing it back in.
  function submitOperation(payload, opts) {
    opts = opts || {};
    var key = opts.idempotencyKey || generateIdempotencyKey();
    return adminFetchJSON("/api/v1/operations", "POST", payload, {
      idempotencyKey: key,
    }).then(function (result) {
      return { operation: result.data, status: result.status, idempotencyKey: key };
    });
  }

  // ---- Phase G4: rule builder (pure helpers + rendering) ----------------
  //
  // Only the Phase F four rule kinds are supported.  The form uses the
  // camelCase API field names (contract §7.2); the server normalises them to
  // the canonical snake_case form on submission.  Switching the kind clears
  // the fields that do not belong to the new kind so stale fields are never
  // silently submitted.

  // ---- health check -----------------------------------------------------

  function updateHealth() {
    fetchJSON("/api/v1/healthz")
      .then(function (data) {
        var ok = data.status === "ok";
        healthIndicator.className = "status-indicator " + (ok ? "ok" : "error");
        healthText.textContent = ok
          ? "Platform healthy (" + (data.version || "unknown") + ")"
          : "Platform degraded — check database";
        hideError();
      })
      .catch(function (err) {
        healthIndicator.className = "status-indicator error";
        healthText.textContent = "Cannot reach platform API";
        showError("Failed to connect to the control plane API: " + err.message);
      });
  }

  // ---- summary ----------------------------------------------------------

  function updateSummary() {
    fetchJSON("/api/v1/summary")
      .then(function (data) {
        renderSummary(data);
        hideError();
      })
      .catch(function (err) {
        showError("Failed to load summary: " + err.message);
      });
  }

  function renderSummary(data) {
    var cards = summaryGrid.querySelectorAll(".summary-card");
    var values = [
      data.applications,
      data.revisions,
      data.buildRuns,
      data.artifacts,
      data.evidenceRecords,
      data.operations
        ? data.operations.queued +
          data.operations.running +
          data.operations.succeeded +
          data.operations.failed
        : 0,
    ];

    for (var i = 0; i < cards.length && i < values.length; i++) {
      var valEl = cards[i].querySelector(".value");
      valEl.textContent = String(values[i]);
      valEl.classList.remove("skeleton");
    }

    var total = values.reduce(function (a, b) { return a + b; }, 0);
    if (total === 0) {
      emptyState.classList.remove("hidden");
    } else {
      emptyState.classList.add("hidden");
    }
  }

  // ---- navigation -------------------------------------------------------

  var currentView = viewDashboard;
  var navLinks = {
    dashboard: document.querySelector(".nav-dashboard"),
    applications: document.querySelector(".nav-applications"),
    repositories: document.querySelector(".nav-repositories"),
    artifacts: document.querySelector(".nav-artifacts"),
    revisions: document.querySelector(".nav-revisions"),
    builds: document.querySelector(".nav-builds"),
    syncStatus: document.querySelector(".nav-sync-status"),
    dataQuality: document.querySelector(".nav-data-quality"),
    evidence: document.querySelector(".nav-evidence"),
    trust: document.querySelector(".nav-trust"),
    sourceLinks: document.querySelector(".nav-source-links"),
    policy: document.querySelector(".nav-policy"),
    trustedVendors: document.querySelector(".nav-trusted-vendors"),
  };

  function showView(view) {
    if (currentView) currentView.classList.add("hidden");
    view.classList.remove("hidden");
    currentView = view;

    Object.keys(navLinks).forEach(function (key) {
      var link = navLinks[key];
      if (link) link.classList.remove("active");
    });
    var vid = view.id;
    if (vid === "view-dashboard" && navLinks.dashboard) navLinks.dashboard.classList.add("active");
    if (vid === "view-applications" && navLinks.applications) navLinks.applications.classList.add("active");
    if (vid === "view-repositories" && navLinks.repositories) navLinks.repositories.classList.add("active");
    if (vid === "view-artifacts" && navLinks.artifacts) navLinks.artifacts.classList.add("active");
    if (vid === "view-revisions" && navLinks.revisions) navLinks.revisions.classList.add("active");
    if (vid === "view-builds" && navLinks.builds) navLinks.builds.classList.add("active");
    if (vid === "view-sync-status" && navLinks.syncStatus) navLinks.syncStatus.classList.add("active");
    if (vid === "view-data-quality" && navLinks.dataQuality) navLinks.dataQuality.classList.add("active");
    if (vid === "view-evidence" && navLinks.evidence) navLinks.evidence.classList.add("active");
    if (vid === "view-trust" && navLinks.trust) navLinks.trust.classList.add("active");
    if (vid === "view-source-links" && navLinks.sourceLinks) navLinks.sourceLinks.classList.add("active");
    if (vid === "view-policy" && navLinks.policy) navLinks.policy.classList.add("active");
    if (vid === "view-trusted-vendors" && navLinks.trustedVendors) navLinks.trustedVendors.classList.add("active");

    // AEB-RR-03: leaving the Artifacts page must stop the Batch poller and
    // invalidate its callbacks (the hidden page must not keep requesting Batch
    // detail/items); returning re-establishes a single poller from the server.
    if (vid === "view-artifacts") {
      aebRestoreActiveBatch();
    } else {
      if (assessmentReadState) {
        assessmentReadState = null;
        assessmentView.artifactId = null;
        nextAssessmentGeneration();
        artifactEvidencePanel.className = "hidden";
        artifactsList.className = "";
      }
      clearTimeout(artifactTimer);
      artifactListGeneration++;
      if (artifactsListPending) {
        artifactsListPending = false;
        artifactsCache = [];
      }
      clearAssessmentSummaries();
      aebStopPolling();
      nextAebGeneration();
    }
  }

  if (navLinks.dashboard) {
    navLinks.dashboard.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewDashboard);
    });
  }
  if (navLinks.applications) {
    navLinks.applications.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewApplications); loadApplications();
    });
  }
  if (navLinks.repositories) {
    navLinks.repositories.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewRepositories);
      loadApplications().then(function () { loadRepositories(); });
    });
  }
  if (navLinks.revisions) {
    navLinks.revisions.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewRevisions); loadRevisions();
    });
  }
  if (navLinks.artifacts) {
    navLinks.artifacts.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewArtifacts); loadArtifacts();
      // AEB-SR-04/RR-03: showView() restores a unique active Batch (detail /
      // progress / cancel) so a refresh or re-entry can keep following it.
    });
  }
  if (navLinks.builds) {
    navLinks.builds.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewBuilds); loadBuilds();
    });
  }
  if (navLinks.syncStatus) {
    navLinks.syncStatus.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewSyncStatus); loadSyncStatus();
    });
  }
  if (navLinks.dataQuality) {
    navLinks.dataQuality.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewDataQuality); loadDataQuality();
    });
  }
  if (navLinks.evidence) {
    navLinks.evidence.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewEvidence); loadEvidence();
    });
  }
  if (navLinks.trust) {
    navLinks.trust.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewTrust); loadTrust();
    });
  }
  if (navLinks.sourceLinks) {
    navLinks.sourceLinks.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewSourceLinks); loadSourceLinks();
    });
  }
  if (navLinks.policy) {
    navLinks.policy.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewPolicy); loadPolicy();
    });
  }
  if (navLinks.trustedVendors) {
    navLinks.trustedVendors.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewTrustedVendors); loadTrustedVendors();
    });
  }

  // ---- applications + repositories management ---------------------------

  var applicationsCache = [];
  var managementIntents = Object.create(null);
  var repositoriesState = {
    items: [],
    limit: 200,
    offset: 0,
    filters: { uri: "", path: "", application: "", status: "" },
  };

  function setStatusLine(el, message, kind) {
    if (!el) return;
    el.textContent = message || "";
    el.className = "status-line" + (kind ? " status-line-" + kind : "");
  }

  function readAPIJSON(url) {
    return adminFetchJSON(url, "GET", undefined, { token: "" })
      .then(function (result) { return result.data; });
  }

  function refreshApplicationOptions() {
    if (!repositoryFilterApplication) return;
    var selected = repositoryFilterApplication.value;
    var seen = Object.create(null);
    seen.default = true;
    var slugs = ["default"];
    applicationsCache.forEach(function (app) {
      if (app && app.slug && !seen[app.slug]) {
        seen[app.slug] = true;
        slugs.push(app.slug);
      }
    });
    var html = '<option value="">All applications</option>';
    slugs.forEach(function (slug) {
      html += '<option value="' + escHtml(slug) + '"' +
        (slug === selected ? " selected" : "") + ">" +
        escHtml(applicationLabel(slug)) + '</option>';
    });
    repositoryFilterApplication.innerHTML = html;
    if (selected && slugs.indexOf(selected) === -1) {
      repositoryFilterApplication.value = "";
      repositoriesState.filters.application = "";
    }
  }

  function refreshManagementData() {
    loadApplications();
    if (currentView === viewRepositories) loadRepositories();
  }

  function trackManagementOperation(op, statusEl, refresh) {
    if (!op || !op.links || !op.links.self) {
      setStatusLine(statusEl, "The server did not return an operation to track.", "error");
      refresh();
      return;
    }
    setStatusLine(
      statusEl,
      "Queued " + (op.operationType || "operation") +
        ". It will run after earlier management operations.",
      "info");
    startOperationPolling(op.links.self, {
      onDone: function (detail) {
        if (detail.status === "succeeded") {
          setStatusLine(statusEl, "Succeeded: " + (detail.operationType || op.operationType) + ".", "ok");
        } else {
          setStatusLine(statusEl, "Failed (" + detail.status + "): " + managementErrorText({
            code: detail.error && detail.error.code,
            message: detail.error && detail.error.message,
          }), "error");
        }
        refresh();
      },
      onTimeout: function () {
        setStatusLine(statusEl, "The operation is still queued or running. Refresh to check again.", "info");
      },
      onInvalid: function () {
        setStatusLine(statusEl, "The operation was queued, but its status link is invalid.", "error");
      },
    });
    refresh();
  }

  function submitManagementAction(actionKey, payload, statusEl, refresh) {
    if (!adminTokenHas()) {
      setStatusLine(statusEl, "Admin token required. Connect in the Admin Token bar.", "error");
      return Promise.resolve(false);
    }
    var fingerprint = JSON.stringify(payload);
    var intent = managementIntents[actionKey];
    if (!intent || intent.fingerprint !== fingerprint) {
      intent = { key: generateIdempotencyKey(), fingerprint: fingerprint };
      managementIntents[actionKey] = intent;
    }
    var body = {};
    Object.keys(payload).forEach(function (key) { body[key] = payload[key]; });
    body.idempotencyKey = intent.key;
    setStatusLine(statusEl, "Submitting\u2026", "info");
    return adminFetchJSON("/api/v1/operations", "POST", body, {
      idempotencyKey: intent.key,
    }).then(function (result) {
      delete managementIntents[actionKey];
      var data = result.data || {};
      if (data.changed === false) {
        setStatusLine(statusEl, "No change \u2014 the requested state already matches.", "info");
        refresh();
        return true;
      }
      trackManagementOperation(data, statusEl, refresh);
      return true;
    }).catch(function (err) {
      if (err && err.status) delete managementIntents[actionKey];
      setStatusLine(statusEl, managementErrorText(err), "error");
      return false;
    });
  }

  function loadApplications() {
    applicationsList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    return readAPIJSON("/api/v1/applications")
      .then(function (data) { renderApplications(data.applications || []); })
      .catch(function (err) {
        applicationsList.innerHTML =
          '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
      });
  }

  function renderApplications(apps) {
    var seenSlugs = Object.create(null);
    var uniqueApps = [];
    apps.forEach(function (app) {
      if (!app || typeof app.slug !== "string") return;
      if (seenSlugs[app.slug]) return;
      seenSlugs[app.slug] = true;
      uniqueApps.push(app);
    });
    var orderedApps = [];
    var defaultApp = null;
    uniqueApps.forEach(function (app) {
      if (app.slug === "default" && defaultApp === null) {
        defaultApp = app;
      } else {
        orderedApps.push(app);
      }
    });
    if (defaultApp !== null) orderedApps.unshift(defaultApp);
    apps = orderedApps;
    applicationsCache = apps.slice();
    refreshApplicationOptions();

    if (!apps.length) {
      applicationsList.innerHTML =
        '<div class="empty-state"><h3>No Applications</h3><p>Create an application to group OCI repositories.</p></div>';
      return;
    }

    var html = "";
    apps.forEach(function (app) {
      var system = app.system === true || app.slug === "default";
      var legacy = app.legacy === true;
      html += '<div class="detail-card" data-application="' + escHtml(app.slug) + '">';
      html += "<h3><code>" + escHtml(app.slug) + "</code>";
      if (system) html += " " + badge("System", "info");
      if (legacy) html += " " + badge("Legacy", "warning");
      html += "</h3>";
      html += "<dl>";
      html += "<dt>Scope repositories</dt><dd>" +
        escHtml(String(app.scopeRepositoryCount || 0)) + "</dd>";
      html += "<dt>Created</dt><dd>" +
        escHtml(app.createdAt || (system ? "system" : "\u2014")) + "</dd>";
      html += "</dl>";
      if (!system) {
        html += '<div class="form-actions">';
        html += '<button type="button" class="btn btn-danger application-delete" data-slug="' +
          escHtml(app.slug) + '">Delete application</button>';
        html += "</div>";
      }
      html += "</div>";
    });

    applicationsList.innerHTML = html;
  }

  function submitCreateApplication() {
    var slug = applicationCreateSlug ? applicationCreateSlug.value.trim() : "";
    if (!slug) {
      setStatusLine(applicationWriteStatus, "Enter an application slug.", "error");
      return;
    }
    if (!isSimpleApplicationSlug(slug)) {
      setStatusLine(applicationWriteStatus,
        "invalid_application_slug \u2014 use 1-128 characters starting with a " +
        "letter or digit; dot, underscore and hyphen are allowed after it.", "error");
      return;
    }
    if (slug.toLowerCase() === "default") {
      setStatusLine(applicationWriteStatus,
        "application_reserved \u2014 'default' is reserved for the system.", "error");
      return;
    }
    submitManagementAction(
      "create-application",
      {
        operationType: "create-application",
        target: { kind: "application", slug: slug },
      },
      applicationWriteStatus,
      refreshManagementData
    ).then(function (accepted) {
      if (accepted && applicationCreateSlug) applicationCreateSlug.value = "";
    });
  }

  function submitDeleteApplication(slug) {
    if (!window.confirm(
        'Delete application "' + slug +
        '"? All scope references will be moved to Default (system).')) {
      return;
    }
    submitManagementAction(
      "delete-application:" + slug,
      {
        operationType: "delete-application",
        target: { kind: "application", slug: slug },
      },
      applicationWriteStatus,
      refreshManagementData
    );
  }

  function repositoryOptionHtml(slug, selected) {
    return '<option value="' + escHtml(slug) + '"' +
      (slug === selected ? " selected" : "") + ">" +
      escHtml(applicationLabel(slug)) + "</option>";
  }

  function repositoryApplicationSelect(repo) {
    var current = repo.application || "default";
    var seen = Object.create(null);
    seen.default = true;
    var html = '<select class="repository-app-select" data-uri="' +
      escHtml(repo.uri) + '" data-current="' + escHtml(current) +
      '" aria-label="Application for ' + escHtml(repo.uri) + '">';
    html += repositoryOptionHtml("default", current);
    applicationsCache.forEach(function (app) {
      if (app && app.slug && !seen[app.slug]) {
        seen[app.slug] = true;
        html += repositoryOptionHtml(app.slug, current);
      }
    });
    if (!seen[current]) html += repositoryOptionHtml(current, current);
    html += "</select>";
    return html;
  }

  function repositoryStatusBadge(status) {
    return badge(status || "unknown", status === "active" ? "success" : "warning");
  }

  function updateRepositoryPagination() {
    if (repositoryPrev) repositoryPrev.disabled = repositoriesState.offset <= 0;
    if (repositoryNext) {
      repositoryNext.disabled =
        repositoriesState.items.length < repositoriesState.limit;
    }
    if (repositoryPageInfo) {
      repositoryPageInfo.textContent = "Offset " + repositoriesState.offset +
        " \u00b7 " + repositoriesState.items.length + " row(s) \u00b7 limit " +
        repositoriesState.limit;
    }
  }

  function renderRepositories(data) {
    var items = data.items || [];
    repositoriesState.items = items;
    repositoriesState.limit = Number(data.limit) || repositoriesState.limit;
    repositoriesState.offset = Number(data.offset) || 0;

    if (!items.length) {
      repositoriesList.innerHTML =
        '<div class="empty-state"><h3>No Repositories</h3><p>' +
        "No OCI scope repositories match the current filters.</p></div>";
      updateRepositoryPagination();
      return;
    }

    var html = '<div class="table-scroll"><table class="repo-table">';
    html += "<thead><tr><th>URI</th><th>Path</th><th>Application</th>" +
      "<th>Status</th></tr></thead><tbody>";
    items.forEach(function (repo) {
      var inactive = repo.status === "inactive";
      html += "<tr>";
      html += '<td><code class="break-all">' + escHtml(repo.uri) + "</code></td>";
      html += "<td><code>" + escHtml(repo.path) + "</code></td>";
      html += "<td>" + repositoryApplicationSelect(repo) + "</td>";
      html += "<td>" + repositoryStatusBadge(repo.status);
      html += '<div class="repo-actions">';
      html += '<button type="button" class="btn repository-status-toggle" data-uri="' +
        escHtml(repo.uri) + '" data-status="' + escHtml(repo.status) + '">' +
        (inactive ? "Activate" : "Deactivate") + "</button>";
      html += "</div></td>";
      html += "</tr>";
    });
    html += "</tbody></table></div>";
    repositoriesList.innerHTML = html;
    updateRepositoryPagination();
  }

  function loadRepositories() {
    repositoriesList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    var filters = repositoriesState.filters;
    var params = [];
    if (filters.uri) params.push("uri=" + encodeURIComponent(filters.uri));
    if (filters.path) params.push("path=" + encodeURIComponent(filters.path));
    if (filters.application) {
      params.push("application=" + encodeURIComponent(filters.application));
    }
    if (filters.status) params.push("status=" + encodeURIComponent(filters.status));
    params.push("limit=" + encodeURIComponent(String(repositoriesState.limit)));
    params.push("offset=" + encodeURIComponent(String(repositoriesState.offset)));

    return readAPIJSON("/api/v1/repositories?" + params.join("&"))
      .then(function (data) { renderRepositories(data); })
      .catch(function (err) {
        repositoriesState.items = [];
        repositoriesList.innerHTML =
          '<div class="error-state"><p>Failed to load repositories: ' +
          escHtml(managementErrorText(err)) + "</p></div>";
        updateRepositoryPagination();
      });
  }

  function applyRepositoryFilters() {
    repositoriesState.filters = {
      uri: repositoryFilterUri ? repositoryFilterUri.value.trim() : "",
      path: repositoryFilterPath ? repositoryFilterPath.value.trim() : "",
      application: repositoryFilterApplication ? repositoryFilterApplication.value : "",
      status: repositoryFilterStatus ? repositoryFilterStatus.value : "",
    };
    repositoriesState.limit = repositoryLimit ? Number(repositoryLimit.value) : 200;
    if (!(repositoriesState.limit >= 1 && repositoriesState.limit <= 200)) {
      repositoriesState.limit = 200;
    }
    repositoriesState.offset = 0;
    loadRepositories();
  }

  function resetRepositoryFilters() {
    if (repositoryFilterUri) repositoryFilterUri.value = "";
    if (repositoryFilterPath) repositoryFilterPath.value = "";
    if (repositoryFilterApplication) repositoryFilterApplication.value = "";
    if (repositoryFilterStatus) repositoryFilterStatus.value = "";
    if (repositoryLimit) repositoryLimit.value = "200";
    repositoriesState.filters = { uri: "", path: "", application: "", status: "" };
    repositoriesState.limit = 200;
    repositoriesState.offset = 0;
    loadRepositories();
  }

  function changeRepositoryApplication(select) {
    var uri = select.getAttribute("data-uri");
    var previous = select.getAttribute("data-current");
    var application = select.value;
    if (!uri || application === previous) return;
    if (!adminTokenHas()) {
      select.value = previous;
      setStatusLine(repositoryWriteStatus,
        "Admin token required. Connect in the Admin Token bar.", "error");
      return;
    }
    if (!window.confirm(
        'Move repository "' + uri + '" to application "' +
        applicationLabel(application) + '"?')) {
      select.value = previous;
      return;
    }
    submitManagementAction(
      "assign-repository-application:" + uri,
      {
        operationType: "assign-repository-application",
        target: { kind: "ociRepository", uri: uri },
        application: application,
      },
      repositoryWriteStatus,
      refreshManagementData
    );
  }

  function toggleRepositoryStatus(button) {
    var uri = button.getAttribute("data-uri");
    var current = button.getAttribute("data-status");
    var status = current === "active" ? "inactive" : "active";
    if (!uri) return;
    if (!adminTokenHas()) {
      setStatusLine(repositoryWriteStatus,
        "Admin token required. Connect in the Admin Token bar.", "error");
      return;
    }
    if (!window.confirm(
        'Set repository "' + uri + '" to ' + status + '?')) {
      return;
    }
    submitManagementAction(
      "set-repository-status:" + uri,
      {
        operationType: "set-repository-status",
        target: { kind: "ociRepository", uri: uri },
        status: status,
      },
      repositoryWriteStatus,
      refreshManagementData
    );
  }

  if (applicationCreateForm) {
    applicationCreateForm.addEventListener("submit", function (e) {
      e.preventDefault();
      submitCreateApplication();
    });
  }
  if (applicationsList) {
    applicationsList.addEventListener("click", function (e) {
      var button = e.target && e.target.closest
        ? e.target.closest(".application-delete") : null;
      if (!button) return;
      submitDeleteApplication(button.getAttribute("data-slug"));
    });
  }
  if (repositoriesList) {
    repositoriesList.addEventListener("change", function (e) {
      if (e.target && e.target.classList &&
          e.target.classList.contains("repository-app-select")) {
        changeRepositoryApplication(e.target);
      }
    });
    repositoriesList.addEventListener("click", function (e) {
      var button = e.target && e.target.closest
        ? e.target.closest(".repository-status-toggle") : null;
      if (!button) return;
      toggleRepositoryStatus(button);
    });
  }
  if (repositoryFilterApply) {
    repositoryFilterApply.addEventListener("click", applyRepositoryFilters);
  }
  if (repositoryFilterReset) {
    repositoryFilterReset.addEventListener("click", resetRepositoryFilters);
  }
  if (repositoryPrev) {
    repositoryPrev.addEventListener("click", function () {
      repositoriesState.offset = Math.max(
        0, repositoriesState.offset - repositoriesState.limit);
      loadRepositories();
    });
  }
  if (repositoryNext) {
    repositoryNext.addEventListener("click", function () {
      repositoriesState.offset += repositoriesState.limit;
      loadRepositories();
    });
  }

  // ---- revisions page ---------------------------------------------------

  function loadRevisions(query) {
    var url = "/api/v1/revisions";
    if (query) {
      if (query.length === 40 && /^[0-9a-f]{40}$/.test(query)) {
        url += "?commit=" + encodeURIComponent(query);
      } else {
        url += "?repository=" + encodeURIComponent(query);
      }
    }
    revisionsList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    fetchJSON(url)
      .then(function (data) { renderRevisions(data.revisions || []); })
      .catch(function (err) {
        revisionsList.innerHTML =
          '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
      });
  }

  function renderRevisions(revs) {
    if (!revs.length) {
      revisionsList.innerHTML =
        '<div class="empty-state"><h3>No Revisions</h3><p>Sync Gitea to see revisions here.</p></div>';
      return;
    }

    var html = "";
    revs.forEach(function (rev) {
      html += '<div class="detail-card">';
      html += '<h3><code class="mono-block">' + escHtml(rev.commitSha) + "</code></h3>";
      html += "<dl>";
      html += "<dt>Application</dt><dd>" + escHtml(rev.application.displayName || rev.application.slug) + "</dd>";
      html += "<dt>Repository</dt><dd><code>" + escHtml(rev.repository.canonicalUri) + "</code> " + badge(rev.repository.provider, rev.repository.provider);
      html += extLink(rev.repository.webUrl) + "</dd>";
      if (rev.ref) html += "<dt>Ref</dt><dd><code>" + escHtml(rev.ref) + "</code></dd>";
      if (rev.committedAt) html += "<dt>Committed</dt><dd>" + escHtml(rev.committedAt) + "</dd>";
      html += "<dt>Platform ID</dt><dd><code>" + escHtml(rev.id) + "</code></dd></dl>";
      html += "</div>";
    });

    revisionsList.innerHTML = html;
  }

  // ---- builds page ------------------------------------------------------

  function loadBuilds(query) {
    var url = "/api/v1/builds";
    if (query) { url += "?revision=" + encodeURIComponent(query); }
    buildsList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    fetchJSON(url)
      .then(function (data) { renderBuilds(data); })
      .catch(function (err) {
        buildsList.innerHTML =
          '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
      });
  }

  function buildArtifactStateClass(state) {
    if (state === "verified") return "success";
    if (state === "partial_evidence") return "warning";
    if (state === "unverified_only") return "info";
    return "default";
  }

  function renderBuilds(data) {
    var builds = (data && data.builds) || [];
    var missing = (data && data.missingBuilds) || {};
    var missingRows = [
      ["Unresolvable head SHA", missing.unresolvableHeadSha],
      ["Unresolvable source commit", missing.unresolvableSourceCommit],
      ["Build/Revision conflict", missing.buildRunRevisionConflict],
      ["Attribution conflict", missing.buildRunAttributionConflict],
      ["Attribution inconsistent", missing.buildRunAttributionInconsistent],
    ];
    var html = "";
    if (missingRows.some(function (row) { return row[1] > 0; })) {
      html += '<div class="detail-card"><h3>Missing Build Data</h3><dl>';
      missingRows.forEach(function (row) {
        if (row[1] > 0) {
          html += "<dt>" + escHtml(row[0]) + "</dt><dd>" +
            escHtml(String(row[1])) + " active</dd>";
        }
      });
      html += "</dl></div>";
    }

    if (!builds.length) {
      buildsList.innerHTML = html +
        '<div class="empty-state"><h3>No Build Runs</h3>' +
        "<p>Sync Gitea to see build runs here.</p></div>";
      return;
    }

    builds.forEach(function (b) {
      var state = b.artifactState || "not_observed";
      html += '<div class="detail-card">';
      html += '<h3>' + escHtml(b.workflowName || "Workflow #" + b.externalRunId) + "</h3>";
      html += "<dl>";
      html += "<dt>Run ID</dt><dd>" + escHtml(b.externalRunId) + " (attempt " + b.attempt + ")</dd>";
      html += "<dt>Status</dt><dd>" + badge(b.status, statusBadgeClass(b.status, b.conclusion)) + "</dd>";
      if (b.conclusion) html += "<dt>Conclusion</dt><dd>" + escHtml(b.conclusion) + "</dd>";
      html += "<dt>Provider</dt><dd>" + badge(b.provider, b.provider) + "</dd>";
      if (b.commitSha) html += "<dt>Commit</dt><dd><code>" + escHtml(b.commitSha) + "</code></dd>";
      if (b.startedAt) html += "<dt>Started</dt><dd>" + escHtml(b.startedAt) + "</dd>";
      if (b.finishedAt) html += "<dt>Finished</dt><dd>" + escHtml(b.finishedAt) + "</dd>";
      html += "<dt>Repository</dt><dd><code>" + escHtml(b.repository.canonicalUri) + "</code>" + extLink(b.repository.webUrl) + "</dd>";
      if (b.application) html += "<dt>Application</dt><dd>" + escHtml(b.application.displayName || b.application.slug) + "</dd>";
      html += "<dt>Artifact State</dt><dd>" +
        badge(state, buildArtifactStateClass(state)) + "</dd>";
      html += "<dt>Verified Artifacts</dt><dd>" +
        escHtml(String(b.artifactCount || 0)) + "</dd>";
      if (b.unverifiedRelationCount > 0) {
        html += "<dt>Unverified Relations</dt><dd>" +
          escHtml(String(b.unverifiedRelationCount)) + "</dd>";
      }
      html += "<dt>Platform ID</dt><dd><code>" + escHtml(b.id) + "</code></dd></dl>";

      if (b.artifacts && b.artifacts.length) {
        html += '<h4>Build Outputs</h4>';
        b.artifacts.forEach(function (art) {
          var digestShort = art.digest ? art.digest.substring(0, 19) + "..." : "unknown";
          html += '<div class="detail-card">';
          html += '<h3><code class="mono-block">' + escHtml(digestShort) +
            "</code></h3>";
          html += "<dl>";
          html += "<dt>Repository</dt><dd><code>" + escHtml(art.repositoryUri) + "</code></dd>";
          html += '<dt>Digest</dt><dd><code class="break-all">' + escHtml(art.digest) + "</code></dd>";
          if (art.platforms && art.platforms.length) {
            html += "<dt>Platform</dt><dd>" + escHtml(art.platforms.join(", ")) + "</dd>";
          }
          if (art.mediaType) {
            html += "<dt>Media Type</dt><dd><code>" + escHtml(art.mediaType) + "</code></dd>";
          }
          html += "<dt>Link Sources</dt><dd>";
          (art.linkSources || []).forEach(function (source) {
            html += badge(source, "default") + " ";
          });
          html += "</dd></dl>";
          html += '<button type="button" class="btn" data-build-artifact-id="' +
            escHtml(art.id) + '">View Artifact</button>';
          html += "</div>";
        });
      } else {
        var note = state === "unverified_only"
          ? "Only unverified relations are marked for this build."
          : "No verified artifacts observed for this build.";
        html += '<p class="obs-note">' + escHtml(note) + "</p>";
      }
      html += "</div>";
    });

    buildsList.innerHTML = html;
  }

  function statusBadgeClass(status, conclusion) {
    if (status === "completed") {
      if (conclusion === "success") return "success";
      if (conclusion === "failure") return "danger";
      return "warning";
    }
    if (status === "running") return "info";
    return "default";
  }

  // ---- artifacts page ---------------------------------------------------

  var artifactsCache = [], artifactListGeneration = 0, artifactsListPending = false;
  var assessmentSummaryGeneration = 0, assessmentSummaryEntries = Object.create(null);
  function clearAssessmentSummaries() {
    assessmentSummaryGeneration++;
    assessmentSummaryEntries = Object.create(null);
  }

  function assessmentSummaryUnavailable(id) { assessmentSummaryEntries[id] = { status: "unavailable" }; }
  function isSummaryText(value) { return typeof value === "string" && value.trim() !== ""; }
  function isSummaryCount(value) { return Number.isInteger(value) && value >= 0; }
  function isSummaryTime(value) { return isSummaryText(value) && Number.isFinite(Date.parse(value)); }
  function buildArtifactMap(arts) {
    var map = new Map();
    for (var art of arts || []) if (art && isValidArtifactId(art.id) && !map.has(art.id)) map.set(art.id, art);
    return map;
  }

  function assessmentSummaryFromItem(id, item, artById) {
    var s = item && item.summary, art = artById.get(id);
    var counts = s && s.evidence && s.evidence.counts;
    if (!assessmentObj(item) || item.artifactId !== id || item.status !== "available" || item.error || !art ||
        !isSummaryText(art.repositoryUri) || !isSummaryText(art.digest) || !assessmentObj(s) || s.artifactId !== id ||
        s.repositoryUri !== art.repositoryUri || s.digest !== art.digest || !assessmentObj(s.scope) || !isSummaryText(s.scope.status) ||
        !assessmentObj(s.evidence) || !assessmentObj(counts) || !assessmentCountsOk(counts) || !isSummaryCount(s.evidence.verifiedCount) ||
        !isSummaryCount(s.evidence.candidateCount) || s.evidence.verifiedCount > s.evidence.candidateCount ||
        (s.evidence.latestObservedAt !== null && !isSummaryTime(s.evidence.latestObservedAt)) ||
        (s.evidence.latestVerifiedObservedAt !== null && !isSummaryTime(s.evidence.latestVerifiedObservedAt)) ||
        !isSummaryTime(s.evaluatedAt) ||
        !assessmentObj(s.manifest) || !isSummaryText(s.manifest.status) || !isSummaryText(s.manifest.currentness) ||
        !assessmentObj(s.members) || !isSummaryCount(s.members.verifiedCount) || !isSummaryCount(s.members.memberCount) ||
        s.members.verifiedCount > s.members.memberCount) return { status: "unavailable" };
    return { status: "available", summary: s };
  }

  function assessmentSummaryLine(art) {
    var entry = assessmentSummaryEntries[art.id];
    if (!entry) return "<dt>Assessment</dt><dd>Assessment unavailable</dd>";
    var html = "<dt>Assessment</dt><dd>";
    if (entry.status === "loading") html += "Loading assessment";
    else if (entry.status !== "available" || entry.summary.digest !== art.digest ||
             entry.summary.repositoryUri !== art.repositoryUri) html += "Assessment unavailable";
    else {
      var s = entry.summary, e = s.evidence, m = s.manifest, mem = s.members;
      html += "<div>Scope: " + assessmentText(s.scope.status) + "</div>";
      html += "<div>Evidence: " + assessmentText(e.verifiedCount) + " / " + assessmentText(e.candidateCount) + " verified</div>";
      html += "<div>Members: " + assessmentText(mem.verifiedCount) + " / " + assessmentText(mem.memberCount) + " verified</div>";
      html += "<div>Manifest: " + assessmentText(m.status) + " / " + assessmentText(m.currentness) + "</div>";
      html += "<div>Latest observed: " + assessmentText(e.latestObservedAt) + "</div>";
      html += "<div>Latest verified observation: " + assessmentText(e.latestVerifiedObservedAt) + "</div>";
      html += "<div>Evaluated at: " + assessmentText(s.evaluatedAt) + "</div>";
      html += '<br><small class="obs-note">Read-only assessment summary</small>';
    }
    return html + "</dd>";
  }

  function applyAssessmentSummaries(batch, data, artById) {
    var items = data && Array.isArray(data.items) ? data.items : null;
    if (!items) return batch.forEach(assessmentSummaryUnavailable);
    var byId = new Map();
    items.forEach(function (item) {
      if (assessmentObj(item) && isValidArtifactId(item.artifactId))
        byId.set(item.artifactId, byId.has(item.artifactId) ? null : item);
    });
    batch.forEach(function (id) {
      var item = byId.get(id);
      if (item) assessmentSummaryEntries[id] = assessmentSummaryFromItem(id, item, artById);
      else assessmentSummaryUnavailable(id);
    });
  }

  async function runAssessmentSummaryBatch(ids, gen, artById) {
    if (gen !== assessmentSummaryGeneration) return;
    for (var start = 0; start < ids.length; start += 20) {
      var batch = ids.slice(start, start + 20);
      var query = batch.map(function (id) { return "artifactId=" + encodeURIComponent(id); }).join("&");
      try {
        var data = await fetchJSON("/api/v1/artifact-assessment-summaries?" + query);
        if (gen !== assessmentSummaryGeneration) return;
        applyAssessmentSummaries(batch, data, artById);
      } catch (_) {
        if (gen !== assessmentSummaryGeneration) return;
        batch.forEach(assessmentSummaryUnavailable);
      }
      if (gen !== assessmentSummaryGeneration) return;
      renderArtifacts(artifactsCache || []);
    }
  }

  function startAssessmentSummaries(arts) {
    clearAssessmentSummaries();
    if (artifactsListPending) return;
    if (currentView && currentView.id !== "view-artifacts") return;
    var gen = assessmentSummaryGeneration;
    var artById = buildArtifactMap(arts);
    var ids = Array.from(artById.keys());
    ids.sort().forEach(function (id) { assessmentSummaryEntries[id] = { status: "loading" }; });
    renderArtifacts(artifactsCache || []);
    if (ids.length) runAssessmentSummaryBatch(ids, gen, artById);
  }

  async function loadArtifacts(query) {
    clearTimeout(artifactTimer);
    var seq = ++artifactListGeneration;
    artifactsListPending = true;
    clearAssessmentSummaries();
    var url = "/api/v1/artifacts";
    if (query) {
      url += query.length === 64 && /^[0-9a-f]{64}$/.test(query)
        ? "?digest=" + encodeURIComponent(query) : "?repository=" + encodeURIComponent(query);
    }
    artifactsList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    try {
      var data = await fetchJSON(url);
      if (seq !== artifactListGeneration) return;
      artifactsListPending = false;
      artifactsCache = data.artifacts || [];
      startAssessmentSummaries(artifactsCache);
    } catch (_) {
      if (seq !== artifactListGeneration) return;
      artifactsListPending = false;
      artifactsCache = [];
      clearAssessmentSummaries();
      artifactsList.innerHTML = '<div class="error-state"><p>Failed to load artifacts.</p></div>';
    }
  }

  function registryPresenceBadge(presence) {
    // Presentation copy only — the server-computed presence is authoritative.
    if (presence === "absent") {
      return badge("Not in registry", "warning");
    }
    if (presence === "present") {
      return badge("In registry", "success");
    }
    return badge("Presence unknown", "default");
  }

  function renderArtifacts(arts) {
    if (artifactsListPending) return;
    if (!arts.length) {
      artifactsList.innerHTML =
        '<div class="empty-state"><h3>No Artifacts</h3><p>Sync Harbor to see artifacts here.</p></div>';
      return;
    }

    // The checkbox hides artifacts whose image is no longer in Harbor
    // (deleted or overwritten).  It only ever filters the server-computed
    // ``registryPresence``; it never fetches or hides anything else.
    var hideAbsent = !!(artifactHideAbsent && artifactHideAbsent.checked);

    var html = "";
    arts.forEach(function (art) {
      if (hideAbsent && art.registryPresence === "absent") {
        return;
      }
      var selected = aebSelectionHas(art.id);
      html += '<div class="detail-card' + (selected ? " aeb-card-selected" : "") +
        '" data-artifact-card-id="' + escHtml(art.id) + '">';
      html += '<div class="aeb-card-check"><label class="aeb-check-label">' +
        '<input type="checkbox" class="aeb-select-checkbox" data-aeb-check="' +
        escHtml(art.id) + '"' + (selected ? " checked" : "") + '> ' +
        "Select for batch</label></div>";
      var digestShort = art.digest ? art.digest.substring(0, 19) + "..." : "unknown";
      html += '<h3><code class="mono-block">' + escHtml(digestShort) + "</code>";
      if (art.registryPresence) {
        html += " " + registryPresenceBadge(art.registryPresence);
      }
      html += "</h3>";
      html += "<dl>";
      html += "<dt>Repository</dt><dd><code>" + escHtml(art.repositoryUri) + "</code></dd>";
      html += '<dt>Digest</dt><dd><code class="break-all">' + escHtml(art.digest) + "</code></dd>";
      html += "<dt>Kind</dt><dd>" + escHtml(art.artifactKind) + "</dd>";
      if (art.sourceProvider) {
        html += "<dt>Source</dt><dd>" + badge(art.sourceProvider, art.sourceProvider) + "</dd>";
      }
      if (art.mediaType) html += "<dt>Media Type</dt><dd><code>" + escHtml(art.mediaType) + "</code></dd>";
      if (art.platformOs || art.platformArch) {
        var plat = (art.platformOs || "—") + " / " + (art.platformArch || "—");
        html += "<dt>Platform</dt><dd>" + escHtml(plat) + "</dd>";
      }
      if (art.sizeBytes) html += "<dt>Size</dt><dd>" + formatBytes(art.sizeBytes) + "</dd>";
      if (art.tags && art.tags.length) {
        html += "<dt>Tags</dt><dd>";
        art.tags.forEach(function (tag) {
          html += '<span class="tag-chip">' + escHtml(tag) + "</span> ";
        });
        html += "</dd>";
      }

      // Vulnerability observation (signed evidence attestation, Phase B/C).
      if (art.vulnerability) {
        var v = art.vulnerability;
        html += "<dt>Vulnerability</dt><dd>";
        html += signatureBadge(v.signatureProfile) + " ";
        html += escHtml(v.severity || "unknown") + " severity, ";
        html += v.total + " total (" + v.fixable + " fixable)";
        if (v.critical > 0) html += ", " + v.critical + " critical";
        if (v.high > 0) html += ", " + v.high + " high";
        html += '<br><small class="obs-note">Verified evidence attestation</small>';
        html += "</dd>";
      }

      // Accessory observations (unverified metadata).
      if (art.accessories && art.accessories.length) {
        html += "<dt>Accessories</dt><dd>";
        art.accessories.forEach(function (acc) {
          html += '<span class="tag-chip tag-chip-acc">';
          html += escHtml(acc.type) + " +" + escHtml(acc.digest.substring(0, 19) + "...");
          html += "</span> ";
        });
        html += '<br><small class="obs-note">Unverified — not evidence</small>';
        html += "</dd>";
      }

      // Origin (Phase A).
      html += renderOrigin(art.origin);

      // External-Origin Phase 6: Evidence Level + vendor display (read-only).
      if (art.evidenceLevel) {
        html += "<dt>Evidence Level</dt><dd>" +
          badge("Level " + art.evidenceLevel, evidenceLevelClass(art.evidenceLevel)) +
          " <small class='obs-note'>Source verification only &mdash; not a policy decision or promotion.</small></dd>";
      }
      if (art.origin && art.origin.primaryVendor && art.origin.primaryVendor.id) {
        var pv = art.origin.primaryVendor;
        html += "<dt>Primary vendor</dt><dd>" +
          escHtml(pv.displayName || pv.id) + ' <code>' + escHtml(pv.id) + "</code>" +
          ' <code class="mono-block" style="font-size:0.85em">' +
          escHtml(shortDigest(pv.publicKeySha256)) + "</code></dd>";
      }
      html += vendorSignerStateLine(art);

      html += assessmentSummaryLine(art);

      html += "<dt>Platform ID</dt><dd><code>" + escHtml(art.id) + "</code></dd>";
      html += "</dl>";
      html += '<div class="form-actions">';
      html += '<button type="button" class="btn" data-evidence-completion-id="' +
        escHtml(art.id) + '">Evidence completion</button>';
      html += '<button type="button" class="btn" data-origin-paths-id="' +
        escHtml(art.id) + '">Origin paths</button>';
      html += "</div>";
      html += "</div>";
    });

    artifactsList.innerHTML = html;
  }

  // ---- External-Origin Phase 6: Evidence Level / vendor signer display ----

  function vendorSignerStateLine(art) {
    if (!art || !art.vendorSignerState) return "";
    var state = art.vendorSignerState;
    var text = "";
    var cls = "default";
    if (state === "verified") {
      return "";
    } else if (state === "unknown_signer") {
      text = "Signature present, signer not configured";
      cls = "warning";
    } else if (state === "execution_error") {
      text = "Vendor signature verification could not execute; no origin decision was made";
      cls = "warning";
    } else {
      return "";
    }
    return "<dt>Vendor signer</dt><dd>" + badge(text, cls) + "</dd>";
  }

  var assessmentView = {
    artifactId: null,
    generation: 0,
  };

  function nextAssessmentGeneration() {
    assessmentView.generation += 1;
    return assessmentView.generation;
  }

  var assessmentReadState = null;
  var assessmentSubmissions = new Set();

  function assessmentText(v) { return v === null || v === undefined ? "" : escHtml(String(v)); }
  function assessmentObj(v) { return !!v && typeof v === "object" && !Array.isArray(v); }
  function assessmentNullableText(v) { return v === null || v === undefined || typeof v === "string"; }
  function assessmentCanon(v) {
    if (v === null || typeof v !== "object") return JSON.stringify(v);
    if (Array.isArray(v)) return "[" + v.map(assessmentCanon).join(",") + "]";
    return "{" + Object.keys(v).sort().map(function (k) {
      return JSON.stringify(k) + ":" + assessmentCanon(v[k]);
    }).join(",") + "}";
  }

  function assessmentCountsOk(c) {
    return assessmentObj(c) && ["verified", "rejected", "execution_error",
      "unknown", "not_covered", "unverified"].every(function (k) {
      return Number.isInteger(c[k]) && c[k] >= 0;
    });
  }

  function assessmentItemOk(it, withSource) {
    return assessmentObj(it) && typeof it.evidenceId === "string" && it.evidenceId &&
      (it.attemptId === null || typeof it.attemptId === "string") && typeof it.predicate === "string" &&
      typeof it.status === "string" && (!withSource || it.source === null || typeof it.source === "string") &&
      assessmentNullableText(it.observedAt) && assessmentNullableText(it.verifiedAt);
  }

  function assessmentMembersOk(m) {
    return assessmentObj(m) && Array.isArray(m.items) && m.items.length === m.memberCount &&
      typeof m.verifiedCount === "number" &&
      m.items.every(function (it) { return assessmentItemOk(it, false); });
  }

  function assessmentGapsOk(gaps) {
    if (!assessmentObj(gaps) || !gaps.manifest || !gaps.vendor || !gaps.upstream ||
        !gaps.evidence || !gaps.evidence.sbom || !gaps.evidence.vuln) return false;
    return Object.keys(gaps).every(function (k) {
      var g = gaps[k];
      if (k !== "evidence") return assessmentObj(g) && typeof g.status === "string";
      return assessmentObj(g) && Object.keys(g).every(function (p) {
        var x = g[p];
        return assessmentObj(x) && typeof x.status === "string" && assessmentCountsOk(x.counts) &&
          (x.nonVerifiedRefs === undefined || Array.isArray(x.nonVerifiedRefs)) &&
          (x.nonVerifiedTruncated === undefined || typeof x.nonVerifiedTruncated === "boolean");
      });
    });
  }

  function assessmentActionsOk(a) {
    return assessmentObj(a) && Array.isArray(a.items) && a.items.length === 4 &&
      a.items.every(function (it, index) {
        return assessmentObj(it) && it.actionType === [
          "generate-artifact-sbom", "scan-artifact-vulnerabilities",
          "attest-crl-observation", "verify-upstream"
        ][index] &&
          typeof it.qualified === "boolean" && typeof it.suggested === "boolean" &&
          typeof it.fillable === "boolean" && assessmentNullableText(it.cause) &&
          (it.inFlight === null || (assessmentObj(it.inFlight) &&
           typeof it.inFlight.id === "string" && typeof it.inFlight.status === "string"));
      });
  }

  function assessmentDetailOk(d, artifactId) {
    if (!assessmentObj(d) || d.artifactId !== String(artifactId) ||
        typeof d.repositoryUri !== "string" || !d.repositoryUri ||
        typeof d.digest !== "string" || !d.digest ||
        !assessmentObj(d.scope) || ["active", "inactive", "not_in_scope"].indexOf(d.scope.status) < 0 ||
        !d.evaluatedAt || !assessmentNullableText(d.evaluatedAt) || !assessmentGapsOk(d.gaps)) return false;
    var ev = d.evidence, mf = d.manifest;
    return assessmentObj(ev) && Array.isArray(ev.items) &&
      ev.items.every(function (it) { return assessmentItemOk(it, true); }) &&
      assessmentCountsOk(ev.counts) && typeof ev.candidateCount === "number" &&
      typeof ev.verifiedCount === "number" && ev.truncated === false &&
      ev.items.length <= 100 && ev.candidateCount <= 4096 &&
      assessmentNullableText(ev.latestObservedAt) && assessmentNullableText(ev.latestVerifiedObservedAt) &&
      assessmentMembersOk(d.members) && assessmentActionsOk(d.actions) && assessmentObj(mf) &&
      typeof mf.status === "string" && typeof mf.currentness === "string" &&
      typeof mf.source === "string" && assessmentNullableText(mf.verifiedAt) && assessmentNullableText(mf.reason) &&
      (mf.attemptId === undefined || mf.attemptId === null || typeof mf.attemptId === "string");
  }

  function assessmentStableKey(d) {
    var snapshot = Object.assign({}, d);
    snapshot.evidence = Object.assign({}, d.evidence);
    delete snapshot.evidence.items;
    return assessmentCanon(snapshot);
  }

  function assessmentRequest(artifactId, cursor) {
    var url = "/api/v1/artifacts/" + encodeURIComponent(String(artifactId)) + "/assessment";
    if (cursor) url += "?evidenceCursor=" + encodeURIComponent(cursor);
    return fetch(url, {headers: {"Accept": "application/json"}, cache: "no-store", redirect: "error"})
      .then(function (res) {
        if (!res.ok) {
          return res.json().then(function (body) {
            var message = body && body.error && body.error.message;
            var known = [
              "Invalid assessment request.", "Invalid artifact identifier.",
              "Artifact not found.", "Assessment is unavailable.",
              "Assessment projection is invalid.", "Request could not be completed."
            ];
            return { error: known.indexOf(message) >= 0 ? message : null };
          });
        }
        var next = res.headers.get("X-Assessment-Evidence-Next-Cursor");
        return res.json().then(function (data) { return {data: data, cursor: next}; });
      });
  }

  function assessmentCurrent(state) {
    return assessmentReadState === state &&
      assessmentView.artifactId === state.artifactId &&
      assessmentView.generation === state.gen;
  }

  function assessmentClear() {
    [artifactEvidenceIdentity, artifactEvidenceScope, artifactEvidenceGaps,
     artifactEvidencePerEvidence, artifactEvidenceOperations, artifactEvidenceStatus]
      .forEach(function (el) { if (el) el.innerHTML = ""; });
  }

  function assessmentFail(state, invalid, message) {
    if (!assessmentCurrent(state)) return;
    state.loading = false; state.error = true; state.finished = false;
    state.cursor = null; state.items = []; state.snapshot = null;
    state.stableKey = null; state.seen = Object.create(null);
    state.usedCursors = Object.create(null);
    assessmentClear();
    var host = artifactEvidenceStatus || artifactEvidenceIdentity;
    if (!host) return;
    host.innerHTML = '<div class="error-state"><p>' +
      (message ? escHtml(message) : (invalid ? "The assessment response is invalid." : "The assessment could not be loaded.")) +
      ' Reload to fetch the current snapshot.</p>' +
      '<p><button type="button" id="assessment-reload-btn">Reload</button></p></div>';
    var btn = document.getElementById("assessment-reload-btn");
    if (btn) btn.addEventListener("click", function () {
      if (assessmentCurrent(state)) openArtifactEvidenceCompletion(state.artifactId);
    });
  }

  function assessmentApplyPage(state, data, nextCursor, first) {
    if (!assessmentDetailOk(data, state.artifactId)) return assessmentFail(state, true);
    var key = assessmentStableKey(data);
    if (first) {
      state.snapshot = data; state.stableKey = key; state.items = [];
      state.seen = Object.create(null); state.usedCursors = Object.create(null);
    } else if (key !== state.stableKey) return assessmentFail(state, true);
    var page = data.evidence.items, local = Object.create(null), i;
    if (state.items.length + page.length > data.evidence.candidateCount) return assessmentFail(state, true);
    for (i = 0; i < page.length; i++) {
      var id = page[i].evidenceId;
      if (local[id] === true || state.seen[id] === true) return assessmentFail(state, true);
      local[id] = true;
    }
    for (i = 0; i < page.length; i++) {
      state.seen[page[i].evidenceId] = true;
      state.items.push(page[i]);
    }
    var cursor = (typeof nextCursor === "string" && nextCursor.length > 0) ? nextCursor : null;
    if (cursor) {
      if (!page.length || state.items.length >= data.evidence.candidateCount) return assessmentFail(state, true);
      if (state.usedCursors[cursor] === true) return assessmentFail(state, true);
      state.usedCursors[cursor] = true;
      state.cursor = cursor; state.finished = false;
    } else {
      if (data.evidence.truncated === true ||
          state.items.length !== data.evidence.candidateCount) return assessmentFail(state, true);
      state.cursor = null; state.finished = true;
    }
    state.loading = false; state.error = false;
    if (first) renderAssessmentDetails(state);
    renderAssessmentEvidence(state);
  }

  function assessmentLoadPage(state, cursor, first) {
    if (!assessmentCurrent(state)) return;
    state.loading = true;
    if (!first) renderAssessmentEvidence(state);
    assessmentRequest(state.artifactId, cursor).then(function (res) {
      if (!assessmentCurrent(state)) return;
      if ("error" in res) return assessmentFail(state, false, res.error);
      assessmentApplyPage(state, res.data, res.cursor, first);
    }).catch(function () {
      if (!assessmentCurrent(state)) return;
      assessmentFail(state, false);
    });
  }

  function loadMoreAssessment(state) {
    if (!assessmentCurrent(state) || state.busy || state.loading || state.finished || state.error) return;
    if (!state.snapshot || !state.cursor) return;
    assessmentLoadPage(state, state.cursor, false);
  }

  async function chooseAssessmentUpstream(state, valid) {
    const snap = state.snapshot;
    const data = await fetchJSON("/api/v1/artifacts/" +
      encodeURIComponent(snap.artifactId) + "/operation-eligibility");
    if (!valid()) return null;
    const art = data.artifact;
    if (!art || art.id !== snap.artifactId || art.repositoryUri !== snap.repositoryUri ||
        art.digest !== snap.digest) throw new Error("Invalid upstream target");
    const ops = data.operations.filter(op => op.operationType === "verify-upstream");
    const entries = ops.length === 1 && ops[0].upstreamOptions;
    if (!Array.isArray(entries) || !entries.length) throw new Error("Missing upstream options");
    const options = new Map();
    for (const raw of entries) {
      const id = raw.id, mode = raw.repositoryMode;
      if (typeof id !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(id) ||
          options.has(id) || (mode !== "fixed" && mode !== "user-declared") ||
          (mode === "fixed" ? !assessmentPathValid(raw.fixedRepositoryPath) :
            raw.fixedRepositoryPath !== undefined)) throw new Error("Invalid upstream option");
      options.set(id, { id, mode, fixed: raw.fixedRepositoryPath });
    }
    const opts = Array.from(options.values(), o =>
      `<option value="${escHtml(o.id)}">${escHtml(o.id)} (${o.mode})</option>`).join("");
    artifactEvidenceStatus.innerHTML =
      '<label for="assessment-upstream-select">Upstream</label> ' +
      '<select id="assessment-upstream-select"><option value="">Select an upstream</option>' +
      opts + '</select> <label for="assessment-upstream-path">Repository path</label> ' +
      '<input id="assessment-upstream-path" type="text" readonly maxlength="512">' +
      '<p id="assessment-upstream-error" role="alert"></p>' +
      '<button class="btn" id="assessment-upstream-continue" type="button">Continue</button> ' +
      '<button class="btn" id="assessment-upstream-cancel" type="button">Cancel</button>';
    return new Promise(resolve => {
      const sel = document.getElementById("assessment-upstream-select");
      const inp = document.getElementById("assessment-upstream-path");
      const err = document.getElementById("assessment-upstream-error");
      let chosen;
      sel.addEventListener("change", () => {
        if (!valid()) return;
        chosen = options.get(sel.value);
        inp.value = chosen && chosen.fixed || "";
        inp.readOnly = !chosen || chosen.mode === "fixed";
        err.textContent = "";
      });
      document.getElementById("assessment-upstream-continue").addEventListener("click", () => {
        if (!valid()) return;
        if (!chosen || chosen.id !== sel.value || !assessmentPathValid(inp.value) ||
            (chosen.mode === "fixed" && chosen.fixed !== inp.value)) {
          err.textContent = "Select an upstream and enter a valid repository path.";
          return;
        }
        const selected = chosen, path = inp.value;
        resolve({ id: selected.id, mode: selected.mode, path,
          unchanged: () => chosen === selected && sel.value === selected.id && inp.value === path });
      });
      document.getElementById("assessment-upstream-cancel").addEventListener("click", () => resolve(null));
    });
  }

  function assessmentPathValid(path) {
    if (typeof path !== "string" || path.length > 512) return false;
    const parts = path.split("/");
    return parts.length <= 32 && !parts[0].includes(".") && parts[0] !== "localhost" &&
      parts.every(part => part.length <= 128 && /^[a-z0-9]+(?:[._-][a-z0-9]+)*$/.test(part));
  }

  async function assessmentMaterial(state, item, valid) {
    const snap = state.snapshot;
    const artifact = { id: snap.artifactId, repositoryUri: snap.repositoryUri, digest: snap.digest };
    const predicate = item.predicate === "sbom" ? PEV_CRL_MEMBER_PREDICATES[0] :
      item.predicate === "vuln" ? PEV_CRL_MEMBER_PREDICATES[1] : null;
    if (!predicate || !valid()) throw new Error("Invalid evidence");
    var url = "/api/v1/evidence/" + encodeURIComponent(item.evidenceId) + "/verification-request";
    const res = await fetch(url, {
      method: "GET", headers: { "X-CRL-Admin-Token": adminTokenStore.token },
      credentials: "omit", cache: "no-store", redirect: "error",
    });
    if (!valid() || res.status !== 200) {
      pevCancelResponseBody(res);
      throw new Error("Evidence material unavailable");
    }
    const material = pevParseJsonObject((await pevReadBoundedResponse(res)).text);
    if (!valid() || !material || material.available !== true || !material.target ||
        typeof material.target.digest !== "string" ||
        !/^sha256:[0-9a-f]{64}$/.test(material.target.digest)) {
      throw new Error("Invalid evidence material");
    }
    const record = { evidenceId: item.evidenceId, statementSha256: material.target.digest.slice(7),
      predicateType: predicate };
    var target = pevExpectedTarget(artifact, record);
    var request = pevSanitizeRequest(material, record, artifact);
    if (!pevTargetMatches(material.target, target) || !request) {
      throw new Error("evidence material mismatch");
    }
    return { operationType: "verify-evidence", target, request };
  }

  async function confirmAssessmentEvidence(state, item, valid) {
    const first = await assessmentMaterial(state, item, valid);
    if (!valid()) return null;
    const snap = state.snapshot;
    const message = "Verify evidence and record a new verification result?\n" +
      snap.artifactId + "\n" + snap.repositoryUri + "@" + snap.digest +
      "\nEvidence " + item.evidenceId + "\nPredicate " + first.request.statement.predicateType +
      "\nStatement " + first.target.digest;
    if (window.confirm(message) !== true || !valid()) return null;
    const second = await assessmentMaterial(state, item, valid);
    if (!valid()) return null;
    const binding = payload => JSON.stringify([payload.target,
      Object.assign({}, payload.request, { requestId: null })]);
    if (binding(first) !== binding(second)) throw new Error("Evidence changed");
    return second;
  }

  async function runAssessmentAction(state, action, item) {
    if (!assessmentCurrent(state) || !state.snapshot || state.loading ||
        state.error || state.busy || !adminTokenHas()) return;
    const snap = state.snapshot, epoch = pevTokenEpoch;
    if (item ? !state.items.includes(item) :
        !snap.actions.items.includes(action) || action.qualified !== true) return;
    const submissionKey = JSON.stringify([
      snap.artifactId, item ? "verify-evidence" : action.actionType, item ? item.evidenceId : null
    ]);
    if (assessmentSubmissions.has(submissionKey)) return;
    state.busy = true;
    const valid = () => assessmentCurrent(state) && state.snapshot === snap &&
      !state.loading && !state.error && state.busy && pevTokenEpoch === epoch && adminTokenHas();
    artifactEvidenceStatus.textContent = "";
    try {
      let payload;
      if (item) {
        payload = await confirmAssessmentEvidence(state, item, valid);
      } else {
        let up;
        if (action.actionType === "verify-upstream") {
          up = await chooseAssessmentUpstream(state, valid);
          if (!valid()) return;
          artifactEvidenceStatus.innerHTML = "";
          if (!up) return;
        }
        const impact = {
          "generate-artifact-sbom": "Generate a new SBOM observation",
          "scan-artifact-vulnerabilities": "Scan and record a new vulnerability observation",
          "attest-crl-observation": "Sign the current CRL observations",
          "verify-upstream": "Verify and record the upstream origin"
        }[action.actionType];
        const message = impact + "?\n" + action.actionType + "\n" + snap.artifactId +
          "\n" + snap.repositoryUri + "@" + snap.digest +
          (up ? "\nUpstream " + up.id + " (" + up.mode + ")\nRepository " + up.path : "");
        if (!impact || window.confirm(message) !== true || !valid() || (up && !up.unchanged())) return;
        payload = buildEvidenceCompletionPayload(action.actionType, {
          id: snap.artifactId, repositoryUri: snap.repositoryUri, digest: snap.digest
        }, up && up.id, up && up.path);
      }
      if (!payload || !valid()) return;
      if (assessmentSubmissions.has(submissionKey)) return;
      artifactEvidenceStatus.textContent = "Submitting…";
      const key = generateIdempotencyKey();
      let confirmed = false;
      assessmentSubmissions.add(submissionKey);
      try {
        const response = await fetch("/api/v1/operations", {
          method: "POST", credentials: "omit", cache: "no-store", redirect: "error",
          headers: { "Content-Type": "application/json", "X-CRL-Admin-Token": adminTokenStore.token,
            "Idempotency-Key": key },
          body: JSON.stringify(payload)
        });
        const op = pevParseJsonObject((await pevReadBoundedResponse(response)).text);
        confirmed = response.ok && op && (item ? pevConfirmationValid(op, payload.target) :
          PEV_OP_ID_RE.test(op.id) && op.operationType === action.actionType &&
          op.targetKind === "ociArtifact" && op.targetUri === snap.repositoryUri &&
          op.targetDigest === snap.digest && pevOwnTrue(PEV_CONFIRMED_STATUSES, op.status));
      } catch (_) {
        confirmed = false;
      } finally {
        assessmentSubmissions.delete(submissionKey);
      }
      if (!valid()) return;
      openArtifactEvidenceCompletion(state.artifactId);
      artifactEvidenceStatus.textContent = confirmed ? "Submission confirmed. Refreshing assessment." :
        "Submission not confirmed. Check the operation status before retrying.";
    } catch (_) {
      if (valid()) artifactEvidenceStatus.textContent = "Cannot confirm this operation. Reload and check the target or material.";
    } finally {
      state.busy = false;
    }
  }

  function openAssessment(artifactId, gen) {
    var state = {
      artifactId: artifactId, gen: gen, loading: true, error: false, finished: false,
      cursor: null, snapshot: null, stableKey: null, items: [],
      seen: Object.create(null), usedCursors: Object.create(null)
    };
    assessmentReadState = state;
    artifactEvidenceTitle.textContent = "Artifact assessment — " + artifactId;
    assessmentLoadPage(state, null, true);
  }

  function assessmentCountsText(counts) {
    return Object.keys(counts).sort().map(function (k) {
      return assessmentText(k) + ": " + assessmentText(counts[k]);
    }).join(", ");
  }

  function renderAssessmentHistory(state, d) {
    if (!artifactEvidenceIdentity || !d) return;
    var host = artifactEvidenceIdentity;
    var legacy = d.legacy || {};
    var ref = legacy.summaryRef;
    var canView = typeof ref === "string" && ref.length >= 3 && ref.length <= 64 &&
      /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(ref) &&
      !/[\r\n\u2028\u2029]/.test(ref);
    if (!(legacy.legacyHistoryOnly === "legacy_history_only" || legacy.fixedPolicyPresent === true ||
          legacy.batchPresent === true || canView)) return;

    var html = "<div class='assessment-history' id='artifact-history'>" +
      "<p id='artifact-history-marker'>Legacy history only. This is not a current trust decision.</p>";
    if (canView) {
      html += "<button type='button' id='artifact-history-button'>View legacy fixed-policy history</button>" +
        "<div id='artifact-history-result' role='status'></div>";
    }
    host.innerHTML += html + "</div>";
    if (!canView) return;

    var button = document.getElementById("artifact-history-button");
    var resultNode = document.getElementById("artifact-history-result");
    if (!button || !resultNode) return;
    resultNode.innerHTML = "";

    var busy = false;
    var dm = /^sha256:([0-9a-f]{64})$/.exec(d.digest);
    var LOADING = "Loading legacy fixed-policy history...";
    var NONE = "<p>No matching legacy fixed-policy history in this response.</p>";
    var FAILED = "<p>Legacy fixed-policy history could not be loaded.</p>";

    function current() {
      return assessmentCurrent(state) &&
        resultNode === document.getElementById("artifact-history-result");
    }

    button.addEventListener("click", function () {
      if (busy || !current()) return;
      busy = true;
      button.disabled = true;
      if (!dm) {
        resultNode.innerHTML = FAILED;
        return;
      }
      resultNode.innerHTML = LOADING;
      fetchJSON("/api/v1/trust/artifacts?digest=" + dm[1] + "&limit=200").then(function (data) {
        if (!current()) return;
        var items = data && Array.isArray(data.items) ? data.items : null;
        if (!items) {
          resultNode.innerHTML = FAILED;
          return;
        }
        var matches = items.filter(function (item) {
          return item && item.artifactId === d.artifactId &&
            item.repositoryUri === d.repositoryUri && item.digest === d.digest;
        });
        if (matches.length !== 1 || !matches[0].latestVerification) {
          resultNode.innerHTML = NONE;
          return;
        }
        var v = matches[0].latestVerification;
        resultNode.innerHTML = "<h4>Legacy fixed-policy history (read-only)</h4><dl>" +
          "<dt>Status</dt><dd>" + assessmentText(v.status) + "</dd>" +
          "<dt>Verified at</dt><dd>" + assessmentText(v.verifiedAt) + "</dd>" +
          "<dt>Trust policy digest</dt><dd><code class='break-all'>" +
          assessmentText(v.trustPolicyDigest) + "</code></dd></dl>";
      }, function () {
        if (!current()) return;
        resultNode.innerHTML = FAILED;
        busy = button.disabled = false;
      });
    });
  }

  function renderAssessmentDetails(state) {
    var d = state.snapshot;
    if (artifactEvidenceIdentity) {
      artifactEvidenceIdentity.innerHTML = "<h3>Artifact identity</h3><dl>" +
        "<dt>Artifact ID</dt><dd><code>" + assessmentText(d.artifactId) + "</code></dd>" +
        "<dt>Repository</dt><dd><code class='break-all'>" + assessmentText(d.repositoryUri) + "</code></dd>" +
        "<dt>Digest</dt><dd><code class='break-all'>" + assessmentText(d.digest) + "</code></dd>" +
        "<dt>Evaluated at</dt><dd>" + assessmentText(d.evaluatedAt) + "</dd></dl>";
    }
    renderAssessmentHistory(state, d);
    if (artifactEvidenceScope) {
      var s = "<h3>Scope</h3><dl><dt>Status</dt><dd><code>" +
        assessmentText(d.scope.status) + "</code></dd></dl>";
      if (d.scope.status === "inactive") {
        s += "<p>Scope is inactive. Verified facts remain visible.</p>";
      }
      artifactEvidenceScope.innerHTML = s;
    }
    if (artifactEvidenceGaps) {
      var gh = "<h3>Gaps</h3><dl>";
      Object.keys(d.gaps).sort().forEach(function (k) {
        if (k === "evidence") {
          Object.keys(d.gaps.evidence).sort().forEach(function (p) {
            var g = d.gaps.evidence[p];
            gh += "<dt>Evidence: <code>" + assessmentText(p) + "</code></dt><dd>Status: <code>" +
              assessmentText(g.status) + "</code><div>Counts: " + assessmentCountsText(g.counts) + "</div>" +
              (g.nonVerifiedTruncated === true ? "<div>Non-verified list truncated.</div>" : "") +
              "</dd>";
          });
        } else {
          var gap = d.gaps[k];
          gh += "<dt>" + assessmentText(k) + "</dt><dd>Status: <code>" + assessmentText(gap.status) + "</code>";
          if (gap.reason !== null && gap.reason !== undefined && gap.reason !== "") {
            gh += " · Reason: <code>" + assessmentText(gap.reason) + "</code>";
          }
          gh += "</dd>";
        }
      });
      artifactEvidenceGaps.innerHTML = gh + "</dl>";
    }
    if (artifactEvidenceOperations) {
      var oh = "<h3>Members</h3><dl><dt>Member count</dt><dd>" +
        assessmentText(d.members.memberCount) + "</dd><dt>Verified members</dt><dd>" +
        assessmentText(d.members.verifiedCount) + "</dd></dl>";
      if (d.members.items.length === 0) {
        oh += '<div class="empty-state"><p>No members.</p></div>';
      } else {
        oh += '<div class="table-scroll"><table class="matrix-table">' + "<thead><tr><th>Evidence ID</th><th>Attempt ID</th><th>Predicate</th>" +
          "<th>Status</th><th>Observed at</th></tr></thead><tbody>";
        d.members.items.forEach(function (it) {
          oh += "<tr><td><code>" + assessmentText(it.evidenceId) + "</code></td><td><code>" +
            assessmentText(it.attemptId) + "</code></td><td>" + assessmentText(it.predicate) + "</td><td>" +
            assessmentText(it.status) + "</td><td>" + assessmentText(it.observedAt) + "</td></tr>";
        });
        oh += "</tbody></table></div>";
      }
      oh += "<h3>Manifest</h3><dl><dt>Status</dt><dd><code>" + assessmentText(d.manifest.status) +
        "</code></dd><dt>Currentness</dt><dd><code>" + assessmentText(d.manifest.currentness) +
        "</code></dd><dt>Source</dt><dd><code>" + assessmentText(d.manifest.source) +
        "</code></dd><dt>Attempt ID</dt><dd><code>" + assessmentText(d.manifest.attemptId) +
        "</code></dd><dt>Reason</dt><dd>" +
        (d.manifest.reason ? "<code>" + assessmentText(d.manifest.reason) + "</code>" : "") +
        "</dd><dt>Verified at</dt><dd>" + assessmentText(d.manifest.verifiedAt) + "</dd></dl>";
      oh += "<h3>Actions</h3>";
      if (!adminTokenHas()) oh += "<p>Set an admin token to submit operations.</p>";
      oh += "<ul>";
      d.actions.items.forEach(function (a, index) {
        oh += "<li><code>" + assessmentText(a.actionType) + "</code> — Qualified: " +
          (a.qualified ? "yes" : "no") + ", Suggested: " + (a.suggested ? "yes" : "no") +
          ", Fillable: " + (a.fillable ? "yes" : "no") + ", Cause: <code>" +
          assessmentText(a.cause) + "</code>, In flight: " + (a.inFlight ? assessmentText(a.inFlight.status) + " " + assessmentText(a.inFlight.id) : "no");
        if (adminTokenHas() && a.qualified) {
          oh += ' <button class="btn" type="button" id="assessment-action-' + index + '">Review action</button>';
        }
        oh += "</li>";
      });
      artifactEvidenceOperations.innerHTML = oh + "</ul>";
      d.actions.items.forEach(function (action, index) {
        var button = document.getElementById("assessment-action-" + index);
        if (button && action.qualified && adminTokenHas()) {
          button.addEventListener("click", function () { runAssessmentAction(state, action, null); });
        }
      });
    }
  }

  function renderAssessmentEvidence(state) {
    if (!artifactEvidencePerEvidence) return;
    var ev = state.snapshot.evidence;
    var h = "<h3>Evidence</h3><dl><dt>Candidates</dt><dd>" + assessmentText(ev.candidateCount) +
      "</dd><dt>Verified</dt><dd>" + assessmentText(ev.verifiedCount) +
      "</dd><dt>Counts</dt><dd>" + assessmentCountsText(ev.counts) +
      "</dd><dt>Latest observed at</dt><dd>" + assessmentText(ev.latestObservedAt) +
      "</dd><dt>Latest verified observed at</dt><dd>" + assessmentText(ev.latestVerifiedObservedAt) +
      "</dd></dl>";
    if (state.items.length === 0) {
      if (!state.loading) h += '<div class="empty-state"><p>No evidence items.</p></div>';
    } else {
      h += '<div class="table-scroll"><table class="matrix-table">' + "<thead><tr><th>Evidence ID</th><th>Attempt ID</th><th>Predicate</th>" +
        "<th>Status</th><th>Source</th><th>Observed at</th><th>Verified at</th></tr></thead><tbody>";
      state.items.forEach(function (it, index) {
        h += "<tr><td><code>" + assessmentText(it.evidenceId) + "</code>" +
          (adminTokenHas() && !state.loading ? ' <button type="button" class="btn" id="assessment-verify-' +
            index + '">Verify evidence</button>' : "") + "</td><td><code>" +
          assessmentText(it.attemptId) + "</code></td><td>" + assessmentText(it.predicate) + "</td><td>" +
          assessmentText(it.status) + "</td><td>" + assessmentText(it.source) + "</td><td>" +
          assessmentText(it.observedAt) + "</td><td>" + assessmentText(it.verifiedAt) + "</td></tr>";
      });
      h += "</tbody></table></div>";
    }
    if (state.loading) {
      h += '<div class="empty-state"><p>Loading more&hellip;</p></div>';
    } else if (!state.finished) {
      h += '<p><button type="button" id="assessment-load-more-btn">Load more evidence</button></p>';
    } else {
      h += "<p>All evidence loaded.</p>";
    }
    artifactEvidencePerEvidence.innerHTML = h;
    if (adminTokenHas() && !state.loading) {
      state.items.forEach(function (item, index) {
        var button = document.getElementById("assessment-verify-" + index);
        if (button) button.addEventListener("click", function () { runAssessmentAction(state, null, item); });
      });
    }
    var btn = document.getElementById("assessment-load-more-btn");
    if (btn) btn.addEventListener("click", function () { loadMoreAssessment(state); });
  }

  function openArtifactEvidenceCompletion(artifactId) {
    assessmentReadState = null;
    nextOriginPathsGeneration();
    if (artifactOriginPathsPanel) artifactOriginPathsPanel.className = "hidden";
    var gen = nextAssessmentGeneration();
    assessmentView.artifactId = artifactId;
    if (artifactsList) artifactsList.className = "hidden";
    if (artifactEvidencePanel) artifactEvidencePanel.className = "";
    if (artifactEvidenceTitle) {
      artifactEvidenceTitle.textContent = "Evidence completion — " + artifactId;
    }
    if (artifactEvidenceIdentity) {
      artifactEvidenceIdentity.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    if (artifactEvidenceScope) {
      artifactEvidenceScope.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    if (artifactEvidenceGaps) artifactEvidenceGaps.innerHTML = "";
    if (artifactEvidencePerEvidence) {
      artifactEvidencePerEvidence.innerHTML =
        '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    if (artifactEvidenceOperations) artifactEvidenceOperations.innerHTML = "";
    if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
    pushEvidenceView(artifactId);
    openAssessment(artifactId, gen);
  }

  // ---- Browser back/forward integration for the Evidence Completion panel --
  //
  // Opening the Evidence Completion panel pushes a History entry
  // (``{view: 'evidence', artifactId}``) so the browser Back/Forward buttons
  // mirror the in-panel Back button.  When the History API is unavailable
  // (the Node test sandbox), the panel still opens/cleans up exactly as
  // before — the URL and history code paths are no-ops.

  var EVIDENCE_VIEW_STATE = "evidence";

  function currentViewState() {
    if (typeof window !== "undefined" && window.history
        && window.history.state && typeof window.history.state === "object") {
      return window.history.state;
    }
    return null;
  }

  function pushEvidenceView(artifactId) {
    // Keep exactly ONE evidence entry in the history:
    //  - a fresh open from the list pushes a new entry;
    //  - a direct switch from another artifact's panel replaces the current
    //    entry so a single browser Back returns to the list in one step;
    //  - a popstate restore of the same view is a no-op (no unbounded growth).
    var state = currentViewState();
    var hasEvidenceApi = typeof window !== "undefined" && window.history;
    if (state && state.view === EVIDENCE_VIEW_STATE
        && state.artifactId === artifactId) {
      return;
    }
    if (!hasEvidenceApi) return;
    try {
      var url = "#/artifact/" + encodeURIComponent(artifactId);
      var payload = { view: EVIDENCE_VIEW_STATE, artifactId: artifactId };
      if (state && state.view === EVIDENCE_VIEW_STATE
          && typeof window.history.replaceState === "function") {
        window.history.replaceState(payload, "", url);
      } else if (typeof window.history.pushState === "function") {
        window.history.pushState(payload, "", url);
      }
    } catch (e) {
      // Never break the panel open path over an unavailable History API.
    }
  }

  function handlePopState(event) {
    var state = event && event.state;
    if (state && state.view === EVIDENCE_VIEW_STATE
        && isValidArtifactId(state.artifactId)) {
      openArtifactEvidenceCompletion(state.artifactId);
    } else {
      closeArtifactPanel();
    }
  }

  function backToArtifactsList() {
    var state = currentViewState();
    closeArtifactPanel();
    if (state && state.view === EVIDENCE_VIEW_STATE && typeof window.history.back === "function") {
      try {
        window.history.back();
      } catch (_) {
        // The panel is already closed even if the History API is unavailable.
      }
    }
  }

  function closeArtifactPanel() {
    nextOriginPathsGeneration();
    assessmentReadState = null;
    assessmentView.artifactId = null;
    nextAssessmentGeneration();
    if (artifactEvidencePanel) artifactEvidencePanel.className = "hidden";
    if (artifactOriginPathsPanel) artifactOriginPathsPanel.className = "hidden";
    if (artifactsList) artifactsList.className = "";
  }

  // ---- External-Origin Phase 6: Origin path detail panel (read-only) ------

  var originPathsGen = 0;
  function nextOriginPathsGeneration() { return ++originPathsGen; }

  function openArtifactOriginPaths(artifactId) {
    assessmentReadState = null;
    assessmentView.artifactId = null;
    nextAssessmentGeneration();
    var gen = nextOriginPathsGeneration();
    if (artifactsList) artifactsList.className = "hidden";
    if (artifactEvidencePanel) artifactEvidencePanel.className = "hidden";
    if (artifactOriginPathsPanel) artifactOriginPathsPanel.className = "";
    if (artifactOriginPathsTitle) {
      artifactOriginPathsTitle.textContent = "Origin paths — " + artifactId;
    }
    if (artifactOriginPathsSummary) {
      artifactOriginPathsSummary.innerHTML =
        '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    if (artifactOriginPathsList) {
      artifactOriginPathsList.innerHTML = "";
    }
    fetchJSON("/api/v1/artifacts/" + encodeURIComponent(String(artifactId)))
      .then(function (detail) {
        if (gen !== originPathsGen) return;
        renderOriginPathsSummary(detail);
      })
      .catch(function (err) {
        if (gen !== originPathsGen) return;
        renderOriginPathsError("Failed to load artifact detail: " + err.message);
      });
    fetchJSON("/api/v1/artifacts/" + encodeURIComponent(String(artifactId)) +
              "/origin-paths?limit=100&offset=0")
      .then(function (data) {
        if (gen !== originPathsGen) return;
        renderOriginPathsList(data.items || [], data.total || 0);
      })
      .catch(function (err) {
        if (gen !== originPathsGen) return;
        renderOriginPathsError("Failed to load origin paths: " + err.message);
      });
  }

  function renderOriginPathsError(msg) {
    if (artifactOriginPathsSummary) {
      artifactOriginPathsSummary.innerHTML =
        '<div class="error-state"><p>' + escHtml(msg) + "</p></div>";
    }
  }

  function renderOriginPathsSummary(detail) {
    if (!artifactOriginPathsSummary) return;
    var art = detail.artifact || {};
    var html = "<h3>Artifact</h3><dl>";
    html += "<dt>Repository</dt><dd><code class='break-all'>" +
      escHtml(art.repositoryUri) + "</code></dd>";
    html += "<dt>Digest</dt><dd><code class='break-all'>" +
      escHtml(art.digest) + "</code></dd>";
    if (detail.evidenceLevel) {
      html += "<dt>Evidence Level</dt><dd>" +
        badge("Level " + detail.evidenceLevel,
              evidenceLevelClass(detail.evidenceLevel)) + "</dd>";
    }
    if (detail.origin) {
      html += "<dt>Origin</dt><dd>" +
        badge(detail.origin.originClass, "info") + " " +
        badge(detail.origin.originVerificationStatus || "unknown", "default") + "</dd>";
      if (detail.origin.verifiedPathCount !== undefined) {
        html += "<dt>Verified paths</dt><dd>" + detail.origin.verifiedPathCount + "</dd>";
      }
    }
    if (detail.verifiedOriginPaths && detail.verifiedOriginPaths.length) {
      html += "<dt>Verified origin paths</dt><dd>";
      detail.verifiedOriginPaths.forEach(function (p) {
        html += '<div style="margin:0.2em 0">' + badge(p.type || "unknown", "success");
        if (p.vendorId) {
          html += " " + escHtml(p.vendorId) +
            ' <code class="mono-block" style="font-size:0.85em">' +
            escHtml(shortDigest(p.publicKeySha256)) + "</code>" +
            " " + escHtml(p.signatureKind || "");
        }
        if (p.upstreamId) html += " " + escHtml(p.upstreamId);
        if (p.sourceRepositoryUri) {
          html += " <code class='mono-block' style='font-size:0.85em'>" +
            escHtml(p.sourceRepositoryUri) + "</code>";
        }
        if (p.commitSha) html += " commit " + escHtml(p.commitSha);
        html += "</div>";
      });
      html += "</dd>";
    }
    html += vendorSignerStateLine({ vendorSignerState: detail.vendorSignerState });
    html += "</dl>";
    html += "<p class='obs-note'>Source verification only &mdash; not a policy decision or promotion.</p>";
    artifactOriginPathsSummary.innerHTML = html;
  }

  function renderOriginPathsList(items, total) {
    if (!artifactOriginPathsList) return;
    if (!items.length) {
      artifactOriginPathsList.innerHTML =
        '<div class="empty-state"><p>No origin paths recorded for this artifact.</p></div>';
      return;
    }
    var html = "";
    items.forEach(function (item) {
      html += '<div class="detail-card" style="margin:0.4em 0">';
      html += "<dl>";
      html += "<dt>Path</dt><dd>" +
        badge(item.pathType || "unknown", item.active ? "info" : "default") + " " +
        badge(item.status || "unknown", pathStatusClass(item.status)) + " " +
        (item.active ? "" : badge("inactive", "default"));
      if (item.detail) {
        var d = item.detail;
        if (d.vendorId) {
          html += "<dt>Vendor</dt><dd>" + escHtml(d.vendorId) +
            " " + escHtml(d.signatureKind || "") +
            ' <code class="mono-block" style="font-size:0.85em">' +
            escHtml(shortDigest(d.publicKeySha256)) + "</code>" +
            '<br><code class="break-all" style="font-size:0.85em">' +
            escHtml(d.referrerDigest || "") + "</code></dd>";
        }
        if (d.upstreamId) {
          html += "<dt>Upstream</dt><dd>" + escHtml(d.upstreamId) +
            " — " + escHtml(d.sourceRepository || "") + "</dd>";
        }
        if (d.sourceRepositoryUri) {
          html += "<dt>Source</dt><dd>" +
            escHtml(d.sourceRepositoryUri) + " commit " + escHtml(d.commitSha) + "</dd>";
        }
      }
      if (item.lastVerifiedAt) {
        html += "<dt>Last verified</dt><dd>" + escHtml(item.lastVerifiedAt) + "</dd>";
      }
      if (item.lastSeenAt) {
        html += "<dt>Last seen</dt><dd>" + escHtml(item.lastSeenAt) + "</dd>";
      }
      html += "</dl>";
      html += "</div>";
    });
    if (total > items.length) {
      html += '<p class="obs-note">Showing ' + items.length + " of " +
        total + " recorded paths.</p>";
    }
    artifactOriginPathsList.innerHTML = html;
  }

  var PEV_HEX64_RE = /^[0-9a-f]{64}$/;
  var PEV_BUNDLE_MEDIA_TYPE =
    "application/vnd.dev.sigstore.bundle.v0.3+json";
  var PEV_MANIFEST_PREDICATE =
    "https://cyberresilience.local/attestations/crl-observation-manifest/v1";
  var PEV_CRL_MEMBER_PREDICATES = [
    "https://cyclonedx.org/bom",
    "https://cosign.sigstore.dev/attestation/vuln/v1",
  ];
  var PEV_CONFIRMED_STATUSES = {
    queued: true,
    running: true,
    succeeded: true,
    failed: true,
    blocked: true,
    cancelled: true,
  };
  var PEV_MATERIAL_MAX_BYTES = 25165824;
  var PEV_OP_ID_RE = /^op-[0-9a-f]{64}$/;

  var pevTokenEpoch = 0;
  function pevPlainObject(value) {
    return !!value && typeof value === "object" && !Array.isArray(value);
  }

  function pevOwn(object, key) {
    return !!object && Object.prototype.hasOwnProperty.call(object, key);
  }

  function pevOwnTrue(object, key) {
    return pevOwn(object, key) && object[key] === true;
  }

  function pevHex64(value) {
    return typeof value === "string" && PEV_HEX64_RE.test(value);
  }

  function pevNonNegativeInt(value) {
    return typeof value === "number" && isFinite(value) &&
      Math.floor(value) === value && value >= 0;
  }

  function pevCancelResponseBody(res) {
    try {
      if (res && res.body && typeof res.body.getReader === "function") {
        var reader = res.body.getReader();
        if (reader && typeof reader.cancel === "function") {
          reader.cancel();
        }
      } else if (res && res.body && typeof res.body.cancel === "function") {
        res.body.cancel();
      }
    } catch (e) { /* response may already be closed */ }
  }

  function pevDecodeUtf8(bytes) {
    if (typeof TextDecoder !== "undefined") {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    }
    var out = "";
    for (var i = 0; i < bytes.length; i += 1) {
      out += String.fromCharCode(bytes[i]);
    }
    return decodeURIComponent(escape(out));
  }

  function pevUtf8ByteLength(text) {
    var count = 0;
    for (var i = 0; i < text.length; i += 1) {
      var code = text.charCodeAt(i);
      if (code < 0x80) {
        count += 1;
      } else if (code < 0x800) {
        count += 2;
      } else if (code >= 0xD800 && code <= 0xDBFF &&
                 i + 1 < text.length) {
        var next = text.charCodeAt(i + 1);
        if (next >= 0xDC00 && next <= 0xDFFF) {
          count += 4;
          i += 1;
        } else {
          count += 3;
        }
      } else {
        count += 3;
      }
    }
    return count;
  }

  function pevParseJsonObject(text) {
    if (typeof text !== "string" || !text) return null;
    try {
      var parsed = JSON.parse(text);
      return pevPlainObject(parsed) ? parsed : null;
    } catch (e) {
      return null;
    }
  }

  function pevReadBoundedResponse(res) {
    return new Promise(function (resolve, reject) {
      var rawLength = null;
      if (res && res.headers && typeof res.headers.get === "function") {
        rawLength = res.headers.get("Content-Length");
      }
      var declared = null;
      if (rawLength !== null && rawLength !== undefined) {
        if (typeof rawLength !== "string" ||
            !/^(0|[1-9][0-9]*)$/.test(rawLength)) {
          pevCancelResponseBody(res);
          reject({ invalidResponse: true });
          return;
        }
        declared = parseInt(rawLength, 10);
        if (!isFinite(declared) || declared < 0 ||
            declared > PEV_MATERIAL_MAX_BYTES) {
          pevCancelResponseBody(res);
          reject({ invalidResponse: true });
          return;
        }
      }
      if (!res || !res.body ||
          typeof res.body.getReader !== "function") {
        reject({ invalidResponse: true });
        return;
      }
      var reader;
      try {
        reader = res.body.getReader();
      } catch (e) {
        reject({ invalidResponse: true });
        return;
      }
      var chunks = [];
      var total = 0;
      var finished = false;
      function cancelAndReject() {
        if (finished) return;
        finished = true;
        try {
          if (reader && typeof reader.cancel === "function") {
            reader.cancel();
          }
        } catch (e) { /* ignore */ }
        chunks = [];
        reject({ invalidResponse: true });
      }
      function finish() {
        if (finished) return;
        if (declared !== null && total !== declared) {
          cancelAndReject();
          return;
        }
        var bytes = new Uint8Array(total);
        var offset = 0;
        for (var i = 0; i < chunks.length; i += 1) {
          bytes.set(chunks[i], offset);
          offset += chunks[i].length;
        }
        var text;
        try {
          text = pevDecodeUtf8(bytes);
        } catch (e) {
          cancelAndReject();
          return;
        }
        finished = true;
        resolve({
          status: res.status,
          ok: res.ok,
          text: text,
          declared: declared,
        });
      }
      function step() {
        return reader.read().then(function (part) {
          if (finished) return;
          if (!part || part.done) {
            finish();
            return;
          }
          var value = part.value;
          var piece;
          if (typeof value === "string") {
            piece = new TextEncoder().encode(value);
          } else if (value instanceof Uint8Array) {
            piece = value;
          } else if (value && value.buffer) {
            piece = new Uint8Array(
              value.buffer, value.byteOffset || 0, value.byteLength);
          } else {
            piece = new Uint8Array(value || []);
          }
          total += piece.length;
          if (total > PEV_MATERIAL_MAX_BYTES ||
              (declared !== null && total > declared)) {
            cancelAndReject();
            return;
          }
          chunks.push(piece);
          step();
        }).catch(function () {
          cancelAndReject();
        });
      }
      step();
    });
  }

  function pevExpectedTarget(artifact, record) {
    return {
      kind: "evidence",
      artifactId: artifact.id,
      evidenceId: record.evidenceId,
      repositoryUri: artifact.repositoryUri,
      digest: "sha256:" + record.statementSha256,
    };
  }

  function pevTargetMatches(materialTarget, expectedTarget) {
    if (!pevPlainObject(materialTarget)) return false;
    return materialTarget.kind === "evidence" &&
      materialTarget.artifactId === expectedTarget.artifactId &&
      materialTarget.evidenceId === expectedTarget.evidenceId &&
      materialTarget.repositoryUri === expectedTarget.repositoryUri &&
      materialTarget.digest === expectedTarget.digest;
  }

  function pevSanitizeRequest(material, record, artifact) {
    var req = material.request;
    var kind = material.kind;
    if (!pevPlainObject(req)) return null;
    if (req.protocolVersion !== "1") return null;
    if (typeof req.requestId !== "string" ||
        req.requestId.length < 1 || req.requestId.length > 128) return null;
    if (req.kind !== kind) return null;
    if (!pevPlainObject(req.subject) ||
        req.subject.repositoryUri !== artifact.repositoryUri ||
        req.subject.digest !== artifact.digest) return null;
    if (kind === "external-bundle") {
      if (!pevPlainObject(req.object) || !pevPlainObject(req.statement)) {
        return null;
      }
      var o = req.object;
      var s = req.statement;
      if (o.mediaType !== PEV_BUNDLE_MEDIA_TYPE ||
          o.encoding !== "base64" ||
          typeof o.bytes !== "string" ||
          !pevHex64(o.sha256) ||
          !pevNonNegativeInt(o.sizeBytes)) return null;
      if (!pevHex64(s.sha256) ||
          typeof s.predicateType !== "string" ||
          s.predicateType.length === 0) return null;
      if (s.sha256 !== record.statementSha256 ||
          s.predicateType !== record.predicateType) return null;
      return {
        protocolVersion: "1",
        requestId: req.requestId,
        kind: "external-bundle",
        object: {
          mediaType: o.mediaType,
          encoding: o.encoding,
          bytes: o.bytes,
          sha256: o.sha256,
          sizeBytes: o.sizeBytes,
        },
        statement: {
          sha256: s.sha256,
          predicateType: s.predicateType,
        },
        subject: {
          repositoryUri: req.subject.repositoryUri,
          digest: req.subject.digest,
        },
      };
    }
    if (kind === "crl-observation-manifest") {
      if (!pevPlainObject(req.object) ||
          !pevPlainObject(req.statement) ||
          !pevPlainObject(req.manifest)) return null;
      var o2 = req.object;
      var st2 = req.statement;
      var mf = req.manifest;
      if (o2.mediaType !== PEV_BUNDLE_MEDIA_TYPE ||
          !pevHex64(o2.sha256) ||
          !pevNonNegativeInt(o2.sizeBytes)) return null;
      if (st2.predicateType !== PEV_MANIFEST_PREDICATE) return null;
      if (!pevHex64(mf.sha256) ||
          !pevHex64(mf.setDigest) ||
          mf.setDigestVersion !== "v1") return null;
      return {
        protocolVersion: "1",
        requestId: req.requestId,
        kind: "crl-observation-manifest",
        object: {
          mediaType: o2.mediaType,
          sha256: o2.sha256,
          sizeBytes: o2.sizeBytes,
        },
        statement: {
          predicateType: st2.predicateType,
        },
        subject: {
          repositoryUri: req.subject.repositoryUri,
          digest: req.subject.digest,
        },
        manifest: {
          sha256: mf.sha256,
          setDigest: mf.setDigest,
          setDigestVersion: mf.setDigestVersion,
        },
      };
    }
    return null;
  }

  function pevConfirmationValid(op, target) {
    if (!pevPlainObject(op)) return false;
    if (typeof op.id !== "string" || !PEV_OP_ID_RE.test(op.id)) {
      return false;
    }
    if (op.operationType !== "verify-evidence") return false;
    if (op.targetKind !== "evidence") return false;
    if (typeof op.status !== "string" ||
        !pevOwnTrue(PEV_CONFIRMED_STATUSES, op.status)) return false;
    if (op.targetUri !== target.repositoryUri) return false;
    if (op.targetDigest !== target.digest) return false;
    return true;
  }

  function buildEvidenceCompletionPayload(operationType, artifact, upstreamId, repositoryPath) {
    var payload = {
      operationType: operationType,
      target: {
        kind: "ociArtifact",
        artifactId: artifact.id,
        repositoryUri: artifact.repositoryUri,
        digest: artifact.digest,
      },
    };
    if (operationType === "verify-upstream") {
      payload.upstreamId = upstreamId;
      if (repositoryPath) payload.repositoryPath = repositoryPath;
    }
    return payload;
  }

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
    (artifactsCache || []).forEach(function (art) {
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
    renderArtifacts(artifactsCache || []);
    updateAebToolbar();
  }

  function aebToggleSelection(id, checked) {
    if (!isValidArtifactId(id)) return;
    if (checked) aebSelection.ids[id] = true;
    else delete aebSelection.ids[id];
    renderArtifacts(artifactsCache || []);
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
    renderArtifacts(artifactsCache || []);
    updateAebToolbar();
  }

  function aebSelectAllShown() {
    var shown = aebShownArtifactIds();
    var next = Object.create(null);
    shown.forEach(function (id) { next[id] = true; });
    aebSelection.ids = next;
    renderArtifacts(artifactsCache || []);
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
      escHtml(String(ops.attestCrlObservation || 0)) + " attest, " +
      escHtml(String(ops.verifyArtifact || 0)) + " verify.</p>";
    if (data.mode === "refresh-crl-evidence") {
      summary += "<p class=\"obs-note\">Force refresh regenerates every CRL " +
        "observation and then attests + verifies. Historical evidence is " +
        "retained.</p>";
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
        return escHtml(s.action) + ": " + escHtml(aebStepStatusLabel(s.status));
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
          return escHtml(s.operationType) + ": " +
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

  if (artifactEvidenceBack && artifactEvidenceBack.addEventListener) {
    artifactEvidenceBack.addEventListener("click", backToArtifactsList);
  }
  if (artifactOriginPathsBack && artifactOriginPathsBack.addEventListener) {
    artifactOriginPathsBack.addEventListener("click", backToArtifactsList);
  }
  if (typeof window !== "undefined" && window.addEventListener) {
    window.addEventListener("popstate", handlePopState);
  }
  if (artifactsList && artifactsList.addEventListener) {
    artifactsList.addEventListener("click", function (e) {
      var t = e.target;
      var btn = drillDownClosest(t, artifactsList, "data-evidence-completion-id");
      if (btn && isValidArtifactId(btn.getAttribute("data-evidence-completion-id"))) {
        openArtifactEvidenceCompletion(btn.getAttribute("data-evidence-completion-id"));
        return;
      }
      var opBtn = drillDownClosest(t, artifactsList, "data-origin-paths-id");
      if (opBtn && isValidArtifactId(opBtn.getAttribute("data-origin-paths-id"))) {
        openArtifactOriginPaths(opBtn.getAttribute("data-origin-paths-id"));
      }
    });
  }
  if (buildsList && buildsList.addEventListener) {
    buildsList.addEventListener("click", function (e) {
      var btn = drillDownClosest(e.target, buildsList, "data-build-artifact-id");
      if (!btn) return;
      var artifactId = btn.getAttribute("data-build-artifact-id");
      if (!isValidArtifactId(artifactId)) return;
      showView(viewArtifacts);
      openArtifactEvidenceCompletion(artifactId);
    });
  }
  // ---- sync status page -------------------------------------------------

  function loadSyncStatus() {
    syncStatusList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    fetchJSON("/api/v1/sync-status")
      .then(function (data) { renderSyncStatus(data.targets || []); })
      .catch(function (err) {
        syncStatusList.innerHTML =
          '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
      });
  }

  function renderSyncStatus(targets) {
    if (!targets.length) {
      syncStatusList.innerHTML =
        '<div class="empty-state"><h3>No Sync Targets</h3><p>Configure sync applications and run the CLI to see sync status here.</p></div>';
      return;
    }

    var html = "";
    targets.forEach(function (t) {
      var statusCls = t.status === "ok" ? "success" : t.status === "error" ? "danger" : t.status === "never_run" ? "default" : "warning";
      html += '<div class="detail-card">';
      html += '<h3>' + escHtml(t.collector) + " &#8594; " + escHtml(t.targetKey) + "</h3>";
      html += "<dl>";
      html += "<dt>Status</dt><dd>" + badge(t.status, statusCls) + "</dd>";
      if (t.lastSuccessAt) html += "<dt>Last Success</dt><dd>" + escHtml(t.lastSuccessAt) + "</dd>";
      if (t.lastAttemptAt) html += "<dt>Last Attempt</dt><dd>" + escHtml(t.lastAttemptAt) + "</dd>";
      if (t.lastError) {
        html += "<dt>Last Error</dt><dd><code>" + escHtml(t.lastError.code) + "</code>: " + escHtml(t.lastError.message || "") + "</dd>";
      }
      html += "<dt>Active Issues</dt><dd>" + t.activeIssues + "</dd>";
      html += "<dt>Total Runs</dt><dd>" + (t.totalRuns || 0) + "</dd>";
      if (t.checkpointVersion) html += "<dt>Checkpoint</dt><dd>v" + t.checkpointVersion + " (" + escHtml(t.checkpointMode || "unknown") + ")</dd>";
      html += "</dl>";
      html += "</div>";
    });

    syncStatusList.innerHTML = html;
  }

  // ---- data quality page ------------------------------------------------

  function loadDataQuality(query) {
    var url = "/api/v1/data-quality-issues?active=true";
    if (query) {
      url += "&target=" + encodeURIComponent(query);
    }
    dqIssuesList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    fetchJSON(url)
      .then(function (data) { renderDataQuality(data.issues || []); })
      .catch(function (err) {
        dqIssuesList.innerHTML =
          '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
      });
  }

  function renderDataQuality(issues) {
    if (!issues.length) {
      dqIssuesList.innerHTML =
        '<div class="empty-state"><h3>No Active Issues</h3><p>All data quality checks passed.</p></div>';
      return;
    }

    var html = "";
    issues.forEach(function (dq) {
      var severityCls = dq.active ? "warning" : "default";
      html += '<div class="detail-card">';
      html += '<h3>' + badge(dq.issueCode, severityCls) + " " + escHtml(dq.resourceKind) + "</h3>";
      html += "<dl>";
      html += "<dt>Collector</dt><dd>" + escHtml(dq.collector) + "</dd>";
      html += "<dt>Target</dt><dd>" + escHtml(dq.targetKey) + "</dd>";
      html += "<dt>Message</dt><dd>" + escHtml(dq.message) + "</dd>";
      if (dq.externalRef) html += "<dt>Reference</dt><dd><code>" + escHtml(dq.externalRef) + "</code></dd>";
      html += "<dt>Count</dt><dd>" + dq.occurrenceCount + "</dd>";
      html += "<dt>First Seen</dt><dd>" + escHtml(dq.firstSeenAt) + "</dd>";
      html += "<dt>Last Seen</dt><dd>" + escHtml(dq.lastSeenAt) + "</dd>";
      html += "<dt>Active</dt><dd>" + (dq.active ? "Yes" : "No") + "</dd>";
      if (dq.resolvedAt) html += "<dt>Resolved</dt><dd>" + escHtml(dq.resolvedAt) + "</dd>";
      html += "</dl>";
      html += "</div>";
    });

    dqIssuesList.innerHTML = html;
  }

  // ---- search handlers --------------------------------------------------

  var revisionTimer, artifactTimer, buildTimer, dqTimer, evidenceTimer, trustTimer;
  var sourceLinksTimer;
  var policyTimer;
  if (revisionSearch) {
    revisionSearch.addEventListener("input", function () {
      clearTimeout(revisionTimer);
      revisionTimer = setTimeout(function () {
        loadRevisions(revisionSearch.value.trim() || null);
      }, 300);
    });
  }
  if (artifactSearch) {
    artifactSearch.addEventListener("input", function () {
      clearTimeout(artifactTimer);
      artifactListGeneration++;
      artifactsListPending = true;
      artifactsCache = [];
      clearAssessmentSummaries();
      artifactsList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
      artifactTimer = setTimeout(function () {
        loadArtifacts(artifactSearch.value.trim() || null);
      }, 300);
    });
  }
  if (artifactHideAbsent) {
    artifactHideAbsent.addEventListener("change", function () {
      // No refetch needed: the server data is already cached; only the
      // presentation filter changes.
      renderArtifacts(artifactsCache);
    });
  }
  if (buildSearch) {
    buildSearch.addEventListener("input", function () {
      clearTimeout(buildTimer);
      buildTimer = setTimeout(function () {
        loadBuilds(buildSearch.value.trim() || null);
      }, 300);
    });
  }
  if (dqSearch) {
    dqSearch.addEventListener("input", function () {
      clearTimeout(dqTimer);
      dqTimer = setTimeout(function () {
        loadDataQuality(dqSearch.value.trim() || null);
      }, 300);
    });
  }
  if (evidenceSearch) {
    evidenceSearch.addEventListener("input", function () {
      clearTimeout(evidenceTimer);
      evidenceTimer = setTimeout(function () {
        loadEvidence(evidenceSearch.value.trim() || null);
      }, 300);
    });
  }
  if (trustSearch) {
    trustSearch.addEventListener("input", function () {
      clearTimeout(trustTimer);
      trustTimer = setTimeout(function () {
        loadTrust(trustSearch.value.trim() || null);
      }, 300);
    });
  }
  if (sourceLinksSearch) {
    sourceLinksSearch.addEventListener("input", function () {
      clearTimeout(sourceLinksTimer);
      sourceLinksTimer = setTimeout(function () {
        loadSourceLinks(sourceLinksSearch.value.trim() || null);
      }, 300);
    });
  }

  // Harbor repository drill-down (G1-R7).
  function drillDownClosest(el, container, attr) {
    while (el && el !== container) {
      if (el.getAttribute && el.getAttribute(attr)) {
        return el;
      }
      el = el.parentNode;
    }
    return null;
  }

  // Phase G4 R6: stale-response identity guard.  Every panel open increments
  // the UI generation and captures its stable target ID; every async callback
  // that writes the global draft/DOM re-checks both before mutating, so a slow
  // response for panel A can never overwrite panel B.
  var _uiGeneration = 0;

  function nextUiGeneration() {
    _uiGeneration += 1;
    return _uiGeneration;
  }

  function isCurrentGeneration(gen) {
    return gen === _uiGeneration;
  }

  // ---- Phase G4 event bindings ------------------------------------------

  if (adminTokenSetButton && adminTokenSetButton.addEventListener) {
    adminTokenSetButton.addEventListener("click", function () {
      var token = adminTokenInput ? adminTokenInput.value : "";
      var persist = adminTokenPersist ? adminTokenPersist.checked : false;
      if (!token) {
        if (adminTokenStatus) {
          adminTokenStatus.textContent = "Enter a token to connect.";
        }
        return;
      }
      setAdminTokenSession(token, persist);
      if (adminTokenInput) adminTokenInput.value = "";
      if (adminTokenClearButton) adminTokenClearButton.className = "btn";
      if (adminTokenSetButton) adminTokenSetButton.className = "btn hidden";
      if (adminTokenStatus) adminTokenStatus.textContent = "Connected. Token kept in memory.";
      updateAebToolbar();
    });
  }
  if (adminTokenClearButton && adminTokenClearButton.addEventListener) {
    adminTokenClearButton.addEventListener("click", function () {
      clearAdminTokenSession();
      if (adminTokenInput) adminTokenInput.value = "";
      if (adminTokenSetButton) adminTokenSetButton.className = "btn";
      if (adminTokenClearButton) adminTokenClearButton.className = "btn hidden";
      if (adminTokenStatus) adminTokenStatus.textContent = "Disconnected. Token cleared.";
      updateAebToolbar();
    });
  }




  if (policySearch) {
    policySearch.addEventListener("input", function () {
      clearTimeout(policyTimer);
      policyTimer = setTimeout(function () {
        loadPolicy(policySearch.value.trim() || null);
      }, 300);
    });
  }

  // ---- error state ------------------------------------------------------

  function showError(msg) {
    errorMessage.textContent = msg;
    errorState.classList.remove("hidden");
  }

  function hideError() {
    errorState.classList.add("hidden");
  }

  // ---- evidence page (Slice 4) -------------------------------------------

  function loadEvidence(query) {
    var url = "/api/v1/evidence";
    if (query) {
      // If 64-char hex, search by subject digest; otherwise artifactId.
      if (query.length === 64 && /^[0-9a-f]{64}$/.test(query)) {
        url += "?subject=" + encodeURIComponent(query);
      } else {
        url += "?artifactId=" + encodeURIComponent(query);
      }
    }
    if (evidenceList) {
      evidenceList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    fetchJSON(url)
      .then(function (data) { renderEvidence(data.items || []); })
      .catch(function (err) {
        if (evidenceList) {
          evidenceList.innerHTML =
            '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
        }
      });
  }

  function renderEvidence(items) {
    if (!evidenceList) return;
    if (!items.length) {
      evidenceList.innerHTML =
        '<div class="empty-state"><h3>No Evidence</h3><p>Run evidence discovery to populate this page.</p></div>';
      return;
    }

    // Group by predicate so that different producers and signature profiles
    // (crl-signed vs upstream-signed) appear side by side within the same
    // predicate (Phase C exit criterion).
    var groups = {};
    var order = [];
    items.forEach(function (ev) {
      var key = ev.predicateType || "_legacy";
      if (!groups[key]) {
        groups[key] = [];
        order.push(key);
      }
      groups[key].push(ev);
    });

    var html = "";
    order.forEach(function (key) {
      var group = groups[key];
      var title = group[0].predicateName || key;
      html += '<div class="detail-card">';
      html += '<h3>' + escHtml(title) + "</h3>";
      html += '<div class="table-scroll"><table class="matrix-table">';
      html += "<thead><tr>";
      html += "<th>Producer</th><th>Signature</th><th>Signature Identity</th>";
      html += "<th>CRL Observation</th><th>Status</th><th>Observed</th>";
      html += "</tr></thead><tbody>";
      group.forEach(function (ev) {
        html += "<tr>";
        html += "<td>" + escHtml(ev.producer.id);
        if (ev.producer.name) {
          html += '<span class="matrix-sub">' + escHtml(ev.producer.name);
          if (ev.producer.version) html += " " + escHtml(ev.producer.version);
          html += "</span>";
        }
        html += "</td>";
        html += "<td>" + signatureBadge(ev.signatureProfile) + "</td>";
        html += "<td>";
        if (ev.signatureIdentity) {
          html += '<code class="mono-small">' + escHtml(ev.signatureIdentity) + "</code>";
        } else {
          html += '<span class="obs-note">—</span>';
        }
        html += "</td>";
        html += "<td>" + crlObservationSummary(ev.crlObservation) + "</td>";
        html += "<td>" + badge(ev.status, statusBadgeClassEvidence(ev.status)) + "</td>";
        html += "<td>" + escHtml(ev.observedAt) + "</td>";
        html += "</tr>";
      });
      html += "</tbody></table></div>";
      html += "</div>";
    });

    evidenceList.innerHTML = html;
  }

  // ---- trust page (Slice 4) ----------------------------------------------

  function loadTrust(query) {
    var url = "/api/v1/trust/artifacts";
    if (query) {
      if (query.length === 64 && /^[0-9a-f]{64}$/.test(query)) {
        url += "?digest=" + encodeURIComponent(query);
      } else {
        url += "?repository=" + encodeURIComponent(query);
      }
    }
    if (trustList) {
      trustList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    fetchJSON(url)
      .then(function (data) { renderTrust(data.items || []); })
      .catch(function (err) {
        if (trustList) {
          trustList.innerHTML =
            '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
        }
      });
  }

  function renderTrust(items) {
    if (!trustList) return;
    if (!items.length) {
      trustList.innerHTML =
        '<div class="empty-state"><h3>No Trust Records</h3>' +
        "<p>Legacy artifact-level fixed-policy verification history appears " +
        "here; per-evidence verification is shown in an Artifact&rsquo;s " +
        "Evidence completion panel.</p></div>";
      return;
    }

    var html = "";
    items.forEach(function (t) {
      html += '<div class="detail-card">';
      html += '<h3><code class="mono-block">' + escHtml(t.digest.substring(0, 19) + "...") + "</code></h3>";
      html += "<dl>";
      html += "<dt>Repository</dt><dd><code>" + escHtml(t.repositoryUri) + "</code></dd>";
      html += "<dt>Evidence State</dt><dd>" + badge(t.evidenceState, statusBadgeClassTrust(t.evidenceState)) + "</dd>";
      html += "<dt>Referrers</dt><dd>" + escHtml(t.referrersCapability) + "</dd>";
      html += "<dt>Legacy Fallback</dt><dd>" + escHtml(t.legacyFallbackState) + "</dd>";
      if (t.latestVerification) {
        html += "<dt>Legacy verification (fixed-policy)</dt>" +
          '<dd data-trust-legacy-verification="1">' +
          badge(t.latestVerification.status, statusBadgeClassEvidence(t.latestVerification.status)) + "</dd>";
        if (t.latestVerification.trustPolicyDigest) {
          html += "<dt>Legacy trust policy</dt><dd><code>" + escHtml(t.latestVerification.trustPolicyDigest) + "</code></dd>";
        }
        html += "<dt>Legacy verified at</dt><dd>" + escHtml(t.latestVerification.verifiedAt) + "</dd>";
      } else {
        html += "<dt>Legacy verification (fixed-policy)</dt>" +
          "<dd><span class='obs-note'>No legacy artifact-level verification</span></dd>";
      }
      if (t.predicateCounts && Object.keys(t.predicateCounts).length > 0) {
        html += "<dt>Evidence</dt><dd>";
        Object.keys(t.predicateCounts).forEach(function (pt) {
          html += badge(_predicateLabel(pt) + ": " + t.predicateCounts[pt], "info") + " ";
        });
        html += "</dd>";
      }
      if (t.activeIssueCount > 0) {
        html += "<dt>Issues</dt><dd>" + badge(String(t.activeIssueCount), "warning") + "</dd>";
      }
      // Origin (Phase A).
      html += renderOrigin(t.origin);
      html += "</dl>";
      html += "</div>";
    });

    trustList.innerHTML = html;
  }

  // ---- source links page (Link-B) ----------------------------------------

  function loadSourceLinks(query) {
    if (sourceLinksList) {
      sourceLinksList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    if (!query) {
      fetchJSON("/api/v1/source-artifact-links")
        .then(function (data) { renderSourceLinks(data.links || []); })
        .catch(function (err) {
          if (sourceLinksList) {
            sourceLinksList.innerHTML =
              '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
          }
        });
      return;
    }
    var is40Hex = query.length === 40 && /^[0-9a-f]{40}$/.test(query);
    var is64Hex = query.length === 64 && /^[0-9a-f]{64}$/.test(query);
    // 40-hex → commit lookup.  A 64-hex value is ambiguous (a full Commit SHA
    // may be 64 hex per migration 008, or a sha256 digest) so query BOTH
    // directions and merge the results.
    var urls = [];
    if (is40Hex || is64Hex) {
      urls.push("/api/v1/source-artifact-links?commit=" + encodeURIComponent(query));
    }
    if (is64Hex) {
      urls.push("/api/v1/source-artifact-links?digest=" + encodeURIComponent(query));
    }
    if (!urls.length) {
      fetchJSON("/api/v1/source-artifact-links")
        .then(function (data) { renderSourceLinks(data.links || []); })
        .catch(function (err) {
          if (sourceLinksList) {
            sourceLinksList.innerHTML =
              '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
          }
        });
      return;
    }
    Promise.all(urls.map(function (u) { return fetchJSON(u); }))
      .then(function (results) {
        var seen = Object.create(null);
        var merged = [];
        results.forEach(function (res) {
          (res.links || []).forEach(function (l) {
            if (!seen[l.id]) {
              seen[l.id] = true;
              merged.push(l);
            }
          });
        });
        renderSourceLinks(merged);
      })
      .catch(function (err) {
        if (sourceLinksList) {
          sourceLinksList.innerHTML =
            '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
        }
      });
  }

  function renderSourceLinks(links) {
    if (!sourceLinksList) return;
    if (!links.length) {
      sourceLinksList.innerHTML =
        '<div class="empty-state"><h3>No Source Links</h3><p>Import SLSA Provenance or Evidence Manifest evidence to see Commit SHA &harr; Digest associations here.</p></div>';
      return;
    }

    var html = "";
    links.forEach(function (l) {
      var digestShort = l.digestHex ? l.digestHex.substring(0, 19) + "..." : "unknown";
      var commitShort = l.commitSha ? l.commitSha.substring(0, 12) + "..." : "unknown";
      html += '<div class="detail-card">';
      html += '<h3><code class="mono-block">' + escHtml(commitShort) + " &#8594; " + escHtml(digestShort) + "</code></h3>";
      html += "<dl>";
      html += "<dt>Source Repository</dt><dd><code>" + escHtml(l.sourceRepositoryUri) + "</code></dd>";
      html += "<dt>Commit SHA</dt><dd><code class=\"break-all\">" + escHtml(l.commitSha) + "</code></dd>";
      html += "<dt>Artifact Repository</dt><dd><code>" + escHtml(l.artifactRepositoryUri) + "</code></dd>";
      html += '<dt>Digest</dt><dd><code class="break-all">' + escHtml(l.digestHex) + "</code></dd>";
      html += "<dt>Link Status</dt><dd>" + badge(l.linkStatus, linkStatusBadgeClass(l.linkStatus)) + "</dd>";
      html += "<dt>Link Source</dt><dd>" + badge(linkSourceLabel(l.linkSource), "info") + "</dd>";
      if (l.linkReason) {
        html += "<dt>Reason</dt><dd><code>" + escHtml(l.linkReason) + "</code></dd>";
      }
      if (l.buildRunId) {
        html += "<dt>Build Run</dt><dd><code>" + escHtml(l.buildRunId) + "</code></dd>";
      }
      if (l.provider) {
        html += "<dt>Provider</dt><dd>" + badge(l.provider, l.provider) + "</dd>";
      }
      if (l.externalRunId) {
        html += "<dt>External Run</dt><dd>" + escHtml(l.externalRunId) + (l.attempt ? " (attempt " + l.attempt + ")" : "") + "</dd>";
      }
      if (l.evidenceRecordId) {
        html += "<dt>Evidence</dt><dd><code>" + escHtml(l.evidenceRecordId) + "</code></dd>";
      }
      if (l.verificationRecordId) {
        html += "<dt>Verification</dt><dd><code>" + escHtml(l.verificationRecordId) + "</code></dd>";
      }
      html += "<dt>Observed</dt><dd>" + escHtml(l.observedAt) + "</dd>";
      html += "<dt>Last Seen</dt><dd>" + escHtml(l.lastSeenAt) + "</dd>";
      html += "<dt>Platform ID</dt><dd><code>" + escHtml(l.id) + "</code></dd>";
      html += "</dl>";
      html += "</div>";
    });

    sourceLinksList.innerHTML = html;
  }

  // ---- harbor projects page (Phase G1) ------------------------------------




  // ---- Phase G4: inventory refresh capability metadata -------------------
  //
  // The server-fixed Harbor origin and refresh availability come from the
  // read-only projects list response (never from user input, Project text or
  // a DOM attribute).  The refresh button is disabled until the metadata has
  // been loaded and validated, and fails closed on any invalid/missing value.



  // Strict-enough client shape check for a canonical Project Prefix; the
  // server's parse_project_prefix remains the authoritative validator.








  // ---- harbor repository drill-down (G1-R7) -----------------------------








  // ---- Phase G4: management / profile / override editor flows -----------

  // Track an Operation: render its status immediately, then poll its fixed
  // self link with a single bounded timer.  Returns a stop() function.
  function trackOperation(operation, statusEl, handlers) {
    handlers = handlers || {};
    if (!operation || !statusEl) {
      if (operation && handlers.onDone) handlers.onDone(operation);
      return { stop: function () {} };
    }
    if (isOperationTerminal(operation.status)) {
      statusEl.innerHTML = renderOperationStatus(operation);
      if (handlers.onDone) handlers.onDone(operation);
      return { stop: function () {} };
    }
    statusEl.innerHTML = renderOperationStatus(operation);
    return startOperationPolling(operation.links && operation.links.self, {
      onUpdate: function (op) {
        statusEl.innerHTML = renderOperationStatus(op);
      },
      onDone: function (op) {
        statusEl.innerHTML = renderOperationStatus(op);
        if (handlers.onDone) handlers.onDone(op);
      },
      onTimeout: function () {
        statusEl.innerHTML = renderOperationStatusUnknown(operation);
        if (handlers.onTimeout) handlers.onTimeout();
      },
      onInvalid: function () {
        // The self link is malformed — the outcome is unknown.  Surface it
        // instead of silently stopping at queued (R8).
        statusEl.innerHTML = renderOperationStatusUnknown(operation);
        if (handlers.onInvalid) handlers.onInvalid();
      },
    });
  }

  function renderOperationStatusUnknown(op) {
    var html = '<div class="operation-status"><div class="detail-card">';
    html += "<h3>Operation status unknown</h3>";
    html += "<dl>";
    if (op && op.id) {
      html += "<dt>Operation ID</dt><dd><code>" + escHtml(op.id) + "</code></dd>";
    }
    html += "<dt>Guidance</dt><dd class='obs-note'>The status poll timed out; " +
      "the result is unknown. Please refresh manually. This is not a failure " +
      "indication.</dd>";
    html += "</dl></div></div>";
    return html;
  }


  var managementDraft = {
    projectId: null, projectName: null, projectPrefix: null,
    expectedVersion: 0, applicationId: null,
  };
  var _managementPolling = null;



  // Enable requires loaded facts + prefix confirmation + an Application;
  // disable requires loaded facts + the disable confirmation.  The buttons
  // are disabled until the server facts have actually loaded (fail closed).




  var _profilePolling = null;
  var _dependencyData = null;







  // Structured client validation for the Profile form.  render and submit
  // reuse the SAME result so errors always block submission (R9).


  // Load every page of the dependency API with a generation + projectId +
  // identity guard so a stale/incomplete result can never be presented as
  // authoritative ("no impact") for a different Project.  The profileVersion
  // observed on the FIRST page is required to stay identical on every later
  // page; a concurrent profile change marks the snapshot incomplete.



  // After a successful profile save the draft form is rebuilt from the
  // authoritative server state (new bundleId/mode/rules/configVersion).

  // On a version conflict the draft is kept; only the expectedVersion is
  // refreshed so the admin can compare against the latest server state.


  var _overridePolling = null;






  function renderRuleList(prefix, rules) {
    if (!rules || !rules.length) {
      return '<p class="obs-note">No rules.</p>';
    }
    var html = "";
    rules.forEach(function (r) {
      html += '<p class="mono-block break-all"><code>' + escHtml(r.id) + "</code> " +
        badge(r.kind, "info") + " " + escHtml(r.predicateType || r.originClass || "") + "</p>";
    });
    return html;
  }






  // Structured client validation for the Override form.  render and submit
  // reuse the SAME result; any error blocks submission (R9).  Additional rule
  // IDs are checked against the FULL Project base IDs too.









  // ---- policy page (Phase F) --------------------------------------------

  function loadPolicy(query) {
    if (policyMeta) {
      policyMeta.innerHTML = renderPolicyMetaPlaceholder();
    }
    if (policyList) {
      policyList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    var url = "/api/v1/policy/decisions";
    if (query) {
      if (query.length === 64 && /^[0-9a-f]{64}$/.test(query)) {
        url += "?digest=" + encodeURIComponent(query);
      } else {
        url += "?repositoryContains=" + encodeURIComponent(query);
      }
    }
    fetchJSON(url)
      .then(function (data) { renderPolicy(data.items || []); })
      .catch(function (err) {
        if (policyList) {
          policyList.innerHTML =
            '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
        }
      });
  }

  // ---- External-Origin Phase 6: configured trusted vendors (read-only) ----

  function loadTrustedVendors() {
    if (trustedVendorsList) {
      trustedVendorsList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    fetchJSON("/api/v1/trusted-vendors")
      .then(function (data) { renderTrustedVendors(data.vendors || []); })
      .catch(function (err) {
        if (trustedVendorsList) {
          trustedVendorsList.innerHTML =
            '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
        }
      });
  }

  function renderTrustedVendors(vendors) {
    if (!trustedVendorsList) return;
    if (!vendors.length) {
      trustedVendorsList.innerHTML =
        '<div class="empty-state"><h3>No vendors configured</h3>' +
        '<p>Offline vendor signature verification is disabled (trusted_vendors is empty).</p></div>';
      return;
    }
    var html = "";
    vendors.forEach(function (vendor) {
      html += '<div class="detail-card">';
      html += "<h3>" + escHtml(vendor.displayName || vendor.id) +
        ' <code class="mono-block">' + escHtml(vendor.id) + "</code></h3>";
      html += "<dl>";
      if (vendor.keys && vendor.keys.length) {
        html += "<dt>Keys</dt><dd>";
        vendor.keys.forEach(function (key) {
          html += '<div style="margin:0.2em 0">' +
            badge(key.active ? "active" : "inactive",
                  key.active ? "success" : "default") + " " +
            '<code>' + escHtml(key.keyId) + "</code> " +
            '<code class="mono-block" style="font-size:0.85em">' +
            escHtml(shortDigest(key.publicKeySha256)) + "</code>";
          if (key.algorithm) html += " " + escHtml(key.algorithm);
          if (key.notBefore || key.notAfter) {
            html += "<br><small class='obs-note'>";
            html += "valid " + (key.notBefore ? escHtml(key.notBefore) : "—") +
              " to " + (key.notAfter ? escHtml(key.notAfter) : "—");
            html += "</small>";
          }
          html += "</div>";
        });
        html += "</dd>";
      }
      html += "</dl>";
      html += "<p class='obs-note'>Source verification only &mdash; not a policy decision or promotion.</p>";
      html += "</div>";
    });
    trustedVendorsList.innerHTML = html;
  }

  function renderPolicyMetaPlaceholder() {
    return (
      '<div class="detail-card"><h3>Policy</h3>' +
      '<p class="obs-note">Evidence Trust/Assessment rules are evaluated over ' +
      "immutable subjects and Evidence Sets.</p>" +
      '<p class="obs-note">Observe only &mdash; decisions never trigger automatic promotion.</p>' +
      "</div>"
    );
  }

  function renderPolicyMeta(bundle) {
    if (!policyMeta) return "";
    policyMeta.innerHTML = renderPolicyMetaPlaceholder();
    return policyMeta.innerHTML;
  }

  function renderPolicy(items) {
    if (!policyList) return;
    if (!items.length) {
      policyList.innerHTML =
        '<div class="empty-state"><h3>No Policy Decisions</h3><p>Sync artifacts and evidence to compute decisions here.</p></div>';
      return;
    }

    var html = "";
    items.forEach(function (d) {
      html += '<div class="detail-card">';
      html += "<h3>" + policyDecisionBadge(d.decision) + " <code class=\"mono-block\">" + escHtml(d.subject.digest.substring(0, 19) + "...") + "</code></h3>";
      html += "<dl>";
      html += "<dt>Decision</dt><dd>" + escHtml(policyDecisionCopy(d.decision)) + "</dd>";
      html += "<dt>Mode</dt><dd>" + badge(d.mode, d.mode === "observe" ? "info" : "warning") + "</dd>";
      html += "<dt>Repository</dt><dd><code>" + escHtml(d.subject.repositoryUri) + "</code></dd>";
      if (d.policyAssignment) {
        var pa = d.policyAssignment;
        html += "<dt>Assignment</dt><dd>";
        html += badge(escHtml(pa.source || "unknown"), pa.source === "project" || pa.source === "repository_override" ? "info" : "warning") + " ";
        if (pa.projectName) {
          html += "<code>" + escHtml(pa.projectName) + "</code>";
        }
        if (pa.hasRepositoryOverride) {
          html += " <span class='obs-note'>repository override</span>";
        }
        if (pa.managementEnabled === false || pa.managementEffective === false) {
          html += " <span class='obs-note'>management not effective</span>";
        }
        html += "</dd>";
      }
      html += "<dt>Origin</dt><dd>" + badge(d.originClass || "unknown", d.originClass === "platform-built" ? "success" : "info") + "</dd>";
      if (d.policyBundle && d.policyBundle.digest) {
        html += "<dt>Policy Bundle</dt><dd><code>" + escHtml(d.policyBundle.digest) + "</code></dd>";
      }
      if (d.evidenceProfile) {
        var ep = d.evidenceProfile;
        html += "<dt>Evidence Profile</dt><dd>";
        html += badge("SBOM " + (ep.hasVerifiedSbom ? "yes" : "no"), ep.hasVerifiedSbom ? "success" : "default") + " ";
        html += badge("Vuln " + (ep.hasVerifiedVulnerabilityReport ? "yes" : "no"), ep.hasVerifiedVulnerabilityReport ? "success" : "default") + " ";
        html += badge("Provenance " + (ep.hasVerifiedProvenance ? "yes" : "no"), ep.hasVerifiedProvenance ? "success" : "default") + " ";
        html += badge("Manifest " + (ep.hasVerifiedEvidenceManifest ? "yes" : "no"), ep.hasVerifiedEvidenceManifest ? "success" : "default") + " ";
        if (ep.missingPredicates && ep.missingPredicates.length) {
          html += '<br><small class="obs-note">Missing verified evidence:</small> ';
          ep.missingPredicates.forEach(function (pt) {
            html += badge(_predicateLabel(pt), "warning") + " ";
          });
        }
        html += "</dd>";
      }
      if (d.violations && d.violations.length) {
        html += "<dt>Violations</dt><dd>";
        d.violations.forEach(function (v) {
          html += "<code>" + escHtml(v.ruleId) + "</code> (" + escHtml(v.outcome) + ")<br>";
        });
        html += "</dd>";
      }
      html += "<dt>Evaluated At</dt><dd>" + escHtml(d.evaluatedAt) + "</dd>";
      html += "<dt>Promotion</dt><dd><span class='obs-note'>Not available in this phase</span></dd>";
      html += "</dl>";
      html += "</div>";
    });

    policyList.innerHTML = html;
  }

  // ---- origin rendering (Phase A) -----------------------------------------

  function renderOrigin(origin) {
    if (!origin) return "";
    var html = "<dt>Origin</dt><dd>";
    // Origin class badge.
    var clsMap = {
      "platform-built": "success",
      "upstream-mirrored": "info",
      "external-imported": "warning",
      "manual-imported": "warning",
      "unknown-local": "default",
    };
    html += badge(origin.originClass, clsMap[origin.originClass] || "default");
    // Verification status.
    if (origin.originVerification) {
      var vMap = {
        verified: "success",
        rejected: "danger",
        execution_error: "warning",
        not_verified: "default",
        not_applicable: "default",
      };
      html += " " + badge(origin.originVerification.status, vMap[origin.originVerification.status] || "default");
      if (origin.originVerification.reason) {
        html += " " + escHtml(origin.originVerification.reason);
      }
    }
    // Link-C: verified source-link summary (only ever shown for a platform-built
    // origin backed by a trusted, verified source_artifact_links row).
    if (origin.sourceLink && origin.originClass === "platform-built") {
      var sl = origin.sourceLink;
      if (sl.linkStatus === "verified") {
        html += "<br><span class='obs-note'>Verified source:</span>";
      } else {
        // A non-verified link is only ever a hint/observation, never a
        // trusted conclusion (design §5.3).
        html += "<br><span class='obs-note'>Source (not verified):</span>";
      }
      if (sl.sourceRepositoryUri) {
        html += "<br><code class='mono-block' style='font-size:0.85em'>" + escHtml(sl.sourceRepositoryUri) + "</code>";
      }
      if (sl.commitSha) {
        html += "<br><code class='break-all' style='font-size:0.85em'>commit " + escHtml(sl.commitSha) + "</code>";
      }
      if (sl.linkSource) {
        html += "<br>" + badge(linkSourceLabel(sl.linkSource), "info");
      }
      // The source link status must match the trusted predicate: only
      // 'verified' is styled as success; anything else is a hint, never a
      // trusted conclusion (design §5.3).
      if (sl.linkStatus) {
        html += " " + badge(sl.linkStatus, linkStatusBadgeClass(sl.linkStatus));
      }
      if (sl.evidenceRecordId) {
        html += "<br><span class='obs-note'>Evidence:</span> <code>" + escHtml(sl.evidenceRecordId) + "</code>";
      }
      if (sl.verificationRecordId) {
        html += "<br><span class='obs-note'>Verification:</span> <code>" + escHtml(sl.verificationRecordId) + "</code>";
      }
    }
    // Reference summary.
    if (origin.referenceSummary) {
      html += "<br><code class='mono-block' style='font-size:0.85em'>" + escHtml(origin.referenceSummary) + "</code>";
    }
    if (origin.observedAt) {
      html += "<br><small class='obs-note'>Observed: " + escHtml(origin.observedAt) + "</small>";
    }
    html += "</dd>";
    return html;
  }

  // ---- init -------------------------------------------------------------


  if (window.addEventListener) {
    window.addEventListener("beforeunload", function (event) {
      if (!assessmentSubmissions.size) return;
      event.preventDefault();
      event.returnValue = true;
    });
  }

  adminTokenRestore();
  if (adminTokenHas() && adminTokenSetButton) adminTokenSetButton.className = "btn hidden";
  if (adminTokenHas() && adminTokenClearButton) adminTokenClearButton.className = "btn";
  if (adminTokenHas() && adminTokenStatus) {
    adminTokenStatus.textContent = "Connected (restored for this tab).";
  }

  updateHealth();
  updateSummary();

  setInterval(updateHealth, 30000);
  setInterval(updateSummary, 30000);

  // ---- test-only exports (strictly gated) --------------------------------
  // Expose utility and render functions ONLY when test mode is explicitly
  // enabled via window.__CRL_TEST_MODE__ === true (strict boolean).
  // Ordinary production pages never set this flag, so __crlInternals is
  // never created.  Render functions write to DOM (controlled side effects);
  // they are never "stateless" or "side-effect free".
  if (typeof window !== "undefined" && window.__CRL_TEST_MODE__ === true) {
    window.__crlInternals = {
      escHtml: escHtml,
      badge: badge,
      safeExternalUrl: safeExternalUrl,
      extLink: extLink,
      formatBytes: formatBytes,
      statusBadgeClass: statusBadgeClass,
      statusBadgeClassEvidence: statusBadgeClassEvidence,
      statusBadgeClassTrust: statusBadgeClassTrust,
      _predicateLabel: _predicateLabel,
      renderSyncStatus: renderSyncStatus,
      renderDataQuality: renderDataQuality,
      renderApplications: renderApplications,
      renderRepositories: renderRepositories,
      submitManagementAction: submitManagementAction,
      managementErrorText: managementErrorText,
      renderBuilds: renderBuilds,
      renderRevisions: renderRevisions,
      renderArtifacts: renderArtifacts,
      registryPresenceBadge: registryPresenceBadge,
      renderEvidence: renderEvidence,
      renderTrust: renderTrust,
      renderOrigin: renderOrigin,
      renderSourceLinks: renderSourceLinks,
      linkStatusBadgeClass: linkStatusBadgeClass,
      linkSourceLabel: linkSourceLabel,
      signatureProfileLabel: signatureProfileLabel,
      signatureBadgeClass: signatureBadgeClass,
      signatureBadge: signatureBadge,
      crlObservationSummary: crlObservationSummary,
      crlObservationAttestationLine: crlObservationAttestationLine,
      crlObservationAttestationCopy: crlObservationAttestationCopy,
      policyDecisionBadge: policyDecisionBadge,
      policyDecisionCopy: policyDecisionCopy,
      renderPolicyMeta: renderPolicyMeta,
      renderPolicy: renderPolicy,
      // Phase G4 — management UI helpers (pure + render).
      adminTokenHas: adminTokenHas,
      setAdminTokenSession: setAdminTokenSession,
      clearAdminTokenSession: clearAdminTokenSession,
      adminTokenRestore: adminTokenRestore,
      generateIdempotencyKey: generateIdempotencyKey,
      isOperationTerminal: isOperationTerminal,
      isOperationActive: isOperationActive,
      validateOperationSelfLink: validateOperationSelfLink,
      isValidOperationId: isValidOperationId,
      operationStatusBadgeClass: operationStatusBadgeClass,
      operationStatusLabel: operationStatusLabel,
      operationErrorCopy: operationErrorCopy,
      renderOperationStatus: renderOperationStatus,
      renderOperationStatusUnknown: renderOperationStatusUnknown,
      startOperationPolling: startOperationPolling,
      RULE_KIND_OPTIONS: RULE_KIND_OPTIONS,
      ruleKindFields: ruleKindFields,
      ruleFieldOptions: ruleFieldOptions,
      ruleFieldLabel: ruleFieldLabel,
      emptyRuleForKind: emptyRuleForKind,
      normalizeRuleForForm: normalizeRuleForForm,
      ruleToSubmit: ruleToSubmit,
      validateRulesClient: validateRulesClient,
      renderRuleEditor: renderRuleEditor,
      serializeRulesForSubmit: serializeRulesForSubmit,
      renderDependencyWarning: renderDependencyWarning,
      // Phase G4 event-flow entry points (test-mode only).  These are the
      // real production functions — the persistent DOM event harness drives
      // the actual save/load/submit flows instead of copying any logic.
      adminFetchJSON: adminFetchJSON,
      validateProfileClient: validateProfileClient,
      isValidArtifactId: isValidArtifactId,
      openArtifactEvidenceCompletion: openArtifactEvidenceCompletion,
      backToArtifactsList: backToArtifactsList,
      // Artifact Evidence Batch Completion (Phase C) helpers (pure + event
      // flow) — used by the Node test sandbox.
      aebSelectionHas: aebSelectionHas,
      aebSelectedIds: aebSelectedIds,
      aebShownArtifactIds: aebShownArtifactIds,
      aebSetSelection: aebSetSelection,
      aebToggleSelection: aebToggleSelection,
      aebClearSelection: aebClearSelection,
      aebSelectAllShown: aebSelectAllShown,
      updateAebToolbar: updateAebToolbar,
      openAebPreview: openAebPreview,
      confirmAebBatch: confirmAebBatch,
      cancelAebBatch: cancelAebBatch,
      closeAebPanel: closeAebPanel,
      aebRestoreActiveBatch: aebRestoreActiveBatch,
      aebIsPolling: function () { return !!aebSelection.polling; },
      aebGeneration: function () { return aebSelection.generation; },
      showView: showView,
      aebBatchStatusLabel: aebBatchStatusLabel,
      aebItemStatusLabel: aebItemStatusLabel,
      aebStepStatusLabel: aebStepStatusLabel,
      aebBatchReasonCopy: aebBatchReasonCopy,
      renderAebPreview: renderAebPreview,
      renderAebProgress: renderAebProgress,
      // External-Origin Phase 6 — read-only Evidence Level / Origin path UI.
      evidenceLevelClass: evidenceLevelClass,
      vendorSignerStateLine: vendorSignerStateLine,
      shortDigest: shortDigest,
      pathStatusClass: pathStatusClass,
      renderOriginPathsSummary: renderOriginPathsSummary,
      renderOriginPathsList: renderOriginPathsList,
      openArtifactOriginPaths: openArtifactOriginPaths,
      loadTrustedVendors: loadTrustedVendors,
      renderTrustedVendors: renderTrustedVendors,
    };
  }
})();
