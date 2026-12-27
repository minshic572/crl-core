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
  var G5_OPERATION_TYPES = crlCore.G5_OPERATION_TYPES;
  var G5_OPERATION_LABELS = crlCore.G5_OPERATION_LABELS;
  var G5_GAP_LABELS = crlCore.G5_GAP_LABELS;
  var G5_GAP_STATUSES = crlCore.G5_GAP_STATUSES;
  var g5ReasonCopy = crlCore.g5ReasonCopy;
  var g5GapStatusLabel = crlCore.g5GapStatusLabel;
  var g5GapStatusBadgeClass = crlCore.g5GapStatusBadgeClass;
  var g5ValidStatusCounts = crlCore.g5ValidStatusCounts;
  var g5StatusCountsHtml = crlCore.g5StatusCountsHtml;
  var g5AttestationReasonCopy = crlCore.g5AttestationReasonCopy;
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
    releasePevMaterial();
    stopPevPolling();
    refreshEvidenceAdminState();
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
      clearEvidenceSubmit();
      releasePevMaterial();
      stopPevPolling();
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
  var evidenceSubmit = null;
  var evidenceIdempotencyKeys = Object.create(null);
  var evidenceUpstream = null;
  var _evidenceSubmitSeq = 0;
  var pevSubmission = null;
  var pevMaterialInflight = null;
  var pevMaterialSeq = 0;
  var pevConfirmations = [];
  var pevNotice = null;
  var pevActivePoll = null;
  var PEV_SUPPORTED_EXTERNAL_PREDICATES = [
    "https://cyclonedx.org/bom",
    "https://cosign.sigstore.dev/attestation/vuln/v1",
    "https://slsa.dev/provenance/v1",
  ];
  var PEV_EXECUTABLE_STATUSES = {
    unverified: true,
    rejected: true,
    execution_error: true,
    unknown: true,
    not_covered: true,
  };
  var PEV_ERROR_COPY = {
    admin_token_required:
      "An admin token is required or was rejected.",
    operations_disabled:
      "Operations are disabled for this deployment configuration.",
    operation_type_disabled:
      "This operation type is not enabled in the server configuration.",
    repository_inactive:
      "The repository is inactive; new work is rejected until it is reactivated.",
    invalid_target:
      "The target was rejected by the server.",
    target_not_found:
      "The target was not found.",
    not_found:
      "The requested resource was not found.",
    target_not_allowed:
      "The target repository is not in the authoritative scope.",
    bad_request:
      "The request was rejected by the server.",
    invalid_idempotency_key:
      "An explicit Idempotency-Key is required.",
    request_too_large:
      "The request body is too large.",
    payload_too_large:
      "The request body is too large.",
    unsupported_media_type:
      "The request must use Content-Type application/json.",
    idempotency_conflict:
      "The same idempotency key was reused with a different request.",
    operation_already_running:
      "A matching operation is already running.",
    database_unavailable:
      "The platform database is temporarily unavailable.",
    storage_unavailable:
      "Object storage is temporarily unavailable.",
    material_timeout:
      "Preparing the material timed out.",
  };
  var PEV_MATERIAL_REASON_COPY = {
    evidence_not_linked:
      "The evidence is not linked to this row.",
    unsupported_evidence:
      "The evidence type is not supported.",
    unsupported_route:
      "No verification route is available for this evidence.",
    subject_mismatch:
      "The evidence subject does not match the artifact.",
    basis_unavailable:
      "The current verification basis is unavailable.",
    operation_active:
      "A matching per-evidence operation is already active.",
    manifest_member_not_current:
      "The evidence is not a current CRL observation member.",
    manifest_object_missing:
      "The signed manifest object is missing.",
    manifest_object_too_large:
      "The signed manifest object is too large.",
    manifest_object_mismatch:
      "The signed manifest object does not match its record.",
    manifest_content_mismatch:
      "The signed manifest content does not match.",
    manifest_subject_mismatch:
      "The signed manifest subject does not match the artifact.",
    manifest_set_digest_not_current:
      "The signed manifest member set is no longer current.",
    evidence_object_missing:
      "The evidence envelope object is missing.",
    evidence_object_too_large:
      "The evidence envelope object is too large.",
    evidence_object_mismatch:
      "The evidence envelope object does not match its record.",
    evidence_object_unreadable:
      "The evidence envelope object is not readable.",
    evidence_bundle_invalid:
      "The evidence envelope is not a valid bundle.",
    evidence_statement_mismatch:
      "The evidence statement does not match the envelope.",
    evidence_payload_predicate_mismatch:
      "The evidence predicate does not match its record.",
    evidence_payload_subject_mismatch:
      "The evidence subject does not match the artifact.",
    material_response_too_large:
      "The verification material response is too large.",
  };
  var PEV_PRE_ENQUEUE_REJECTIONS = {
    400: {
      invalid_target: true,
      bad_request: true,
      invalid_idempotency_key: true,
    },
    401: { admin_token_required: true },
    403: { admin_token_required: true, target_not_allowed: true },
    404: { target_not_found: true, not_found: true },
    409: { repository_inactive: true },
    413: { request_too_large: true, payload_too_large: true },
    415: { unsupported_media_type: true },
    503: {
      admin_token_required: true,
      operations_disabled: true,
      operation_type_disabled: true,
    },
  };
  var PEV_STATUS_VALUES = [
    "verified", "rejected", "execution_error", "unverified", "unknown",
    "missing", "not_covered", "pending", "discovered_unverified",
  ];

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
      (it.attemptId === null || typeof it.attemptId === "string") &&
      typeof it.predicate === "string" &&
      typeof it.status === "string" &&
      (!withSource || it.source === null || typeof it.source === "string") &&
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
  function stopEvidenceSubmitPolling() {
    if (evidenceSubmit && evidenceSubmit.polling && evidenceSubmit.polling.stop) {
      evidenceSubmit.polling.stop();
      evidenceSubmit.polling = null;
    }
  }
  function clearEvidenceSubmit() {
    stopEvidenceSubmitPolling();
    evidenceSubmit = null;
  }
  function assessmentFail(state, invalid, message) {
    if (!assessmentCurrent(state)) return;
    state.loading = false; state.error = true; state.finished = false;
    state.cursor = null; state.items = []; state.snapshot = null;
    state.stableKey = null; state.seen = Object.create(null);
    state.usedCursors = Object.create(null);
    state.slsaItems = []; state.compat = null;
    state.provenanceGeneration += 1;
    clearEvidenceSubmit();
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
    if (first) {
      if (state.clearSubmitOnApply) {
        clearEvidenceSubmit();
      }
      state.clearSubmitOnApply = false;
      renderAssessmentDetails(state);
      renderAssessmentEvidence(state);
      startAssessmentProvenance(state);
      startAssessmentCompat(state);
    } else {
      renderAssessmentEvidence(state);
    }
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
  function newAssessmentState(artifactId, gen, seed) {
    seed = seed || {};
    return {
      artifactId: artifactId, gen: gen, loading: true, error: false, finished: false,
      cursor: null, snapshot: null, stableKey: null, items: [],
      seen: Object.create(null), usedCursors: Object.create(null),
      slsaItems: seed.slsaItems ? seed.slsaItems.slice() : [],
      provenanceNotice: seed.provenanceNotice || null,
      provenanceLoading: false, provenanceGeneration: 0,
      compat: null, clearSubmitOnApply: !!seed.clearSubmitOnApply
    };
  }
  function startAssessmentReloadInPlace(oldState, clearSubmit) {
    if (!assessmentReadState || assessmentReadState !== oldState) return;
    var nextState = newAssessmentState(oldState.artifactId, oldState.gen, {
      slsaItems: oldState.slsaItems,
      provenanceNotice: oldState.provenanceNotice,
      clearSubmitOnApply: clearSubmit
    });
    oldState.provenanceGeneration += 1;
    assessmentReadState = nextState;
    assessmentLoadPage(nextState, null, true);
  }
  function parseProvenancePage(data, state, expectedOffset) {
    if (!assessmentObj(data) || data.apiVersion !== "crl.dev/slsa-provenance/v1") return null;
    var snap = state.snapshot, art = data.artifact;
    if (!assessmentObj(art) || art.id !== snap.artifactId ||
        art.repositoryUri !== snap.repositoryUri || art.digest !== snap.digest) return null;
    if (!Number.isInteger(data.total) || data.total < 0) return null;
    if (!Array.isArray(data.items)) return null;
    if (data.offset !== undefined && data.offset !== expectedOffset) return null;
    var partial = false;
    if (data.quality !== undefined) {
      if (!assessmentObj(data.quality) || typeof data.quality.partial !== "boolean") return null;
      partial = data.quality.partial === true;
    }
    var out = [];
    for (var i = 0; i < data.items.length; i++) {
      var raw = data.items[i];
      if (!assessmentObj(raw) || typeof raw.predicateType !== "string") return null;
      if (raw.predicateType !== "https://slsa.dev/provenance/v1") continue;
      if (typeof raw.evidenceId !== "string" || !raw.evidenceId ||
          !assessmentObj(raw.producer) || typeof raw.producer.id !== "string" || !raw.producer.id ||
          typeof raw.evidenceStatus !== "string" || !raw.evidenceStatus ||
          !(raw.observedAt === null || typeof raw.observedAt === "string")) return null;
      out.push({
        evidenceId: raw.evidenceId,
        predicateType: raw.predicateType,
        producer: { id: raw.producer.id },
        evidenceStatus: raw.evidenceStatus,
        observedAt: raw.observedAt
      });
    }
    return { items: out, total: data.total, partial: partial, rawCount: data.items.length };
  }
  async function startAssessmentProvenance(state) {
    if (!state.snapshot) return;
    var pgen = ++state.provenanceGeneration;
    state.provenanceLoading = true;
    var offset = 0, all = [], total = null, partial = false, completed = false;
    try {
      for (var guard = 0; guard < 300; guard++) {
        var url = "/api/v1/artifacts/" + encodeURIComponent(state.artifactId) +
          "/provenance?limit=50&offset=" + offset;
        var res = await fetch(url, {
          method: "GET",
          headers: {"Accept": "application/json"},
          cache: "no-store",
          redirect: "error"
        });
        if (!assessmentCurrent(state) || state.provenanceGeneration !== pgen) return;
        if (!res || !res.ok) throw new Error("provenance");
        var data = await res.json();
        if (!assessmentCurrent(state) || state.provenanceGeneration !== pgen) return;
        var page = parseProvenancePage(data, state, offset);
        if (!page) throw new Error("provenance");
        if (total === null) total = page.total;
        else if (page.total !== total) throw new Error("provenance");
        if (page.partial) partial = true;
        for (var i = 0; i < page.items.length; i++) all.push(page.items[i]);
        if (page.rawCount === 0) {
          if (total === 0 && offset === 0) { completed = true; break; }
          throw new Error("provenance");
        }
        offset += page.rawCount;
        if (offset > 10000 || offset > total) throw new Error("provenance");
        if (offset >= total) { completed = true; break; }
      }
      if (!completed) throw new Error("provenance");
      var seen = Object.create(null), dedup = [];
      all.forEach(function (it) {
        if (!seen[it.evidenceId]) {
          seen[it.evidenceId] = true;
          dedup.push(it);
        }
      });
      if (!assessmentCurrent(state) || state.provenanceGeneration !== pgen) return;
      state.provenanceLoading = false;
      state.slsaItems = dedup;
      state.provenanceNotice = partial ? "partial" : null;
    } catch (_) {
      if (!assessmentCurrent(state) || state.provenanceGeneration !== pgen) return;
      state.provenanceLoading = false;
      state.slsaItems = [];
      state.provenanceNotice = "error";
    }
    if (assessmentCurrent(state)) renderAssessmentEvidence(state);
  }
  function parseCompatSnapshot(data, snap) {
    var empty = {options: [], defaultRepositoryPath: "", invalid: true};
    if (!assessmentObj(data)) return empty;
    if (assessmentObj(data.artifact)) {
      if (data.artifact.id !== snap.artifactId ||
          data.artifact.repositoryUri !== snap.repositoryUri ||
          data.artifact.digest !== snap.digest) return empty;
    }
    var ops = Array.isArray(data.operations) ? data.operations.filter(function (op) {
      return assessmentObj(op) && op.operationType === "verify-upstream";
    }) : [];
    if (ops.length !== 1) return empty;
    var raw = ops[0], options = [], seen = Object.create(null);
    if (raw.upstreamOptions !== undefined && !Array.isArray(raw.upstreamOptions)) return empty;
    if (Array.isArray(raw.upstreamOptions)) {
      for (var i = 0; i < raw.upstreamOptions.length; i++) {
        var o = raw.upstreamOptions[i];
        if (!assessmentObj(o) || typeof o.id !== "string" ||
            !/^[A-Za-z0-9._-]{1,128}$/.test(o.id) || seen[o.id]) return empty;
        var mode = o.repositoryMode;
        if (mode !== "fixed" && mode !== "user-declared") return empty;
        var fixed = null;
        if (mode === "fixed") {
          if (typeof o.fixedRepositoryPath !== "string") return empty;
          if (lightRepositoryPathError(o.fixedRepositoryPath)) return empty;
          fixed = o.fixedRepositoryPath;
        } else if (o.fixedRepositoryPath !== undefined && o.fixedRepositoryPath !== null) {
          return empty;
        }
        seen[o.id] = true;
        options.push({id: o.id, repositoryMode: mode, fixedRepositoryPath: fixed});
      }
    }
    var defaultPath = typeof raw.defaultRepositoryPath === "string" ? raw.defaultRepositoryPath : "";
    return {options: options, defaultRepositoryPath: defaultPath, invalid: false};
  }
  function startAssessmentCompat(state) {
    if (!state.snapshot) return;
    var snap = state.snapshot, action = null;
    snap.actions.items.forEach(function (a) {
      if (a.actionType === "verify-upstream") action = a;
    });
    state.compat = null;
    if (!action || action.qualified !== true) {
      renderEvidenceOperations(state);
      return;
    }
    var gen = state.gen, artifactId = state.artifactId;
    fetch("/api/v1/artifacts/" + encodeURIComponent(artifactId) + "/operation-eligibility", {
      method: "GET",
      headers: {"Accept": "application/json"},
      cache: "no-store",
      redirect: "error"
    }).then(function (res) {
      if (!res || !res.ok) throw new Error("compat");
      return res.json();
    }).then(function (data) {
      if (!assessmentCurrent(state) || state.gen !== gen) return;
      state.compat = parseCompatSnapshot(data, snap);
      renderEvidenceOperations(state);
    }).catch(function () {
      if (!assessmentCurrent(state) || state.gen !== gen) return;
      state.compat = {options: [], defaultRepositoryPath: "", invalid: true};
      renderEvidenceOperations(state);
    });
  }
  function nextEvidenceSubmitSeq() {
    _evidenceSubmitSeq += 1;
    return _evidenceSubmitSeq;
  }
  function isEvidenceSubmitCurrent(submit) {
    return !!evidenceSubmit && evidenceSubmit.seq === submit.seq &&
      !!assessmentReadState &&
      assessmentReadState.artifactId === submit.artifactId &&
      assessmentView.artifactId === submit.artifactId &&
      assessmentView.generation === submit.generation;
  }
  function renderEvidenceStatusError(msg, err) {
    if (!artifactEvidenceStatus) return;
    var html = '<div class="error-state"><p>' + escHtml(msg) + "</p>";
    if (err && typeof err.code === "string" && operationErrorCopy(err.code)) {
      html += "<p>Code: <code>" + escHtml(err.code) + "</code></p>";
    }
    html += "</div>";
    artifactEvidenceStatus.innerHTML = html;
  }
  function renderEvidenceIdentity(snap) {
    if (!artifactEvidenceIdentity) return;
    var html = "<h3>Artifact identity</h3><dl>";
    html += "<dt>Platform ID</dt><dd><code>" + escHtml(snap.artifactId) + "</code></dd>";
    html += "<dt>Repository</dt><dd><code class='break-all'>" +
      escHtml(snap.repositoryUri) + "</code></dd>";
    html += "<dt>Digest</dt><dd><code class='break-all'>" +
      escHtml(snap.digest) + "</code></dd>";
    html += "</dl>";
    artifactEvidenceIdentity.innerHTML = html;
  }
  function renderEvidenceScope(scope) {
    if (!artifactEvidenceScope) return;
    if (!assessmentObj(scope) || typeof scope.status !== "string") {
      artifactEvidenceScope.innerHTML =
        '<div class="error-state"><p>Scope data is invalid.</p></div>';
      return;
    }
    var html = "<h3>Scope</h3><dl><dt>Status</dt><dd>" +
      badge(scope.status, scope.status === "active" ? "success" : "warning") +
      "</dd></dl>";
    if (scope.status !== "active") {
      html += '<p class="obs-note">Scope is not active; sync external evidence is disabled.</p>';
    }
    artifactEvidenceScope.innerHTML = html;
  }
  function renderEvidenceGaps(gaps) {
    if (!artifactEvidenceGaps) return;
    if (!assessmentObj(gaps) || !assessmentObj(gaps.evidence) ||
        !assessmentObj(gaps.manifest) || !assessmentObj(gaps.upstream) ||
        !assessmentObj(gaps.vendor)) {
      artifactEvidenceGaps.innerHTML =
        '<div class="error-state"><p>Gap data is invalid.</p></div>';
      return;
    }
    function entry(key, label, gap, kind) {
      var rawStatus = (gap && typeof gap.status === "string") ? gap.status : "unknown";
      var recognized = G5_GAP_STATUSES.indexOf(rawStatus) !== -1;
      var status = recognized ? rawStatus : "unknown";
      var out = "<dt>" + escHtml(label) +
        '</dt><dd data-g5-gap-key="' + escHtml(key) + '">';
      out += badge(g5GapStatusLabel(status), g5GapStatusBadgeClass(status));
      if (!recognized) {
        out += ' <span class="g5-gap-unrecognized" data-g5-gap-unrecognized="1">' +
          escHtml(rawStatus) + "</span>";
      }
      if (status === "mixed") {
        out += ' <span class="g5-gap-warning" data-g5-gap-warning="1">' +
          "Verified and non-verified evidence coexist.</span>";
      }
      if (kind === "evidence") {
        var parsed = g5ValidStatusCounts(gap && gap.counts);
        if (parsed) out += " " + g5StatusCountsHtml(parsed.counts);
      }
      if (gap && typeof gap.reason === "string" && gap.reason) {
        out += ' <small class="obs-note" data-g5-gap-reason="' +
          escHtml(gap.reason) + '">Reason: <code>' + escHtml(gap.reason) + "</code></small>";
      }
      if (key === "crlObservationAttestation" && gap && typeof gap.reason === "string" && gap.reason) {
        var reasonCopy = g5AttestationReasonCopy(gap.reason);
        if (reasonCopy) {
          out += ' <small class="obs-note">' + escHtml(reasonCopy) + "</small>";
        }
      }
      out += "</dd>";
      return out;
    }
    var html = "<dl>";
    html += entry("crlSbomObservation", G5_GAP_LABELS.crlSbomObservation, gaps.evidence.sbom, "evidence");
    html += entry("crlVulnerabilityObservation", G5_GAP_LABELS.crlVulnerabilityObservation, gaps.evidence.vuln, "evidence");
    html += entry("crlObservationAttestation", G5_GAP_LABELS.crlObservationAttestation, gaps.manifest, "manifest");
    html += entry("upstreamOriginVerification", G5_GAP_LABELS.upstreamOriginVerification, gaps.upstream, "upstream");
    html += entry("vendorOriginVerification", G5_GAP_LABELS.vendorOriginVerification, gaps.vendor, "vendor");
    html += "</dl>";
    artifactEvidenceGaps.innerHTML = html;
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
  function resolveVerifyUpstreamSelected(options, draft) {
    var selId = draft && draft.selectedId ? draft.selectedId : "";
    if (selId) {
      for (var i = 0; i < options.length; i++) {
        if (options[i].id === selId) return options[i];
      }
    }
    return null;
  }
  function verifyUpstreamPathValue(selected, op, draft) {
    if (selected && selected.repositoryMode === "fixed") {
      return selected.fixedRepositoryPath || "";
    }
    if (draft && draft.repositoryPath !== null && draft.repositoryPath !== undefined) {
      return draft.repositoryPath;
    }
    return op.defaultRepositoryPath || "";
  }
  function lightRepositoryPathError(value) {
    if (!value) return "An upstream repository path is required.";
    if (typeof value !== "string") return "The upstream repository path must be a string.";
    if (value.length > 512) return "The upstream repository path is too long.";
    if (value !== value.trim()) {
      return "The upstream repository path must not have leading or trailing whitespace.";
    }
    if (/[A-Z]/.test(value)) return "The upstream repository path must be lowercase.";
    if (/\s/.test(value)) return "The upstream repository path must not contain whitespace.";
    if (/\\/.test(value) || /%/.test(value) || /[\[\]@:]/.test(value) || /:\/\//.test(value)) {
      return "The upstream repository path must be a plain repository path " +
        "(no registry, tag, digest, userinfo or URL).";
    }
    if (value[0] === "/" || value[value.length - 1] === "/" || value.indexOf("//") !== -1) {
      return "The upstream repository path must not have leading/trailing or repeated slashes.";
    }
    var parts = value.split("/");
    if (parts.length > 32) return "The upstream repository path has too many segments.";
    for (var i = 0; i < parts.length; i++) {
      if (!parts[i] || parts[i].length > 128 ||
          !/^[a-z0-9]+(?:[._-][a-z0-9]+)*$/.test(parts[i])) {
        return "The upstream repository path contains an invalid segment.";
      }
    }
    if (parts[0].indexOf(".") !== -1 || parts[0] === "localhost") {
      return "The upstream repository path must not start with a host-like segment.";
    }
    return null;
  }
  function currentCompatOperation() {
    var state = assessmentReadState;
    if (!state || !state.snapshot) return null;
    var compat = state.compat || {options: [], defaultRepositoryPath: ""};
    return {
      operationType: "verify-upstream",
      upstreamOptions: compat.options || [],
      defaultRepositoryPath: compat.defaultRepositoryPath || ""
    };
  }
  function renderVerifyUpstreamFields(op, disabled) {
    var options = (op && Array.isArray(op.upstreamOptions)) ? op.upstreamOptions : [];
    if (!options.length) return "";
    var draft = evidenceUpstream || {};
    var selected = resolveVerifyUpstreamSelected(options, draft);
    var isFixed = !!(selected && selected.repositoryMode === "fixed");
    var pathValue = verifyUpstreamPathValue(selected, op, draft);
    var fieldError = draft.fieldError || null;
    var html = "";
    html += '<div class="form-field"><label for="evidence-upstream-' +
      escHtml(op.operationType) + '">Trusted registry (required)</label>';
    html += '<select data-evidence-upstream="' + escHtml(op.operationType) + '"' +
      (disabled ? " disabled" : "") + '>';
    html += '<option value="">Choose a trusted registry&hellip;</option>';
    options.forEach(function (o) {
      html += '<option value="' + escHtml(o.id) + '"' +
        (selected && selected.id === o.id ? " selected" : "") + ">" +
        escHtml(o.id) + "</option>";
    });
    html += "</select></div>";
    html += '<div class="form-field"><label for="evidence-path-' +
      escHtml(op.operationType) + '">Upstream repository path</label>';
    html += '<input type="text" data-evidence-path="' + escHtml(op.operationType) +
      '" maxlength="512" autocomplete="off" autocapitalize="none" ' +
      'spellcheck="false" value="' + escHtml(pathValue) + '"' +
      (disabled || isFixed ? " disabled" : "") +
      (isFixed ? " readonly" : "") + ">";
    html += '<p class="obs-note">Suggested from the Harbor repository name. ' +
      "Confirm or edit it; the suggestion is not trusted until digest " +
      "verification succeeds.</p>";
    if (fieldError) {
      html += '<p class="form-error" data-evidence-field-error="' +
        escHtml(op.operationType) + '">' + escHtml(fieldError) + "</p>";
    }
    html += "</div>";
    return html;
  }
  function syncVerifyUpstreamDraft(row, op) {
    if (!evidenceUpstream) evidenceUpstream = {};
    var sel = row ? row.querySelector("[data-evidence-upstream]") : null;
    var input = row ? row.querySelector("[data-evidence-path]") : null;
    if (sel) evidenceUpstream.selectedId = sel.value || "";
    var selected = resolveVerifyUpstreamSelected(
      op ? op.upstreamOptions || [] : [], evidenceUpstream);
    var isFixed = !!(selected && selected.repositoryMode === "fixed");
    if (input && !isFixed && !input.disabled) {
      evidenceUpstream.repositoryPath = input.value || "";
    }
    evidenceUpstream.fieldError = null;
  }
  function clearVerifyUpstreamIdempotencyKeys() {
    evidenceIdempotencyKeys = Object.create(null);
  }
  function renderEvidenceOperationAction(op, pendingActionKey) {
    var html = "";
    if (op.activeOperation) return html;
    if (!op.eligible) return html;
    var disabled = !!pendingActionKey || !adminTokenHas();
    var actionLabel = op.recommended ? "Run" : "Run again / Re-verify";
    if (pendingActionKey !== null) actionLabel = "In progress…";
    if (op.operationType === "verify-upstream") {
      html += renderVerifyUpstreamFields(op, disabled);
    }
    html += '<div class="form-actions">';
    html += '<button type="button" class="btn" data-evidence-op="' +
      escHtml(op.operationType) + '"' + (disabled ? " disabled" : "") + ">" +
      escHtml(actionLabel) + "</button>";
    html += "</div>";
    return html;
  }
  function renderSyncEvidenceAction(state, pendingActionKey) {
    var scope = (state && state.snapshot && state.snapshot.scope) || {};
    var inScope = scope.status === "active";
    var disabled = !!pendingActionKey || !adminTokenHas() || !inScope;
    var label = "Sync evidence";
    if (pendingActionKey === "sync-evidence") label = "In progress…";
    var html = '<div class="evidence-op-row" data-evidence-row="sync-evidence">';
    html += "<h4>Sync external evidence (registry import)</h4>";
    html += '<p class="obs-note">Re-runs this repository&rsquo;s registry discovery to ' +
      "import newly published external evidence (attestations, SBOM referrers). " +
      "This is external evidence import, not CRL-generated evidence completion.</p>";
    html += "<dl><dt>Eligibility</dt><dd>" +
      badge(inScope ? "Repository in scope" : "Repository not in scope",
            inScope ? "success" : "warning");
    if (inScope && !adminTokenHas()) {
      html += ' <span class="obs-note" data-sync-evidence-reason="1">Admin Token required</span>';
    } else if (inScope && pendingActionKey) {
      html += ' <span class="obs-note" data-sync-evidence-reason="1">request in progress</span>';
    }
    html += "</dd></dl>";
    html += '<div class="form-actions">';
    html += '<button type="button" class="btn" data-sync-evidence="1"' +
      (disabled ? " disabled" : "") + ">" + escHtml(label) + "</button>";
    html += "</div></div>";
    return html;
  }
  function renderEvidenceOperations(state) {
    if (!artifactEvidenceOperations) return;
    if (!state || !state.snapshot) return;
    var ops = state.snapshot.actions.items;
    var pendingActionKey = evidenceSubmit ? evidenceSubmit.actionKey : null;
    var html = "";
    ops.forEach(function (raw) {
      var op = {
        operationType: raw.actionType,
        eligible: raw.qualified === true,
        recommended: raw.suggested === true,
        reasonCode: typeof raw.cause === "string" ? raw.cause : null,
        activeOperation: raw.inFlight
          ? {id: raw.inFlight.id, status: raw.inFlight.status}
          : null
      };
      var rowHtml = '<div class="evidence-op-row" data-evidence-row="' +
        escHtml(op.operationType) + '">';
      rowHtml += "<h4>" + escHtml(G5_OPERATION_LABELS[op.operationType] ||
                                  op.operationType) + "</h4>";
      rowHtml += "<dl>";
      rowHtml += "<dt>Eligibility</dt><dd>" +
        badge(op.eligible ? "Eligible" : "Not eligible",
              op.eligible ? "success" : "warning");
      if (op.recommended) rowHtml += " " + badge("Recommended", "info");
      rowHtml += "</dd>";
      if (op.reasonCode) {
        rowHtml += "<dt>Status</dt><dd><code>" + escHtml(op.reasonCode) + "</code>";
        var explanation = g5ReasonCopy(op.reasonCode);
        if (explanation) {
          rowHtml += ' <span class="obs-note">' + escHtml(explanation) + "</span>";
        }
        rowHtml += "</dd>";
      }
      if (op.activeOperation) {
        rowHtml += "<dt>Active operation</dt><dd>";
        rowHtml += badge(operationStatusLabel(op.activeOperation.status) || "Active",
                         operationStatusBadgeClass(op.activeOperation.status));
        rowHtml += " <code>" + escHtml(op.activeOperation.id) + "</code>";
        rowHtml += "</dd>";
      }
      rowHtml += "</dl>";
      if (op.operationType === "verify-upstream") {
        var compat = state.compat || {options: [], defaultRepositoryPath: ""};
        op.upstreamOptions = compat.options || [];
        op.defaultRepositoryPath = compat.defaultRepositoryPath || "";
      }
      rowHtml += renderEvidenceOperationAction(op, pendingActionKey);
      rowHtml += "</div>";
      html += rowHtml;
    });
    html += renderSyncEvidenceAction(state, pendingActionKey);
    artifactEvidenceOperations.innerHTML = html;
  }
  function pevOwnValue(object, key) {
    return pevOwn(object, key) ? object[key] : undefined;
  }
  function pevGenericErrorText() {
    return "The request could not be completed. " +
      "Please retry or check the operation records.";
  }
  function pevErrorNoticeText(code) {
    var copy = typeof code === "string" ? pevOwnValue(PEV_ERROR_COPY, code) : undefined;
    if (typeof copy === "string" && copy) {
      return copy + " (" + code + ")";
    }
    return pevGenericErrorText();
  }
  function pevMaterialUnavailableText(reasonCode) {
    var copy = typeof reasonCode === "string"
      ? pevOwnValue(PEV_MATERIAL_REASON_COPY, reasonCode) : undefined;
    if (typeof copy === "string" && copy) {
      return "Material unavailable: " + copy + " (" + reasonCode + ")";
    }
    return "Material unavailable: the reason is not available.";
  }
  function pevActionLabelForStatus(status) {
    if (status === "verified") return { kind: "reverify", text: "Re-verify" };
    if (status === "rejected" || status === "execution_error") {
      return { kind: "retry", text: "Retry" };
    }
    return { kind: "verify", text: "Verify" };
  }
  function pevPageLockReason() {
    if (pevSubmission) {
      if (pevSubmission.state === "uncertain") return "submission unresolved";
      return "request in progress";
    }
    if (pevActivePoll) return "request in progress";
    if (pevMaterialInflight) return "request in progress";
    return null;
  }
  function pevText(value, nullText) {
    if (value === null || value === undefined || value === "") {
      return '<span class="pev-null">' + escHtml(nullText || "未提供") + "</span>";
    }
    if (typeof value === "number") return escHtml(String(value));
    if (typeof value === "boolean") return value ? "true" : "false";
    if (typeof value === "string") return escHtml(value);
    return '<span class="pev-invalid-value">invalid</span>';
  }
  function pevStatusClass(status) {
    if (status === "verified") return "success";
    if (status === "rejected") return "danger";
    if (status === "execution_error" || status === "unverified" ||
        status === "missing") return "warning";
    if (status === "pending") return "info";
    return "default";
  }
  function pevStatusHtml(value) {
    if (value === null || value === undefined) return pevText(value);
    if (typeof value !== "string") {
      return '<span class="pev-invalid-value">invalid</span>';
    }
    var recognized = PEV_STATUS_VALUES.indexOf(value) !== -1;
    var label = value === "missing" ? "Missing" : value;
    var html = '<span class="pev-status" data-pev-status="' +
      escHtml(value) + '">' + badge(label, pevStatusClass(value));
    if (!recognized) {
      html += ' <span class="pev-unrecognized" data-pev-unrecognized="1">' +
        "unrecognized / unknown</span>";
    }
    html += "</span>";
    return html;
  }
  function pevField(label, field, valueHtml) {
    return "<dt>" + escHtml(label) + '</dt><dd data-pev-field="' +
      escHtml(field) + '">' + valueHtml + "</dd>";
  }
  function assessmentEvidenceRows(state) {
    var rows = [], seen = Object.create(null);
    (state.items || []).forEach(function (item) {
      if (!item || typeof item.evidenceId !== "string" || seen[item.evidenceId]) return;
      seen[item.evidenceId] = true;
      rows.push({source: "b2", item: item, evidenceId: item.evidenceId});
    });
    (state.slsaItems || []).forEach(function (item) {
      if (!item || typeof item.evidenceId !== "string" || seen[item.evidenceId]) return;
      seen[item.evidenceId] = true;
      rows.push({source: "slsa", item: item, evidenceId: item.evidenceId});
    });
    return rows;
  }
  function pevEvaluateAction(box, index, item, state, rowInfo) {
    var isSlsa = rowInfo && rowInfo.source === "slsa";
    var status = isSlsa ? (item && item.evidenceStatus) : (item && item.status);
    var label = isSlsa ? {kind: "verify", text: "Verify"} : pevActionLabelForStatus(status);
    var evidenceId = item ? item.evidenceId : null;
    if (typeof evidenceId !== "string" || evidenceId.length === 0) {
      return {omit: false, hasControl: false, evidenceId: null,
        labelKind: label.kind, buttonText: label.text,
        disabled: true, reason: "evidence not linked"};
    }
    function disabled(reason) {
      return {omit: false, hasControl: true, evidenceId: evidenceId,
        labelKind: label.kind, buttonText: label.text, disabled: true, reason: reason};
    }
    var lock = pevPageLockReason();
    if (lock) return disabled(lock);
    if (!adminTokenHas()) return disabled("Admin Token required");
    var scope = state && state.snapshot && state.snapshot.scope;
    if (!assessmentObj(scope) || scope.status !== "active") {
      return disabled("repository not in scope");
    }
    if (isSlsa) {
      if (typeof status !== "string" || !status) return disabled("status unavailable");
    } else {
      if (status === null || status === undefined) return disabled("status unavailable");
      if (status === "missing") return disabled("status missing");
      if (status !== "verified" && !pevOwnTrue(PEV_EXECUTABLE_STATUSES, status)) {
        return disabled("unrecognized status");
      }
    }
    return {omit: false, hasControl: true, evidenceId: evidenceId,
      labelKind: label.kind, buttonText: label.text, disabled: false, reason: null};
  }
  function pevActionBlockHtml(box, index, item, state, rowInfo) {
    var evaluation = pevEvaluateAction(box, index, item, state, rowInfo);
    if (evaluation.omit) return "";
    var html = '<div class="pev-action" data-pev-action-box="' +
      escHtml(box) + '" data-pev-action-index="' + index + '">';
    if (evaluation.hasControl) {
      html += '<span class="btn pev-action-btn" role="button" tabindex="0" ' +
        'data-pev-action="' + escHtml(box + ":" + index) + '" ' +
        'data-pev-action-label="' + escHtml(evaluation.labelKind) + '" ' +
        'data-pev-action-target="' + escHtml(evaluation.evidenceId) + '" ' +
        'aria-disabled="' + (evaluation.disabled ? "true" : "false") + '">' +
        escHtml(evaluation.buttonText) + "</span>";
    }
    if (evaluation.reason) {
      html += '<span class="pev-action-reason" data-pev-action-reason="1">' +
        escHtml(evaluation.reason) + "</span>";
    }
    html += "</div>";
    return html;
  }
  function pevCurrentArtifactId() {
    var state = assessmentReadState;
    return state && state.snapshot && typeof state.snapshot.artifactId === "string"
      ? state.snapshot.artifactId : null;
  }
  function pevPendingHtml() {
    if (!pevSubmission) return "";
    var current = pevCurrentArtifactId();
    if (!current || current !== pevSubmission.artifactId) return "";
    var html = '<div class="pev-pending" data-pev-pending="' +
      escHtml(pevSubmission.state) + '">';
    if (pevSubmission.state === "uncertain") {
      html += "<p>Previous verification request is unconfirmed. " +
        "Retry reuses exactly the same request; discarding lets you " +
        "start another attempt.</p>";
      var retryDisabled = !adminTokenHas();
      html += '<span class="btn pev-retry-btn" role="button" tabindex="0" ' +
        'data-pev-action-retry="1" aria-disabled="' +
        (retryDisabled ? "true" : "false") + '">Retry original request</span>';
      if (retryDisabled) {
        html += '<span class="pev-action-reason" data-pev-action-reason="1">Admin Token required</span>';
      }
      html += ' <span class="btn pev-discard-btn" role="button" tabindex="0" ' +
        'data-pev-action-discard="1">Discard</span>';
    } else {
      html += "<p>Verification request in progress…</p>";
    }
    html += "</div>";
    return html;
  }
  function pevNoticeHtml() {
    if (!pevNotice || !pevNotice.message) return "";
    return '<div class="pev-notice" data-pev-notice="' +
      escHtml(pevNotice.kind || "info") + '">' +
      escHtml(pevNotice.message) + "</div>";
  }
  function pevConfirmationsHtml() {
    var current = pevCurrentArtifactId();
    var rows = "";
    pevConfirmations.forEach(function (entry) {
      if (!current || entry.artifactId !== current) return;
      rows += '<div class="pev-confirmation" ' +
        'data-pev-confirmation-evidence="' + escHtml(entry.evidenceId) +
        '" data-pev-confirmation-id="' + escHtml(entry.id) +
        '" data-pev-confirmation-status="' + escHtml(entry.status) + '">' +
        "Operation <code>" + escHtml(entry.id) + "</code> &mdash; " +
        escHtml(entry.status) + "</div>";
    });
    if (!rows) return "";
    return '<div class="pev-confirmations" data-pev-confirmations="1">' +
      '<h5>Confirmed verification operations</h5>' + rows + "</div>";
  }
  function pevStatusAreaHtml() {
    var html = pevNoticeHtml() + pevPendingHtml() + pevConfirmationsHtml();
    html += '<p class="obs-note pev-static-hint" data-pev-static-hint="1">' +
      "未完成验证不会跨刷新恢复，如刚中断请先检查操作记录</p>";
    return html;
  }
  function refreshPevActionState() {
    if (!assessmentReadState || !assessmentReadState.snapshot) return;
    renderAssessmentEvidence(assessmentReadState);
  }
  function releasePevMaterial() {
    pevMaterialInflight = null;
  }
  function stopPevPolling() {
    var poll = pevActivePoll;
    pevActivePoll = null;
    if (poll && typeof poll.stop === "function") {
      try { poll.stop(); } catch (_) {}
    }
  }
  function pevSamePanel(record) {
    return !!assessmentReadState && !!assessmentReadState.snapshot &&
      assessmentReadState.artifactId === record.artifactId &&
      assessmentReadState.gen === record.generation &&
      pevTokenEpoch === record.tokenEpoch;
  }
  function pevMaterialIsCurrent(record) {
    return pevMaterialInflight === record &&
      record.tokenEpoch === pevTokenEpoch &&
      !!assessmentReadState &&
      assessmentReadState.artifactId === record.artifactId &&
      assessmentReadState.gen === record.generation &&
      !!assessmentReadState.snapshot &&
      assessmentReadState.snapshot.repositoryUri === record.repositoryUri &&
      assessmentReadState.snapshot.digest === record.artifactDigest;
  }
  function pevFinishMaterialFailure(record, notice) {
    if (pevMaterialInflight === record) pevMaterialInflight = null;
    if (!notice) return;
    if (pevSamePanel(record) && assessmentReadState.snapshot) {
      pevNotice = notice;
      refreshPevActionState();
    }
  }
  function pevIsPreEnqueueRejection(status, code) {
    if (typeof code !== "string") return false;
    if (!pevOwn(PEV_PRE_ENQUEUE_REJECTIONS, status)) return false;
    var allowed = pevOwnValue(PEV_PRE_ENQUEUE_REJECTIONS, status);
    return pevOwnTrue(allowed, code);
  }
  function pevSerializeOperationBody(body) {
    var hooks = (typeof window !== "undefined" && window.__CRL_TEST_HOOKS__)
      ? window.__CRL_TEST_HOOKS__ : null;
    if (hooks && typeof hooks.serializeOperationBody === "function") {
      return hooks.serializeOperationBody(body);
    }
    return JSON.stringify(body);
  }
  function pevUpsertConfirmation(artifactId, evidenceId, id, status) {
    var next = [];
    pevConfirmations.forEach(function (entry) {
      if (entry.artifactId === artifactId && entry.evidenceId === evidenceId) return;
      next.push(entry);
    });
    next.push({artifactId: artifactId, evidenceId: evidenceId, id: id, status: status});
    while (next.length > 8) next.shift();
    pevConfirmations = next;
  }
  function reloadAssessmentAfterConfirm(record) {
    if (!assessmentReadState || assessmentReadState.artifactId !== record.artifactId) return;
    if (assessmentReadState.gen !== record.generation) return;
    if (pevTokenEpoch !== record.tokenEpoch) return;
    startAssessmentReloadInPlace(assessmentReadState, false);
  }
  function pevExtractConfirmedOperation(obj, target) {
    if (!pevPlainObject(obj)) return null;
    if (pevConfirmationValid(obj, target)) return obj;
    if (pevPlainObject(obj.operation) &&
        pevConfirmationValid(obj.operation, target)) {
      return obj.operation;
    }
    return null;
  }
  function pevOperationSelfLinkValid(operation) {
    return pevPlainObject(operation) && typeof operation.id === "string" &&
      pevPlainObject(operation.links) &&
      typeof operation.links.self === "string" &&
      validateOperationSelfLink(operation.links.self) &&
      operation.links.self === "/api/v1/operations/" + operation.id;
  }
  function pevOperationFailureText(operation) {
    var code = operation && operation.error &&
      typeof operation.error.code === "string" ? operation.error.code : null;
    var copy = code ? operationErrorCopy(code) : null;
    return copy || "The verification operation did not succeed.";
  }
  function pevOnConfirmed(record, operation) {
    if (pevSubmission === record) pevSubmission = null;
    record.key = null;
    record.body = null;
    pevUpsertConfirmation(record.artifactId, record.evidenceId, operation.id, operation.status);
    if (!pevSamePanel(record)) return;
    pevNotice = null;
    if (isOperationTerminal(operation.status)) {
      artifactEvidenceStatus.innerHTML = evidenceOperationStatusHtml(operation);
      if (operation.status !== "succeeded") {
        pevNotice = {kind: "error", message: pevOperationFailureText(operation)};
      }
      refreshPevActionState();
      reloadAssessmentAfterConfirm(record);
      return;
    }
    if (!pevOperationSelfLinkValid(operation)) {
      stopPevPolling();
      artifactEvidenceStatus.innerHTML = renderOperationStatusUnknown({id: operation.id});
      pevNotice = {kind: "error", message: "Operation status unknown. Check the operation records."};
      refreshPevActionState();
      return;
    }
    startPevOperationPolling(record, operation, operation.links.self);
    artifactEvidenceStatus.innerHTML = evidenceOperationStatusHtml(operation);
    refreshPevActionState();
  }
  function startPevOperationPolling(record, operation, selfLink) {
    stopPevPolling();
    var boundId = operation.id;
    var expectedType = operation.operationType;
    var stopped = false;
    var timer = null;
    var pollCount = 0;
    var MAX_POLLS = 60;
    var INTERVAL_MS = 2000;
    var poll = {
      record: record,
      operationId: boundId,
      operationType: expectedType,
      selfLink: selfLink,
      stop: stopTimer,
    };
    pevActivePoll = poll;
    function stopTimer() {
      stopped = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    }
    function active() {
      return !stopped && pevActivePoll === poll && pevSamePanel(record);
    }
    function detach() {
      stopTimer();
      if (pevActivePoll === poll) pevActivePoll = null;
    }
    function scheduleNext() {
      if (!stopped) timer = setTimeout(tick, INTERVAL_MS);
    }
    function validDetail(op) {
      return pevPlainObject(op) && op.id === boundId &&
        op.operationType === expectedType &&
        typeof op.status === "string" &&
        pevOwnTrue(PEV_CONFIRMED_STATUSES, op.status) &&
        (op.error === undefined || op.error === null || pevPlainObject(op.error));
    }
    function stableUnknown() {
      detach();
      if (!pevSamePanel(record)) return;
      artifactEvidenceStatus.innerHTML = renderOperationStatusUnknown({id: boundId});
      pevNotice = {kind: "error", message: "Operation status unknown. Check the operation records."};
      refreshPevActionState();
    }
    function stableFailure(op) {
      detach();
      if (!pevSamePanel(record)) return;
      pevUpsertConfirmation(record.artifactId, record.evidenceId, boundId, op.status);
      artifactEvidenceStatus.innerHTML = evidenceOperationStatusHtml(op);
      pevNotice = {kind: "error", message: pevOperationFailureText(op)};
      refreshPevActionState();
      reloadAssessmentAfterConfirm(record);
    }
    function unauthorized() {
      detach();
      if (!pevSamePanel(record)) return;
      var copy = operationErrorCopy("admin_token_required") ||
        "An admin token is required.";
      artifactEvidenceStatus.innerHTML = '<div class="error-state"><p>' +
        escHtml(copy) + "</p></div>";
      pevNotice = {kind: "error", message: copy};
      refreshPevActionState();
    }
    function connectionTrouble() {
      if (!active()) return;
      artifactEvidenceStatus.innerHTML = renderOperationStatusUnknown({id: boundId});
      pevNotice = {kind: "error", message: "Operation status unknown. Check the operation records."};
      refreshPevActionState();
      if (pollCount >= MAX_POLLS) {
        detach();
        return;
      }
      scheduleNext();
    }
    function readOperationResponse(res) {
      var status = Number(res && res.status);
      if (res && typeof res.text === "function") {
        return res.text().then(function (text) {
          return {status: status, text: text, data: undefined};
        });
      }
      if (res && typeof res.json === "function") {
        return res.json().then(function (data) {
          return {status: status, text: null, data: data};
        });
      }
      return Promise.resolve({status: status, text: null, data: null});
    }
    function tick() {
      if (!active()) return;
      if (pollCount >= MAX_POLLS) {
        stableUnknown();
        return;
      }
      pollCount += 1;
      fetch(selfLink, {
        method: "GET",
        headers: {"Accept": "application/json"},
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
      }).then(function (res) {
        if (!active()) return null;
        return readOperationResponse(res);
      }).then(function (resp) {
        if (!resp || !active()) return;
        if (resp.status === 401 || resp.status === 403) {
          unauthorized();
          return;
        }
        if (resp.status < 200 || resp.status >= 300) {
          connectionTrouble();
          return;
        }
        var op = resp.text !== null ? pevParseJsonObject(resp.text) : resp.data;
        if (!validDetail(op)) {
          stableUnknown();
          return;
        }
        pevNotice = null;
        pevUpsertConfirmation(record.artifactId, record.evidenceId, boundId, op.status);
        if (isOperationTerminal(op.status)) {
          if (op.status === "succeeded") {
            detach();
            if (!pevSamePanel(record)) return;
            artifactEvidenceStatus.innerHTML = evidenceOperationStatusHtml(op);
            refreshPevActionState();
            reloadAssessmentAfterConfirm(record);
          } else {
            stableFailure(op);
          }
          return;
        }
        if (pevSamePanel(record)) {
          artifactEvidenceStatus.innerHTML = evidenceOperationStatusHtml(op);
          refreshPevActionState();
        }
        scheduleNext();
      }).catch(function () {
        if (!active()) return;
        connectionTrouble();
      });
    }
    tick();
  }
  function pevOnUncertain(record) {
    record.state = "uncertain";
    record.hadUncertain = true;
    record.firstPost = false;
    if (pevSamePanel(record)) refreshPevActionState();
  }
  function pevOnRejectedPreEnqueue(record, code) {
    if (pevSubmission === record) pevSubmission = null;
    record.key = null;
    record.body = null;
    if (!pevSamePanel(record)) return;
    pevNotice = {kind: "rejected", message: pevErrorNoticeText(code)};
    refreshPevActionState();
  }
  function pevSendPost(record) {
    if (pevSubmission !== record) return;
    record.state = "post_inflight";
    var token = adminTokenStore.token;
    if (!token) {
      pevOnUncertain(record);
      return;
    }
    record.tokenEpoch = pevTokenEpoch;
    fetch("/api/v1/operations", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CRL-Admin-Token": token,
        "Idempotency-Key": record.key,
      },
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      body: record.body,
    }).then(function (res) {
      var status = Number(res && res.status);
      return pevReadBoundedResponse(res).then(function (read) {
        return {status: status, text: read.text};
      });
    }).then(function (resp) {
      if (pevSubmission !== record) return;
      if (resp.status >= 200 && resp.status < 300) {
        var obj = pevParseJsonObject(resp.text);
        var confirmed = pevExtractConfirmedOperation(obj, record.target);
        if (confirmed) {
          pevOnConfirmed(record, confirmed);
        } else {
          pevOnUncertain(record);
        }
        return;
      }
      var errObj = pevParseJsonObject(resp.text);
      var code = (errObj && pevPlainObject(errObj.error) &&
        typeof errObj.error.code === "string") ? errObj.error.code : null;
      if (record.firstPost && !record.hadUncertain &&
          pevIsPreEnqueueRejection(resp.status, code)) {
        pevOnRejectedPreEnqueue(record, code);
      } else {
        pevOnUncertain(record);
      }
    }).catch(function () {
      if (pevSubmission !== record) return;
      pevOnUncertain(record);
    });
  }
  function pevLookupRow(box, index) {
    var state = assessmentReadState;
    if (!state || !state.snapshot) return null;
    if (box === "member") {
      var member = state.snapshot.members.items[index];
      return member ? {item: member, rowInfo: {source: "b2"}} : null;
    }
    if (box === "evidence") {
      var rows = assessmentEvidenceRows(state);
      return rows[index] ? {item: rows[index].item, rowInfo: rows[index]} : null;
    }
    return null;
  }
  function pevExpectedPredicateForRow(box, item, rowInfo) {
    if (rowInfo && rowInfo.source === "slsa") return "https://slsa.dev/provenance/v1";
    var predicate = item && item.predicate;
    if (predicate === "sbom") return PEV_CRL_MEMBER_PREDICATES[0];
    if (predicate === "vuln") return PEV_CRL_MEMBER_PREDICATES[1];
    if (typeof predicate === "string" && PEV_SUPPORTED_EXTERNAL_PREDICATES.indexOf(predicate) !== -1) {
      return predicate;
    }
    return null;
  }
  function startPevAction(box, index) {
    if (!assessmentReadState || !assessmentReadState.snapshot) return;
    if (pevSubmission || pevMaterialInflight) return;
    var state = assessmentReadState;
    var lookup = pevLookupRow(box, index);
    if (!lookup) return;
    var item = lookup.item, rowInfo = lookup.rowInfo;
    var evaluation = pevEvaluateAction(box, index, item, state, rowInfo);
    if (evaluation.omit || !evaluation.hasControl || evaluation.disabled) return;
    var snap = state.snapshot;
    var expectedPredicate = pevExpectedPredicateForRow(box, item, rowInfo);
    if (!expectedPredicate || typeof item.evidenceId !== "string" || !item.evidenceId) {
      pevNotice = {kind: "stale", message: "material incompatible/stale"};
      refreshPevActionState();
      return;
    }
    pevMaterialSeq += 1;
    var record = {
      seq: pevMaterialSeq,
      tokenEpoch: pevTokenEpoch,
      generation: state.gen,
      artifactId: snap.artifactId,
      repositoryUri: snap.repositoryUri,
      artifactDigest: snap.digest,
      evidenceId: item.evidenceId,
      expectedPredicate: expectedPredicate,
      isSlsa: rowInfo.source === "slsa",
      box: box,
      index: index,
    };
    pevMaterialInflight = record;
    pevNotice = null;
    refreshPevActionState();
    var token = adminTokenStore.token;
    var url = "/api/v1/evidence/" + encodeURIComponent(record.evidenceId) +
      "/verification-request";
    fetch(url, {
      method: "GET",
      headers: {"X-CRL-Admin-Token": token},
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
    }).then(function (res) {
      if (!pevMaterialIsCurrent(record)) {
        pevCancelResponseBody(res);
        throw {stale: true};
      }
      var status = Number(res && res.status);
      return pevReadBoundedResponse(res).then(function (read) {
        if (!pevMaterialIsCurrent(record)) throw {stale: true};
        return {status: status, text: read.text};
      });
    }).then(function (resp) {
      if (!pevMaterialIsCurrent(record)) return;
      if (resp.status !== 200) {
        var errObj = pevParseJsonObject(resp.text);
        var code = (errObj && pevPlainObject(errObj.error) &&
          typeof errObj.error.code === "string") ? errObj.error.code : null;
        pevFinishMaterialFailure(record, {kind: "error", message: pevErrorNoticeText(code)});
        return;
      }
      var material = pevParseJsonObject(resp.text);
      if (!material) {
        pevFinishMaterialFailure(record, {kind: "error", message: pevGenericErrorText()});
        return;
      }
      if (material.available === false) {
        pevFinishMaterialFailure(record, {
          kind: "unavailable",
          message: pevMaterialUnavailableText(material.reasonCode),
        });
        return;
      }
      if (material.available !== true) {
        pevFinishMaterialFailure(record, {kind: "error", message: pevGenericErrorText()});
        return;
      }
      var currentLookup = pevLookupRow(record.box, record.index);
      var currentPredicate = currentLookup
        ? pevExpectedPredicateForRow(record.box, currentLookup.item, currentLookup.rowInfo)
        : null;
      if (!currentLookup ||
          currentLookup.item.evidenceId !== record.evidenceId ||
          currentPredicate !== record.expectedPredicate) {
        pevFinishMaterialFailure(record, {
          kind: "stale", message: "material incompatible/stale",
        });
        return;
      }
      if (!pevPlainObject(material.target) ||
          typeof material.target.digest !== "string" ||
          !/^sha256:[0-9a-f]{64}$/.test(material.target.digest)) {
        pevFinishMaterialFailure(record, {
          kind: "error", message: "Material response was invalid; nothing was submitted.",
        });
        return;
      }
      var artifact = {id: record.artifactId, repositoryUri: record.repositoryUri,
        digest: record.artifactDigest};
      var statementSha256 = material.target.digest.slice(7);
      var expectedTarget = pevExpectedTarget(artifact, {
        evidenceId: record.evidenceId, statementSha256: statementSha256,
      });
      if (!pevTargetMatches(material.target, expectedTarget)) {
        pevFinishMaterialFailure(record, {
          kind: "stale", message: "material incompatible/stale",
        });
        return;
      }
      var kind = material.kind;
      if (kind !== "external-bundle" && kind !== "crl-observation-manifest") {
        pevFinishMaterialFailure(record, {
          kind: "error", message: "Material response was invalid; nothing was submitted.",
        });
        return;
      }
      if (record.isSlsa && kind !== "external-bundle") {
        pevFinishMaterialFailure(record, {
          kind: "error", message: "Material response was invalid; nothing was submitted.",
        });
        return;
      }
      var recordPredicate = kind === "external-bundle"
        ? record.expectedPredicate : PEV_MANIFEST_PREDICATE;
      var sanitized = pevSanitizeRequest(material, {
        evidenceId: record.evidenceId,
        statementSha256: statementSha256,
        predicateType: recordPredicate,
      }, artifact);
      if (!sanitized) {
        pevFinishMaterialFailure(record, {
          kind: "error", message: "Material response was invalid; nothing was submitted.",
        });
        return;
      }
      var body = {
        operationType: "verify-evidence",
        target: expectedTarget,
        request: sanitized,
      };
      var bodyText;
      try {
        bodyText = pevSerializeOperationBody(body);
      } catch (e) {
        bodyText = null;
      }
      if (typeof bodyText !== "string") {
        pevFinishMaterialFailure(record, {kind: "error", message: pevGenericErrorText()});
        return;
      }
      var byteLength = pevUtf8ByteLength(bodyText);
      if (byteLength < 0 || byteLength > PEV_MATERIAL_MAX_BYTES) {
        pevFinishMaterialFailure(record, {
          kind: "error", message: "The request is too large to submit.",
        });
        return;
      }
      pevMaterialInflight = null;
      var key;
      try {
        key = generateIdempotencyKey();
      } catch (e) {
        pevNotice = {kind: "error", message: pevGenericErrorText()};
        refreshPevActionState();
        return;
      }
      var pending = {
        state: "post_inflight",
        firstPost: true,
        hadUncertain: false,
        key: key,
        body: bodyText,
        target: expectedTarget,
        artifactId: record.artifactId,
        evidenceId: record.evidenceId,
        generation: record.generation,
        tokenEpoch: record.tokenEpoch,
        seq: nextEvidenceSubmitSeq(),
      };
      pevSubmission = pending;
      pevNotice = null;
      refreshPevActionState();
      pevSendPost(pending);
    }).catch(function (err) {
      if (err && err.stale) {
        if (pevMaterialInflight === record) pevMaterialInflight = null;
        return;
      }
      if (!pevMaterialIsCurrent(record)) return;
      pevFinishMaterialFailure(record, {kind: "error", message: pevGenericErrorText()});
    });
  }
  function retryPevUncertain() {
    if (!pevSubmission || pevSubmission.state !== "uncertain") return;
    if (!adminTokenHas()) return;
    if (!assessmentReadState || assessmentReadState.artifactId !== pevSubmission.artifactId) return;
    pevSubmission.generation = assessmentReadState.gen;
    pevSubmission.tokenEpoch = pevTokenEpoch;
    pevSubmission.state = "post_inflight";
    pevNotice = null;
    refreshPevActionState();
    pevSendPost(pevSubmission);
  }
  function discardPevUncertain() {
    if (!pevSubmission || pevSubmission.state !== "uncertain") return;
    pevSubmission.key = null;
    pevSubmission.body = null;
    pevSubmission = null;
    pevNotice = null;
    refreshPevActionState();
  }
  function handlePerEvidenceActionClick(e) {
    if (!artifactEvidencePerEvidence) return;
    var retry = drillDownClosest(e && e.target, artifactEvidencePerEvidence, "data-pev-action-retry");
    if (retry) {
      if (e && e.preventDefault) e.preventDefault();
      retryPevUncertain();
      return;
    }
    var discard = drillDownClosest(e && e.target, artifactEvidencePerEvidence, "data-pev-action-discard");
    if (discard) {
      if (e && e.preventDefault) e.preventDefault();
      discardPevUncertain();
      return;
    }
    var btn = drillDownClosest(e && e.target, artifactEvidencePerEvidence, "data-pev-action");
    if (!btn) return;
    var value = btn.getAttribute("data-pev-action");
    if (typeof value !== "string") return;
    var match = /^(member|evidence):(\d+)$/.exec(value);
    if (!match) return;
    if (e && e.preventDefault) e.preventDefault();
    startPevAction(match[1], parseInt(match[2], 10));
  }
  function handlePerEvidenceActionKeydown(e) {
    if (!e || !artifactEvidencePerEvidence) return;
    if (e.key !== "Enter" && e.key !== " " && e.key !== "Spacebar") return;
    var target = null;
    var attrs = ["data-pev-action-retry", "data-pev-action-discard", "data-pev-action"];
    for (var i = 0; i < attrs.length; i += 1) {
      var found = drillDownClosest(e.target, artifactEvidencePerEvidence, attrs[i]);
      if (found) { target = found; break; }
    }
    if (!target) return;
    if (e.preventDefault) e.preventDefault();
    handlePerEvidenceActionClick({target: target});
  }
  function pevDebugState() {
    return {
      pendingState: pevSubmission ? pevSubmission.state : null,
      pendingUncertain: !!(pevSubmission && pevSubmission.state === "uncertain"),
      pendingKeyPresent: !!(pevSubmission && typeof pevSubmission.key === "string" &&
        pevSubmission.key.length > 0),
      pendingBodyPresent: !!(pevSubmission && typeof pevSubmission.body === "string" &&
        pevSubmission.body.length > 0),
      materialState: pevMaterialInflight ? "inflight" : "idle",
      tokenEpoch: pevTokenEpoch,
      confirmationSummary: pevConfirmations.map(function (entry) {
        return {artifactId: entry.artifactId, evidenceId: entry.evidenceId,
          id: entry.id, status: entry.status};
      }),
    };
  }
  function renderPerEvidenceVerification(state) {
    if (!artifactEvidencePerEvidence) return;
    if (!state || !state.snapshot) return;
    var d = state.snapshot;
    var rows = assessmentEvidenceRows(state);
    var html = '<div class="pev-block" data-pev-block="1">';
    html += '<p class="obs-note">Read-only per-evidence verification projection.</p>';
    html += '<h5>Manifest slot</h5><dl data-pev-group="manifest">';
    html += pevField("status", "manifest.status", pevStatusHtml(d.manifest.status));
    html += pevField("currentness", "manifest.currentness", pevText(d.manifest.currentness));
    html += pevField("reason", "manifest.reason", pevText(d.manifest.reason));
    html += pevField("source", "manifest.source", pevText(d.manifest.source));
    html += pevField("attemptId", "manifest.attemptId", pevText(d.manifest.attemptId, "未关联"));
    html += pevField("verifiedAt", "manifest.verifiedAt", pevText(d.manifest.verifiedAt));
    html += '<dt>Members verified</dt><dd data-pev-members-verified="1">' +
      pevText(d.members.verifiedCount) + " / " + pevText(d.members.memberCount) + "</dd>";
    html += "</dl>";
    html += '<h5>Members</h5><dl data-pev-group="members-summary">';
    html += pevField("memberCount", "members.memberCount", pevText(d.members.memberCount));
    html += pevField("verifiedCount", "members.verifiedCount", pevText(d.members.verifiedCount));
    html += "</dl>";
    if (d.members.items.length === 0) {
      html += '<p class="pev-empty" data-pev-empty="members">空集合：members.items 为空（共 ' +
        pevText(d.members.memberCount) + " 个成员）</p>";
    } else {
      d.members.items.forEach(function (item, index) {
        var prefix = "members.items[" + index + "].";
        html += '<details class="pev-row" open data-pev-row="member" ' +
          'data-pev-row-index="' + index + '"><summary>Member ' + (index + 1) +
          "</summary><dl>";
        html += pevField("status", prefix + "status", pevStatusHtml(item.status));
        html += pevField("predicate", prefix + "predicate", pevText(item.predicate));
        html += pevField("observedAt", prefix + "observedAt", pevText(item.observedAt));
        html += pevField("attemptId", prefix + "attemptId", pevText(item.attemptId, "未关联"));
        html += pevField("evidenceId", prefix + "evidenceId", pevText(item.evidenceId, "未关联"));
        html += "</dl></details>";
        html += pevActionBlockHtml("member", index, item, state, {source: "b2"});
      });
    }
    html += "<h5>Evidence</h5>";
    if (state.provenanceNotice === "partial") {
      html += '<p class="obs-note" data-provenance-notice="partial">' +
        "Some SLSA provenance candidates are unreadable or invalid; valid SLSA rows are shown.</p>";
    } else if (state.provenanceNotice === "error") {
      html += '<p class="obs-note" data-provenance-notice="error">' +
        "SLSA provenance could not be loaded.</p>";
    }
    if (rows.length === 0) {
      html += '<p class="pev-empty" data-pev-empty="evidence">空集合：evidence.items 为空（共 ' +
        pevText(d.evidence.candidateCount) + " 个候选）</p>";
    } else {
      rows.forEach(function (row, index) {
        var item = row.item;
        html += '<details class="pev-row" open data-pev-row="evidence" ' +
          'data-pev-row-index="' + index + '" data-evidence-kind="' +
          (row.source === "slsa" ? "slsa" : "b2") + '"><summary>Evidence ' +
          (index + 1) + "</summary><dl>";
        if (row.source === "slsa") {
          html += pevField("evidenceId", "evidence.items[" + index + "].evidenceId",
            pevText(item.evidenceId));
          html += pevField("predicateType", "evidence.items[" + index + "].predicateType",
            pevText(item.predicateType));
          html += pevField("producer.id", "evidence.items[" + index + "].producer.id",
            pevText(item.producer && item.producer.id));
          html += pevField("evidenceStatus", "evidence.items[" + index + "].evidenceStatus",
            pevStatusHtml(item.evidenceStatus));
          html += pevField("observedAt", "evidence.items[" + index + "].observedAt",
            pevText(item.observedAt));
        } else {
          html += pevField("status", "evidence.items[" + index + "].status",
            pevStatusHtml(item.status));
          html += pevField("predicate", "evidence.items[" + index + "].predicate",
            pevText(item.predicate));
          html += pevField("source", "evidence.items[" + index + "].source",
            pevText(item.source));
          html += pevField("observedAt", "evidence.items[" + index + "].observedAt",
            pevText(item.observedAt));
          html += pevField("verifiedAt", "evidence.items[" + index + "].verifiedAt",
            pevText(item.verifiedAt));
          html += pevField("attemptId", "evidence.items[" + index + "].attemptId",
            pevText(item.attemptId, "未关联"));
          html += pevField("evidenceId", "evidence.items[" + index + "].evidenceId",
            pevText(item.evidenceId));
        }
        html += "</dl></details>";
        html += pevActionBlockHtml("evidence", index, item, state, {source: row.source});
      });
    }
    if (state.loading) {
      html += '<p class="obs-note" data-evidence-loading="1">Loading more&hellip;</p>';
    } else if (!state.finished) {
      html += '<p><button type="button" id="assessment-load-more-btn">Load more evidence</button></p>';
    } else {
      html += '<p class="obs-note">All evidence loaded.</p>';
    }
    html += pevStatusAreaHtml();
    html += "</div>";
    artifactEvidencePerEvidence.innerHTML = html;
    if (pevNotice && typeof artifactEvidencePerEvidence.querySelector === "function") {
      var noticeEl = artifactEvidencePerEvidence.querySelector(".pev-notice");
      if (noticeEl) {
        try {
          if (typeof noticeEl.scrollIntoView === "function") {
            noticeEl.scrollIntoView({block: "nearest"});
          }
          if (typeof noticeEl.focus === "function") {
            if (typeof noticeEl.setAttribute === "function") {
              noticeEl.setAttribute("tabindex", "-1");
            }
            noticeEl.focus();
          }
        } catch (_) {}
      }
    }
    var btn = document.getElementById("assessment-load-more-btn");
    if (btn) btn.addEventListener("click", function () { loadMoreAssessment(state); });
  }
  function openAssessment(artifactId, gen) {
    var state = newAssessmentState(artifactId, gen, null);
    assessmentReadState = state;
    assessmentLoadPage(state, null, true);
  }
  function renderAssessmentDetails(state) {
    var d = state.snapshot;
    if (!d) return;
    if (artifactEvidenceTitle) {
      artifactEvidenceTitle.textContent = "Evidence completion — " + d.repositoryUri;
    }
    renderEvidenceIdentity(d);
    renderAssessmentHistory(state, d);
    renderEvidenceScope(d.scope);
    renderEvidenceGaps(d.gaps);
    renderEvidenceOperations(state);
  }
  function renderAssessmentEvidence(state) {
    renderPerEvidenceVerification(state);
  }
  function evidenceOperationStatusHtml(op) {
    var status = op && typeof op.status === "string" ? op.status : "unknown";
    var html = '<div class="operation-status"><div class="detail-card">';
    html += "<h3>Operation " + escHtml(operationStatusLabel(status)) +
      " " + badge(status, operationStatusBadgeClass(status)) + "</h3>";
    html += "<dl>";
    if (op && typeof op.id === "string") {
      html += "<dt>Operation ID</dt><dd><code>" + escHtml(op.id) + "</code></dd>";
    }
    if (op && typeof op.operationType === "string") {
      html += "<dt>Type</dt><dd>" + escHtml(op.operationType) + "</dd>";
    }
    if (op && typeof op.createdAt === "string") {
      html += "<dt>Created</dt><dd>" + escHtml(op.createdAt) + "</dd>";
    }
    if (op && typeof op.finishedAt === "string") {
      html += "<dt>Finished</dt><dd>" + escHtml(op.finishedAt) + "</dd>";
    }
    var code = op && op.error && typeof op.error.code === "string" ? op.error.code : null;
    if (code) {
      var copy = operationErrorCopy(code);
      if (copy) {
        html += "<dt>Error</dt><dd>" + escHtml(copy) + " <code>" +
          escHtml(code) + "</code></dd>";
      } else {
        html += "<dt>Error</dt><dd>The request could not be completed.</dd>";
      }
    }
    if (isOperationTerminal(status) && !code) {
      html += "<dt>Guidance</dt><dd class='obs-note'>The operation did not complete. " +
        "Check the operation records.</dd>";
    }
    html += "</dl></div></div>";
    return html;
  }
  function validatePostedOperation(op, expectedTypes, snap, requireTarget) {
    if (!assessmentObj(op)) return false;
    if (typeof op.id !== "string" || !PEV_OP_ID_RE.test(op.id)) return false;
    if (typeof op.operationType !== "string" ||
        expectedTypes.indexOf(op.operationType) === -1) return false;
    if (typeof op.status !== "string" ||
        !pevOwnTrue(PEV_CONFIRMED_STATUSES, op.status)) return false;
    if (!assessmentObj(op.links) || typeof op.links.self !== "string") return false;
    if (!validateOperationSelfLink(op.links.self)) return false;
    if (op.links.self !== "/api/v1/operations/" + op.id) return false;
    if (requireTarget) {
      if (op.targetKind !== "ociArtifact" ||
          op.targetUri !== snap.repositoryUri ||
          op.targetDigest !== snap.digest) return false;
    }
    return true;
  }
  function renderOperationStatusUnknownInArea(op) {
    if (artifactEvidenceStatus) {
      artifactEvidenceStatus.innerHTML = renderOperationStatusUnknown(op);
    }
  }
  function startEvidenceOperationPolling(operation, statusEl, handlers) {
    handlers = handlers || {};
    var stopped = false, timer = null, pollCount = 0;
    var MAX_POLLS = 60, INTERVAL_MS = 2000;
    var boundId = operation.id;
    var expectedType = operation.operationType;
    var boundSelf = "/api/v1/operations/" + boundId;
    function stop() {
      stopped = true;
      if (timer) { clearTimeout(timer); timer = null; }
    }
    function scheduleNext() {
      if (!stopped) timer = setTimeout(tick, INTERVAL_MS);
    }
    function validDetail(op) {
      return assessmentObj(op) && op.id === boundId &&
        op.operationType === expectedType &&
        typeof op.status === "string" &&
        pevOwnTrue(PEV_CONFIRMED_STATUSES, op.status) &&
        (op.error === undefined || op.error === null || assessmentObj(op.error));
    }
    function unknown() {
      stop();
      if (handlers.onUnknown) handlers.onUnknown();
    }
    function tick() {
      if (stopped) return;
      if (pollCount >= MAX_POLLS) {
        stop();
        if (handlers.onTimeout) handlers.onTimeout();
        return;
      }
      pollCount += 1;
      fetchJSON(boundSelf).then(function (op) {
        if (stopped) return;
        if (!validDetail(op)) { unknown(); return; }
        if (handlers.onUpdate) handlers.onUpdate(op);
        if (isOperationTerminal(op.status)) {
          stop();
          if (handlers.onDone) handlers.onDone(op);
          return;
        }
        scheduleNext();
      }).catch(function () {
        if (stopped) return;
        if (pollCount >= MAX_POLLS) {
          stop();
          if (handlers.onTimeout) handlers.onTimeout();
          return;
        }
        scheduleNext();
      });
    }
    tick();
    return {stop: stop};
  }
  function reloadAssessmentAfterSubmit(submit) {
    if (!isEvidenceSubmitCurrent(submit)) return;
    var state = assessmentReadState;
    if (!state || state.artifactId !== submit.artifactId) return;
    startAssessmentReloadInPlace(state, true);
  }
  function trackEvidenceCompletionOperation(operation, submit) {
    if (!isEvidenceSubmitCurrent(submit)) return;
    if (!artifactEvidenceStatus) return;
    artifactEvidenceStatus.innerHTML = evidenceOperationStatusHtml(operation);
    if (isOperationTerminal(operation.status)) {
      reloadAssessmentAfterSubmit(submit);
      return;
    }
    if (submit.polling && submit.polling.stop) submit.polling.stop();
    submit.polling = startEvidenceOperationPolling(operation, artifactEvidenceStatus, {
      onUpdate: function (op) {
        if (!isEvidenceSubmitCurrent(submit)) return;
        artifactEvidenceStatus.innerHTML = evidenceOperationStatusHtml(op);
      },
      onDone: function (op) {
        if (!isEvidenceSubmitCurrent(submit)) return;
        artifactEvidenceStatus.innerHTML = evidenceOperationStatusHtml(op);
        reloadAssessmentAfterSubmit(submit);
      },
      onTimeout: function () {
        if (!isEvidenceSubmitCurrent(submit)) return;
        artifactEvidenceStatus.innerHTML = renderOperationStatusUnknown(operation);
        clearEvidenceSubmit();
        if (assessmentReadState && assessmentReadState.snapshot) {
          renderEvidenceOperations(assessmentReadState);
        }
      },
      onUnknown: function () {
        if (!isEvidenceSubmitCurrent(submit)) return;
        artifactEvidenceStatus.innerHTML = renderOperationStatusUnknown(operation);
        clearEvidenceSubmit();
        if (assessmentReadState && assessmentReadState.snapshot) {
          renderEvidenceOperations(assessmentReadState);
        }
      },
    });
  }
  function submitEvidenceCompletionOperation(operationType, upstreamId, repositoryPath) {
    if (!adminTokenHas()) {
      renderEvidenceStatusError("Connect the admin token first.");
      return;
    }
    var state = assessmentReadState;
    var snap = state && state.snapshot;
    if (!state || !snap || !assessmentDetailOk(snap, state.artifactId)) {
      renderEvidenceStatusError(
        "The assessment snapshot is invalid or stale; please reopen the panel.");
      return;
    }
    var actionKey = operationType + ":" + (upstreamId || "") + ":" + (repositoryPath || "");
    if (evidenceSubmit && evidenceSubmit.actionKey === actionKey) return;
    stopEvidenceSubmitPolling();
    var seq = nextEvidenceSubmitSeq();
    var key = evidenceIdempotencyKeys[actionKey] || generateIdempotencyKey();
    evidenceIdempotencyKeys[actionKey] = key;
    var artifact = {id: snap.artifactId, repositoryUri: snap.repositoryUri, digest: snap.digest};
    var payload = buildEvidenceCompletionPayload(operationType, artifact, upstreamId, repositoryPath);
    var submit = {
      seq: seq, generation: state.gen, artifactId: snap.artifactId,
      operationType: operationType, upstreamId: upstreamId || null,
      repositoryPath: repositoryPath || null, actionKey: actionKey,
      key: key, payload: JSON.stringify(payload),
    };
    evidenceSubmit = submit;
    renderEvidenceOperations(state);
    if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
    submitOperation(payload, {idempotencyKey: key}).then(function (result) {
      if (!isEvidenceSubmitCurrent(submit)) return;
      var op = result.operation;
      if (!validatePostedOperation(op, [operationType], snap, true)) {
        evidenceIdempotencyKeys[actionKey] = key;
        clearEvidenceSubmit();
        if (assessmentReadState && assessmentReadState.snapshot) {
          renderEvidenceOperations(assessmentReadState);
        }
        renderOperationStatusUnknownInArea({id: (assessmentObj(op) && typeof op.id === "string") ? op.id : null});
        return;
      }
      evidenceIdempotencyKeys[actionKey] = null;
      trackEvidenceCompletionOperation(op, submit);
    }).catch(function (err) {
      if (!isEvidenceSubmitCurrent(submit)) return;
      clearEvidenceSubmit();
      evidenceIdempotencyKeys[actionKey] = key;
      var definite = err && typeof err.status === "number" &&
        err.status >= 400 && err.status < 500;
      if (definite && operationType === "verify-upstream") {
        renderVerifyUpstreamServerFieldError(err);
      } else if (definite) {
        if (assessmentReadState && assessmentReadState.snapshot) {
          renderEvidenceOperations(assessmentReadState);
        }
        renderEvidenceStatusError(operationErrorCopy(err.code) ||
          "The request was rejected by the server.", err);
      } else {
        if (assessmentReadState && assessmentReadState.snapshot) {
          renderEvidenceOperations(assessmentReadState);
        }
        renderEvidenceStatusError(
          "The result is uncertain. Retry reuses the same idempotency key.");
      }
    });
  }
  function repositoryPathErrorCopy(code) {
    var copy = {
      repository_path_required: "An upstream repository path is required for this registry.",
      repository_path_invalid_type: "The upstream repository path must be a string.",
      repository_path_too_long: "The upstream repository path exceeds the maximum length.",
      repository_path_too_many_segments: "The upstream repository path has too many segments.",
      repository_path_invalid_segment: "The upstream repository path contains an invalid segment.",
      repository_path_not_lowercase: "The upstream repository path must be lowercase.",
      repository_path_control_character: "The upstream repository path contains whitespace or control characters.",
      repository_path_uri_forbidden: "The upstream repository path must be a plain repository path.",
      repository_path_registry_prefix_forbidden: "The upstream repository path must not repeat the registry host.",
      repository_path_tag_forbidden: "The upstream repository path must not contain a tag.",
      repository_path_digest_forbidden: "The upstream repository path must not contain a digest.",
      upstream_fixed_repository_mismatch: "The repository path must exactly equal the configured fixed repository.",
    };
    return copy[code] || null;
  }
  function renderVerifyUpstreamServerFieldError(err) {
    var copy = err && typeof err.code === "string"
      ? repositoryPathErrorCopy(err.code) : null;
    if (!evidenceUpstream) evidenceUpstream = {};
    evidenceUpstream.fieldError = copy || "The server rejected this request.";
    if (assessmentReadState && assessmentReadState.snapshot) {
      renderEvidenceOperations(assessmentReadState);
    }
    if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
  }
  function submitSyncEvidence() {
    if (!adminTokenHas()) {
      renderEvidenceStatusError("Connect the admin token first.");
      return;
    }
    var state = assessmentReadState;
    var snap = state && state.snapshot;
    if (!state || !snap || !assessmentDetailOk(snap, state.artifactId)) {
      renderEvidenceStatusError(
        "The assessment snapshot is invalid or stale; please reopen the panel.");
      return;
    }
    if (!snap.scope || snap.scope.status !== "active") {
      renderEvidenceStatusError("The artifact repository is not in scope.");
      return;
    }
    var actionKey = "sync-evidence";
    if (evidenceSubmit && evidenceSubmit.actionKey === actionKey) return;
    stopEvidenceSubmitPolling();
    var seq = nextEvidenceSubmitSeq();
    var key = evidenceIdempotencyKeys[actionKey] || generateIdempotencyKey();
    evidenceIdempotencyKeys[actionKey] = key;
    var submit = {
      seq: seq, generation: state.gen, artifactId: snap.artifactId,
      operationType: actionKey, actionKey: actionKey, key: key,
    };
    evidenceSubmit = submit;
    renderEvidenceOperations(state);
    if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
    adminFetchJSON("/api/v1/artifacts/" + encodeURIComponent(String(snap.artifactId)) +
                   "/sync-evidence", "POST", {}, {idempotencyKey: key})
      .then(function (result) {
        if (!isEvidenceSubmitCurrent(submit)) return;
        var op = result.data;
        if (!validatePostedOperation(op, ["sync-repository-selection", "sync-evidence"], snap, false)) {
          evidenceIdempotencyKeys[actionKey] = key;
          clearEvidenceSubmit();
          if (assessmentReadState && assessmentReadState.snapshot) {
            renderEvidenceOperations(assessmentReadState);
          }
          renderOperationStatusUnknownInArea({
            id: (assessmentObj(op) && typeof op.id === "string") ? op.id : null
          });
          return;
        }
        evidenceIdempotencyKeys[actionKey] = null;
        trackEvidenceCompletionOperation(op, submit);
      })
      .catch(function (err) {
        if (!isEvidenceSubmitCurrent(submit)) return;
        clearEvidenceSubmit();
        evidenceIdempotencyKeys[actionKey] = key;
        if (assessmentReadState && assessmentReadState.snapshot) {
          renderEvidenceOperations(assessmentReadState);
        }
        var definite = err && typeof err.status === "number" &&
          err.status >= 400 && err.status < 500;
        var copy = err && typeof err.code === "string" ? operationErrorCopy(err.code) : null;
        if (definite && copy) {
          renderEvidenceStatusError(copy, err);
        } else if (definite) {
          renderEvidenceStatusError("The request could not be completed.");
        } else {
          renderEvidenceStatusError(
            "The result is uncertain. Retry reuses the same idempotency key.");
        }
      });
  }
  function refreshEvidenceAdminState() {
    if (!assessmentReadState || !assessmentReadState.snapshot) {
      updateAebToolbar();
      return;
    }
    if (evidenceSubmit) {
      updateAebToolbar();
      return;
    }
    renderEvidenceOperations(assessmentReadState);
    renderAssessmentEvidence(assessmentReadState);
    updateAebToolbar();
  }

  function openArtifactEvidenceCompletion(artifactId) {
    assessmentReadState = null;
    clearEvidenceSubmit();
    releasePevMaterial();
    stopPevPolling();
    pevNotice = null;
    evidenceIdempotencyKeys = Object.create(null);
    evidenceUpstream = null;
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
    clearEvidenceSubmit();
    releasePevMaterial();
    stopPevPolling();
    pevNotice = null;
    evidenceIdempotencyKeys = Object.create(null);
    evidenceUpstream = null;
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
  if (artifactEvidenceOperations && artifactEvidenceOperations.addEventListener) {
    function verifyUpstreamOperationFromState() {
      return currentCompatOperation();
    }
    artifactEvidenceOperations.addEventListener("click", function (e) {
      var t = e.target;
      var syncBtn = drillDownClosest(t, artifactEvidenceOperations, "data-sync-evidence");
      if (syncBtn) {
        submitSyncEvidence();
        return;
      }
      var btn = drillDownClosest(t, artifactEvidenceOperations, "data-evidence-op");
      if (!btn) return;
      var opType = btn.getAttribute("data-evidence-op");
      if (G5_OPERATION_TYPES.indexOf(opType) === -1) return;
      var upstreamId = null;
      var repositoryPath = null;
      if (opType === "verify-upstream") {
        var row = drillDownClosest(t, artifactEvidenceOperations, "data-evidence-row");
        var sel = row ? row.querySelector("[data-evidence-upstream]") : null;
        upstreamId = sel ? sel.value : "";
        if (!upstreamId) {
          if (artifactEvidenceStatus) {
            artifactEvidenceStatus.innerHTML =
              '<div class="error-state"><p>Choose a trusted upstream first.</p></div>';
          }
          return;
        }
        var op = verifyUpstreamOperationFromState();
        var selected = resolveVerifyUpstreamSelected(
          op ? op.upstreamOptions || [] : [], {selectedId: upstreamId});
        var pathInput = row ? row.querySelector("[data-evidence-path]") : null;
        repositoryPath = pathInput ? pathInput.value : "";
        syncVerifyUpstreamDraft(row, op);
        if (!selected) {
          if (!evidenceUpstream) evidenceUpstream = {};
          evidenceUpstream.fieldError = "Choose a trusted upstream first.";
          if (assessmentReadState && assessmentReadState.snapshot) {
            renderEvidenceOperations(assessmentReadState);
          }
          if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
          return;
        }
        if (selected.repositoryMode === "fixed" &&
            repositoryPath !== selected.fixedRepositoryPath) {
          if (!evidenceUpstream) evidenceUpstream = {};
          evidenceUpstream.fieldError =
            repositoryPathErrorCopy("upstream_fixed_repository_mismatch");
          if (assessmentReadState && assessmentReadState.snapshot) {
            renderEvidenceOperations(assessmentReadState);
          }
          if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
          return;
        }
        var localError = lightRepositoryPathError(repositoryPath);
        if (localError) {
          if (!evidenceUpstream) evidenceUpstream = {};
          evidenceUpstream.fieldError = localError;
          if (assessmentReadState && assessmentReadState.snapshot) {
            renderEvidenceOperations(assessmentReadState);
          }
          if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
          return;
        }
      }
      submitEvidenceCompletionOperation(opType, upstreamId, repositoryPath);
    });
    function onVerifyUpstreamRegistryChange(e) {
      var t = e.target;
      if (!t || !t.getAttribute ||
          t.getAttribute("data-evidence-upstream") === null) return;
      if (evidenceSubmit) return;
      var row = drillDownClosest(t, artifactEvidenceOperations, "data-evidence-row");
      syncVerifyUpstreamDraft(row, verifyUpstreamOperationFromState());
      clearVerifyUpstreamIdempotencyKeys();
      if (assessmentReadState && assessmentReadState.snapshot) {
        renderEvidenceOperations(assessmentReadState);
      }
    }
    function onVerifyUpstreamPathInput(e) {
      var t = e.target;
      if (!t || !t.getAttribute ||
          t.getAttribute("data-evidence-path") === null) return;
      if (evidenceSubmit) return;
      var op = verifyUpstreamOperationFromState();
      var selId = evidenceUpstream ? evidenceUpstream.selectedId : "";
      var selected = resolveVerifyUpstreamSelected(
        op ? op.upstreamOptions || [] : [], {selectedId: selId});
      if (selected && selected.repositoryMode === "fixed") return;
      if (!evidenceUpstream) evidenceUpstream = {};
      evidenceUpstream.repositoryPath = t.value || "";
      evidenceUpstream.fieldError = null;
      var row = drillDownClosest(t, artifactEvidenceOperations, "data-evidence-row");
      if (row) {
        var hint = row.querySelector("[data-evidence-field-error]");
        if (hint && hint.parentNode) hint.parentNode.removeChild(hint);
      }
      clearVerifyUpstreamIdempotencyKeys();
    }
    artifactEvidenceOperations.addEventListener("change", onVerifyUpstreamRegistryChange);
    artifactEvidenceOperations.addEventListener("change", onVerifyUpstreamPathInput);
    artifactEvidenceOperations.addEventListener("input", onVerifyUpstreamPathInput);
  }
  if (artifactEvidencePerEvidence && artifactEvidencePerEvidence.addEventListener) {
    artifactEvidencePerEvidence.addEventListener("click", handlePerEvidenceActionClick);
    artifactEvidencePerEvidence.addEventListener("keydown", handlePerEvidenceActionKeydown);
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
      var pendingActive = !!(pevSubmission &&
        (pevSubmission.state === "post_inflight" ||
         pevSubmission.state === "uncertain"));
      if (!pendingActive && !pevMaterialInflight) return;
      if (event && typeof event.preventDefault === "function") {
        event.preventDefault();
      }
      if (event) {
        event.returnValue =
          "An unconfirmed verification request will not be recovered.";
      }
    });
    window.addEventListener("unload", function () {
      stopPevPolling();
      pevSubmission = null;
      releasePevMaterial();
      pevConfirmations = [];
      pevNotice = null;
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
      G5_OPERATION_TYPES: G5_OPERATION_TYPES,
      G5_OPERATION_LABELS: G5_OPERATION_LABELS,
      G5_GAP_LABELS: G5_GAP_LABELS,
      g5ReasonCopy: g5ReasonCopy,
      g5GapStatusLabel: g5GapStatusLabel,
      g5GapStatusBadgeClass: g5GapStatusBadgeClass,
      renderEvidenceIdentity: renderEvidenceIdentity,
      renderEvidenceScope: renderEvidenceScope,
      renderEvidenceGaps: renderEvidenceGaps,
      renderPerEvidenceVerification: renderPerEvidenceVerification,
      pevDebugState: pevDebugState,
      renderEvidenceOperations: renderEvidenceOperations,
      renderEvidenceOperationAction: renderEvidenceOperationAction,
      renderSyncEvidenceAction: renderSyncEvidenceAction,
      buildEvidenceCompletionPayload: buildEvidenceCompletionPayload,
      openArtifactEvidenceCompletion: openArtifactEvidenceCompletion,
      backToArtifactsList: backToArtifactsList,
      submitEvidenceCompletionOperation: submitEvidenceCompletionOperation,
      submitSyncEvidence: submitSyncEvidence,
      refreshEvidenceAdminState: refreshEvidenceAdminState,
      pevErrorNoticeText: pevErrorNoticeText,
      pevMaterialUnavailableText: pevMaterialUnavailableText,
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
