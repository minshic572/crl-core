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
  var g5ReasonCopy = crlCore.g5ReasonCopy;
  var g5GapStatusLabel = crlCore.g5GapStatusLabel;
  var g5GapStatusBadgeClass = crlCore.g5GapStatusBadgeClass;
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
  var managementErrorText = crlCore.managementErrorText;
  var aebItemStatusLabel = crlCore.aebItemStatusLabel;
  var aebStepStatusLabel = crlCore.aebStepStatusLabel;
  var aebBatchStatusLabel = crlCore.aebBatchStatusLabel;
  var aebBatchReasonCopy = crlCore.aebBatchReasonCopy;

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
  var artifactHideAbsent = document.getElementById("artifact-hide-absent");
  var buildsList = document.getElementById("builds-list");
  var syncStatusList = document.getElementById("sync-status-list");
  var dqIssuesList = document.getElementById("dq-issues-list");
  var evidenceList = document.getElementById("evidence-list");
  var trustList = document.getElementById("trust-list");
  var sourceLinksList = document.getElementById("source-links-list");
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
    pages.completion.adminSessionChanged();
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
    if (vid === "view-trusted-vendors" && navLinks.trustedVendors) navLinks.trustedVendors.classList.add("active");

    // AEB-RR-03: leaving the Artifacts page must stop the Batch poller and
    // invalidate its callbacks (the hidden page must not keep requesting Batch
    // detail/items); returning re-establishes a single poller from the server.
    if (vid === "view-artifacts") {
      pages.batch.aebRestoreActiveBatch();
    } else {
      pages.completion.leaveEvidenceView();
      pages.artifacts.leaveArtifactList();
      pages.batch.leaveBatchView();
    }
  }

  if (navLinks.dashboard) {
    navLinks.dashboard.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewDashboard);
    });
  }
  if (navLinks.applications) {
    navLinks.applications.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewApplications); pages.catalog.loadApplications();
    });
  }
  if (navLinks.repositories) {
    navLinks.repositories.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewRepositories);
      pages.catalog.loadApplications().then(function () { pages.catalog.loadRepositories(); });
    });
  }
  if (navLinks.revisions) {
    navLinks.revisions.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewRevisions); pages.catalog.loadRevisions();
    });
  }
  if (navLinks.artifacts) {
    navLinks.artifacts.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewArtifacts); pages.artifacts.loadArtifacts();
      // AEB-SR-04/RR-03: showView() restores a unique active Batch (detail /
      // progress / cancel) so a refresh or re-entry can keep following it.
    });
  }
  if (navLinks.builds) {
    navLinks.builds.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewBuilds); pages.catalog.loadBuilds();
    });
  }
  if (navLinks.syncStatus) {
    navLinks.syncStatus.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewSyncStatus); pages.reports.loadSyncStatus();
    });
  }
  if (navLinks.dataQuality) {
    navLinks.dataQuality.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewDataQuality); pages.reports.loadDataQuality();
    });
  }
  if (navLinks.evidence) {
    navLinks.evidence.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewEvidence); pages.reports.loadEvidence();
    });
  }
  if (navLinks.trust) {
    navLinks.trust.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewTrust); pages.reports.loadTrust();
    });
  }
  if (navLinks.sourceLinks) {
    navLinks.sourceLinks.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewSourceLinks); pages.reports.loadSourceLinks();
    });
  }
  if (navLinks.trustedVendors) {
    navLinks.trustedVendors.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewTrustedVendors); pages.origins.loadTrustedVendors();
    });
  }

  function getCurrentView() { return currentView; }
  var pages = {};
  pages.catalog = window.createCatalogPage({
    adminFetchJSON, adminTokenHas, applicationCreateForm, applicationCreateSlug,
    applicationWriteStatus, applicationsList, buildsList, fetchJSON,
    generateIdempotencyKey, getCurrentView, repositoriesList,
    repositoryFilterApplication, repositoryFilterApply, repositoryFilterPath,
    repositoryFilterReset, repositoryFilterStatus, repositoryFilterUri,
    repositoryLimit, repositoryNext, repositoryPageInfo, repositoryPrev,
    repositoryWriteStatus, revisionsList, startOperationPolling, viewRepositories
  });
  pages.artifacts = window.createArtifactsPage(pages, {
    artifactHideAbsent, artifactSearch, artifactsList, fetchJSON, getCurrentView
  });
  pages.completion = window.createCompletionPage(pages, {
    adminFetchJSON, adminTokenHas, adminTokenStore, artifactEvidenceGaps,
    artifactEvidenceIdentity, artifactEvidenceOperations, artifactEvidencePanel,
    artifactEvidencePerEvidence, artifactEvidenceScope, artifactEvidenceStatus,
    artifactEvidenceTitle, artifactOriginPathsPanel, artifactsList, drillDownClosest,
    fetchJSON, generateIdempotencyKey, renderOperationStatusUnknown, submitOperation
  });
  pages.origins = window.createOriginsPage(pages, {
    artifactEvidencePanel, artifactOriginPathsList, artifactOriginPathsPanel,
    artifactOriginPathsSummary, artifactOriginPathsTitle, artifactsList, fetchJSON,
    trustedVendorsList
  });
  pages.batch = window.createBatchPage(pages, {
    adminFetchJSON, adminTokenHas, artifactHideAbsent, artifactSearch, artifactsList,
    fetchJSON, generateIdempotencyKey
  });
  pages.reports = window.createReportsPage(pages, {
    dqIssuesList, evidenceList, fetchJSON, sourceLinksList, syncStatusList,
    trustList
  });

  if (artifactEvidenceBack && artifactEvidenceBack.addEventListener) {
    artifactEvidenceBack.addEventListener("click", pages.completion.backToArtifactsList);
  }
  if (artifactOriginPathsBack && artifactOriginPathsBack.addEventListener) {
    artifactOriginPathsBack.addEventListener("click", pages.completion.backToArtifactsList);
  }
  if (typeof window !== "undefined" && window.addEventListener) {
    window.addEventListener("popstate", pages.completion.handlePopState);
  }
  if (artifactsList && artifactsList.addEventListener) {
    artifactsList.addEventListener("click", function (e) {
      var t = e.target;
      var btn = drillDownClosest(t, artifactsList, "data-evidence-completion-id");
      if (btn && isValidArtifactId(btn.getAttribute("data-evidence-completion-id"))) {
        pages.completion.openArtifactEvidenceCompletion(btn.getAttribute("data-evidence-completion-id"));
        return;
      }
      var opBtn = drillDownClosest(t, artifactsList, "data-origin-paths-id");
      if (opBtn && isValidArtifactId(opBtn.getAttribute("data-origin-paths-id"))) {
        pages.origins.openArtifactOriginPaths(opBtn.getAttribute("data-origin-paths-id"));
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
      pages.completion.openArtifactEvidenceCompletion(artifactId);
    });
  }
  // ---- search handlers --------------------------------------------------

  var revisionTimer, buildTimer, dqTimer, evidenceTimer, trustTimer;
  var sourceLinksTimer;
  if (revisionSearch) {
    revisionSearch.addEventListener("input", function () {
      clearTimeout(revisionTimer);
      revisionTimer = setTimeout(function () {
        pages.catalog.loadRevisions(revisionSearch.value.trim() || null);
      }, 300);
    });
  }
  pages.artifacts.bindArtifactSearch();
  if (buildSearch) {
    buildSearch.addEventListener("input", function () {
      clearTimeout(buildTimer);
      buildTimer = setTimeout(function () {
        pages.catalog.loadBuilds(buildSearch.value.trim() || null);
      }, 300);
    });
  }
  if (dqSearch) {
    dqSearch.addEventListener("input", function () {
      clearTimeout(dqTimer);
      dqTimer = setTimeout(function () {
        pages.reports.loadDataQuality(dqSearch.value.trim() || null);
      }, 300);
    });
  }
  if (evidenceSearch) {
    evidenceSearch.addEventListener("input", function () {
      clearTimeout(evidenceTimer);
      evidenceTimer = setTimeout(function () {
        pages.reports.loadEvidence(evidenceSearch.value.trim() || null);
      }, 300);
    });
  }
  if (trustSearch) {
    trustSearch.addEventListener("input", function () {
      clearTimeout(trustTimer);
      trustTimer = setTimeout(function () {
        pages.reports.loadTrust(trustSearch.value.trim() || null);
      }, 300);
    });
  }
  if (sourceLinksSearch) {
    sourceLinksSearch.addEventListener("input", function () {
      clearTimeout(sourceLinksTimer);
      sourceLinksTimer = setTimeout(function () {
        pages.reports.loadSourceLinks(sourceLinksSearch.value.trim() || null);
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
      pages.batch.updateAebToolbar();
    });
  }
  if (adminTokenClearButton && adminTokenClearButton.addEventListener) {
    adminTokenClearButton.addEventListener("click", function () {
      clearAdminTokenSession();
      if (adminTokenInput) adminTokenInput.value = "";
      if (adminTokenSetButton) adminTokenSetButton.className = "btn";
      if (adminTokenClearButton) adminTokenClearButton.className = "btn hidden";
      if (adminTokenStatus) adminTokenStatus.textContent = "Disconnected. Token cleared.";
      pages.batch.updateAebToolbar();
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

  // Structured client validation for the Override form.  render and submit
  // reuse the SAME result; any error blocks submission (R9).  Additional rule
  // IDs are checked against the FULL Project base IDs too.









  // ---- init -------------------------------------------------------------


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
      statusBadgeClass: pages.catalog.statusBadgeClass,
      statusBadgeClassEvidence: statusBadgeClassEvidence,
      statusBadgeClassTrust: statusBadgeClassTrust,
      _predicateLabel: _predicateLabel,
      renderSyncStatus: pages.reports.renderSyncStatus,
      renderDataQuality: pages.reports.renderDataQuality,
      renderApplications: pages.catalog.renderApplications,
      renderRepositories: pages.catalog.renderRepositories,
      submitManagementAction: pages.catalog.submitManagementAction,
      managementErrorText: managementErrorText,
      renderBuilds: pages.catalog.renderBuilds,
      renderRevisions: pages.catalog.renderRevisions,
      renderArtifacts: pages.artifacts.renderArtifacts,
      registryPresenceBadge: pages.artifacts.registryPresenceBadge,
      renderEvidence: pages.reports.renderEvidence,
      renderTrust: pages.reports.renderTrust,
      renderOrigin: pages.origins.renderOrigin,
      renderSourceLinks: pages.reports.renderSourceLinks,
      linkStatusBadgeClass: linkStatusBadgeClass,
      linkSourceLabel: linkSourceLabel,
      signatureProfileLabel: signatureProfileLabel,
      signatureBadgeClass: signatureBadgeClass,
      signatureBadge: signatureBadge,
      crlObservationSummary: crlObservationSummary,
      crlObservationAttestationLine: crlObservationAttestationLine,
      crlObservationAttestationCopy: crlObservationAttestationCopy,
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
      renderEvidenceIdentity: pages.completion.renderEvidenceIdentity,
      renderEvidenceScope: pages.completion.renderEvidenceScope,
      renderEvidenceGaps: pages.completion.renderEvidenceGaps,
      renderPerEvidenceVerification: pages.completion.renderPerEvidenceVerification,
      pevDebugState: pages.completion.pevDebugState,
      renderEvidenceOperations: pages.completion.renderEvidenceOperations,
      renderEvidenceOperationAction: pages.completion.renderEvidenceOperationAction,
      renderSyncEvidenceAction: pages.completion.renderSyncEvidenceAction,
      buildEvidenceCompletionPayload: pages.completion.buildEvidenceCompletionPayload,
      openArtifactEvidenceCompletion: pages.completion.openArtifactEvidenceCompletion,
      backToArtifactsList: pages.completion.backToArtifactsList,
      submitEvidenceCompletionOperation: pages.completion.submitEvidenceCompletionOperation,
      submitSyncEvidence: pages.completion.submitSyncEvidence,
      refreshEvidenceAdminState: pages.completion.refreshEvidenceAdminState,
      pevErrorNoticeText: pages.completion.pevErrorNoticeText,
      pevMaterialUnavailableText: pages.completion.pevMaterialUnavailableText,
      // Artifact Evidence Batch Completion (Phase C) helpers (pure + event
      // flow) — used by the Node test sandbox.
      aebSelectionHas: pages.batch.aebSelectionHas,
      aebSelectedIds: pages.batch.aebSelectedIds,
      aebShownArtifactIds: pages.batch.aebShownArtifactIds,
      aebSetSelection: pages.batch.aebSetSelection,
      aebToggleSelection: pages.batch.aebToggleSelection,
      aebClearSelection: pages.batch.aebClearSelection,
      aebSelectAllShown: pages.batch.aebSelectAllShown,
      updateAebToolbar: pages.batch.updateAebToolbar,
      openAebPreview: pages.batch.openAebPreview,
      confirmAebBatch: pages.batch.confirmAebBatch,
      cancelAebBatch: pages.batch.cancelAebBatch,
      closeAebPanel: pages.batch.closeAebPanel,
      aebRestoreActiveBatch: pages.batch.aebRestoreActiveBatch,
      aebIsPolling: pages.batch.aebIsPolling,
      aebGeneration: pages.batch.aebGeneration,
      showView: showView,
      aebBatchStatusLabel: aebBatchStatusLabel,
      aebItemStatusLabel: aebItemStatusLabel,
      aebStepStatusLabel: aebStepStatusLabel,
      aebBatchReasonCopy: aebBatchReasonCopy,
      renderAebPreview: pages.batch.renderAebPreview,
      renderAebProgress: pages.batch.renderAebProgress,
      // External-Origin Phase 6 — read-only Evidence Level / Origin path UI.
      evidenceLevelClass: evidenceLevelClass,
      vendorSignerStateLine: pages.origins.vendorSignerStateLine,
      shortDigest: shortDigest,
      pathStatusClass: pathStatusClass,
      renderOriginPathsSummary: pages.origins.renderOriginPathsSummary,
      renderOriginPathsList: pages.origins.renderOriginPathsList,
      openArtifactOriginPaths: pages.origins.openArtifactOriginPaths,
      loadTrustedVendors: pages.origins.loadTrustedVendors,
      renderTrustedVendors: pages.origins.renderTrustedVendors,
    };
  }
})();
