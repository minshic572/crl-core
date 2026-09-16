/**
 * Cyber Supply Chain Security — UI Controller (Slice 4)
 *
 * Zero dependencies.  No npm, no CDN, no frameworks.
 * Applications / Revisions / Builds / Artifacts / Sync Status / Data Quality /
 * Evidence / Trust read-only pages.
 */
(function () {
  "use strict";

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
  var viewRevisions = document.getElementById("view-revisions");
  var viewArtifacts = document.getElementById("view-artifacts");
  var viewBuilds = document.getElementById("view-builds");
  var viewSyncStatus = document.getElementById("view-sync-status");
  var viewDataQuality = document.getElementById("view-data-quality");
  var viewEvidence = document.getElementById("view-evidence");
  var viewTrust = document.getElementById("view-trust");
  var viewSourceLinks = document.getElementById("view-source-links");
  var viewHarborProjects = document.getElementById("view-harbor-projects");
  var viewPolicy = document.getElementById("view-policy");
  var viewTrustedVendors = document.getElementById("view-trusted-vendors");

  // Lists.
  var applicationsList = document.getElementById("applications-list");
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
  var harborProjectsList = document.getElementById("harbor-projects-list");
  var harborRepositoriesPanel = document.getElementById("harbor-repositories-panel");
  var harborRepositoriesTitle = document.getElementById("harbor-repositories-title");
  var harborRepositoriesList = document.getElementById("harbor-repositories-list");
  var harborRepoBack = document.getElementById("harbor-repo-back");
  var harborRepositoryDetailPanel = document.getElementById("harbor-repository-detail-panel");
  var harborRepositoryDetailBack = document.getElementById("harbor-repository-detail-back");
  var harborRepositoryDetail = document.getElementById("harbor-repository-detail");
  var policyMeta = document.getElementById("policy-meta");
  var policyList = document.getElementById("policy-list");
  var trustedVendorsList = document.getElementById("trusted-vendors-list");

  // Phase G5: Artifact Evidence Completion panel.
  var artifactEvidencePanel = document.getElementById("artifact-evidence-panel");
  var artifactEvidenceBack = document.getElementById("artifact-evidence-back");
  var artifactEvidenceTitle = document.getElementById("artifact-evidence-title");
  var artifactEvidenceIdentity = document.getElementById("artifact-evidence-identity");
  var artifactEvidenceScope = document.getElementById("artifact-evidence-scope");
  var artifactEvidenceGaps = document.getElementById("artifact-evidence-gaps");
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
  var harborProjectSearch = document.getElementById("harbor-project-search");
  var policySearch = document.getElementById("policy-search");

  // Phase G4: admin token bar + management panels.
  var adminTokenInput = document.getElementById("admin-token-input");
  var adminTokenPersist = document.getElementById("admin-token-persist");
  var adminTokenSetButton = document.getElementById("admin-token-set");
  var adminTokenClearButton = document.getElementById("admin-token-clear");
  var adminTokenStatus = document.getElementById("admin-token-status");
  var harborProjectFilter = document.getElementById("harbor-project-filter");
  var harborInventoryRefresh = document.getElementById("harbor-inventory-refresh");
  var harborInventoryOperationStatus = document.getElementById("harbor-inventory-operation-status");

  var harborManagementPanel = document.getElementById("harbor-project-management-panel");
  var harborManagementBack = document.getElementById("harbor-management-back");
  var harborManagementTitle = document.getElementById("harbor-management-title");
  var harborManagementFacts = document.getElementById("harbor-management-facts");
  var harborManagementApplication = document.getElementById("harbor-management-application");
  var harborManagementPrefix = document.getElementById("harbor-management-prefix");
  var harborManagementPrefixConfirm = document.getElementById("harbor-management-prefix-confirm");
  var harborManagementEnable = document.getElementById("harbor-management-enable");
  var harborManagementDisable = document.getElementById("harbor-management-disable");
  var harborManagementDisableConfirm = document.getElementById("harbor-management-disable-confirm");
  var harborManagementOperationStatus = document.getElementById("harbor-management-operation-status");

  var harborProfileEditorPanel = document.getElementById("harbor-profile-editor-panel");
  var harborProfileEditorBack = document.getElementById("harbor-profile-editor-back");
  var harborProfileEditorTitle = document.getElementById("harbor-profile-editor-title");
  var harborProfileEditorFacts = document.getElementById("harbor-profile-editor-facts");
  var harborProfileBundleId = document.getElementById("harbor-profile-bundle-id");
  var harborProfileMode = document.getElementById("harbor-profile-mode");
  var harborProfileModeWarning = document.getElementById("harbor-profile-mode-warning");
  var harborProfileRulesBuilder = document.getElementById("harbor-profile-rules-builder");
  var harborProfileAddRule = document.getElementById("harbor-profile-add-rule");
  var harborProfileSave = document.getElementById("harbor-profile-save");
  var harborProfileValidation = document.getElementById("harbor-profile-validation");
  var harborProfileDependencyWarning = document.getElementById("harbor-profile-dependency-warning");
  var harborProfileOperationStatus = document.getElementById("harbor-profile-operation-status");

  var harborRepositoryOverridePanel = document.getElementById("harbor-repository-override-panel");
  var harborRepositoryOverrideBack = document.getElementById("harbor-repository-override-back");
  var harborRepositoryOverrideTitle = document.getElementById("harbor-repository-override-title");
  var harborRepositoryOverrideBase = document.getElementById("harbor-repository-override-base");
  var harborRepositoryOverrideOverride = document.getElementById("harbor-repository-override-override");
  var harborRepositoryOverrideEffective = document.getElementById("harbor-repository-override-effective");
  var harborOverrideReason = document.getElementById("harbor-override-reason");
  var harborOverrideReplacementsBuilder = document.getElementById("harbor-override-replacements-builder");
  var harborOverrideAdditionalBuilder = document.getElementById("harbor-override-additional-builder");
  var harborOverrideAddAdditional = document.getElementById("harbor-override-add-additional");
  var harborOverrideSave = document.getElementById("harbor-override-save");
  var harborOverrideDelete = document.getElementById("harbor-override-delete");
  var harborOverrideDeleteNote = document.getElementById("harbor-override-delete-note");
  var harborOverrideValidation = document.getElementById("harbor-override-validation");
  var harborRepositoryOverrideOperationStatus = document.getElementById("harbor-repository-override-operation-status");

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

  var OP_SELF_LINK_RE = /^\/api\/v1\/operations\/op-[0-9a-f]{64}$/;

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

  function isOperationTerminal(status) {
    return status === "succeeded" || status === "failed" ||
      status === "blocked" || status === "cancelled";
  }

  function isOperationActive(status) {
    return status === "queued" || status === "running";
  }

  function validateOperationSelfLink(link) {
    return typeof link === "string" && OP_SELF_LINK_RE.test(link);
  }

  function operationStatusBadgeClass(status) {
    if (status === "queued") return "default";
    if (status === "running") return "info";
    if (status === "succeeded") return "success";
    if (status === "failed") return "danger";
    if (status === "blocked") return "warning";
    if (status === "cancelled") return "default";
    return "default";
  }

  function operationStatusLabel(status) {
    if (status === "queued") return "Queued";
    if (status === "running") return "Running";
    if (status === "succeeded") return "Succeeded";
    if (status === "failed") return "Failed";
    if (status === "blocked") return "Blocked";
    if (status === "cancelled") return "Cancelled";
    return status || "Unknown";
  }

  // Stable, human-readable explanations for the server error codes that the
  // G4 management flows can surface.  The server error.code is always shown;
  // this is only ever presentation copy, never a client-side decision.
  function operationErrorCopy(code) {
    var copy = {
      policy_config_conflict:
        "Version conflict: the configuration changed since it was loaded. " +
        "Your draft was kept; compare it against the latest version and resubmit.",
      policy_override_orphaned:
        "This change would orphan repository policy overrides. " +
        "Update or delete the affected overrides first; your draft was kept.",
      managed_project_scope_revoked:
        "The managed project scope was revoked (disabled or no longer visible). " +
        "No write was applied.",
      operation_type_disabled:
        "This operation type is not enabled in the server configuration.",
      policy_configuration_invalid:
        "The stored policy configuration is invalid and cannot be safely updated. " +
        "No write was applied.",
      harbor_inventory_disabled:
        "Harbor inventory refresh is disabled in the server configuration.",
      harbor_inventory_busy:
        "Another sync is already in progress. Wait a moment and retry.",
      idempotency_conflict:
        "The same idempotency key was reused with a different request.",
      target_not_allowed:
        "The target is not in the effective managed scope or evidence allowlist.",
      project_prefix_mismatch:
        "The target does not match the fixed project identity.",
      application_not_found:
        "The selected application no longer exists.",
      harbor_project_not_visible:
        "The project is not currently visible to the Harbor credential.",
      managed_project_required:
        "The project must be managed before this action.",
      policy_profile_unconfigured:
        "The project policy profile is not configured.",
      policy_override_not_found:
        "The repository override does not exist.",
      admin_token_required:
        "An admin token is required. Connect with the admin token bar.",
      admin_token_invalid:
        "The admin token is incorrect or its scope was denied.",
      bad_request:
        "The request was rejected by the server. Check the form values.",
      // Operation execution failures against external services.  The most
      // common 404 cause is that the target image is no longer present in
      // Harbor (deleted or its tag was overwritten) — the CRL projection is
      // retained as a historical record even when the registry content is
      // gone.  A 5xx usually means the Signer/Verifier could not reach the
      // registry or the image digest is no longer readable there.
      http_404:
        "The target image was not found in the registry. It may have been " +
        "deleted or its tag overwritten; this record is a historical " +
        "projection and can no longer be verified or signed.",
      http_5xx:
        "The Signer/Verifier service could not complete the operation. " +
        "Common causes: the target image is no longer present in Harbor " +
        "(deleted or overwritten), or the service is temporarily " +
        "unavailable. Check the registry and retry.",
      signer_http_error:
        "The signing service could not be reached or returned an error. " +
        "This often happens when the target image no longer exists in " +
        "Harbor.",
      verifier_execution_error:
        "The verification service could not complete the check (timeout, " +
        "network or registry access failure). Retry, or verify the image is " +
        "still present in Harbor.",
    };
    return copy[code] || null;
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

  var RULE_KIND_OPTIONS = ["predicate", "origin", "crl_observation_attestation", "verification"];
  var RULE_COMMON_FIELDS = ["id", "kind", "description", "onMissing"];
  var RULE_KIND_FIELDS = {
    predicate: ["predicateType", "status", "producerId", "signatureProfile", "discoveryMethod"],
    origin: ["originClass", "originVerificationStatus"],
    crl_observation_attestation: ["status"],
    verification: ["status"],
  };
  var RULE_REQUIRED_FIELDS = {
    predicate: ["id", "kind", "predicateType", "status"],
    origin: ["id", "kind", "originClass"],
    crl_observation_attestation: ["id", "kind"],
    verification: ["id", "kind", "status"],
  };

  function ruleKindFields(kind) {
    if (RULE_KIND_OPTIONS.indexOf(kind) === -1) return RULE_COMMON_FIELDS.slice();
    return RULE_COMMON_FIELDS.concat(RULE_KIND_FIELDS[kind] || []);
  }

  function ruleFieldOptions(kind, field) {
    if (field === "onMissing") return ["deny", "needs_approval", "unknown"];
    if (field === "kind") return RULE_KIND_OPTIONS.slice();
    if (field === "status") {
      return kind === "crl_observation_attestation"
        ? ["verified_after_sign", "already_signed", "rejected", "execution_error", "verification_failed_after_sign"]
        : ["verified", "rejected", "execution_error", "discovered_unverified"];
    }
    if (field === "signatureProfile") return ["crl-signed", "upstream-signed", "unsigned", "not-applicable"];
    if (field === "discoveryMethod") return ["oci_referrers", "cosign_legacy", "crl_observation"];
    if (field === "originClass") {
      return ["platform-built", "upstream-mirrored", "external-imported", "manual-imported", "unknown-local"];
    }
    if (field === "originVerificationStatus") {
      return ["verified", "rejected", "execution_error", "not_verified", "not_applicable"];
    }
    return [];
  }

  function ruleFieldLabel(field) {
    var labels = {
      id: "Rule ID", kind: "Kind", description: "Description", onMissing: "On missing",
      predicateType: "Predicate Type", status: "Status", producerId: "Producer ID",
      signatureProfile: "Signature Profile", discoveryMethod: "Discovery Method",
      originClass: "Origin Class", originVerificationStatus: "Origin Verification",
    };
    return labels[field] || field;
  }

  function emptyRuleForKind(kind) {
    if (RULE_KIND_OPTIONS.indexOf(kind) === -1) kind = "predicate";
    var rule = { id: "", kind: kind, description: "", onMissing: "deny" };
    (RULE_KIND_FIELDS[kind] || []).forEach(function (f) {
      rule[f] = "";
    });
    if (kind === "predicate" || kind === "verification") {
      rule.status = "verified";
    }
    return rule;
  }

  // Accept an API camelCase rule and produce a form object with only the
  // fields belonging to its kind.
  function normalizeRuleForForm(rule) {
    var kind = (rule && RULE_KIND_OPTIONS.indexOf(rule.kind) !== -1) ? rule.kind : "predicate";
    var out = { id: "", kind: kind, description: "", onMissing: "deny" };
    if (rule && typeof rule.id === "string") out.id = rule.id;
    if (rule && typeof rule.description === "string") out.description = rule.description;
    if (rule && typeof rule.onMissing === "string") out.onMissing = rule.onMissing;
    (RULE_KIND_FIELDS[kind] || []).forEach(function (f) {
      if (rule && rule[f] !== undefined && rule[f] !== null) out[f] = rule[f];
    });
    return out;
  }

  // Serialize a form rule to the camelCase API request shape.  Only fields
  // belonging to the rule's kind are included (a kind switch clears stale
  // hidden fields); empty optional strings are dropped so a null/empty value
  // is never silently submitted.
  function ruleToSubmit(rule) {
    if (!rule || typeof rule !== "object") return {};
    var kind = (typeof rule.kind === "string" && RULE_KIND_OPTIONS.indexOf(rule.kind) !== -1)
      ? rule.kind : "predicate";
    var required = RULE_REQUIRED_FIELDS[kind] || [];
    var out = {};
    ruleKindFields(kind).forEach(function (f) {
      var v = rule[f];
      if (v === undefined || v === null) return;
      if (typeof v === "string" && v.length === 0 && required.indexOf(f) === -1) return;
      out[f] = v;
    });
    return out;
  }

  // Client-side hints only — they never replace the server validator.
  function validateRulesClient(rules) {
    var errors = [];
    if (!Array.isArray(rules)) return ["Rules must be a list"];
    if (rules.length > 100) return ["A profile may have at most 100 rules"];
    var seen = {};
    rules.forEach(function (r, i) {
      var label = "Rule " + (i + 1);
      if (!r || typeof r !== "object") {
        errors.push(label + " must be an object");
        return;
      }
      var kind = r.kind;
      if (RULE_KIND_OPTIONS.indexOf(kind) === -1) {
        errors.push(label + " has an unknown kind");
        return;
      }
      if (!r.id || typeof r.id !== "string" || !r.id.trim()) {
        errors.push(label + " requires a rule ID");
      } else if (r.id.length > 64) {
        errors.push(label + " rule ID exceeds 64 characters");
      } else if (seen[r.id]) {
        errors.push(label + " duplicates rule ID '" + r.id + "'");
      } else {
        seen[r.id] = true;
      }
      if (kind === "predicate") {
        if (!r.predicateType || !r.predicateType.trim()) {
          errors.push(label + " requires a predicate type");
        } else if (/^https:\/\//.test(r.predicateType.trim()) === false) {
          errors.push(label + " predicate type must be a full https:// URI");
        }
      }
      if (kind === "origin" && (!r.originClass || !r.originClass.trim())) {
        errors.push(label + " requires an origin class");
      }
      if (typeof r.description === "string" && r.description.length > 512) {
        errors.push(label + " description exceeds 512 characters");
      }
      if (typeof r.predicateType === "string" && r.predicateType.length > 512) {
        errors.push(label + " predicate type exceeds 512 characters");
      }
      (RULE_REQUIRED_FIELDS[kind] || []).forEach(function (f) {
        if (f === "id" || f === "kind") return;
        var v = r[f];
        if (v === undefined || v === null || (typeof v === "string" && !v.trim())) {
          errors.push(label + " requires " + ruleFieldLabel(f));
        }
      });
    });
    return errors;
  }

  // Render one rule editor card.  All external values (rule ID, enum values,
  // descriptions) pass through the production escHtml().
  function renderRuleEditor(rule, opts) {
    opts = opts || {};
    var kind = (rule && RULE_KIND_OPTIONS.indexOf(rule.kind) !== -1) ? rule.kind : "predicate";
    var idx = opts.index !== undefined ? opts.index : 0;
    var namePrefix = opts.namePrefix || "rule";

    var html = '<div class="rule-card" data-rule-card="1">';
    html += '<div class="rule-grid">';
    html += '<div><label>Kind</label><select data-rule-kind="' + escHtml(String(idx)) + '">';
    RULE_KIND_OPTIONS.forEach(function (k) {
      html += '<option value="' + escHtml(k) + '"' + (k === kind ? ' selected' : '') + '>' +
        escHtml(k) + '</option>';
    });
    html += "</select></div>";
    html += '<div><label>Rule ID</label><input type="text" maxlength="64" value="' +
      escHtml(typeof rule.id === "string" ? rule.id : "") + '" data-rule-field="' +
      escHtml(namePrefix) + '.id"></div>';

    ruleKindFields(kind).forEach(function (f) {
      if (f === "kind" || f === "id") return;
      var enumOptions = ruleFieldOptions(kind, f);
      var v = rule[f];
      html += '<div><label>' + escHtml(ruleFieldLabel(f)) + "</label>";
      if (f === "description") {
        html += '<textarea rows="2" maxlength="512" data-rule-field="' +
          escHtml(namePrefix) + '.' + escHtml(f) + '">' + escHtml(typeof v === "string" ? v : "") + '</textarea>';
      } else if (enumOptions.length > 0) {
        html += '<select data-rule-field="' + escHtml(namePrefix) + '.' + escHtml(f) + '">';
        html += '<option value="">(unset)</option>';
        enumOptions.forEach(function (o) {
          html += '<option value="' + escHtml(o) + '"' + (v === o ? ' selected' : '') + '>' +
            escHtml(o) + '</option>';
        });
        html += "</select>";
      } else {
        // predicateType and description use the server's 512-char limit;
        // other free-text fields use the server's 128-char string-field cap
        // (never a single "128 for everything" that rejects legal configs).
        var maxLen = (f === "predicateType") ? 512 : 128;
        html += '<input type="text" maxlength="' + maxLen + '" value="' +
          escHtml(typeof v === "string" ? v : "") + '" data-rule-field="' +
          escHtml(namePrefix) + '.' + escHtml(f) + '">';
      }
      html += "</div>";
    });
    html += "</div>";

    if (opts.baseRule) {
      var base = opts.baseRule;
      html += '<p class="rule-diff">Base rule: ' + escHtml(base.kind) +
        (base.predicateType ? " / " + escHtml(base.predicateType) : "") + "</p>";
    }
    html += '<div class="rule-actions">';
    html += '<button type="button" class="btn" data-rule-remove="' + escHtml(String(idx)) + '">Remove</button>';
    html += "</div>";
    html += "</div>";
    return html;
  }

  // Build a stable-sorted camelCase rule array from the in-memory draft
  // (the server performs the final authoritative normalisation).
  function serializeRulesForSubmit(rules) {
    if (!Array.isArray(rules)) return [];
    var out = [];
    rules.forEach(function (r) {
      var s = ruleToSubmit(r);
      if (s && typeof s === "object") out.push(s);
    });
    out.sort(function (a, b) {
      return (a.id || "").localeCompare(b.id || "");
    });
    return out;
  }

  // Render the Project Override dependency warning for the editor.
  // depData is the server response of /override-dependencies; newRuleIds is
  // the set of base rule IDs the new Profile will keep.  This is only a
  // display-layer early warning — the final orphan decision is server-side.
  function renderDependencyWarning(depData, newRuleIds) {
    var html = "";
    if (!depData) return html;
    var impacted = [];
    (depData.items || []).forEach(function (item) {
      var referenced = (item.referencedBaseRuleIds || []).filter(function (id) {
        return newRuleIds.indexOf(id) === -1;
      });
      if (referenced.length > 0) {
        impacted.push({ repository: item, orphaned: referenced });
      }
    });
    if (impacted.length === 0) return html;
    html = '<div class="dependency-warning"><strong>Orphan warning:</strong> ' +
      "the following repositories override base rule(s) that your new rule set " +
      "would remove. Update or delete these overrides first (the server will " +
      "reject the profile update otherwise).<ul>";
    impacted.forEach(function (entry) {
      html += "<li><code>" + escHtml(entry.repository.repositoryUri) + "</code> — " +
        "overrides " + entry.orphaned.map(function (id) { return "<code>" + escHtml(id) + "</code>"; }).join(", ") + "</li>";
    });
    html += "</ul></div>";
    return html;
  }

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

  // ---- safe external URL & escaping ------------------------------------

  function safeExternalUrl(raw) {
    if (!raw || typeof raw !== "string") return null;
    var u = raw.trim();
    if (u.indexOf("http://") === 0 || u.indexOf("https://") === 0) {
      return u;
    }
    return null;
  }

  function escHtml(str) {
    if (!str) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function extLink(url) {
    var safe = safeExternalUrl(url);
    if (!safe) return "";
    return (
      ' <a href="' +
      escHtml(safe) +
      '" target="_blank" rel="noopener">open &#8599;</a>'
    );
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1048576) return (bytes / 1024).toFixed(1) + " KiB";
    return (bytes / 1048576).toFixed(1) + " MiB";
  }

  function badge(text, cls) {
    return '<span class="provider-badge badge-' + escHtml(cls || "default") + '">' + escHtml(text) + '</span>';
  }

  // Phase C signature profile helpers.  All profile values come from the
  // fixed server-side CHECK constraint; the text is escaped on the way out
  // so an unexpected value can never inject markup.
  function signatureProfileLabel(profile) {
    if (profile === "crl-signed") return "CRL signed";
    if (profile === "upstream-signed") return "Upstream signed";
    if (profile === "unsigned") return "Unsigned";
    if (profile === "not-applicable") return "Not applicable";
    return profile || "Unknown";
  }

  function signatureBadgeClass(profile) {
    if (profile === "crl-signed") return "success";
    if (profile === "upstream-signed") return "info";
    if (profile === "unsigned") return "warning";
    return "default";
  }

  function signatureBadge(profile) {
    return badge(signatureProfileLabel(profile), signatureBadgeClass(profile));
  }

  // ---- navigation -------------------------------------------------------

  var currentView = viewDashboard;
  var navLinks = {
    dashboard: document.querySelector(".nav-dashboard"),
    applications: document.querySelector(".nav-applications"),
    artifacts: document.querySelector(".nav-artifacts"),
    revisions: document.querySelector(".nav-revisions"),
    builds: document.querySelector(".nav-builds"),
    syncStatus: document.querySelector(".nav-sync-status"),
    dataQuality: document.querySelector(".nav-data-quality"),
    evidence: document.querySelector(".nav-evidence"),
    trust: document.querySelector(".nav-trust"),
    sourceLinks: document.querySelector(".nav-source-links"),
    harborProjects: document.querySelector(".nav-harbor-projects"),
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
    if (vid === "view-artifacts" && navLinks.artifacts) navLinks.artifacts.classList.add("active");
    if (vid === "view-revisions" && navLinks.revisions) navLinks.revisions.classList.add("active");
    if (vid === "view-builds" && navLinks.builds) navLinks.builds.classList.add("active");
    if (vid === "view-sync-status" && navLinks.syncStatus) navLinks.syncStatus.classList.add("active");
    if (vid === "view-data-quality" && navLinks.dataQuality) navLinks.dataQuality.classList.add("active");
    if (vid === "view-evidence" && navLinks.evidence) navLinks.evidence.classList.add("active");
    if (vid === "view-trust" && navLinks.trust) navLinks.trust.classList.add("active");
    if (vid === "view-source-links" && navLinks.sourceLinks) navLinks.sourceLinks.classList.add("active");
    if (vid === "view-harbor-projects" && navLinks.harborProjects) navLinks.harborProjects.classList.add("active");
    if (vid === "view-policy" && navLinks.policy) navLinks.policy.classList.add("active");
    if (vid === "view-trusted-vendors" && navLinks.trustedVendors) navLinks.trustedVendors.classList.add("active");

    // AEB-RR-03: leaving the Artifacts page must stop the Batch poller and
    // invalidate its callbacks (the hidden page must not keep requesting Batch
    // detail/items); returning re-establishes a single poller from the server.
    if (vid === "view-artifacts") {
      aebRestoreActiveBatch();
    } else {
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
  if (navLinks.harborProjects) {
    navLinks.harborProjects.addEventListener("click", function (e) {
      e.preventDefault(); showView(viewHarborProjects); loadHarborProjects();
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

  // ---- applications page ------------------------------------------------

  function loadApplications() {
    applicationsList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    fetchJSON("/api/v1/applications")
      .then(function (data) { renderApplications(data.applications || []); })
      .catch(function (err) {
        applicationsList.innerHTML =
          '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
      });
  }

  function renderApplications(apps) {
    if (!apps.length) {
      applicationsList.innerHTML =
        '<div class="empty-state"><h3>No Applications</h3><p>Sync Gitea and Harbor to see applications here.</p></div>';
      return;
    }

    var html = "";
    apps.forEach(function (app) {
      html += '<div class="detail-card">';
      html += '<h3>' + escHtml(app.displayName) + '</h3>';
      html += '<dl><dt>Slug</dt><dd><code>' + escHtml(app.slug) + "</code></dd>";
      html += "<dt>Created</dt><dd>" + escHtml(app.createdAt) + "</dd>";
      html += "<dt>Platform ID</dt><dd><code>" + escHtml(app.id) + "</code></dd></dl>";

      if (app.repositories && app.repositories.length) {
        html += '<h4 class="subheading">Repositories</h4>';
        html += '<ul class="link-list">';
        app.repositories.forEach(function (repo) {
          html += "<li>";
          html += badge(repo.provider, repo.provider);
          html += " <code>" + escHtml(repo.canonicalUri) + "</code>";
          html += extLink(repo.webUrl);
          html += "</li>";
        });
        html += "</ul>";
      }

      html += "</div>";
    });

    applicationsList.innerHTML = html;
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
      .then(function (data) { renderBuilds(data.builds || []); })
      .catch(function (err) {
        buildsList.innerHTML =
          '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
      });
  }

  function renderBuilds(builds) {
    if (!builds.length) {
      buildsList.innerHTML =
        '<div class="empty-state"><h3>No Build Runs</h3><p>Sync Gitea to see build runs here.</p></div>';
      return;
    }

    var html = "";
    builds.forEach(function (b) {
      html += '<div class="detail-card">';
      html += '<h3>' + escHtml(b.workflowName || "Workflow #" + b.externalRunId) + "</h3>";
      html += "<dl>";
      html += "<dt>Run ID</dt><dd>" + escHtml(b.externalRunId) + " (attempt " + b.attempt + ")</dd>";
      html += "<dt>Status</dt><dd>" + badge(b.status, statusBadgeClass(b.status, b.conclusion)) + "</dd>";
      if (b.conclusion) html += "<dt>Conclusion</dt><dd>" + escHtml(b.conclusion) + "</dd>";
      html += "<dt>Provider</dt><dd>" + badge(b.provider, b.provider) + "</dd>";
      if (b.startedAt) html += "<dt>Started</dt><dd>" + escHtml(b.startedAt) + "</dd>";
      if (b.finishedAt) html += "<dt>Finished</dt><dd>" + escHtml(b.finishedAt) + "</dd>";
      html += "<dt>Repository</dt><dd><code>" + escHtml(b.repository.canonicalUri) + "</code>" + extLink(b.repository.webUrl) + "</dd>";
      if (b.application) html += "<dt>Application</dt><dd>" + escHtml(b.application.displayName || b.application.slug) + "</dd>";
      html += "<dt>Platform ID</dt><dd><code>" + escHtml(b.id) + "</code></dd></dl>";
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

  var artifactsCache = [];

  function loadArtifacts(query) {
    var url = "/api/v1/artifacts";
    if (query) {
      if (query.length === 64 && /^[0-9a-f]{64}$/.test(query)) {
        url += "?digest=" + encodeURIComponent(query);
      } else {
        url += "?repository=" + encodeURIComponent(query);
      }
    }
    artifactsList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    fetchJSON(url)
      .then(function (data) {
        artifactsCache = data.artifacts || [];
        renderArtifacts(artifactsCache);
      })
      .catch(function (err) {
        artifactsList.innerHTML =
          '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
      });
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

      // CRL Observation Attestation (Phase E).  Read-only audit projection —
      // shows the signature + post-sign verification status of the latest
      // attest-crl-observation operation.  NEVER rendered as Policy Allow,
      // Trusted, or a Candidate/Trusted/Quarantine promotion.
      if (art.crlObservationAttestation) {
        html += crlObservationAttestationLine(art.crlObservationAttestation);
      }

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

  function evidenceLevelClass(level) {
    return { L0: "default", L1: "info", L2: "info", L3: "success" }[level] || "default";
  }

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

  // ---- Phase G5: Artifact Evidence Completion ---------------------------
  //
  // A single Artifact card opens a detail panel that fetches the
  // server-authoritative eligibility snapshot on demand (never one request
  // per card).  The eligibility algorithm, payload shapes and gap judgements
  // are never copied in the browser — the API response is rendered as-is and
  // the submit target identity comes straight from the eligibility response.

  var ARTIFACT_ID_RE = /^art-[0-9a-f]{64}$/;

  function isValidArtifactId(id) {
    return typeof id === "string" && ARTIFACT_ID_RE.test(id);
  }

  var G5_OPERATION_TYPES = [
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-artifact",
    "verify-upstream",
  ];

  var G5_OPERATION_LABELS = {
    "generate-artifact-sbom": "Generate CRL SBOM observation",
    "scan-artifact-vulnerabilities": "Scan artifact vulnerabilities (CRL observation)",
    "attest-crl-observation": "Attest CRL observations",
    "verify-artifact": "Verify artifact with the fixed trust policy",
    "verify-upstream": "Verify upstream origin",
  };

  var G5_GAP_LABELS = {
    crlSbomObservation: "CRL SBOM observation",
    crlVulnerabilityObservation: "CRL vulnerability observation",
    crlObservationAttestation: "CRL observation attestation",
    artifactVerification: "Artifact verification",
    upstreamOriginVerification: "Upstream origin verification",
    vendorOriginVerification: "Vendor origin verification",
  };

  // Presentation copy only — the server error.code is always shown and the
  // server remains authoritative for every decision.
  var G5_REASON_COPY = {
    operations_disabled:
      "Operations are disabled in the server configuration.",
    operation_type_disabled:
      "This operation type is not enabled in the server configuration.",
    target_not_allowed:
      "The target is not in the effective managed scope or evidence allowlist.",
    managed_project_scope_revoked:
      "The managed project scope was revoked (disabled or no longer visible).",
    managed_project_application_conflict:
      "The artifact's application conflicts with the managed project mapping.",
    incomplete_crl_observation_evidence:
      "Both CRL observation objects (SBOM and vulnerability) must be complete " +
      "before attestation.",
    upstream_not_configured:
      "No trusted upstream is configured for verification.",
    upstream_target_not_allowed:
      "No trusted upstream selector allows this repository.",
    upstream_not_applicable:
      "This artifact's origin does not permit upstream verification.",
    operation_already_active:
      "An operation for this artifact is already queued or running.",
    evidence_missing:
      "Evidence is missing — completing it is recommended.",
    up_to_date:
      "Evidence is present; you may run again or re-verify if needed.",
    tool_operations_disabled:
      "Local tool operations are disabled in the server configuration.",
    signing_disabled:
      "Evidence signing/attestation is disabled in the server configuration.",
  };

  function g5ReasonCopy(code) {
    return G5_REASON_COPY[code] || null;
  }

  var G5_GAP_STATUSES = [
    "missing", "available", "verified", "rejected", "execution_error",
    "not_applicable", "invalid", "stale",
  ];

  function g5GapStatusLabel(status) {
    var copy = {
      missing: "Missing",
      available: "Available",
      verified: "Verified",
      rejected: "Rejected",
      execution_error: "Execution error",
      not_applicable: "Not applicable",
      invalid: "Invalid",
      stale: "Stale",
    };
    return copy[status] || "Unknown";
  }

  function g5GapStatusBadgeClass(status) {
    if (status === "verified" || status === "available") return "success";
    if (status === "rejected") return "danger";
    if (status === "execution_error" || status === "invalid" ||
        status === "stale") return "warning";
    return "default";
  }

  // Minimal strict production shape/identity validation of the eligibility
  // snapshot (G5-R7).  This is validation of the server response shape — the
  // eligibility logic itself is never copied in the browser.
  var G5_SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

  function validateEligibilitySnapshot(data) {
    if (!data || typeof data !== "object") {
      return "eligibility response is not an object";
    }
    var art = data.artifact;
    if (!art || typeof art !== "object") {
      return "artifact identity is missing";
    }
    if (typeof art.id !== "string" || !ARTIFACT_ID_RE.test(art.id)) {
      return "artifact id is invalid";
    }
    if (typeof art.repositoryUri !== "string" || !art.repositoryUri) {
      return "artifact repository is invalid";
    }
    if (typeof art.digest !== "string" || !G5_SHA256_DIGEST_RE.test(art.digest)) {
      return "artifact digest is invalid";
    }
    var scope = data.scope;
    if (!scope || typeof scope !== "object" ||
        typeof scope.source !== "string" ||
        typeof scope.effective !== "boolean") {
      return "scope is invalid";
    }
    var ops = data.operations;
    if (!Array.isArray(ops) || ops.length !== G5_OPERATION_TYPES.length) {
      return "operations list is invalid";
    }
    var seen = {};
    for (var i = 0; i < ops.length; i++) {
      var op = ops[i];
      if (!op || typeof op !== "object") return "operation entry is invalid";
      if (G5_OPERATION_TYPES.indexOf(op.operationType) === -1) {
        return "operation type is unknown";
      }
      if (seen[op.operationType]) return "operation type is duplicated";
      seen[op.operationType] = true;
      if (typeof op.eligible !== "boolean" ||
          typeof op.recommended !== "boolean") {
        return "operation eligibility is invalid";
      }
      if (op.reasonCode !== null && op.reasonCode !== undefined &&
          typeof op.reasonCode !== "string") {
        return "operation reason is invalid";
      }
      if (op.activeOperation !== null && op.activeOperation !== undefined &&
          typeof op.activeOperation !== "object") {
        return "active operation is invalid";
      }
      if (op.operationType === "verify-upstream") {
        if (op.defaultRepositoryPath !== undefined &&
            op.defaultRepositoryPath !== null &&
            typeof op.defaultRepositoryPath !== "string") {
          return "default repository path is invalid";
        }
        if (op.repositoryInference !== undefined &&
            (typeof op.repositoryInference !== "object" ||
             op.repositoryInference === null)) {
          return "repository inference is invalid";
        }
        if (op.upstreamOptions !== undefined) {
          if (!Array.isArray(op.upstreamOptions)) return "upstream options are invalid";
          for (var j = 0; j < op.upstreamOptions.length; j++) {
            var o = op.upstreamOptions[j];
            if (!o || typeof o !== "object" || typeof o.id !== "string" ||
                !o.id) return "upstream option is invalid";
            if (o.repositoryMode !== undefined &&
                typeof o.repositoryMode !== "string") {
              return "upstream option mode is invalid";
            }
            if (o.fixedRepositoryPath !== undefined &&
                typeof o.fixedRepositoryPath !== "string") {
              return "upstream fixed path is invalid";
            }
          }
        }
      }
    }
    return null; // valid
  }

  var eligibilityDraft = {
    artifactId: null,
    generation: 0,
    data: null,
    polling: null,
    // The single in-flight submit (v1: one Operation tracked per panel at a
    // time).  Every async callback re-checks it so a stale Artifact's response
    // can never mutate the current panel (G5-R3).
    submit: null,
    idempotencyKeys: {},
    // Phase 2: the verify-upstream form draft.  Kept across re-renders so the
    // registry selector and the repository path survive a token re-render or
    // a field-error re-render.  ``selectedId`` is a stable upstream option id;
    // ``repositoryPath`` is the current path input value (client-side draft,
    // server remains authoritative); ``fieldError`` is a sanitized server or
    // local hint shown under the path input (design §10).
    upstream: null,
  };

  function nextEligibilityGeneration() {
    eligibilityDraft.generation += 1;
    return eligibilityDraft.generation;
  }

  function isEligibilityCurrent(gen) {
    return eligibilityDraft.generation === gen && !!eligibilityDraft.artifactId;
  }

  function stopEligibilityPolling() {
    if (eligibilityDraft.polling) {
      eligibilityDraft.polling.stop();
      eligibilityDraft.polling = null;
    }
  }

  var _submitSeq = 0;

  function nextSubmitSeq() {
    _submitSeq += 1;
    return _submitSeq;
  }

  function isSubmitCurrent(submit) {
    return !!eligibilityDraft.submit &&
      eligibilityDraft.submit.seq === submit.seq &&
      isEligibilityCurrent(submit.generation);
  }

  function clearEvidenceSubmit() {
    stopEligibilityPolling();
    eligibilityDraft.submit = null;
  }

  function renderEvidenceStatusError(msg, err) {
    if (!artifactEvidenceStatus) return;
    var html = '<div class="error-state"><p>' + escHtml(msg) + "</p>";
    if (err && err.code) {
      html += "<p>Code: <code>" + escHtml(err.code) + "</code></p>";
    }
    html += "</div>";
    artifactEvidenceStatus.innerHTML = html;
  }

  function renderEvidencePanelError(msg) {
    eligibilityDraft.data = null;
    if (artifactEvidenceIdentity) artifactEvidenceIdentity.innerHTML = "";
    if (artifactEvidenceScope) {
      artifactEvidenceScope.innerHTML =
        '<div class="error-state"><p>' + escHtml(msg) + "</p>" +
        '<p class="obs-note">The server response is invalid; no operation ' +
        "can be submitted.</p></div>";
    }
    if (artifactEvidenceGaps) artifactEvidenceGaps.innerHTML = "";
    if (artifactEvidenceOperations) artifactEvidenceOperations.innerHTML = "";
    if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
  }

  function openArtifactEvidenceCompletion(artifactId) {
    var gen = nextEligibilityGeneration();
    clearEvidenceSubmit();
    eligibilityDraft.artifactId = artifactId;
    eligibilityDraft.data = null;
    eligibilityDraft.idempotencyKeys = {};
    eligibilityDraft.upstream = null;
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
    if (artifactEvidenceOperations) artifactEvidenceOperations.innerHTML = "";
    if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
    pushEvidenceView(artifactId);
    fetchJSON("/api/v1/artifacts/" + encodeURIComponent(String(artifactId)) +
              "/operation-eligibility")
      .then(function (data) {
        if (!isEligibilityCurrent(gen)) return;
        eligibilityDraft.data = data;
        renderEvidenceCompletionPanel(data);
      })
      .catch(function (err) {
        if (!isEligibilityCurrent(gen)) return;
        renderEvidencePanelError("Failed to load eligibility: " + err.message);
      });
  }

  // ---- Browser back/forward integration for the Evidence Completion panel --
  //
  // Opening the Evidence Completion panel pushes a History entry
  // (``{view: 'evidence', artifactId}``) so the browser Back/Forward buttons
  // mirror the in-panel Back button.  When the History API is unavailable
  // (the Node test sandbox), the panel still opens/cleans up exactly as
  // before — the URL and history code paths are no-ops.
  //
  // G5-R3 note: the popstate re-entry calls the same production open/close
  // entry points, so the existing submit-seq + generation guards keep a late
  // A callback from ever polluting B after a Back/Forward navigation.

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

  function unwindEvidenceView() {
    // The panel is currently the active history entry: let the browser unwind
    // it.  The popstate handler re-enters backToArtifactsList() with a
    // non-evidence state, which performs the actual UI cleanup exactly once.
    if (typeof window !== "undefined" && window.history
        && typeof window.history.back === "function") {
      try {
        window.history.back();
        return;
      } catch (e) {
        // Fall through to the direct cleanup below.
      }
    }
    backToArtifactsList();
  }

  function handlePopState(event) {
    var state = event && event.state;
    if (state && state.view === EVIDENCE_VIEW_STATE
        && isValidArtifactId(state.artifactId)) {
      openArtifactEvidenceCompletion(state.artifactId);
    } else {
      backToArtifactsList();
    }
  }

  function backToArtifactsList() {
    // A History-backed panel returns by unwinding one entry; the resulting
    // popstate re-enters this function with a non-evidence state and performs
    // the cleanup below.  Direct (non-history) callers skip straight to it.
    var state = currentViewState();
    if (state && state.view === EVIDENCE_VIEW_STATE) {
      unwindEvidenceView();
      return;
    }
    clearEvidenceSubmit();
    eligibilityDraft.artifactId = null;
    eligibilityDraft.data = null;
    eligibilityDraft.idempotencyKeys = {};
    eligibilityDraft.upstream = null;
    nextEligibilityGeneration();
    if (artifactEvidencePanel) artifactEvidencePanel.className = "hidden";
    if (artifactOriginPathsPanel) artifactOriginPathsPanel.className = "hidden";
    if (artifactsList) artifactsList.className = "";
  }

  // ---- External-Origin Phase 6: Origin path detail panel (read-only) ------

  var originPathsGen = 0;
  function nextOriginPathsGeneration() { return ++originPathsGen; }

  function openArtifactOriginPaths(artifactId) {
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

  function pathStatusClass(status) {
    var map = {
      verified: "success",
      rejected: "danger",
      execution_error: "warning",
      not_verified: "default",
    };
    return map[status] || "default";
  }

  function renderEvidenceCompletionPanel(data) {
    var shapeError = validateEligibilitySnapshot(data);
    if (shapeError) {
      renderEvidencePanelError(shapeError);
      return;
    }
    var art = data.artifact;
    if (artifactEvidenceTitle) {
      artifactEvidenceTitle.textContent = "Evidence completion — " + art.repositoryUri;
    }
    renderEvidenceIdentity(art);
    renderEvidenceScope(data.scope);
    renderEvidenceGaps(data.gaps);
    renderEvidenceOperations(data);
  }

  function renderEvidenceIdentity(art) {
    if (!artifactEvidenceIdentity) return;
    var html = "<h3>Artifact identity</h3><dl>";
    html += "<dt>Platform ID</dt><dd><code>" + escHtml(art.id) + "</code></dd>";
    html += "<dt>Repository</dt><dd><code class='break-all'>" +
      escHtml(art.repositoryUri) + "</code></dd>";
    html += "<dt>Digest</dt><dd><code class='break-all'>" +
      escHtml(art.digest) + "</code></dd>";
    html += "</dl>";
    artifactEvidenceIdentity.innerHTML = html;
  }

  function renderEvidenceScope(scope) {
    if (!artifactEvidenceScope) return;
    var html = "<h3>Scope</h3><dl>";
    html += "<dt>Source</dt><dd>" + badge(scope.source || "none", "info") + "</dd>";
    html += "<dt>Effective</dt><dd>" +
      badge(scope.effective ? "Effective" : "Not effective",
            scope.effective ? "success" : "warning") + "</dd>";
    if (scope.reasonCode) {
      html += "<dt>Reason</dt><dd><code>" + escHtml(scope.reasonCode) + "</code></dd>";
    }
    if (scope.projectName) {
      html += "<dt>Project</dt><dd>" + escHtml(scope.projectName) + "</dd>";
    }
    html += "</dl>";
    artifactEvidenceScope.innerHTML = html;
  }

  function renderEvidenceGaps(gaps) {
    if (!artifactEvidenceGaps) return;
    if (!gaps || typeof gaps !== "object") {
      artifactEvidenceGaps.innerHTML =
        '<div class="error-state"><p>Gap data is invalid.</p></div>';
      return;
    }
    var html = "<dl>";
    Object.keys(G5_GAP_LABELS).forEach(function (key) {
      var gap = gaps[key];
      var status = (gap && typeof gap.status === "string") ? gap.status : "unknown";
      if (G5_GAP_STATUSES.indexOf(status) === -1) status = "unknown";
      html += "<dt>" + escHtml(G5_GAP_LABELS[key]) + "</dt><dd>";
      html += badge(g5GapStatusLabel(status), g5GapStatusBadgeClass(status));
      if (key === "crlObservationAttestation" && gap &&
          gap.observationsComplete === false) {
        html += ' <span class="obs-note">Observations incomplete — ' +
          "run the SBOM and vulnerability operations first</span>";
      }
      html += "</dd>";
    });
    html += "</dl>";
    artifactEvidenceGaps.innerHTML = html;
  }

  function renderEvidenceOperations(data) {
    if (!artifactEvidenceOperations) return;
    var ops = data.operations || [];
    var pendingActionKey = eligibilityDraft.submit
      ? eligibilityDraft.submit.actionKey : null;
    var html = "";
    ops.forEach(function (op) {
      html += '<div class="evidence-op-row" data-evidence-row="' +
        escHtml(op.operationType) + '">';
      html += "<h4>" + escHtml(G5_OPERATION_LABELS[op.operationType] ||
                               op.operationType) + "</h4>";
      html += "<dl>";
      html += "<dt>Eligibility</dt><dd>" +
        badge(op.eligible ? "Eligible" : "Not eligible",
              op.eligible ? "success" : "warning");
      if (op.recommended) html += " " + badge("Recommended", "info");
      html += "</dd>";
      if (op.reasonCode) {
        html += "<dt>Status</dt><dd><code>" + escHtml(op.reasonCode) + "</code>";
        var explanation = g5ReasonCopy(op.reasonCode);
        if (explanation) {
          html += ' <span class="obs-note">' + escHtml(explanation) + "</span>";
        }
        html += "</dd>";
      }
      if (op.activeOperation) {
        html += "<dt>Active operation</dt><dd>";
        html += badge(operationStatusLabel(op.activeOperation.status) || "Active",
                      operationStatusBadgeClass(op.activeOperation.status));
        html += ' <code>' + escHtml(op.activeOperation.id) + "</code>";
        html += "</dd>";
      }
      html += "</dl>";
      html += renderEvidenceOperationAction(op, pendingActionKey);
      html += "</div>";
    });
    artifactEvidenceOperations.innerHTML = html;
  }

  function renderEvidenceOperationAction(op, pendingActionKey) {
    var html = "";
    if (op.activeOperation) {
      return html; // Already active — no enqueue button.
    }
    if (!op.eligible) {
      return html; // Disabled — the reason is shown above.
    }
    // While a submit is in flight, every action is disabled so a double click
    // or a second action can never create an overlapping poller (G5-R3).
    var disabled = !!pendingActionKey || !adminTokenHas();
    var actionLabel = op.recommended ? "Run" : "Run again / Re-verify";
    if (pendingActionKey !== null) {
      actionLabel = "In progress…";
    }
    if (op.operationType === "verify-upstream") {
      html += renderVerifyUpstreamFields(op, disabled);
    }
    html += '<div class="form-actions">';
    html += '<button type="button" class="btn" data-evidence-op="' +
      escHtml(op.operationType) + '"' +
      (disabled ? " disabled" : "") + ">" + escHtml(actionLabel) +
      "</button>";
    html += "</div>";
    return html;
  }

  // ---- Phase 2: verify-upstream registry selector + repository path ----
  //
  // The registry is only ever the stable option id returned by the server
  // eligibility snapshot — never a URL/registry/host/header/credential typed
  // by the user.  The repository path is an editable/read-only input whose
  // server-side validator remains authoritative; the browser only applies a
  // lightweight presentation check (design §10).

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
      // Fixed entries always show the configured path, read-only.
      return (selected.fixedRepositoryPath || "");
    }
    if (draft && draft.repositoryPath !== null &&
        draft.repositoryPath !== undefined) {
      return draft.repositoryPath;
    }
    // User-declared (or no selection yet): suggest the server's default.
    return op.defaultRepositoryPath || "";
  }

  // Presentation-only lightweight syntax check — never a security boundary.
  // The server shared validator is authoritative for every decision.
  function lightRepositoryPathError(value) {
    if (!value) return "An upstream repository path is required.";
    if (value.length > 512) {
      return "The upstream repository path is too long.";
    }
    if (value !== value.trim()) {
      return "The upstream repository path must not have leading or trailing whitespace.";
    }
    if (/[A-Z]/.test(value)) {
      return "The upstream repository path must be lowercase.";
    }
    if (/\s/.test(value)) {
      return "The upstream repository path must not contain whitespace.";
    }
    if (/\\/.test(value) || /%/.test(value) || /[\[\]@:]/.test(value) ||
        /:\/\//.test(value)) {
      return "The upstream repository path must be a plain repository path " +
        "(no registry, tag, digest, userinfo or URL).";
    }
    if (value[0] === "/" || value[value.length - 1] === "/" ||
        value.indexOf("//") !== -1) {
      return "The upstream repository path must not have leading/trailing " +
        "or repeated slashes.";
    }
    return null;
  }

  function renderVerifyUpstreamFields(op, disabled) {
    var options = op.upstreamOptions || [];
    if (!options.length) return "";
    var draft = eligibilityDraft.upstream || {};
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
      (disabled || isFixed ? " disabled" : "") + ">";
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

  // Update the verify-upstream draft from the live DOM before a submit or a
  // change event, so the draft is the single source that survives re-renders.
  // A fixed option's path is derived from the option (read-only), so the
  // editable draft path is only captured for user-declared selections AND only
  // while the input is actually editable — a disabled input still showing the
  // fixed path of the previous selection must never overwrite the user's typed
  // draft when switching back to user-declared (design §10.4/§10.8).
  function syncVerifyUpstreamDraft(row, op) {
    if (!eligibilityDraft.upstream) eligibilityDraft.upstream = {};
    var sel = row ? row.querySelector("[data-evidence-upstream]") : null;
    var input = row ? row.querySelector("[data-evidence-path]") : null;
    if (sel) eligibilityDraft.upstream.selectedId = sel.value || "";
    var selected = resolveVerifyUpstreamSelected(
      op ? op.upstreamOptions || [] : [], eligibilityDraft.upstream);
    var isFixed = !!(selected && selected.repositoryMode === "fixed");
    if (input && !isFixed && !input.disabled) {
      eligibilityDraft.upstream.repositoryPath = input.value || "";
    }
    eligibilityDraft.upstream.fieldError = null;
  }

  function clearVerifyUpstreamIdempotencyKeys() {
    eligibilityDraft.idempotencyKeys = {};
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

  function submitEvidenceCompletionOperation(operationType, upstreamId, repositoryPath) {
    if (!adminTokenHas()) {
      renderEvidenceStatusError("Connect the admin token first.");
      return;
    }
    var data = eligibilityDraft.data;
    var art = data && data.artifact;
    if (!data || !art || validateEligibilitySnapshot(data)) {
      renderEvidenceStatusError(
        "The eligibility snapshot is invalid or stale; please reopen the panel.");
      return;
    }
    // Phase 2: the action identity includes the final repository path so a
    // path edit generates a fresh idempotency key (design §10.8) while an
    // unchanged-payload retry after an uncertain outcome reuses the same key.
    var actionKey = operationType + ":" + (upstreamId || "") + ":" +
      (repositoryPath || "");
    // Same action already in flight — never double-enqueue (G5-R3).  A
    // deliberately different action stops the previous poller below.
    if (eligibilityDraft.submit && eligibilityDraft.submit.actionKey === actionKey) {
      return;
    }
    // A new explicit action stops any prior poller/timer for this panel.
    stopEligibilityPolling();
    var seq = nextSubmitSeq();
    var key = eligibilityDraft.idempotencyKeys[actionKey] || generateIdempotencyKey();
    eligibilityDraft.idempotencyKeys[actionKey] = key;
    var payload = buildEvidenceCompletionPayload(
      operationType, art, upstreamId, repositoryPath);
    var submit = {
      seq: seq,
      generation: eligibilityDraft.generation,
      artifactId: art.id,
      operationType: operationType,
      upstreamId: upstreamId || null,
      repositoryPath: repositoryPath || null,
      actionKey: actionKey,
      key: key,
      payload: JSON.stringify(payload),
    };
    eligibilityDraft.submit = submit;
    renderEvidenceOperations(data);
    if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
    submitOperation(payload, { idempotencyKey: key }).then(function (result) {
      if (!isSubmitCurrent(submit)) return;
      eligibilityDraft.idempotencyKeys[actionKey] = null;
      trackEvidenceCompletionOperation(result.operation, submit);
    }).catch(function (err) {
      if (!isSubmitCurrent(submit)) return;
      eligibilityDraft.submit = null;
      // A definitive 4xx is a server rejection of THIS payload (e.g. a
      // repository_path_* or upstream_fixed_repository_mismatch field error):
      // keep the draft, show a sanitized field hint and let the user correct
      // it.  Anything else is an uncertain outcome — reuse the same key on a
      // retry and never silently double-enqueue.
      var definite = err && typeof err.status === "number" &&
        err.status >= 400 && err.status < 500;
      eligibilityDraft.idempotencyKeys[actionKey] = key;
      if (definite && operationType === "verify-upstream") {
        renderVerifyUpstreamServerFieldError(err);
      } else if (definite) {
        renderEvidenceOperations(eligibilityDraft.data);
        renderEvidenceStatusError(operationErrorCopy(err.code) || err.message, err);
      } else {
        renderEvidenceOperations(eligibilityDraft.data);
        renderEvidenceStatusError(
          "The result is uncertain. Retry reuses the same idempotency key.", err);
      }
    });
  }

  // Phase 2: show a stable, sanitized field-level hint under the repository
  // path input and preserve the selector + path draft so the user can correct
  // it (design §10.7).  The server error message never echoes the raw input.
  function renderVerifyUpstreamServerFieldError(err) {
    var copy = repositoryPathErrorCopy(err.code);
    if (!eligibilityDraft.upstream) eligibilityDraft.upstream = {};
    eligibilityDraft.upstream.fieldError = copy ||
      (err.message ? String(err.message) : "The server rejected this request.");
    renderEvidenceOperations(eligibilityDraft.data);
    if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
  }

  function repositoryPathErrorCopy(code) {
    var copy = {
      repository_path_required:
        "An upstream repository path is required for this registry.",
      repository_path_invalid_type:
        "The upstream repository path must be a string.",
      repository_path_too_long:
        "The upstream repository path exceeds the maximum length.",
      repository_path_too_many_segments:
        "The upstream repository path has too many segments.",
      repository_path_invalid_segment:
        "The upstream repository path contains an invalid segment.",
      repository_path_not_lowercase:
        "The upstream repository path must be lowercase.",
      repository_path_control_character:
        "The upstream repository path contains whitespace or control characters.",
      repository_path_uri_forbidden:
        "The upstream repository path must be a plain repository path.",
      repository_path_registry_prefix_forbidden:
        "The upstream repository path must not repeat the registry host.",
      repository_path_tag_forbidden:
        "The upstream repository path must not contain a tag.",
      repository_path_digest_forbidden:
        "The upstream repository path must not contain a digest.",
      upstream_fixed_repository_mismatch:
        "The repository path must exactly equal the configured fixed repository.",
    };
    return copy[code] || null;
  }

  function trackEvidenceCompletionOperation(operation, submit) {
    if (!isSubmitCurrent(submit)) return;
    if (!artifactEvidenceStatus) return;
    if (isOperationTerminal(operation.status)) {
      artifactEvidenceStatus.innerHTML = renderOperationStatus(operation);
      reloadEligibilityForArtifact(
        submit.artifactId, submit.generation, submit.seq);
      return;
    }
    eligibilityDraft.polling = trackOperation(operation, artifactEvidenceStatus, {
      onUpdate: function (op) {
        if (!isSubmitCurrent(submit)) return;
        artifactEvidenceStatus.innerHTML = renderOperationStatus(op);
      },
      onDone: function (op) {
        if (!isSubmitCurrent(submit)) return;
        // Render the ACTUAL terminal operation, never the initial queued
        // snapshot.
        artifactEvidenceStatus.innerHTML = renderOperationStatus(op);
        reloadEligibilityForArtifact(
          submit.artifactId, submit.generation, submit.seq);
      },
      onTimeout: function () {
        if (!isSubmitCurrent(submit)) return;
        artifactEvidenceStatus.innerHTML = renderOperationStatusUnknown(operation);
        eligibilityDraft.submit = null;
        renderEvidenceOperations(eligibilityDraft.data);
      },
      onInvalid: function () {
        if (!isSubmitCurrent(submit)) return;
        artifactEvidenceStatus.innerHTML = renderOperationStatusUnknown(operation);
        eligibilityDraft.submit = null;
        renderEvidenceOperations(eligibilityDraft.data);
      },
    });
  }

  function reloadEligibilityForArtifact(artifactId, gen, seq) {
    if (!artifactId) return;
    fetchJSON("/api/v1/artifacts/" + encodeURIComponent(String(artifactId)) +
              "/operation-eligibility")
      .then(function (data) {
        if (!isEligibilityCurrent(gen)) return;
        if (eligibilityDraft.submit && eligibilityDraft.submit.seq !== seq) return;
        if (eligibilityDraft.artifactId !== artifactId) return;
        eligibilityDraft.data = data;
        eligibilityDraft.submit = null;
        renderEvidenceCompletionPanel(data);
      })
      .catch(function () {
        // Terminal outcome reload is best-effort; re-enable the actions.
        if (!isEligibilityCurrent(gen)) return;
        eligibilityDraft.submit = null;
        renderEvidenceOperations(eligibilityDraft.data);
      });
  }

  // G5-R7: re-render the G5 action buttons when the Admin Token session
  // changes (Connect/Disconnect) — no Token is ever written back to the DOM.
  function refreshEvidenceAdminState() {
    if (!eligibilityDraft.artifactId || !eligibilityDraft.data) {
      updateAebToolbar();
      return;
    }
    if (eligibilityDraft.submit) return; // an action is in flight — keep state
    renderEvidenceOperations(eligibilityDraft.data);
    updateAebToolbar();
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
    ids: {},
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
    var next = {};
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
    aebSelection.ids = {};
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
    var next = {};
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

  function aebItemStatusLabel(s) {
    var copy = {
      planned: "Planned", queued: "Queued", running: "Running",
      succeeded: "Succeeded", partial: "Partial", skipped: "Skipped",
      blocked: "Blocked", failed: "Failed", cancelled: "Cancelled",
    };
    return copy[s] || "Unknown";
  }

  function aebStepStatusLabel(s) {
    var copy = {
      planned: "Planned", waiting_dependency: "Waiting for dependency",
      waiting_existing_operation: "Waiting for existing operation",
      queued: "Queued", running: "Running", succeeded: "Succeeded",
      already_satisfied: "Already satisfied", skipped: "Skipped",
      blocked: "Blocked", failed: "Failed", cancelled: "Cancelled",
    };
    return copy[s] || "Unknown";
  }

  function aebBatchStatusLabel(s) {
    var copy = {
      queued: "Queued", planning: "Planning", running: "Running",
      succeeded: "Succeeded", completed_with_failures: "Completed with failures",
      blocked: "Blocked", cancelling: "Cancelling", cancelled: "Cancelled",
      failed: "Failed",
    };
    return copy[s] || "Unknown";
  }

  function aebBatchReasonCopy(code) {
    var copy = {
      tool_operations_disabled:
        "Local tool operations are disabled in the server configuration.",
      signing_disabled:
        "Evidence signing/attestation is disabled in the server configuration.",
      managed_project_scope_revoked:
        "The managed project scope was revoked (disabled or no longer visible).",
      registry_presence_unknown:
        "The artifact's registry presence is unknown; it cannot be processed.",
      artifact_not_present:
        "The artifact is no longer present in the registry.",
      scan_platform_ambiguous:
        "The image index has multiple child platforms and no unique selection; " +
        "the item was not processed.",
      dependency_failed:
        "A required prerequisite step failed or was blocked.",
      batch_plan_changed:
        "The batch plan changed since the preview; re-preview before confirming.",
      provenance_not_generated_by_crl:
        "Provenance is never generated by CRL and cannot be completed by a batch.",
      vendor_signature_not_generated_by_crl:
        "Vendor signatures are never generated by CRL and cannot be completed " +
        "by a batch.",
      already_satisfied: "Already satisfied.",
      artifact_evidence_batches_disabled:
        "Artifact evidence batches are disabled in the server configuration.",
      operation_type_disabled:
        "This operation type is not enabled in the server configuration.",
      batch_already_active:
        "Another artifact evidence batch is already active.",
      idempotency_conflict:
        "The same idempotency key was reused with a different batch request.",
      batch_not_cancellable:
        "The batch is already in a terminal state and cannot be cancelled.",
    };
    return copy[code] || (code || "Unknown reason");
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
  // Browser Back/Forward must drive the same single production close/open
  // path.  No-op in the Node test sandbox (window.addEventListener absent),
  // where the History API is unavailable anyway.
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
  if (artifactEvidenceOperations && artifactEvidenceOperations.addEventListener) {
    artifactEvidenceOperations.addEventListener("click", function (e) {
      var t = e.target;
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
        var op = null;
        var ops = eligibilityDraft.data && eligibilityDraft.data.operations;
        if (ops) {
          for (var i = 0; i < ops.length; i++) {
            if (ops[i].operationType === opType) op = ops[i];
          }
        }
        var selected = resolveVerifyUpstreamSelected(op ? op.upstreamOptions || [] : [], {
          selectedId: upstreamId,
        });
        var pathInput = row ? row.querySelector("[data-evidence-path]") : null;
        repositoryPath = pathInput ? pathInput.value : "";
        // Sync the draft so re-renders preserve the selector + path.
        syncVerifyUpstreamDraft(row, op);
        var requiresPath = !!(selected && selected.repositoryMode === "user-declared");
        if (requiresPath) {
          var localError = lightRepositoryPathError(repositoryPath);
          if (localError) {
            if (!eligibilityDraft.upstream) eligibilityDraft.upstream = {};
            eligibilityDraft.upstream.fieldError = localError;
            renderEvidenceOperations(eligibilityDraft.data);
            if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
            return;
          }
        }
      }
      submitEvidenceCompletionOperation(opType, upstreamId, repositoryPath);
    });
    function verifyUpstreamOperation() {
      var ops = eligibilityDraft.data && eligibilityDraft.data.operations;
      if (!ops) return null;
      for (var i = 0; i < ops.length; i++) {
        if (ops[i].operationType === "verify-upstream") return ops[i];
      }
      return null;
    }

    // Registry selector change: switching fixed/user-declared may change the
    // path field's editable/read-only state, so the row is re-rendered (the
    // draft preserves the selection + path).  Idempotency keys are cleared
    // (design §10.8).  A redraw is acceptable here because the select already
    // holds the focus.
    function onVerifyUpstreamRegistryChange(e) {
      var t = e.target;
      if (!t || !t.getAttribute ||
          t.getAttribute("data-evidence-upstream") === null) return;
      if (eligibilityDraft.submit) return; // keep state during an in-flight submit
      var row = drillDownClosest(t, artifactEvidenceOperations, "data-evidence-row");
      syncVerifyUpstreamDraft(row, verifyUpstreamOperation());
      clearVerifyUpstreamIdempotencyKeys();
      renderEvidenceOperations(eligibilityDraft.data);
    }

    // Path input/change: update the draft IN PLACE and clear the old key and
    // any stale field hint.  The input node is never rebuilt — a redraw would
    // destroy the element and drop focus/cursor on every keystroke.  A fixed
    // (read-only) path can never be user-edited, so it is never drafted.
    function onVerifyUpstreamPathInput(e) {
      var t = e.target;
      if (!t || !t.getAttribute ||
          t.getAttribute("data-evidence-path") === null) return;
      if (eligibilityDraft.submit) return; // keep state during an in-flight submit
      var op = verifyUpstreamOperation();
      var selId = eligibilityDraft.upstream ? eligibilityDraft.upstream.selectedId : "";
      var selected = resolveVerifyUpstreamSelected(
        op ? op.upstreamOptions || [] : [], { selectedId: selId });
      if (selected && selected.repositoryMode === "fixed") return;
      if (!eligibilityDraft.upstream) eligibilityDraft.upstream = {};
      eligibilityDraft.upstream.repositoryPath = t.value || "";
      eligibilityDraft.upstream.fieldError = null;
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
  var harborProjectTimer;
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
  if (harborProjectSearch) {
    harborProjectSearch.addEventListener("input", function () {
      clearTimeout(harborProjectTimer);
      harborProjectTimer = setTimeout(function () {
        loadHarborProjects(harborProjectSearch.value.trim() || null);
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

  // Phase G4: event delegation may only consume strictly-validated stable IDs.
  var HARBOR_PROJECT_ID_RE = /^hp-[0-9a-f]{64}$/;
  var HARBOR_REPOSITORY_ID_RE = /^hr-[0-9a-f]{64}$/;
  var OPERATION_ID_RE = /^op-[0-9a-f]{64}$/;

  function isValidHarborProjectId(id) {
    return typeof id === "string" && HARBOR_PROJECT_ID_RE.test(id);
  }

  function isValidHarborRepositoryId(id) {
    return typeof id === "string" && HARBOR_REPOSITORY_ID_RE.test(id);
  }

  function isValidOperationId(id) {
    return typeof id === "string" && OPERATION_ID_RE.test(id);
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
  if (harborProjectsList && harborProjectsList.addEventListener) {
    harborProjectsList.addEventListener("click", function (e) {
      var t = e.target;
      var viewBtn = drillDownClosest(t, harborProjectsList, "data-harbor-project-id");
      if (viewBtn) {
        loadHarborRepositories(viewBtn.getAttribute("data-harbor-project-id"),
                               viewBtn.getAttribute("data-harbor-project-name"));
        return;
      }
      var manageBtn = drillDownClosest(t, harborProjectsList, "data-harbor-manage-id");
      if (manageBtn && isValidHarborProjectId(manageBtn.getAttribute("data-harbor-manage-id"))) {
        openHarborProjectManagement(manageBtn.getAttribute("data-harbor-manage-id"),
                                    manageBtn.getAttribute("data-harbor-manage-name"));
        return;
      }
      var profileBtn = drillDownClosest(t, harborProjectsList, "data-harbor-profile-id");
      if (profileBtn && isValidHarborProjectId(profileBtn.getAttribute("data-harbor-profile-id"))) {
        openHarborProfileEditor(profileBtn.getAttribute("data-harbor-profile-id"),
                                profileBtn.getAttribute("data-harbor-profile-name"));
      }
    });
  }
  if (harborRepositoriesList && harborRepositoriesList.addEventListener) {
    harborRepositoriesList.addEventListener("click", function (e) {
      var t = e.target;
      var btn = drillDownClosest(t, harborRepositoriesList, "data-harbor-repository-id");
      if (btn) {
        loadHarborRepositoryDetail(btn.getAttribute("data-harbor-repository-id"));
      }
    });
  }
  if (harborRepositoryDetail && harborRepositoryDetail.addEventListener) {
    harborRepositoryDetail.addEventListener("click", function (e) {
      var t = e.target;
      var btn = drillDownClosest(t, harborRepositoryDetail, "data-harbor-repository-override-id");
      if (btn && isValidHarborRepositoryId(btn.getAttribute("data-harbor-repository-override-id"))) {
        openRepositoryOverrideEditor(btn.getAttribute("data-harbor-repository-override-id"),
                                     btn.getAttribute("data-harbor-repository-override-uri"));
      }
    });
  }
  if (harborRepoBack && harborRepoBack.addEventListener) {
    harborRepoBack.addEventListener("click", function () {
      showHarborProjectsList();
    });
  }
  if (harborRepositoryDetailBack && harborRepositoryDetailBack.addEventListener) {
    harborRepositoryDetailBack.addEventListener("click", function () {
      if (harborRepositoryDetailPanel) harborRepositoryDetailPanel.className = "hidden";
      if (harborRepositoriesPanel) harborRepositoriesPanel.className = "";
    });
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
      // G5-R7: re-render the G5 action buttons so a connected admin can
      // submit without closing/reopening the panel.
      refreshEvidenceAdminState();
    });
  }
  if (adminTokenClearButton && adminTokenClearButton.addEventListener) {
    adminTokenClearButton.addEventListener("click", function () {
      clearAdminTokenSession();
      if (adminTokenInput) adminTokenInput.value = "";
      if (adminTokenSetButton) adminTokenSetButton.className = "btn";
      if (adminTokenClearButton) adminTokenClearButton.className = "btn hidden";
      if (adminTokenStatus) adminTokenStatus.textContent = "Disconnected. Token cleared.";
      // G5-R7: re-render so the enabled buttons become disabled (submit guard
      // stays as the final authority).
      refreshEvidenceAdminState();
    });
  }
  if (harborProjectFilter && harborProjectFilter.addEventListener) {
    harborProjectFilter.addEventListener("change", function () {
      harborVisibilityFilter = harborProjectFilter.value || "all";
      loadHarborProjects(harborProjectSearch ? harborProjectSearch.value.trim() : null);
    });
  }
  if (harborInventoryRefresh && harborInventoryRefresh.addEventListener) {
    harborInventoryRefresh.addEventListener("click", function () {
      refreshHarborInventory();
    });
  }

  if (harborManagementBack && harborManagementBack.addEventListener) {
    harborManagementBack.addEventListener("click", showHarborProjectsList);
  }
  if (harborManagementEnable && harborManagementEnable.addEventListener) {
    harborManagementEnable.addEventListener("click", function () {
      submitHarborManagement(true);
    });
  }
  if (harborManagementDisable && harborManagementDisable.addEventListener) {
    harborManagementDisable.addEventListener("click", function () {
      submitHarborManagement(false);
    });
  }
  if (harborManagementApplication && harborManagementApplication.addEventListener) {
    harborManagementApplication.addEventListener("change", function () {
      managementDraft.applicationId = harborManagementApplication.value || null;
      updateManagementButtonsEnabled();
    });
  }
  if (harborManagementPrefixConfirm && harborManagementPrefixConfirm.addEventListener) {
    harborManagementPrefixConfirm.addEventListener("change", function () {
      updateManagementButtonsEnabled();
    });
  }
  if (harborManagementDisableConfirm && harborManagementDisableConfirm.addEventListener) {
    harborManagementDisableConfirm.addEventListener("change", function () {
      updateManagementButtonsEnabled();
    });
  }

  if (harborProfileEditorBack && harborProfileEditorBack.addEventListener) {
    harborProfileEditorBack.addEventListener("click", showHarborProjectsList);
  }
  if (harborProfileAddRule && harborProfileAddRule.addEventListener) {
    harborProfileAddRule.addEventListener("click", function () {
      profileReadRulesFromDom();
      profileDraft.rules.push(emptyRuleForKind("predicate"));
      profileDraft.idempotencyKey = null;
      renderProfileRulesBuilder();
      renderProfileValidation();
    });
  }
  if (harborProfileSave && harborProfileSave.addEventListener) {
    harborProfileSave.addEventListener("click", saveProfile);
  }
  if (harborProfileBundleId && harborProfileBundleId.addEventListener) {
    harborProfileBundleId.addEventListener("input", function () {
      profileDraft.bundleId = harborProfileBundleId.value;
      profileMarkChanged();
    });
  }
  if (harborProfileMode && harborProfileMode.addEventListener) {
    harborProfileMode.addEventListener("change", function () {
      profileDraft.mode = harborProfileMode.value;
      if (harborProfileModeWarning) {
        harborProfileModeWarning.className = profileDraft.mode === "enforce"
          ? "obs-note" : "obs-note hidden";
      }
      profileMarkChanged();
    });
  }
  if (harborProfileRulesBuilder && harborProfileRulesBuilder.addEventListener) {
    harborProfileRulesBuilder.addEventListener("change", function (e) {
      var t = e.target;
      if (t && t.getAttribute && t.getAttribute("data-rule-kind") !== null &&
          t.getAttribute("data-rule-kind") !== undefined) {
        // Kind switch: rebuild the card so fields not belonging to the new
        // kind are cleared and never silently submitted.
        var idx = parseInt(t.getAttribute("data-rule-kind"), 10);
        profileReadRulesFromDom();
        if (idx >= 0 && idx < profileDraft.rules.length) {
          profileDraft.rules[idx] = emptyRuleForKind(t.value);
        }
        renderProfileRulesBuilder();
        renderProfileValidation();
        profileDraft.idempotencyKey = null;
        return;
      }
      profileReadRulesFromDom();
      profileMarkChanged();
    });
    harborProfileRulesBuilder.addEventListener("click", function (e) {
      var t = e.target;
      var btn = drillDownClosest(t, harborProfileRulesBuilder, "data-rule-remove");
      if (btn) {
        var idx = parseInt(btn.getAttribute("data-rule-remove"), 10);
        profileReadRulesFromDom();
        if (idx >= 0 && idx < profileDraft.rules.length) {
          profileDraft.rules.splice(idx, 1);
        }
        renderProfileRulesBuilder();
        renderProfileValidation();
        profileDraft.idempotencyKey = null;
      }
    });
  }

  if (harborRepositoryOverrideBack && harborRepositoryOverrideBack.addEventListener) {
    harborRepositoryOverrideBack.addEventListener("click", function () {
      resetOverrideDeleteConfirmation();
      if (harborRepositoryOverridePanel) harborRepositoryOverridePanel.className = "hidden";
      if (harborRepositoryDetailPanel) harborRepositoryDetailPanel.className = "";
    });
  }
  if (harborOverrideReason && harborOverrideReason.addEventListener) {
    harborOverrideReason.addEventListener("input", function () {
      overrideDraft.reason = harborOverrideReason.value;
      overrideMarkChanged();
    });
  }
  if (harborOverrideSave && harborOverrideSave.addEventListener) {
    harborOverrideSave.addEventListener("click", saveOverride);
  }
  if (harborOverrideDelete && harborOverrideDelete.addEventListener) {
    harborOverrideDelete.addEventListener("click", deleteOverride);
  }
  if (harborOverrideAddAdditional && harborOverrideAddAdditional.addEventListener) {
    harborOverrideAddAdditional.addEventListener("click", function () {
      overrideReadFromDom();
      overrideDraft.additionalRules.push(emptyRuleForKind("predicate"));
      overrideDraft.idempotencyKey = null;
      renderOverrideBuilders();
      renderOverrideValidation();
    });
  }
  if (harborOverrideReplacementsBuilder && harborOverrideReplacementsBuilder.addEventListener) {
    harborOverrideReplacementsBuilder.addEventListener("click", function (e) {
      var t = e.target;
      var addBtn = t.id === "harbor-override-add-replacement-btn" ? t : null;
      if (addBtn) {
        var sel = harborOverrideReplacementsBuilder.querySelector("#harbor-override-add-replacement");
        if (sel && sel.value) {
          overrideReadFromDom();
          var base = findBaseRule(sel.value);
          var rule = normalizeRuleForForm(base || { id: sel.value, kind: "predicate" });
          rule.id = sel.value;
          overrideDraft.ruleOverrides.push({ ruleId: sel.value, rule: rule, baseRule: base });
          overrideDraft.idempotencyKey = null;
          renderOverrideBuilders();
          renderOverrideValidation();
        }
        return;
      }
      var rm = drillDownClosest(t, harborOverrideReplacementsBuilder, "data-rule-remove");
      if (rm) {
        var idx = parseInt(rm.getAttribute("data-rule-remove"), 10);
        overrideReadFromDom();
        if (idx >= 0 && idx < overrideDraft.ruleOverrides.length) {
          overrideDraft.ruleOverrides.splice(idx, 1);
        }
        overrideDraft.idempotencyKey = null;
        renderOverrideBuilders();
        renderOverrideValidation();
      }
    });
    harborOverrideReplacementsBuilder.addEventListener("change", function (e) {
      var t = e.target;
      if (t && t.getAttribute && t.getAttribute("data-rule-kind") !== null &&
          t.getAttribute("data-rule-kind") !== undefined) {
        var idx = parseInt(t.getAttribute("data-rule-kind"), 10);
        overrideReadFromDom();
        if (idx >= 0 && idx < overrideDraft.ruleOverrides.length) {
          // Replacement rule keeps the fixed base rule ID.
          overrideDraft.ruleOverrides[idx].rule = emptyRuleForKind(t.value);
          overrideDraft.ruleOverrides[idx].rule.id = overrideDraft.ruleOverrides[idx].ruleId;
        }
        renderOverrideBuilders();
        renderOverrideValidation();
        overrideDraft.idempotencyKey = null;
        return;
      }
      overrideReadFromDom();
      overrideMarkChanged();
    });
  }
  if (harborOverrideAdditionalBuilder && harborOverrideAdditionalBuilder.addEventListener) {
    harborOverrideAdditionalBuilder.addEventListener("change", function (e) {
      var t = e.target;
      if (t && t.getAttribute && t.getAttribute("data-rule-kind") !== null &&
          t.getAttribute("data-rule-kind") !== undefined) {
        var idx = parseInt(t.getAttribute("data-rule-kind"), 10);
        overrideReadFromDom();
        if (idx >= 0 && idx < overrideDraft.additionalRules.length) {
          overrideDraft.additionalRules[idx] = emptyRuleForKind(t.value);
        }
        renderOverrideBuilders();
        renderOverrideValidation();
        overrideDraft.idempotencyKey = null;
        return;
      }
      overrideReadFromDom();
      overrideMarkChanged();
    });
    harborOverrideAdditionalBuilder.addEventListener("click", function (e) {
      var t = e.target;
      var btn = drillDownClosest(t, harborOverrideAdditionalBuilder, "data-rule-remove");
      if (btn) {
        var idx = parseInt(btn.getAttribute("data-rule-remove"), 10);
        overrideReadFromDom();
        if (idx >= 0 && idx < overrideDraft.additionalRules.length) {
          overrideDraft.additionalRules.splice(idx, 1);
        }
        overrideDraft.idempotencyKey = null;
        renderOverrideBuilders();
        renderOverrideValidation();
      }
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

  function crlObservationAttestationLine(att) {
    // Phase E: read-only audit projection of the latest
    // attest-crl-observation signature + post-sign verification status.
    // Deliberately NOT rendered as Policy Allow / Trusted / promoted.
    var statusCopy = crlObservationAttestationCopy(att.latestStatus);
    var cls = "default";
    if (att.latestStatus === "verified_after_sign" || att.latestStatus === "already_signed") {
      cls = "info";
    } else if (att.latestStatus === "rejected" || att.latestStatus === "verification_failed_after_sign") {
      cls = "danger";
    } else if (att.latestStatus === "execution_error") {
      cls = "warning";
    }
    var html = "<dt>CRL Observation Attestation</dt><dd>";
    html += badge(statusCopy, cls);
    if (att.signedAt) {
      html += ' <small class="obs-note">signed ' + escHtml(att.signedAt) + "</small>";
    }
    if (att.evidenceManifestSha256) {
      html += '<br><small class="obs-note">manifest ' +
        escHtml(String(att.evidenceManifestSha256).slice(0, 12)) + "…</small>";
    }
    html += '<br><small class="obs-note">Audit only — not a policy decision</small>';
    html += "</dd>";
    return html;
  }

  function crlObservationAttestationCopy(status) {
    var copies = {
      "signing_requested": "Attestation requested",
      "signed": "Signed by the independent signer",
      "already_signed": "Already signed; verifier re-confirmed",
      "rejected": "Rejected by the independent signer",
      "execution_error": "Signer could not execute",
      "verified_after_sign": "Signed and verified by the fixed trust policy",
      "verification_failed_after_sign": "Signed, but not verified by the trust policy"
    };
    return copies[status] || status || "Unknown";
  }

  function crlObservationSummary(crlObservation) {
    if (!crlObservation) {
      return '<span class="obs-note">—</span>';
    }
    var parts = [];
    if (crlObservation.toolName) parts.push(escHtml(crlObservation.toolName));
    if (crlObservation.toolVersion) parts.push("v" + escHtml(crlObservation.toolVersion));
    var dbInfo = [];
    if (crlObservation.vulnDbVersion) {
      dbInfo.push("vuln-db " + escHtml(crlObservation.vulnDbVersion));
    }
    if (crlObservation.scanDbRef) {
      dbInfo.push(escHtml(crlObservation.scanDbRef));
    }
    if (dbInfo.length) parts.push(dbInfo.join(" | "));
    var timeParts = [];
    if (crlObservation.startedAt) timeParts.push(escHtml(crlObservation.startedAt));
    if (crlObservation.finishedAt) timeParts.push(escHtml(crlObservation.finishedAt));
    var html = '<span class="mono-small">';
    html += parts.length ? parts.join(" · ") : escHtml(crlObservation.toolName || "CRL Observation");
    if (crlObservation.configDigest) {
      html += " · cfg " + escHtml(String(crlObservation.configDigest).slice(0, 12));
    }
    html += "</span>";
    if (timeParts.length) {
      html += '<span class="matrix-sub">' + timeParts.join(" → ") + "</span>";
    }
    return html;
  }

  function statusBadgeClassEvidence(status) {
    if (status === "verified") return "success";
    if (status === "rejected") return "danger";
    if (status === "execution_error") return "warning";
    return "default";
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
        '<div class="empty-state"><h3>No Trust Records</h3><p>Run evidence discovery and verification to populate this page.</p></div>';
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
        html += "<dt>Verification</dt><dd>" + badge(t.latestVerification.status, statusBadgeClassEvidence(t.latestVerification.status)) + "</dd>";
        if (t.latestVerification.trustPolicyDigest) {
          html += "<dt>Trust Policy</dt><dd><code>" + escHtml(t.latestVerification.trustPolicyDigest) + "</code></dd>";
        }
        html += "<dt>Verified At</dt><dd>" + escHtml(t.latestVerification.verifiedAt) + "</dd>";
      } else {
        html += "<dt>Verification</dt><dd><span class='obs-note'>Not verified yet</span></dd>";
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

  function statusBadgeClassTrust(state) {
    if (state === "has_evidence") return "success";
    if (state === "no_evidence") return "default";
    if (state === "capability_missing") return "warning";
    return "default";
  }

  function _predicateLabel(uri) {
    var labels = {
      "https://cyclonedx.org/bom": "SBOM",
      "https://slsa.dev/provenance/v1": "SLSA",
      "https://cosign.sigstore.dev/attestation/vuln/v1": "Vuln",
      "https://cyberresilience.local/attestations/evidence-manifest/v1": "Manifest",
    };
    return labels[uri] || uri.substring(0, 30);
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
        var seen = {};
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

  function linkStatusBadgeClass(status) {
    if (status === "verified") return "success";
    if (status === "rejected") return "danger";
    if (status === "execution_error") return "warning";
    return "default";
  }

  function linkSourceLabel(source) {
    var labels = {
      "slsa-provenance": "SLSA Provenance",
      "evidence-manifest": "Evidence Manifest",
      "trusted-build-result": "Trusted Build",
      "manual-admin-reviewed": "Admin Review",
    };
    return labels[source] || source;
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

  function harborVisibilityBadge(status) {
    var cls = "default";
    if (status === "visible") cls = "success";
    if (status === "not_visible") cls = "warning";
    if (status === "unknown") cls = "info";
    return badge(status, cls);
  }

  function harborLastSyncBadge(status) {
    var cls = "default";
    if (status === "succeeded") cls = "success";
    if (status === "succeeded_with_warnings") cls = "warning";
    if (status === "failed") cls = "danger";
    return badge(status, cls);
  }

  function renderHarborLastSync(lastSync) {
    // lastSync is the shared server-side serialization; every field that can
    // carry provider data passes through the production escHtml().
    if (!lastSync) {
      return '<dd><span class="provider-badge badge-default">Never synced</span></dd>';
    }
    var html = "<dd>" + harborLastSyncBadge(lastSync.status) + " ";
    html += badge(
      lastSync.authoritative ? "authoritative" : "non-authoritative",
      lastSync.authoritative ? "info" : "default"
    ) + "</dd>";
    html += "<dt>Repositories Seen</dt><dd>" +
            escHtml(String(lastSync.repositoriesSeen == null ? "—" : lastSync.repositoriesSeen)) + "</dd>";
    html += "<dt>Records Quarantined</dt><dd>" +
            escHtml(String(lastSync.recordsQuarantined == null ? "—" : lastSync.recordsQuarantined)) + "</dd>";
    if (lastSync.errorCode) {
      html += "<dt>Error</dt><dd><code>" + escHtml(lastSync.errorCode) + "</code>";
      if (lastSync.errorMessage) {
        html += ": " + escHtml(lastSync.errorMessage);
      }
      html += "</dd>";
    }
    if (lastSync.runId) {
      html += "<dt>Sync Run</dt><dd><code>" + escHtml(lastSync.runId) + "</code></dd>";
    }
    return html;
  }

  // ---- Phase G4: inventory refresh capability metadata -------------------
  //
  // The server-fixed Harbor origin and refresh availability come from the
  // read-only projects list response (never from user input, Project text or
  // a DOM attribute).  The refresh button is disabled until the metadata has
  // been loaded and validated, and fails closed on any invalid/missing value.

  var HARBOR_ORIGIN_RE = /^https?:\/\/[A-Za-z0-9._-]+(?::[0-9]{1,5})?$/;

  function isValidHarborOrigin(origin) {
    return typeof origin === "string" && HARBOR_ORIGIN_RE.test(origin);
  }

  // Strict-enough client shape check for a canonical Project Prefix; the
  // server's parse_project_prefix remains the authoritative validator.
  var HARBOR_PROJECT_PREFIX_RE = /^oci:\/\/[A-Za-z0-9._:-]+(?::[0-9]{1,5})?\/[A-Za-z0-9._-]+\/$/;

  function isValidHarborProjectPrefix(prefix) {
    return typeof prefix === "string" && HARBOR_PROJECT_PREFIX_RE.test(prefix);
  }

  var harborInventoryMeta = { harborOrigin: null, inventoryRefreshEnabled: false };
  var harborInventoryDraft = { idempotencyKey: null };

  function updateHarborInventoryRefreshButton() {
    if (!harborInventoryRefresh) return;
    var ready = harborInventoryMeta.inventoryRefreshEnabled &&
      isValidHarborOrigin(harborInventoryMeta.harborOrigin);
    harborInventoryRefresh.disabled = !ready;
  }

  function loadHarborProjects(query) {
    if (!harborProjectsList) return;
    var url = "/api/v1/harbor/projects";
    if (query) {
      url += "?nameContains=" + encodeURIComponent(query);
    }
    harborProjectsList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    fetchJSON(url)
      .then(function (data) {
        var origin = (typeof data.harborOrigin === "string" &&
                      isValidHarborOrigin(data.harborOrigin))
          ? data.harborOrigin : null;
        harborInventoryMeta = {
          harborOrigin: origin,
          inventoryRefreshEnabled: data.inventoryRefreshEnabled === true,
        };
        updateHarborInventoryRefreshButton();
        var items = data.items || [];
        var filter = harborVisibilityFilter || "all";
        if (filter !== "all") {
          items = items.filter(function (p) {
            return p.visibilityStatus === filter;
          });
        }
        renderHarborProjects(items);
      })
      .catch(function (err) {
        harborInventoryMeta = { harborOrigin: null, inventoryRefreshEnabled: false };
        updateHarborInventoryRefreshButton();
        harborProjectsList.innerHTML =
          '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
      });
  }

  function renderHarborProjects(items) {
    if (!harborProjectsList) return;
    if (!items.length) {
      harborProjectsList.innerHTML =
        '<div class="empty-state"><h3>No Harbor Projects</h3><p>Run the harbor-inventory sync to populate this page.</p></div>';
      return;
    }

    var html = "";
    items.forEach(function (p) {
      html += '<div class="detail-card">';
      html += '<h3>' + escHtml(p.name) + " " + harborVisibilityBadge(p.visibilityStatus) + "</h3>";
      html += "<dl>";
      html += "<dt>Project Prefix</dt><dd><code>" + escHtml(p.projectPrefix) + "</code></dd>";
      html += "<dt>Registry Origin</dt><dd><code>" + escHtml(p.registryOrigin) + "</code></dd>";
      html += "<dt>Public</dt><dd>" + (p.public === 1 ? "Yes" : p.public === 0 ? "No" : "Unknown") + "</dd>";
      html += "<dt>Repository Count</dt><dd>" + escHtml(String(p.repositoryCount == null ? "—" : p.repositoryCount)) + "</dd>";
      html += "<dt>First Seen</dt><dd>" + escHtml(p.firstSeenAt) + "</dd>";
      html += "<dt>Last Seen</dt><dd>" + escHtml(p.lastSeenAt) + "</dd>";
      html += "<dt>Last Inventory Sync</dt>" + renderHarborLastSync(p.lastSync);
      html += "<dt>Management</dt>" + renderHarborManagementSummary(p.management);
      html += "<dt>Policy</dt>" + renderHarborPolicySummary(p.policySummary);
      html += "<dt>Platform ID</dt><dd><code>" + escHtml(p.id) + "</code></dd>";
      if (p.providerExternalRef) {
        html += "<dt>Provider Reference</dt><dd><code>" + escHtml(p.providerExternalRef) + "</code></dd>";
      }
      html += '<dt></dt><dd class="card-actions">';
      html += '<button type="button" class="btn" data-harbor-project-id="' +
              escHtml(String(p.id)) + '" data-harbor-project-name="' +
              escHtml(p.name) + '">View repositories</button>';
      html += '<button type="button" class="btn" data-harbor-manage-id="' +
              escHtml(String(p.id)) + '" data-harbor-manage-name="' +
              escHtml(p.name) + '">Manage project</button>';
      html += '<button type="button" class="btn" data-harbor-profile-id="' +
              escHtml(String(p.id)) + '" data-harbor-profile-name="' +
              escHtml(p.name) + '">Edit profile</button>';
      html += "</dd>";
      html += "</dl>";
      html += "</div>";
    });

    harborProjectsList.innerHTML = html;
  }

  function renderHarborManagementSummary(management) {
    if (!management || !management.configured) {
      return '<dd><span class="provider-badge badge-default">Not configured</span></dd>';
    }
    var html = "<dd>";
    html += badge(management.enabled ? "configured + enabled" : "configured + disabled",
                  management.enabled ? "info" : "default");
    html += " " + badge(management.effective ? "effective" : "not effective",
                        management.effective ? "success" : "warning");
    html += "</dd>";
    if (management.application && management.application.slug) {
      html += "<dt>Application</dt><dd>" + escHtml(management.application.slug) +
        " (v" + escHtml(String(management.configVersion == null ? "—" : management.configVersion)) + ")</dd>";
    }
    return html;
  }

  function renderHarborPolicySummary(policySummary) {
    if (!policySummary) {
      return '<dd><span class="provider-badge badge-default">No profile</span></dd>';
    }
    var html = "<dd>" + badge(policySummary.mode || "unknown",
                              policySummary.mode === "enforce" ? "warning" : "info") +
      " " + escHtml(String(policySummary.rulesCount == null ? 0 : policySummary.rulesCount)) + " rules";
    html += "</dd>";
    if (policySummary.bundleId) {
      html += "<dt>Bundle</dt><dd><code>" + escHtml(policySummary.bundleId) + "</code>";
      if (policySummary.configVersion != null) {
        html += " (v" + escHtml(String(policySummary.configVersion)) + ")";
      }
      html += "</dd>";
    }
    if (policySummary.digest) {
      html += "<dt>Bundle Digest</dt><dd><code>" + escHtml(policySummary.digest) + "</code></dd>";
    }
    return html;
  }

  // ---- harbor repository drill-down (G1-R7) -----------------------------

  var harborVisibilityFilter = "all";

  function hideHarborSubPanels() {
    if (harborRepositoriesPanel) harborRepositoriesPanel.className = "hidden";
    if (harborRepositoryDetailPanel) harborRepositoryDetailPanel.className = "hidden";
    if (harborManagementPanel) harborManagementPanel.className = "hidden";
    if (harborProfileEditorPanel) harborProfileEditorPanel.className = "hidden";
    if (harborRepositoryOverridePanel) harborRepositoryOverridePanel.className = "hidden";
  }

  function showHarborProjectsList() {
    if (_managementPolling) _managementPolling.stop();
    if (_profilePolling) _profilePolling.stop();
    if (_overridePolling) _overridePolling.stop();
    hideHarborSubPanels();
    if (harborProjectsList) harborProjectsList.className = "card-list";
  }

  function loadHarborRepositories(projectId, projectName) {
    if (!harborRepositoriesPanel || !harborRepositoriesList) return;
    hideHarborSubPanels();
    harborRepositoriesPanel.className = "";
    if (harborProjectsList) harborProjectsList.className = "hidden";
    if (harborRepositoriesTitle) {
      harborRepositoriesTitle.textContent = projectName
        ? "Repositories — " + projectName
        : "Repositories";
    }
    harborRepositoriesList.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    fetchJSON("/api/v1/harbor/projects/" + encodeURIComponent(String(projectId)) + "/repositories")
      .then(function (data) { renderHarborRepositories(data.items || []); })
      .catch(function (err) {
        harborRepositoriesList.innerHTML =
          '<div class="error-state"><p>Failed to load repositories: ' + escHtml(err.message) + "</p></div>";
      });
  }

  function renderHarborRepositories(items) {
    if (!harborRepositoriesList) return;
    if (!items.length) {
      harborRepositoriesList.innerHTML =
        '<div class="empty-state"><h3>No Repositories</h3><p>This project has no repositories.</p></div>';
      return;
    }

    var html = "";
    items.forEach(function (r) {
      html += '<div class="detail-card">';
      html += '<h3><code class="mono-block">' + escHtml(r.repositoryUri) + "</code> " +
              harborVisibilityBadge(r.visibilityStatus) + "</h3>";
      html += "<dl>";
      html += "<dt>Repository URI</dt><dd><code>" + escHtml(r.repositoryUri) + "</code></dd>";
      html += "<dt>Artifacts</dt><dd>" + escHtml(String(r.artifactCount == null ? "—" : r.artifactCount)) + "</dd>";
      html += "<dt>Pull Count</dt><dd>" + escHtml(String(r.pullCount == null ? "—" : r.pullCount)) + "</dd>";
      html += "<dt>First Seen</dt><dd>" + escHtml(r.firstSeenAt) + "</dd>";
      html += "<dt>Last Seen</dt><dd>" + escHtml(r.lastSeenAt) + "</dd>";
      html += '<dt></dt><dd><button type="button" class="btn" data-harbor-repository-id="' +
              escHtml(String(r.id)) + '">View repository</button></dd>';
      html += "</dl>";
      html += "</div>";
    });

    harborRepositoriesList.innerHTML = html;
  }

  function loadHarborRepositoryDetail(repositoryId) {
    if (!harborRepositoryDetailPanel || !harborRepositoryDetail) return;
    if (harborRepositoriesPanel) harborRepositoriesPanel.className = "hidden";
    harborRepositoryDetailPanel.className = "";
    harborRepositoryDetail.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    fetchJSON("/api/v1/harbor/repositories/" + encodeURIComponent(String(repositoryId)))
      .then(function (repo) { renderHarborRepositoryDetail(repo); })
      .catch(function (err) {
        harborRepositoryDetail.innerHTML =
          '<div class="error-state"><p>Failed to load: ' + escHtml(err.message) + "</p></div>";
      });
  }

  function renderHarborRepositoryDetail(repo) {
    if (!harborRepositoryDetail) return;
    var projectName = repo.project && repo.project.name ? repo.project.name : repo.projectId;
    var registryOrigin = repo.project && repo.project.registryOrigin ? repo.project.registryOrigin : "";
    var html = '<div class="detail-card">';
    html += "<h3><code class=\"mono-block\">" + escHtml(repo.repositoryUri) + "</code> " +
            harborVisibilityBadge(repo.visibilityStatus) + "</h3>";
    html += "<dl>";
    html += "<dt>Repository Path</dt><dd><code>" + escHtml(repo.repositoryPath) + "</code></dd>";
    html += "<dt>Project</dt><dd>" + escHtml(projectName) + "</dd>";
    html += "<dt>Registry Origin</dt><dd><code>" + escHtml(registryOrigin) + "</code></dd>";
    html += "<dt>Artifacts</dt><dd>" + escHtml(String(repo.artifactCount == null ? "—" : repo.artifactCount)) + "</dd>";
    html += "<dt>Pull Count</dt><dd>" + escHtml(String(repo.pullCount == null ? "—" : repo.pullCount)) + "</dd>";
    html += "<dt>First Seen</dt><dd>" + escHtml(repo.firstSeenAt) + "</dd>";
    html += "<dt>Last Seen</dt><dd>" + escHtml(repo.lastSeenAt) + "</dd>";
    html += "<dt>Platform ID</dt><dd><code>" + escHtml(repo.id) + "</code></dd>";
    html += '<dt></dt><dd><button type="button" class="btn" data-harbor-repository-override-id="' +
            escHtml(String(repo.id)) + '" data-harbor-repository-override-uri="' +
            escHtml(repo.repositoryUri || "") + '">Manage policy</button></dd>';
    html += "</dl>";
    html += "</div>";
    harborRepositoryDetail.innerHTML = html;
  }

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

  function loadHarborApplications() {
    if (!harborManagementApplication) return Promise.resolve([]);
    return fetchJSON("/api/v1/applications").then(function (data) {
      var apps = (data && data.applications) || [];
      harborManagementApplication.innerHTML =
        '<option value="">Select an application&hellip;</option>' +
        apps.map(function (a) {
          return '<option value="' + escHtml(a.id) + '">' + escHtml(a.slug) +
            (a.displayName ? " — " + escHtml(a.displayName) : "") + "</option>";
        }).join("");
      return apps;
    }).catch(function () {
      harborManagementApplication.innerHTML = '<option value="">(applications unavailable)</option>';
      return [];
    });
  }

  var managementDraft = {
    projectId: null, projectName: null, projectPrefix: null,
    expectedVersion: 0, applicationId: null,
  };
  var _managementPolling = null;

  function openHarborProjectManagement(projectId, projectName) {
    var gen = nextUiGeneration();
    if (_managementPolling) _managementPolling.stop();
    managementDraft = {
      projectId: projectId, projectName: projectName, projectPrefix: null,
      expectedVersion: 0, applicationId: null, loaded: false,
    };
    if (harborProjectsList) harborProjectsList.className = "hidden";
    if (harborRepositoriesPanel) harborRepositoriesPanel.className = "hidden";
    if (harborRepositoryDetailPanel) harborRepositoryDetailPanel.className = "hidden";
    if (harborProfileEditorPanel) harborProfileEditorPanel.className = "hidden";
    if (harborRepositoryOverridePanel) harborRepositoryOverridePanel.className = "hidden";
    if (harborManagementPanel) harborManagementPanel.className = "";
    if (harborManagementTitle) {
      harborManagementTitle.textContent = "Manage Project — " + (projectName || projectId);
    }
    if (harborManagementFacts) {
      harborManagementFacts.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    if (harborManagementOperationStatus) harborManagementOperationStatus.innerHTML = "";
    if (harborManagementDisableConfirm) harborManagementDisableConfirm.checked = false;
    if (harborManagementPrefixConfirm) harborManagementPrefixConfirm.checked = false;
    setManagementButtonsDisabled(true);
    loadHarborApplications().then(function () {
      if (!isCurrentGeneration(gen) || managementDraft.projectId !== projectId) return;
      fetchJSON("/api/v1/harbor/projects/" + encodeURIComponent(String(projectId)))
        .then(function (project) {
          if (!isCurrentGeneration(gen) || managementDraft.projectId !== projectId) return;
          managementDraft.projectPrefix = project.projectPrefix;
          managementDraft.expectedVersion = (project.management && project.management.configVersion) || 0;
          managementDraft.loaded = true;
          if (harborManagementPrefix) {
            harborManagementPrefix.textContent = project.projectPrefix || "";
          }
          if (harborManagementFacts) {
            harborManagementFacts.innerHTML = renderManagementFacts(project);
          }
          if (harborManagementApplication && project.management && project.management.application) {
            var select = harborManagementApplication;
            for (var i = 0; i < select.options.length; i++) {
              if (select.options[i].value === project.management.application.id) {
                select.selectedIndex = i;
                break;
              }
            }
            managementDraft.applicationId = project.management.application.id;
          }
          updateManagementButtonsEnabled();
        })
        .catch(function (err) {
          if (!isCurrentGeneration(gen)) return;
          if (harborManagementFacts) {
            harborManagementFacts.innerHTML =
              '<div class="error-state"><p>Failed to load project: ' + escHtml(err.message) + "</p></div>";
          }
          setManagementButtonsDisabled(true);
        });
    });
  }

  function setManagementButtonsDisabled(disabled) {
    if (harborManagementEnable) harborManagementEnable.disabled = disabled;
    if (harborManagementDisable) harborManagementDisable.disabled = disabled;
  }

  // Enable requires loaded facts + prefix confirmation + an Application;
  // disable requires loaded facts + the disable confirmation.  The buttons
  // are disabled until the server facts have actually loaded (fail closed).
  function updateManagementButtonsEnabled() {
    if (harborManagementEnable) {
      harborManagementEnable.disabled = !(
        managementDraft.loaded &&
        isValidHarborProjectPrefix(managementDraft.projectPrefix) &&
        (harborManagementPrefixConfirm ? harborManagementPrefixConfirm.checked : false) &&
        (harborManagementApplication ? !!harborManagementApplication.value : false)
      );
    }
    if (harborManagementDisable) {
      harborManagementDisable.disabled = !(
        managementDraft.loaded &&
        (harborManagementDisableConfirm ? harborManagementDisableConfirm.checked : false)
      );
    }
  }

  function renderManagementFacts(project) {
    var html = "<dl>";
    html += "<dt>Project</dt><dd>" + escHtml(project.name) + " " + harborVisibilityBadge(project.visibilityStatus) + "</dd>";
    html += "<dt>Registry Origin</dt><dd><code>" + escHtml(project.registryOrigin) + "</code></dd>";
    html += "<dt>Management</dt>" + renderHarborManagementSummary(project.management);
    html += "<dt>Config Version</dt><dd><code>" + escHtml(String(project.management ? project.management.configVersion : "—")) + "</code></dd>";
    html += "</dl>";
    return html;
  }

  function submitHarborManagement(enabled) {
    if (!harborManagementOperationStatus) return;
    if (!adminTokenHas()) {
      harborManagementOperationStatus.innerHTML =
        '<div class="error-state"><p>Connect the admin token first.</p></div>';
      return;
    }
    if (enabled) {
      if (!managementDraft.loaded ||
          !isValidHarborProjectPrefix(managementDraft.projectPrefix) ||
          (harborManagementPrefixConfirm && !harborManagementPrefixConfirm.checked)) {
        harborManagementOperationStatus.innerHTML =
          '<div class="error-state"><p>Confirm the Project Prefix above before enabling.</p></div>';
        return;
      }
      var appId = harborManagementApplication ? harborManagementApplication.value : "";
      if (!appId) {
        harborManagementOperationStatus.innerHTML =
          '<div class="error-state"><p>Select an Application to enable the project.</p></div>';
        return;
      }
      managementDraft.applicationId = appId;
    } else {
      if (!managementDraft.loaded) {
        harborManagementOperationStatus.innerHTML =
          '<div class="error-state"><p>Project facts are still loading.</p></div>';
        return;
      }
      if (harborManagementDisableConfirm && !harborManagementDisableConfirm.checked) {
        harborManagementOperationStatus.innerHTML =
          '<div class="error-state"><p>Confirm the disable statement to continue.</p></div>';
        return;
      }
    }
    var submitProjectId = managementDraft.projectId;
    var submitGen = _uiGeneration;
    setManagementButtonsDisabled(true);

    var payload = {
      operationType: "set-harbor-project-management",
      target: { kind: "harborProject", uri: managementDraft.projectPrefix },
      request: {
        projectId: managementDraft.projectId,
        enabled: enabled,
        applicationId: enabled ? managementDraft.applicationId : null,
        expectedVersion: managementDraft.expectedVersion,
      },
    };
    var key = managementDraft.idempotencyKey || generateIdempotencyKey();
    managementDraft.idempotencyKey = key;
    submitOperation(payload, { idempotencyKey: key }).then(function (result) {
      managementDraft.idempotencyKey = null;
      _managementPolling = trackOperation(result.operation, harborManagementOperationStatus, {
        onDone: function (op) {
          if (!isCurrentGeneration(submitGen) || managementDraft.projectId !== submitProjectId) {
            return;
          }
          // Terminal state: restore the authoritative facts and re-arm the
          // buttons (succeeded, failed and blocked all clean up the same way).
          reloadHarborManagementFacts(submitProjectId);
          loadHarborProjects(harborProjectSearch ? harborProjectSearch.value.trim() : null);
        },
        onTimeout: function () {
          if (!isCurrentGeneration(submitGen)) return;
          setManagementButtonsDisabled(false);
          updateManagementButtonsEnabled();
        },
      });
    }).catch(function (err) {
      // Uncertain network outcome — reuse the same key on Retry.
      managementDraft.idempotencyKey = key;
      if (!isCurrentGeneration(submitGen)) return;
      setManagementButtonsDisabled(false);
      updateManagementButtonsEnabled();
      harborManagementOperationStatus.innerHTML =
        '<div class="error-state"><p>' + escHtml(err.message) + "</p>" +
        (err.code ? "<p>Code: <code>" + escHtml(err.code) + "</code></p>" : "") +
        "</div>";
    });
  }

  function reloadHarborManagementFacts(projectId) {
    if (!isValidHarborProjectId(projectId)) return;
    fetchJSON("/api/v1/harbor/projects/" + encodeURIComponent(String(projectId)))
      .then(function (project) {
        if (managementDraft.projectId !== projectId) return;
        managementDraft.projectPrefix = project.projectPrefix;
        managementDraft.expectedVersion = (project.management && project.management.configVersion) || 0;
        managementDraft.loaded = true;
        if (harborManagementPrefix) harborManagementPrefix.textContent = project.projectPrefix || "";
        if (harborManagementFacts) harborManagementFacts.innerHTML = renderManagementFacts(project);
        updateManagementButtonsEnabled();
      })
      .catch(function () {
        if (managementDraft.projectId !== projectId) return;
        setManagementButtonsDisabled(false);
      });
  }

  var profileDraft = {
    projectId: null, projectName: null, projectPrefix: null,
    bundleId: "", mode: "observe", rules: [], expectedVersion: 0,
    idempotencyKey: null, loaded: false,
  };
  var _profilePolling = null;
  var _dependencyData = null;

  function setProfileSaveEnabled() {
    if (harborProfileSave) {
      harborProfileSave.disabled = !(profileDraft.loaded && adminTokenHas());
    }
  }

  function openHarborProfileEditor(projectId, projectName) {
    var gen = nextUiGeneration();
    if (_profilePolling) _profilePolling.stop();
    profileDraft = {
      projectId: projectId, projectName: projectName, projectPrefix: null,
      bundleId: "", mode: "observe", rules: [], expectedVersion: 0,
      idempotencyKey: null, loaded: false,
    };
    _dependencyData = null;
    if (harborProjectsList) harborProjectsList.className = "hidden";
    if (harborRepositoriesPanel) harborRepositoriesPanel.className = "hidden";
    if (harborRepositoryDetailPanel) harborRepositoryDetailPanel.className = "hidden";
    if (harborManagementPanel) harborManagementPanel.className = "hidden";
    if (harborRepositoryOverridePanel) harborRepositoryOverridePanel.className = "hidden";
    if (harborProfileEditorPanel) harborProfileEditorPanel.className = "";
    if (harborProfileEditorTitle) {
      harborProfileEditorTitle.textContent = "Project Policy Profile — " + (projectName || projectId);
    }
    if (harborProfileValidation) harborProfileValidation.innerHTML = "";
    if (harborProfileDependencyWarning) harborProfileDependencyWarning.innerHTML = "";
    if (harborProfileOperationStatus) harborProfileOperationStatus.innerHTML = "";
    if (harborProfileEditorFacts) {
      harborProfileEditorFacts.innerHTML = '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
    setProfileSaveEnabled();
    fetchJSON("/api/v1/harbor/projects/" + encodeURIComponent(String(projectId)) + "/policy")
      .then(function (data) {
        if (!isCurrentGeneration(gen) || profileDraft.projectId !== projectId) return;
        profileDraft.projectPrefix = data.projectPrefix;
        profileDraft.expectedVersion = (data.profile && data.profile.configVersion) || 0;
        profileDraft.loaded = true;
        if (data.profile) {
          profileDraft.bundleId = data.profile.bundleId;
          profileDraft.mode = data.profile.mode;
          profileDraft.rules = (data.profile.rules || []).map(normalizeRuleForForm);
        } else {
          profileDraft.bundleId = "crl-policy-observability-v1";
          profileDraft.mode = "observe";
          profileDraft.rules = [];
        }
        if (harborProfileEditorFacts) {
          harborProfileEditorFacts.innerHTML = renderProfileEditorFacts(data);
        }
        if (harborProfileBundleId) harborProfileBundleId.value = profileDraft.bundleId;
        if (harborProfileMode) harborProfileMode.value = profileDraft.mode;
        if (harborProfileModeWarning) {
          harborProfileModeWarning.className = profileDraft.mode === "enforce"
            ? "obs-note" : "obs-note hidden";
        }
        renderProfileRulesBuilder();
        renderProfileValidation();
        setProfileSaveEnabled();
      })
      .catch(function (err) {
        if (!isCurrentGeneration(gen)) return;
        setProfileSaveEnabled();
        if (harborProfileEditorFacts) {
          harborProfileEditorFacts.innerHTML =
            '<div class="error-state"><p>Failed to load policy: ' + escHtml(err.message) + "</p>" +
            (err.code ? "<p>Code: <code>" + escHtml(err.code) + "</code></p>" : "") + "</div>";
        }
      });
  }

  function renderProfileEditorFacts(data) {
    var html = "<dl>";
    html += "<dt>Project</dt><dd>" + escHtml(data.projectName) + "</dd>";
    html += "<dt>Project Prefix</dt><dd><code>" + escHtml(data.projectPrefix) + "</code></dd>";
    html += "<dt>Management</dt>" + renderHarborManagementSummary({
      configured: true,
      enabled: data.managementEnabled,
      effective: data.managementEffective,
      configVersion: null,
      application: null,
    });
    html += "<dt>Config Version</dt><dd><code>" +
      escHtml(String(data.profile && data.profile.configVersion != null ? data.profile.configVersion : "0 (not configured yet)")) +
      "</code></dd>";
    if (data.profile && data.profile.digest) {
      html += "<dt>Bundle Digest</dt><dd><code>" + escHtml(data.profile.digest) + "</code></dd>";
    }
    html += "</dl>";
    return html;
  }

  function renderProfileRulesBuilder() {
    if (!harborProfileRulesBuilder) return;
    if (!profileDraft.rules.length) {
      harborProfileRulesBuilder.innerHTML =
        '<p class="obs-note">No rules yet. An empty profile is legal but decisions ' +
        "will be <code>unknown</code> and never <code>allow</code>.</p>";
      return;
    }
    var html = "";
    profileDraft.rules.forEach(function (rule, idx) {
      html += renderRuleEditor(rule, {
        index: idx,
        namePrefix: "profile.rules." + idx,
      });
    });
    harborProfileRulesBuilder.innerHTML = html;
  }

  function profileReadRulesFromDom() {
    if (!harborProfileRulesBuilder) return;
    var next = [];
    profileDraft.rules.forEach(function (rule, idx) {
      var kind = "predicate";
      var kindSel = harborProfileRulesBuilder.querySelector('[data-rule-kind="' + idx + '"]');
      if (kindSel && kindSel.value) kind = kindSel.value;
      var parsed = emptyRuleForKind(kind);
      ruleKindFields(kind).forEach(function (f) {
        var el = harborProfileRulesBuilder.querySelector(
          '[data-rule-field="profile.rules.' + idx + '.' + f + '"]');
        if (el && el.value !== undefined) parsed[f] = el.value;
      });
      next.push(parsed);
    });
    profileDraft.rules = next;
  }

  function renderProfileValidation() {
    if (!harborProfileValidation) return;
    var errors = validateProfileClient(profileDraft);
    var html = "";
    if (errors.length) {
      html = '<div class="validation-box">' + errors.map(function (e) {
        return "<p>" + escHtml(e) + "</p>";
      }).join("") + "</div>";
    } else if (!profileDraft.rules.length) {
      html = '<p class="obs-note">Decision will be <code>unknown</code> — it will not allow.</p>';
    }
    harborProfileValidation.innerHTML = html;
  }

  // Structured client validation for the Profile form.  render and submit
  // reuse the SAME result so errors always block submission (R9).
  function validateProfileClient(draft) {
    var errors = [];
    if (typeof draft.bundleId !== "string" || !draft.bundleId.trim()) {
      errors.push("Bundle ID is required.");
    } else if (draft.bundleId.length > 128) {
      errors.push("Bundle ID exceeds 128 characters.");
    } else if (/[\u0000-\u001f]/.test(draft.bundleId)) {
      errors.push("Bundle ID contains control characters.");
    }
    validateRulesClient(draft.rules).forEach(function (e) { errors.push(e); });
    return errors;
  }

  function profileMarkChanged() {
    profileDraft.idempotencyKey = null;
    renderProfileValidation();
  }

  // Load every page of the dependency API with a generation + projectId +
  // identity guard so a stale/incomplete result can never be presented as
  // authoritative ("no impact") for a different Project.  The profileVersion
  // observed on the FIRST page is required to stay identical on every later
  // page; a concurrent profile change marks the snapshot incomplete.
  function loadProfileDependencies(gen, projectId, _profileVersion) {
    if (!projectId) return Promise.resolve(null);
    var limit = 200;
    var offset = 0;
    var all = [];
    var firstProfileVersion = null;
    function page() {
      return fetchJSON("/api/v1/harbor/projects/" + encodeURIComponent(projectId) +
        "/policy/override-dependencies?limit=" + limit + "&offset=" + offset)
        .then(function (data) {
          if (!isCurrentGeneration(gen) || profileDraft.projectId !== projectId) {
            throw new Error("stale");
          }
          if (firstProfileVersion === null) {
            firstProfileVersion = data.profileVersion;
          } else if (firstProfileVersion !== data.profileVersion) {
            // The base rules changed while we were paging — cannot claim
            // "no impact" from this snapshot.
            throw new Error("stale");
          }
          all = all.concat(data.items || []);
          if (all.length < data.total) {
            offset += limit;
            return page();
          }
          _dependencyData = { projectId: data.projectId, profileVersion: data.profileVersion, items: all };
          return _dependencyData;
        });
    }
    return page();
  }

  function renderProfileDependencyWarning() {
    if (!harborProfileDependencyWarning) return;
    if (!_dependencyData) return;
    var newIds = profileDraft.rules.map(function (r) { return r.id; }).filter(Boolean);
    harborProfileDependencyWarning.innerHTML = renderDependencyWarning(_dependencyData, newIds);
  }

  function saveProfile() {
    if (!harborProfileOperationStatus) return;
    if (!adminTokenHas()) {
      harborProfileOperationStatus.innerHTML =
        '<div class="error-state"><p>Connect the admin token first.</p></div>';
      return;
    }
    if (!profileDraft.loaded) {
      harborProfileOperationStatus.innerHTML =
        '<div class="error-state"><p>The profile facts are still loading.</p></div>';
      return;
    }
    profileReadRulesFromDom();
    if (harborProfileBundleId) profileDraft.bundleId = harborProfileBundleId.value.trim();
    if (harborProfileMode) profileDraft.mode = harborProfileMode.value;

    // R9: structured validation blocks submission; never send a malformed
    // profile and let the server reject it.
    var errors = validateProfileClient(profileDraft);
    if (errors.length) {
      renderProfileValidation();
      if (harborProfileValidation) {
        harborProfileValidation.innerHTML = '<div class="validation-box">' +
          errors.map(function (e) { return "<p>" + escHtml(e) + "</p>"; }).join("") + "</div>";
      }
      return;
    }

    var submitGen = _uiGeneration;
    var submitProjectId = profileDraft.projectId;
    var submitProjectPrefix = profileDraft.projectPrefix;
    var submitExpectedVersion = profileDraft.expectedVersion;
    var submitRules = serializeRulesForSubmit(profileDraft.rules);
    if (harborProfileSave) harborProfileSave.disabled = true;

    // Dependency loading is best-effort display data; a stale/incomplete load
    // must NOT claim safety, but the save proceeds and the server remains
    // authoritative.  On "stale" the early warning is simply not shown.
    var depPromise = loadProfileDependencies(submitGen, submitProjectId, submitExpectedVersion);
    var depDone = depPromise.then(function () { return true; }).catch(function () { return false; });
    depDone.then(function (ok) {
      if (ok) renderProfileDependencyWarning();
    });

    depPromise.then(function () {
      if (!isCurrentGeneration(submitGen) || profileDraft.projectId !== submitProjectId) {
        throw new Error("stale");
      }
      var payload = {
        operationType: "set-project-policy-profile",
        target: { kind: "harborProject", uri: submitProjectPrefix },
        request: {
          projectId: submitProjectId,
          bundleId: profileDraft.bundleId,
          mode: profileDraft.mode,
          rules: submitRules,
          expectedVersion: submitExpectedVersion,
        },
      };
      var key = profileDraft.idempotencyKey || generateIdempotencyKey();
      profileDraft.idempotencyKey = key;
      return submitOperation(payload, { idempotencyKey: key });
    }).then(function (result) {
      profileDraft.idempotencyKey = null;
      _profilePolling = trackOperation(result.operation, harborProfileOperationStatus, {
        onDone: function (op) {
          if (!isCurrentGeneration(submitGen) || profileDraft.projectId !== submitProjectId) {
            return;
          }
          // Terminal state cleanup (R8): re-enable Save and, on success,
          // re-read the authoritative Profile + dependency state.
          setProfileSaveEnabled();
          if (op.status === "succeeded") {
            reloadProfileAfterSuccess(submitProjectId);
          } else if (op.error && op.error.code === "policy_config_conflict") {
            reloadProfileVersionForConflict(submitProjectId, submitGen);
          } else if (op.error && op.error.code === "policy_override_orphaned") {
            loadProfileDependencies(submitGen, submitProjectId, profileDraft.expectedVersion)
              .then(function () { renderProfileDependencyWarning(); })
              .catch(function () { /* stale — keep draft */ });
          }
          loadHarborProjects(harborProjectSearch ? harborProjectSearch.value.trim() : null);
        },
        onTimeout: function () {
          if (!isCurrentGeneration(submitGen)) return;
          setProfileSaveEnabled();
        },
      });
    }).catch(function (err) {
      if (err && err.message === "stale") {
        if (isCurrentGeneration(submitGen)) setProfileSaveEnabled();
        return;
      }
      // Uncertain network outcome — the idempotency key already stored in
      // profileDraft is reused on Retry until the form actually changes.
      if (harborProfileSave) harborProfileSave.disabled = false;
      if (!isCurrentGeneration(submitGen)) return;
      harborProfileOperationStatus.innerHTML =
        '<div class="error-state"><p>' + escHtml(err.message) + "</p>" +
        (err.code ? "<p>Code: <code>" + escHtml(err.code) + "</code></p>" : "") + "</div>";
    });
  }

  // After a successful profile save the draft form is rebuilt from the
  // authoritative server state (new bundleId/mode/rules/configVersion).
  function reloadProfileAfterSuccess(projectId) {
    if (!isValidHarborProjectId(projectId)) return;
    var gen = _uiGeneration;
    fetchJSON("/api/v1/harbor/projects/" + encodeURIComponent(String(projectId)) + "/policy")
      .then(function (data) {
        if (!isCurrentGeneration(gen) || profileDraft.projectId !== projectId) return;
        profileDraft.projectPrefix = data.projectPrefix;
        profileDraft.expectedVersion = (data.profile && data.profile.configVersion) || 0;
        profileDraft.bundleId = (data.profile && data.profile.bundleId) || "crl-policy-observability-v1";
        profileDraft.mode = (data.profile && data.profile.mode) || "observe";
        profileDraft.rules = ((data.profile && data.profile.rules) || []).map(normalizeRuleForForm);
        profileDraft.loaded = true;
        profileDraft.idempotencyKey = null;
        if (harborProfileBundleId) harborProfileBundleId.value = profileDraft.bundleId;
        if (harborProfileMode) harborProfileMode.value = profileDraft.mode;
        if (harborProfileModeWarning) {
          harborProfileModeWarning.className = profileDraft.mode === "enforce"
            ? "obs-note" : "obs-note hidden";
        }
        if (harborProfileEditorFacts) {
          harborProfileEditorFacts.innerHTML = renderProfileEditorFacts(data);
        }
        renderProfileRulesBuilder();
        renderProfileValidation();
        setProfileSaveEnabled();
      })
      .catch(function () {
        if (!isCurrentGeneration(gen) || profileDraft.projectId !== projectId) return;
        setProfileSaveEnabled();
      });
  }

  // On a version conflict the draft is kept; only the expectedVersion is
  // refreshed so the admin can compare against the latest server state.
  function reloadProfileVersionForConflict(projectId, gen) {
    fetchJSON("/api/v1/harbor/projects/" + encodeURIComponent(String(projectId)) + "/policy")
      .then(function (data) {
        if (!isCurrentGeneration(gen) || profileDraft.projectId !== projectId) return;
        if (data.profile && data.profile.configVersion != null) {
          profileDraft.expectedVersion = data.profile.configVersion;
        }
        if (harborProfileOperationStatus) {
          harborProfileOperationStatus.innerHTML = renderOperationStatus({
            status: "blocked", operationType: "set-project-policy-profile",
            error: {
              code: "policy_config_conflict",
              message: "Version conflict — your draft was kept. Compare against the latest version and resubmit.",
            },
          });
        }
      })
      .catch(function () {
        if (!isCurrentGeneration(gen) || profileDraft.projectId !== projectId) return;
        setProfileSaveEnabled();
      });
  }

  function refreshHarborInventory() {
    if (!harborInventoryOperationStatus) return;
    if (!adminTokenHas()) {
      harborInventoryOperationStatus.innerHTML =
        '<div class="error-state"><p>Connect the admin token first.</p></div>';
      return;
    }
    if (!harborInventoryMeta.inventoryRefreshEnabled ||
        !isValidHarborOrigin(harborInventoryMeta.harborOrigin)) {
      harborInventoryOperationStatus.innerHTML =
        '<div class="error-state"><p>Inventory refresh is unavailable: ' +
        "the server capability metadata is missing or invalid.</p></div>";
      return;
    }
    if (harborInventoryRefresh) harborInventoryRefresh.disabled = true;
    var payload = {
      operationType: "sync-harbor-inventory",
      target: { kind: "harborRegistry", uri: harborInventoryMeta.harborOrigin },
      request: {},
    };
    var key = harborInventoryDraft.idempotencyKey || generateIdempotencyKey();
    harborInventoryDraft.idempotencyKey = key;
    submitOperation(payload, { idempotencyKey: key }).then(function (result) {
      harborInventoryDraft.idempotencyKey = null;
      trackOperation(result.operation, harborInventoryOperationStatus, {
        onDone: function () {
          if (harborInventoryRefresh) harborInventoryRefresh.disabled = false;
          loadHarborProjects(harborProjectSearch ? harborProjectSearch.value.trim() : null);
        },
      });
    }).catch(function (err) {
      // Uncertain network outcome — reuse the same key on Retry until the
      // form (or the underlying capability) actually changes.
      harborInventoryDraft.idempotencyKey = key;
      if (harborInventoryRefresh) harborInventoryRefresh.disabled = false;
      harborInventoryOperationStatus.innerHTML =
        '<div class="error-state"><p>' + escHtml(err.message) + "</p>" +
        (err.code ? "<p>Code: <code>" + escHtml(err.code) + "</code></p>" : "") + "</div>";
    });
  }

  var overrideDraft = {
    repositoryId: null, repositoryUri: null, projectId: null,
    projectBase: null, override: null, effective: null,
    reason: "", ruleOverrides: [], additionalRules: [],
    expectedVersion: 0, idempotencyKey: null, hasOverride: false,
    deleteConfirmed: false, deleteIdempotencyKey: null,
  };
  var _overridePolling = null;

  function resetOverrideDeleteConfirmation() {
    overrideDraft.deleteConfirmed = false;
    overrideDraft.deleteIdempotencyKey = null;
    if (harborOverrideDeleteNote) harborOverrideDeleteNote.className = "obs-note hidden";
    if (harborOverrideDelete) {
      harborOverrideDelete.textContent = "Delete override";
    }
  }

  function openRepositoryOverrideEditor(repositoryId, repositoryUri) {
    var gen = nextUiGeneration();
    if (_overridePolling) _overridePolling.stop();
    overrideDraft = {
      repositoryId: repositoryId, repositoryUri: repositoryUri, projectId: null,
      projectBase: null, override: null, effective: null,
      reason: "", ruleOverrides: [], additionalRules: [],
      expectedVersion: 0, idempotencyKey: null, hasOverride: false,
      deleteConfirmed: false, deleteIdempotencyKey: null, loaded: false,
    };
    if (harborProjectsList) harborProjectsList.className = "hidden";
    if (harborRepositoriesPanel) harborRepositoriesPanel.className = "hidden";
    if (harborManagementPanel) harborManagementPanel.className = "hidden";
    if (harborProfileEditorPanel) harborProfileEditorPanel.className = "hidden";
    if (harborRepositoryOverridePanel) harborRepositoryOverridePanel.className = "";
    if (harborRepositoryOverrideTitle) {
      harborRepositoryOverrideTitle.textContent = "Repository Override — " + (repositoryUri || repositoryId);
    }
    if (harborRepositoryOverrideOperationStatus) harborRepositoryOverrideOperationStatus.innerHTML = "";
    if (harborOverrideValidation) harborOverrideValidation.innerHTML = "";
    if (harborOverrideReason) harborOverrideReason.value = "";
    resetOverrideDeleteConfirmation();
    setOverrideButtonsDisabled(true);
    renderOverrideAreas();

    fetchJSON("/api/v1/harbor/repositories/" + encodeURIComponent(String(repositoryId)) + "/policy")
      .then(function (data) {
        if (!isCurrentGeneration(gen) || overrideDraft.repositoryId !== repositoryId) return;
        overrideDraft.projectBase = data.projectBase;
        overrideDraft.override = data.override;
        overrideDraft.effective = data.effective;
        overrideDraft.loaded = true;
        if (data.override) {
          overrideDraft.hasOverride = true;
          overrideDraft.expectedVersion = data.override.configVersion;
          overrideDraft.reason = data.override.reason || "";
          overrideDraft.ruleOverrides = (data.override.ruleOverrides || []).map(function (item) {
            return {
              ruleId: item.ruleId,
              rule: normalizeRuleForForm(item.rule),
              baseRule: findBaseRule(item.ruleId),
            };
          });
          overrideDraft.additionalRules = (data.override.additionalRules || []).map(normalizeRuleForForm);
        } else {
          overrideDraft.hasOverride = false;
          overrideDraft.expectedVersion = 0;
        }
        renderOverrideAreas();
        if (harborOverrideReason) harborOverrideReason.value = overrideDraft.reason;
        renderOverrideBuilders();
        renderOverrideValidation();
        setOverrideButtonsDisabled(false);
      })
      .catch(function (err) {
        if (!isCurrentGeneration(gen)) return;
        setOverrideButtonsDisabled(true);
        renderOverrideError(err);
      });
  }

  function setOverrideButtonsDisabled(disabled) {
    if (harborOverrideSave) harborOverrideSave.disabled = disabled;
    if (harborOverrideDelete) harborOverrideDelete.disabled = disabled;
  }

  function findBaseRule(ruleId) {
    var base = overrideDraft.projectBase || {};
    var rules = base.rules || [];
    for (var i = 0; i < rules.length; i++) {
      if (rules[i].id === ruleId) return rules[i];
    }
    return null;
  }

  function renderOverrideAreas() {
    renderOverrideBase();
    renderOverrideOverride();
    renderOverrideEffective();
  }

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

  function renderOverrideBase() {
    if (!harborRepositoryOverrideBase) return;
    var base = overrideDraft.projectBase;
    var html = "<h3>Project Base</h3>";
    if (!base) {
      html += '<p class="obs-note">Loading&hellip;</p>';
    } else {
      html += "<dl>";
      html += "<dt>Bundle</dt><dd><code>" + escHtml(base.bundleId) + "</code> " +
        badge(base.mode || "unknown", base.mode === "enforce" ? "warning" : "info") + "</dd>";
      html += "<dt>Config Version</dt><dd><code>" + escHtml(String(base.configVersion)) + "</code></dd>";
      if (base.digest) html += "<dt>Digest</dt><dd><code>" + escHtml(base.digest) + "</code></dd>";
      html += "<dt>Rules</dt><dd>" + renderRuleList("base", base.rules) + "</dd>";
      html += "</dl>";
    }
    harborRepositoryOverrideBase.innerHTML = html;
  }

  function renderOverrideOverride() {
    if (!harborRepositoryOverrideOverride) return;
    var ov = overrideDraft.override;
    var html = "<h3>Override</h3>";
    if (!overrideDraft.hasOverride) {
      html += '<p class="obs-note">Inherits project policy &mdash; no override configured.</p>';
    } else if (!ov) {
      html += '<p class="obs-note">Loading&hellip;</p>';
    } else {
      html += "<dl>";
      html += "<dt>Config Version</dt><dd><code>" + escHtml(String(ov.configVersion)) + "</code></dd>";
      if (ov.digest) html += "<dt>Digest</dt><dd><code>" + escHtml(ov.digest) + "</code></dd>";
      if (ov.reason) html += "<dt>Reason</dt><dd>" + escHtml(ov.reason) + "</dd>";
      html += "<dt>Replacements</dt><dd>";
      (ov.ruleOverrides || []).forEach(function (item) {
        html += '<p><code>' + escHtml(item.ruleId) + "</code> → " +
          badge(item.rule.kind, "info") + " " + escHtml(item.rule.predicateType || "") + "</p>";
      });
      html += "</dd>";
      html += "<dt>Additional Rules</dt><dd>" + renderRuleList("additional", ov.additionalRules) + "</dd>";
      html += "</dl>";
    }
    harborRepositoryOverrideOverride.innerHTML = html;
  }

  function renderOverrideEffective() {
    if (!harborRepositoryOverrideEffective) return;
    var ef = overrideDraft.effective;
    var html = "<h3>Effective</h3>";
    if (!ef) {
      html += '<p class="obs-note">Loading&hellip;</p>';
    } else {
      html += "<dl>";
      html += "<dt>Bundle</dt><dd><code>" + escHtml(ef.bundleId) + "</code> " +
        badge(ef.mode || "unknown", ef.mode === "enforce" ? "warning" : "info") + "</dd>";
      if (ef.digest) html += "<dt>Digest</dt><dd><code>" + escHtml(ef.digest) + "</code></dd>";
      html += "<dt>Rules</dt><dd>" + renderRuleList("effective", ef.rules) + "</dd>";
      html += "</dl>";
    }
    harborRepositoryOverrideEffective.innerHTML = html;
  }

  function renderOverrideBuilders() {
    if (harborOverrideReplacementsBuilder) {
      var baseRules = (overrideDraft.projectBase && overrideDraft.projectBase.rules) || [];
      if (!baseRules.length) {
        harborOverrideReplacementsBuilder.innerHTML =
          '<p class="obs-note">The project has no base rules to replace.</p>';
      } else {
        var sel = '<div class="form-field"><label>Replace a base rule</label><select id="harbor-override-add-replacement">' +
          '<option value="">Choose a base rule&hellip;</option>' +
          baseRules.map(function (r) {
            return '<option value="' + escHtml(r.id) + '">' + escHtml(r.id) + " (" + escHtml(r.kind) + ")</option>";
          }).join("") + '</select>' +
          '<div class="form-actions"><button type="button" class="btn" id="harbor-override-add-replacement-btn">Add replacement</button></div></div>';
        harborOverrideReplacementsBuilder.innerHTML = sel + '<div id="harbor-override-replacements-list"></div>';
      }
      var list = harborOverrideReplacementsBuilder.querySelector("#harbor-override-replacements-list");
      if (list) {
        var html = "";
        overrideDraft.ruleOverrides.forEach(function (item, idx) {
          html += renderRuleEditor(item.rule, {
            index: idx, namePrefix: "override.ruleOverrides." + idx,
            baseRule: item.baseRule,
          });
        });
        list.innerHTML = html;
      }
    }
    if (harborOverrideAdditionalBuilder) {
      var addHtml = "";
      overrideDraft.additionalRules.forEach(function (rule, idx) {
        addHtml += renderRuleEditor(rule, {
          index: idx, namePrefix: "override.additionalRules." + idx,
        });
      });
      harborOverrideAdditionalBuilder.innerHTML = addHtml;
    }
  }

  function overrideReadFromDom() {
    if (!harborOverrideReplacementsBuilder) return;
    var replacements = [];
    overrideDraft.ruleOverrides.forEach(function (item, idx) {
      var kind = "predicate";
      var kindSel = harborOverrideReplacementsBuilder.querySelector('[data-rule-kind="' + idx + '"]');
      if (kindSel && kindSel.value) kind = kindSel.value;
      var parsed = emptyRuleForKind(kind);
      ruleKindFields(kind).forEach(function (f) {
        var el = harborOverrideReplacementsBuilder.querySelector(
          '[data-rule-field="override.ruleOverrides.' + idx + '.' + f + '"]');
        if (el && el.value !== undefined) parsed[f] = el.value;
      });
      // The replacement rule id stays fixed to the base rule id.
      parsed.id = item.ruleId;
      replacements.push({ ruleId: item.ruleId, rule: parsed, baseRule: item.baseRule });
    });
    overrideDraft.ruleOverrides = replacements;

    var additional = [];
    if (harborOverrideAdditionalBuilder) {
      overrideDraft.additionalRules.forEach(function (rule, idx) {
        var kind = "predicate";
        var kindSel = harborOverrideAdditionalBuilder.querySelector('[data-rule-kind="' + idx + '"]');
        if (kindSel && kindSel.value) kind = kindSel.value;
        var parsed = emptyRuleForKind(kind);
        ruleKindFields(kind).forEach(function (f) {
          var el = harborOverrideAdditionalBuilder.querySelector(
            '[data-rule-field="override.additionalRules.' + idx + '.' + f + '"]');
          if (el && el.value !== undefined) parsed[f] = el.value;
        });
        additional.push(parsed);
      });
    }
    overrideDraft.additionalRules = additional;
  }

  // Structured client validation for the Override form.  render and submit
  // reuse the SAME result; any error blocks submission (R9).  Additional rule
  // IDs are checked against the FULL Project base IDs too.
  function validateOverrideClient() {
    var errors = [];
    var baseIds = {};
    var base = overrideDraft.projectBase || {};
    (base.rules || []).forEach(function (r) { baseIds[r.id] = true; });
    var replacementIds = {};
    overrideDraft.ruleOverrides.forEach(function (item) {
      if (replacementIds[item.ruleId]) errors.push("Duplicate replacement rule: " + item.ruleId);
      replacementIds[item.ruleId] = true;
      if (baseIds[item.ruleId] !== true) {
        errors.push("Replacement rule " + item.ruleId + " is not a Project base rule.");
      }
      var rErrors = validateRulesClient([item.rule]);
      if (item.rule && item.rule.id !== item.ruleId) {
        errors.push("Replacement rule ID must stay fixed to " + item.ruleId);
      }
      rErrors.forEach(function (e) { errors.push("Replacement " + item.ruleId + ": " + e); });
    });
    var addIds = {};
    overrideDraft.additionalRules.forEach(function (rule) {
      if (baseIds[rule.id]) errors.push("Additional rule ID collides with a Project base rule: " + rule.id);
      if (replacementIds[rule.id]) errors.push("Additional rule collides with a replacement rule: " + rule.id);
      if (addIds[rule.id]) errors.push("Duplicate additional rule ID: " + rule.id);
      addIds[rule.id] = true;
      validateRulesClient([rule]).forEach(function (e) { errors.push("Additional: " + e); });
    });
    var reason = harborOverrideReason ? harborOverrideReason.value : overrideDraft.reason;
    if (typeof reason !== "string" || !reason.trim()) {
      errors.push("A reason is required for the override.");
    }
    if (typeof reason === "string" && reason.length > 512) {
      errors.push("Reason exceeds 512 characters.");
    }
    return errors;
  }

  function renderOverrideValidation() {
    if (!harborOverrideValidation) return;
    var errors = validateOverrideClient();
    var html = "";
    if (errors.length) {
      html = '<div class="validation-box">' + errors.map(function (e) {
        return "<p>" + escHtml(e) + "</p>";
      }).join("") + "</div>";
    }
    harborOverrideValidation.innerHTML = html;
  }

  function overrideMarkChanged() {
    overrideDraft.idempotencyKey = null;
    renderOverrideValidation();
  }

  function saveOverride() {
    if (!harborRepositoryOverrideOperationStatus) return;
    if (!adminTokenHas()) {
      harborRepositoryOverrideOperationStatus.innerHTML =
        '<div class="error-state"><p>Connect the admin token first.</p></div>';
      return;
    }
    if (!overrideDraft.loaded) {
      harborRepositoryOverrideOperationStatus.innerHTML =
        '<div class="error-state"><p>The repository policy facts are still loading.</p></div>';
      return;
    }
    overrideReadFromDom();
    if (harborOverrideReason) overrideDraft.reason = harborOverrideReason.value.trim();
    renderOverrideValidation();

    // R9: any client validation error (including an empty override) blocks
    // submission — never send a malformed override to the server.
    var errors = validateOverrideClient();
    if (errors.length) {
      if (harborOverrideValidation) {
        harborOverrideValidation.innerHTML = '<div class="validation-box">' +
          errors.map(function (e) { return "<p>" + escHtml(e) + "</p>"; }).join("") + "</div>";
      }
      return;
    }

    var submitGen = _uiGeneration;
    var submitRepositoryId = overrideDraft.repositoryId;
    var submitRepositoryUri = overrideDraft.repositoryUri;
    var submitExpectedVersion = overrideDraft.expectedVersion;
    setOverrideButtonsDisabled(true);
    var payload = {
      operationType: "set-repository-policy-override",
      target: { kind: "ociRepository", uri: submitRepositoryUri },
      request: {
        repositoryId: submitRepositoryId,
        inherit: true,
        ruleOverrides: overrideDraft.ruleOverrides.map(function (item) {
          return { ruleId: item.ruleId, rule: ruleToSubmit(item.rule) };
        }),
        additionalRules: serializeRulesForSubmit(overrideDraft.additionalRules),
        reason: overrideDraft.reason,
        expectedVersion: submitExpectedVersion,
      },
    };
    var key = overrideDraft.idempotencyKey || generateIdempotencyKey();
    overrideDraft.idempotencyKey = key;
    submitOperation(payload, { idempotencyKey: key }).then(function (result) {
      overrideDraft.idempotencyKey = null;
      _overridePolling = trackOperation(result.operation, harborRepositoryOverrideOperationStatus, {
        onDone: function (op) {
          if (!isCurrentGeneration(submitGen) || overrideDraft.repositoryId !== submitRepositoryId) {
            return;
          }
          // Terminal state cleanup (R8): re-arm buttons and reload the
          // authoritative server state (succeeded / failed / blocked).
          setOverrideButtonsDisabled(false);
          resetOverrideDeleteConfirmation();
          if (op.status === "succeeded") {
            openRepositoryOverrideEditor(submitRepositoryId, submitRepositoryUri);
          } else if (op.error && op.error.code === "policy_config_conflict") {
            reloadOverrideForConflict(submitRepositoryId, submitGen);
          }
        },
        onTimeout: function () {
          if (!isCurrentGeneration(submitGen)) return;
          setOverrideButtonsDisabled(false);
        },
      });
    }).catch(function (err) {
      // Uncertain network outcome — the stored key is reused on Retry.
      if (!isCurrentGeneration(submitGen)) return;
      setOverrideButtonsDisabled(false);
      resetOverrideDeleteConfirmation();
      harborRepositoryOverrideOperationStatus.innerHTML =
        '<div class="error-state"><p>' + escHtml(err.message) + "</p>" +
        (err.code ? "<p>Code: <code>" + escHtml(err.code) + "</code></p>" : "") + "</div>";
    });
  }

  function reloadOverrideForConflict(repositoryId, gen) {
    fetchJSON("/api/v1/harbor/repositories/" + encodeURIComponent(String(repositoryId)) + "/policy")
      .then(function (data) {
        if (!isCurrentGeneration(gen) || overrideDraft.repositoryId !== repositoryId) return;
        if (data.override && data.override.configVersion != null) {
          overrideDraft.expectedVersion = data.override.configVersion;
        }
        if (harborRepositoryOverrideOperationStatus) {
          harborRepositoryOverrideOperationStatus.innerHTML = renderOperationStatus({
            status: "blocked", operationType: "set-repository-policy-override",
            error: {
              code: "policy_config_conflict",
              message: "Version conflict — your draft was kept. Compare against the latest version and resubmit.",
            },
          });
        }
      })
      .catch(function () {
        if (!isCurrentGeneration(gen) || overrideDraft.repositoryId !== repositoryId) return;
        setOverrideButtonsDisabled(false);
      });
  }

  function deleteOverride() {
    if (!harborRepositoryOverrideOperationStatus) return;
    if (!adminTokenHas()) {
      harborRepositoryOverrideOperationStatus.innerHTML =
        '<div class="error-state"><p>Connect the admin token first.</p></div>';
      return;
    }
    if (!overrideDraft.hasOverride) {
      harborRepositoryOverrideOperationStatus.innerHTML =
        '<div class="error-state"><p>This repository has no override to delete.</p></div>';
      return;
    }
    // Two-stage confirmation: the first click only arms the confirmation and
    // never POSTs.  Only a second explicit click with the armed state POSTs.
    if (!overrideDraft.deleteConfirmed) {
      overrideDraft.deleteConfirmed = true;
      if (harborOverrideDeleteNote) harborOverrideDeleteNote.className = "obs-note";
      if (harborOverrideDelete) {
        harborOverrideDelete.textContent = "Confirm delete override";
      }
      harborRepositoryOverrideOperationStatus.innerHTML =
        '<div class="operation-status"><p class="obs-note">Please review the ' +
        'delete note above and click "Confirm delete override" again to ' +
        'submit the deletion.</p></div>';
      return;
    }

    if (harborOverrideDelete) harborOverrideDelete.disabled = true;
    if (harborOverrideSave) harborOverrideSave.disabled = true;
    var payload = {
      operationType: "delete-repository-policy-override",
      target: { kind: "ociRepository", uri: overrideDraft.repositoryUri },
      request: {
        repositoryId: overrideDraft.repositoryId,
        expectedVersion: overrideDraft.expectedVersion,
      },
    };
    var key = overrideDraft.deleteIdempotencyKey || generateIdempotencyKey();
    overrideDraft.deleteIdempotencyKey = key;
    submitOperation(payload, { idempotencyKey: key }).then(function (result) {
      overrideDraft.deleteIdempotencyKey = null;
      _overridePolling = trackOperation(result.operation, harborRepositoryOverrideOperationStatus, {
        onDone: function () {
          if (harborOverrideDelete) harborOverrideDelete.disabled = false;
          if (harborOverrideSave) harborOverrideSave.disabled = false;
          openRepositoryOverrideEditor(overrideDraft.repositoryId, overrideDraft.repositoryUri);
        },
      });
    }).catch(function (err) {
      // Uncertain network outcome — keep the key for Retry and disarm the
      // confirmation so a later click goes through the two-stage flow again.
      overrideDraft.deleteIdempotencyKey = key;
      resetOverrideDeleteConfirmation();
      if (harborOverrideDelete) harborOverrideDelete.disabled = false;
      if (harborOverrideSave) harborOverrideSave.disabled = false;
      harborRepositoryOverrideOperationStatus.innerHTML =
        '<div class="error-state"><p>' + escHtml(err.message) + "</p>" +
        (err.code ? "<p>Code: <code>" + escHtml(err.code) + "</code></p>" : "") + "</div>";
    });
  }

  function renderOverrideError(err) {
    if (harborRepositoryOverrideOperationStatus) {
      harborRepositoryOverrideOperationStatus.innerHTML =
        '<div class="error-state"><p>' + escHtml(err.message) + "</p>" +
        (err.code ? "<p>Code: <code>" + escHtml(err.code) + "</code></p>" : "") + "</div>";
    }
  }

  function showHarborProjectsTop() {
    if (_managementPolling) _managementPolling.stop();
    if (_profilePolling) _profilePolling.stop();
    if (_overridePolling) _overridePolling.stop();
    hideHarborSubPanels();
    if (harborManagementPanel) harborManagementPanel.className = "hidden";
    if (harborProfileEditorPanel) harborProfileEditorPanel.className = "hidden";
    if (harborRepositoryOverridePanel) harborRepositoryOverridePanel.className = "hidden";
    if (harborProjectsList) harborProjectsList.className = "card-list";
  }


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

  function shortDigest(digest) {
    if (typeof digest !== "string") return "";
    if (digest.indexOf("sha256:") === 0) {
      return digest.slice(0, 19) + "\u2026";
    }
    return digest.slice(0, 12) + "\u2026";
  }

  function renderPolicyMetaPlaceholder() {
    return (
      '<div class="detail-card"><h3>Policy Assignment</h3>' +
      '<p class="obs-note">Policy is assigned per managed Harbor Project. ' +
      "Open a managed Project and configure its default Profile, or a " +
      "Repository Override for a sparse rule-level exception.</p>" +
      '<p class="obs-note">Observe only &mdash; decisions never trigger automatic promotion.</p>' +
      "</div>"
    );
  }

  function renderPolicyMeta(bundle) {
    if (!policyMeta) return "";
    policyMeta.innerHTML = renderPolicyMetaPlaceholder();
    return policyMeta.innerHTML;
  }

  function policyDecisionBadge(decision) {
    var cls = "default";
    if (decision === "allow") cls = "success";
    if (decision === "deny") cls = "danger";
    if (decision === "needs_approval") cls = "warning";
    if (decision === "unknown") cls = "warning";
    return badge(decision, cls);
  }

  function policyDecisionCopy(decision) {
    var copy = {
      allow: "Observed allow",
      deny: "Observed deny",
      needs_approval: "Needs approval",
      unknown: "Cannot determine",
    };
    return copy[decision] || "Unknown";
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
      harborVisibilityBadge: harborVisibilityBadge,
      harborLastSyncBadge: harborLastSyncBadge,
      renderHarborLastSync: renderHarborLastSync,
      renderHarborProjects: renderHarborProjects,
      renderHarborRepositories: renderHarborRepositories,
      renderHarborRepositoryDetail: renderHarborRepositoryDetail,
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
      isValidHarborProjectId: isValidHarborProjectId,
      isValidHarborRepositoryId: isValidHarborRepositoryId,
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
      renderHarborManagementSummary: renderHarborManagementSummary,
      renderHarborPolicySummary: renderHarborPolicySummary,
      // Phase G4 event-flow entry points (test-mode only).  These are the
      // real production functions — the persistent DOM event harness drives
      // the actual save/load/submit flows instead of copying any logic.
      adminFetchJSON: adminFetchJSON,
      loadHarborProjects: loadHarborProjects,
      refreshHarborInventory: refreshHarborInventory,
      openHarborProjectManagement: openHarborProjectManagement,
      submitHarborManagement: submitHarborManagement,
      openHarborProfileEditor: openHarborProfileEditor,
      saveProfile: saveProfile,
      openRepositoryOverrideEditor: openRepositoryOverrideEditor,
      saveOverride: saveOverride,
      deleteOverride: deleteOverride,
      isValidHarborOrigin: isValidHarborOrigin,
      isValidHarborProjectPrefix: isValidHarborProjectPrefix,
      validateProfileClient: validateProfileClient,
      validateOverrideClient: validateOverrideClient,
      // Phase G5 — Artifact Evidence Completion UI helpers (pure + render +
      // real event-flow entry points).
      isValidArtifactId: isValidArtifactId,
      G5_OPERATION_TYPES: G5_OPERATION_TYPES,
      G5_OPERATION_LABELS: G5_OPERATION_LABELS,
      G5_GAP_LABELS: G5_GAP_LABELS,
      g5ReasonCopy: g5ReasonCopy,
      g5GapStatusLabel: g5GapStatusLabel,
      g5GapStatusBadgeClass: g5GapStatusBadgeClass,
      validateEligibilitySnapshot: validateEligibilitySnapshot,
      renderEvidenceIdentity: renderEvidenceIdentity,
      renderEvidenceScope: renderEvidenceScope,
      renderEvidenceGaps: renderEvidenceGaps,
      renderEvidenceOperations: renderEvidenceOperations,
      renderEvidenceOperationAction: renderEvidenceOperationAction,
      buildEvidenceCompletionPayload: buildEvidenceCompletionPayload,
      openArtifactEvidenceCompletion: openArtifactEvidenceCompletion,
      backToArtifactsList: backToArtifactsList,
      submitEvidenceCompletionOperation: submitEvidenceCompletionOperation,
      refreshEvidenceAdminState: refreshEvidenceAdminState,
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
