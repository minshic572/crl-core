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

  // Phase G5: Artifact Evidence Completion panel.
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
    if (typeof refreshPevActionState === "function") {
      refreshPevActionState();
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

  // Stable, human-readable explanations for the server error codes that an
  // Operation can surface.  The server error.code is always shown; this is
  // only ever presentation copy, never a client-side decision.
  function operationErrorCopy(code) {
    var copy = {
      operation_type_disabled:
        "This operation type is not enabled in the server configuration.",
      idempotency_conflict:
        "The same idempotency key was reused with a different request.",
      target_not_allowed:
        "The target repository is not in the authoritative scope.",
      admin_token_required:
        "An admin token is required. Connect with the admin token bar.",
      admin_token_invalid:
        "The admin token is incorrect or its scope was denied.",
      bad_request:
        "The request was rejected by the server. Check the form values.",
      operations_disabled:
        "Operations are disabled for this deployment configuration.",
      invalid_application_slug:
        "Application names must be 1-128 characters: a letter or digit " +
        "followed by letters, digits, dot, underscore or hyphen.",
      application_exists:
        "An application with this slug already exists.",
      application_not_found:
        "The application no longer exists.",
      application_reserved:
        "The application name 'default' is reserved for the system.",
      repository_not_found:
        "The repository is not in the authoritative scope.",
      invalid_repository_status:
        "Repository status must be active or inactive.",
      repository_inactive:
        "The repository is inactive; new Tier 1/2 work is rejected until " +
        "it is reactivated.",
      operation_in_progress:
        "A non-management operation affects this target. Wait for it to " +
        "finish and retry.",
      invalid_idempotency_key:
        "An explicit Idempotency-Key is required.",
      unsupported_media_type:
        "The request must use Content-Type application/json.",
      request_too_large:
        "The request body is too large.",
      database_unavailable:
        "The platform database is temporarily unavailable. Retry shortly.",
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
    var seen = Object.create(null);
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

  function applicationLabel(slug) {
    return slug === "default" ? "Default (system)" : (slug || "");
  }

  function isSimpleApplicationSlug(slug) {
    return typeof slug === "string" &&
      /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(slug);
  }

  function setStatusLine(el, message, kind) {
    if (!el) return;
    el.textContent = message || "";
    el.className = "status-line" + (kind ? " status-line-" + kind : "");
  }

  function managementErrorText(err) {
    if (!err) return "The request failed.";
    var code = err.code || "";
    var copy = code ? operationErrorCopy(code) : null;
    var head = [];
    if (code) head.push(code);
    if (err.status) head.push("HTTP " + err.status);
    var detail = copy || err.message || "The request failed.";
    return head.length ? head.join(" \u00b7 ") + " \u2014 " + detail : detail;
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
    "verify-upstream": "Verify upstream origin",
  };

  var G5_GAP_LABELS = {
    crlSbomObservation: "CRL SBOM observation",
    crlVulnerabilityObservation: "CRL vulnerability observation",
    crlObservationAttestation: "CRL observation manifest signature",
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
      "The target repository is not in the authoritative scope.",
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
    "not_applicable", "invalid", "stale", "mixed", "unverified",
    "not_covered", "unknown",
  ];

  var G5_STATUS_COUNT_KEYS = [
    "verified", "rejected", "execution_error", "unknown", "not_covered",
    "unverified",
  ];
  var G5_STATUS_COUNT_UNIT =
    "状态条目计数：external 槽、manifest 槽、当前成员行各计 1（非已验证证据身份数）";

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
      mixed: "Mixed",
      unverified: "Unverified",
      not_covered: "Not covered",
      unknown: "Unknown",
    };
    return copy[status] || "Unknown";
  }

  function g5GapStatusBadgeClass(status) {
    if (status === "verified" || status === "available") return "success";
    if (status === "rejected") return "danger";
    if (status === "execution_error" || status === "invalid" ||
        status === "stale" || status === "unverified" ||
        status === "mixed") return "warning";
    return "default";
  }

  function g5ValidStatusCounts(value) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      return null;
    }
    var keys = Object.keys(value);
    if (keys.length !== G5_STATUS_COUNT_KEYS.length) return null;
    var counts = {};
    var total = 0;
    for (var i = 0; i < G5_STATUS_COUNT_KEYS.length; i++) {
      var key = G5_STATUS_COUNT_KEYS[i];
      if (!Object.prototype.hasOwnProperty.call(value, key)) return null;
      var count = value[key];
      if (typeof count !== "number" || !isFinite(count) ||
          Math.floor(count) !== count || count < 0) {
        return null;
      }
      counts[key] = count;
      total += count;
    }
    return { counts: counts, empty: total === 0 };
  }

  function g5StatusCountsHtml(counts) {
    var parts = [];
    for (var i = 0; i < G5_STATUS_COUNT_KEYS.length; i++) {
      var key = G5_STATUS_COUNT_KEYS[i];
      if (counts[key] > 0) parts.push(String(counts[key]) + " " + key);
    }
    return '<span class="g5-status-counts" data-g5-status-counts="1">' +
      escHtml(parts.join(" / ")) + "</span>" +
      ' <span class="g5-status-counts-unit" ' +
      'data-g5-status-counts-unit="1">' +
      escHtml(G5_STATUS_COUNT_UNIT) + "</span>";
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
    var seen = Object.create(null);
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
    if (artifactEvidencePerEvidence) artifactEvidencePerEvidence.innerHTML = "";
    if (artifactEvidenceOperations) artifactEvidenceOperations.innerHTML = "";
    if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
  }

  function openArtifactEvidenceCompletion(artifactId) {
    var gen = nextEligibilityGeneration();
    clearEvidenceSubmit();
    releasePevMaterial();
    stopPevPolling();
    pevNotice = null;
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
    if (artifactEvidencePerEvidence) {
      artifactEvidencePerEvidence.innerHTML =
        '<div class="empty-state"><p>Loading&hellip;</p></div>';
    }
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
    releasePevMaterial();
    stopPevPolling();
    pevNotice = null;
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
    if (shapeError && shapeError !== "scope is invalid") {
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
    renderPerEvidenceVerification(data.perEvidenceGap);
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
    if (!scope || typeof scope !== "object" || Array.isArray(scope)) {
      artifactEvidenceScope.innerHTML =
        '<div class="error-state"><p>Scope data is invalid.</p></div>';
      return;
    }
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
      var rawStatus = (gap && typeof gap.status === "string")
        ? gap.status : "unknown";
      var recognized = G5_GAP_STATUSES.indexOf(rawStatus) !== -1;
      var status = recognized ? rawStatus : "unknown";
      html += "<dt>" + escHtml(G5_GAP_LABELS[key]) +
        '</dt><dd data-g5-gap-key="' + escHtml(key) + '">';
      html += badge(g5GapStatusLabel(status), g5GapStatusBadgeClass(status));
      if (!recognized) {
        html += ' <span class="g5-gap-unrecognized" ' +
          'data-g5-gap-unrecognized="1">' + escHtml(rawStatus) + "</span>";
      }
      if (status === "mixed") {
        html += ' <span class="g5-gap-warning" data-g5-gap-warning="1">' +
          "Verified and non-verified evidence coexist.</span>";
      }
      if (key === "crlObservationAttestation" && gap &&
          gap.observationsComplete === false) {
        html += ' <span class="obs-note">Observations incomplete — ' +
          "run the SBOM and vulnerability operations first</span>";
      }
      if (key === "crlObservationAttestation" && gap &&
          typeof gap.reasonCode === "string" && gap.reasonCode) {
        var reasonCopy = g5AttestationReasonCopy(gap.reasonCode);
        if (reasonCopy) {
          html += ' <small class="obs-note" data-g5-gap-reason="' +
            escHtml(gap.reasonCode) + '">' + escHtml(reasonCopy) + "</small>";
        }
      }
      html += "</dd>";
    });
    html += "</dl>";
    artifactEvidenceGaps.innerHTML = html;
  }

  var PEV_STATUS_VALUES = [
    "verified", "rejected", "execution_error", "unverified", "unknown",
    "missing", "not_covered", "pending",
  ];
  var PEV_HEX64_RE = /^[0-9a-f]{64}$/;

  function validatePerEvidenceGap(gap) {
    if (!gap || typeof gap !== "object" || Array.isArray(gap)) {
      return "Per-evidence verification data is unavailable or invalid.";
    }
    if (!gap.manifest || typeof gap.manifest !== "object" ||
        Array.isArray(gap.manifest)) {
      return "Per-evidence verification data is unavailable or invalid.";
    }
    if (!gap.members || typeof gap.members !== "object" ||
        Array.isArray(gap.members) || !Array.isArray(gap.members.items)) {
      return "Per-evidence verification data is unavailable or invalid.";
    }
    if (!gap.evidence || typeof gap.evidence !== "object" ||
        Array.isArray(gap.evidence) || !Array.isArray(gap.evidence.items)) {
      return "Per-evidence verification data is unavailable or invalid.";
    }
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

  function pevDigestHtml(value, kind, nullText) {
    if (value === null || value === undefined) return pevText(value, nullText);
    if (typeof value !== "string") return pevText(value, nullText);
    if (!PEV_HEX64_RE.test(value)) return escHtml(value);
    var html = '<code class="break-all pev-digest" data-pev-digest="' +
      escHtml(value) + '">' + escHtml(value) + "</code>";
    html += ' <span class="pev-copy" role="button" tabindex="0" ' +
      'data-pev-copy-ref="' + escHtml(kind) + '" data-pev-copy="' +
      escHtml(value) + '" aria-label="Copy ' + escHtml(kind) + '">Copy</span>';
    return html;
  }

  function pevField(label, field, valueHtml) {
    return "<dt>" + escHtml(label) + '</dt><dd data-pev-field="' +
      escHtml(field) + '">' + valueHtml + "</dd>";
  }

  function pevBasisHtml(value) {
    if (value === true) return "true (可用)";
    if (value === false) {
      return 'false <span class="pev-basis-unavailable" ' +
        'data-pev-basis-unavailable="1">当前 basis 不可用</span>';
    }
    return pevText(value);
  }

  // ---- Phase 4B: single-evidence manual verification controls -----------
  //
  // One explicit user click drives one material GET followed by at most one
  // POST /api/v1/operations.  All network state, the idempotency key and the
  // exact serialized body live only in page memory.  Nothing is ever written
  // to storage, the URL, the DOM or the console; the Admin Token stays in the
  // existing memory/sessionStorage session.

  var PEV_BUNDLE_MEDIA_TYPE =
    "application/vnd.dev.sigstore.bundle.v0.3+json";
  var PEV_MANIFEST_PREDICATE =
    "https://cyberresilience.local/attestations/crl-observation-manifest/v1";
  var PEV_CRL_MEMBER_PREDICATES = [
    "https://cyclonedx.org/bom",
    "https://cosign.sigstore.dev/attestation/vuln/v1",
  ];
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
  var PEV_CONFIRMED_STATUSES = {
    queued: true,
    running: true,
    succeeded: true,
    failed: true,
    blocked: true,
    cancelled: true,
  };
  var PEV_MANIFEST_ACTIVE_STATUSES = { queued: true, running: true };
  var PEV_MATERIAL_MAX_BYTES = 25165824;
  var PEV_OP_ID_RE = /^op-[0-9a-f]{64}$/;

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
    413: { request_too_large: true },
    415: { unsupported_media_type: true },
    503: {
      admin_token_required: true,
      operations_disabled: true,
      operation_type_disabled: true,
    },
  };

  var pevTokenEpoch = 0;
  var pevSubmission = null;
  var pevMaterialInflight = null;
  var pevMaterialSeq = 0;
  var pevConfirmations = [];
  var pevNotice = null;
  var pevPollTimer = null;
  var pevPollRecord = null;
  var pevPollAttempt = 0;
  var PEV_POLL_INTERVAL_MS = 1000;
  var PEV_POLL_MAX_ATTEMPTS = 20;

  function pevPlainObject(value) {
    return !!value && typeof value === "object" && !Array.isArray(value);
  }

  function pevOwn(object, key) {
    return !!object && Object.prototype.hasOwnProperty.call(object, key);
  }

  function pevOwnValue(object, key) {
    return pevOwn(object, key) ? object[key] : undefined;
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

  function pevGenericErrorText() {
    return "The request could not be completed. " +
      "Please retry or check the operation records.";
  }

  function pevErrorNoticeText(code) {
    var copy = typeof code === "string"
      ? pevOwnValue(PEV_ERROR_COPY, code) : undefined;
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
    if (status === "verified") {
      return { kind: "reverify", text: "Re-verify" };
    }
    if (status === "rejected" || status === "execution_error") {
      return { kind: "retry", text: "Retry" };
    }
    return { kind: "verify", text: "Verify" };
  }

  function pevPageLockReason() {
    if (pevSubmission) {
      if (pevSubmission.state === "uncertain") {
        return "submission unresolved";
      }
      return "request in progress";
    }
    if (pevMaterialInflight) return "request in progress";
    return null;
  }

  function pevEvaluateAction(box, index, item, gap, data) {
    if (box === "evidence" && item &&
        item.producer === "crl-observation") {
      return { omit: true };
    }
    var status = (item && typeof item.status === "string")
      ? item.status : null;
    var label = pevActionLabelForStatus(status);
    var evidenceId = item ? item.evidenceId : null;
    if (typeof evidenceId !== "string" || evidenceId.length === 0) {
      return {
        omit: false, hasControl: false, evidenceId: null,
        labelKind: label.kind, buttonText: label.text,
        disabled: true, reason: "evidence not linked",
      };
    }
    function disabled(reason) {
      return {
        omit: false, hasControl: true, evidenceId: evidenceId,
        labelKind: label.kind, buttonText: label.text,
        disabled: true, reason: reason,
      };
    }
    if (box === "member") {
      if (typeof item.producerId !== "string" ||
          item.producerId !== "crl-observation" ||
          typeof item.predicateType !== "string" ||
          PEV_CRL_MEMBER_PREDICATES.indexOf(item.predicateType) === -1) {
        return disabled("route unavailable");
      }
    } else {
      if (typeof item.producer !== "string" ||
          item.producer.length === 0 ||
          typeof item.predicateType !== "string" ||
          item.predicateType.length === 0) {
        return disabled("route unavailable");
      }
      if (item.predicateType === PEV_MANIFEST_PREDICATE ||
          PEV_SUPPORTED_EXTERNAL_PREDICATES.indexOf(
            item.predicateType) === -1) {
        return disabled("unsupported route");
      }
    }
    var lock = pevPageLockReason();
    if (lock) return disabled(lock);
    if (!adminTokenHas()) return disabled("Admin Token required");
    var evidence = gap && gap.evidence;
    if (!pevPlainObject(evidence) || evidence.basisAvailable !== true) {
      return disabled("current basis unavailable");
    }
    var scope = data && data.scope;
    if (!pevPlainObject(scope) || scope.effective !== true) {
      return disabled("repository not in scope");
    }
    if (status === null) return disabled("status unavailable");
    if (status === "missing") return disabled("status missing");
    if (status !== "verified" &&
        !pevOwnTrue(PEV_EXECUTABLE_STATUSES, status)) {
      return disabled("unrecognized status");
    }
    if (box === "member") {
      var manifest = (gap && gap.manifest) || {};
      if (pevOwnTrue(PEV_MANIFEST_ACTIVE_STATUSES,
                     manifest.currentAttemptStatus)) {
        return disabled("manifest verification active (artifact-level)");
      }
      if (!pevHex64(manifest.signatureObjectSha256) ||
          !pevHex64(manifest.setDigest)) {
        return disabled("no usable signed manifest object");
      }
    }
    return {
      omit: false, hasControl: true, evidenceId: evidenceId,
      labelKind: label.kind, buttonText: label.text,
      disabled: false, reason: null,
    };
  }

  function pevActionBlockHtml(box, index, item, gap, data) {
    var evaluation = pevEvaluateAction(box, index, item, gap, data);
    if (evaluation.omit) return "";
    var html = '<div class="pev-action" data-pev-action-box="' +
      escHtml(box) + '" data-pev-action-index="' + index + '">';
    if (evaluation.hasControl) {
      html += '<span class="btn pev-action-btn" role="button" ' +
        'tabindex="0" data-pev-action="' +
        escHtml(box + ":" + index) + '" ' +
        'data-pev-action-label="' + escHtml(evaluation.labelKind) + '" ' +
        'data-pev-action-target="' + escHtml(evaluation.evidenceId) + '" ' +
        'aria-disabled="' + (evaluation.disabled ? "true" : "false") +
        '">' + escHtml(evaluation.buttonText) + "</span>";
    }
    if (evaluation.reason) {
      html += '<span class="pev-action-reason" data-pev-action-reason="1">' +
        escHtml(evaluation.reason) + "</span>";
    }
    html += "</div>";
    return html;
  }

  function pevLookupRow(gap, box, index) {
    if (!gap || !pevPlainObject(gap)) return null;
    var group = box === "member" ? gap.members : gap.evidence;
    if (!group || !Array.isArray(group.items)) return null;
    var raw = group.items[index];
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
    return raw;
  }

  function pevCurrentArtifactId() {
    var art = eligibilityDraft.data && eligibilityDraft.data.artifact;
    return art && typeof art.id === "string" ? art.id : null;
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
      html += '<span class="btn pev-retry-btn" role="button" ' +
        'tabindex="0" data-pev-action-retry="1" aria-disabled="' +
        (retryDisabled ? "true" : "false") +
        '">Retry original request</span>';
      if (retryDisabled) {
        html += '<span class="pev-action-reason" ' +
          'data-pev-action-reason="1">Admin Token required</span>';
      }
      html += ' <span class="btn pev-discard-btn" role="button" ' +
        'tabindex="0" data-pev-action-discard="1">Discard</span>';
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
    if (!artifactEvidencePerEvidence) return;
    if (!eligibilityDraft.artifactId || !eligibilityDraft.data) return;
    renderPerEvidenceVerification(eligibilityDraft.data.perEvidenceGap);
  }

  function releasePevMaterial() {
    pevMaterialInflight = null;
  }

  function stopPevPolling() {
    if (pevPollTimer) {
      clearTimeout(pevPollTimer);
      pevPollTimer = null;
    }
    pevPollRecord = null;
    pevPollAttempt = 0;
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

  function pevMaterialIsCurrent(record) {
    return pevMaterialInflight === record &&
      record.tokenEpoch === pevTokenEpoch &&
      eligibilityDraft.generation === record.generation &&
      eligibilityDraft.artifactId === record.artifactId;
  }

  function pevFinishMaterialFailure(record, notice) {
    if (pevMaterialInflight === record) pevMaterialInflight = null;
    if (!notice) return;
    if (eligibilityDraft.artifactId === record.artifactId &&
        eligibilityDraft.generation === record.generation &&
        pevTokenEpoch === record.tokenEpoch &&
        eligibilityDraft.data) {
      pevNotice = notice;
      refreshPevActionState();
    }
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

  function pevSerializeOperationBody(body) {
    var hooks = (typeof window !== "undefined" &&
      window.__CRL_TEST_HOOKS__) ? window.__CRL_TEST_HOOKS__ : null;
    if (hooks && typeof hooks.serializeOperationBody === "function") {
      return hooks.serializeOperationBody(body);
    }
    return JSON.stringify(body);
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

  function pevIsPreEnqueueRejection(status, code) {
    if (typeof code !== "string") return false;
    if (!pevOwn(PEV_PRE_ENQUEUE_REJECTIONS, status)) return false;
    var allowed = pevOwnValue(PEV_PRE_ENQUEUE_REJECTIONS, status);
    return pevOwnTrue(allowed, code);
  }

  function pevUpsertConfirmation(artifactId, evidenceId, id, status) {
    var next = [];
    pevConfirmations.forEach(function (entry) {
      if (entry.artifactId === artifactId &&
          entry.evidenceId === evidenceId) return;
      next.push(entry);
    });
    next.push({
      artifactId: artifactId,
      evidenceId: evidenceId,
      id: id,
      status: status,
    });
    while (next.length > 8) next.shift();
    pevConfirmations = next;
  }

  function pevRefreshAfterConfirm(record, pollAttempt) {
    var attempt = typeof pollAttempt === "number" ? pollAttempt : 0;
    var artifactId = record.artifactId;
    var generation = record.generation;
    var tokenEpoch = record.tokenEpoch;
    fetchJSON("/api/v1/artifacts/" + encodeURIComponent(String(artifactId)) +
              "/operation-eligibility")
      .then(function (data) {
        if (eligibilityDraft.artifactId !== artifactId) return;
        if (eligibilityDraft.generation !== generation) return;
        if (pevTokenEpoch !== tokenEpoch) return;
        if (validateEligibilitySnapshot(data)) return;
        eligibilityDraft.data = data;
        renderEvidenceCompletionPanel(data);
        var manifest = (data.perEvidenceGap &&
          data.perEvidenceGap.manifest) || {};
        if (pevOwnTrue(PEV_MANIFEST_ACTIVE_STATUSES,
                       manifest.currentAttemptStatus)) {
          if (attempt < PEV_POLL_MAX_ATTEMPTS) {
            stopPevPolling();
            pevPollRecord = record;
            pevPollAttempt = attempt + 1;
            pevPollTimer = setTimeout(function () {
              pevPollTimer = null;
              if (pevPollRecord !== record) return;
              pevRefreshAfterConfirm(record, pevPollAttempt);
            }, PEV_POLL_INTERVAL_MS);
          } else {
            stopPevPolling();
            pevNotice = {
              kind: "info",
              message: "Verification is still running. Refresh or reopen " +
                "this panel to see the result.",
            };
            refreshPevActionState();
          }
        } else {
          stopPevPolling();
        }
      })
      .catch(function () {
        if (eligibilityDraft.artifactId !== artifactId) return;
        if (eligibilityDraft.generation !== generation) return;
        if (pevTokenEpoch !== tokenEpoch) return;
        stopPevPolling();
        pevNotice = {
          kind: "info",
          message: "Could not refresh verification status. Reopen this " +
            "panel to check the result.",
        };
        refreshPevActionState();
      });
  }

  function pevOnConfirmed(record, operation) {
    if (pevSubmission === record) pevSubmission = null;
    record.key = null;
    record.body = null;
    pevUpsertConfirmation(
      record.artifactId, record.evidenceId, operation.id, operation.status);
    var samePanel = eligibilityDraft.artifactId === record.artifactId &&
      eligibilityDraft.generation === record.generation &&
      pevTokenEpoch === record.tokenEpoch &&
      !!eligibilityDraft.data;
    if (!samePanel) return;
    pevNotice = null;
    refreshPevActionState();
    pevRefreshAfterConfirm(record);
  }

  function pevOnUncertain(record) {
    record.state = "uncertain";
    record.hadUncertain = true;
    record.firstPost = false;
    var samePanel = eligibilityDraft.artifactId === record.artifactId &&
      eligibilityDraft.generation === record.generation &&
      pevTokenEpoch === record.tokenEpoch &&
      !!eligibilityDraft.data;
    if (samePanel) refreshPevActionState();
  }

  function pevOnRejectedPreEnqueue(record, code) {
    if (pevSubmission === record) pevSubmission = null;
    record.key = null;
    record.body = null;
    var samePanel = eligibilityDraft.artifactId === record.artifactId &&
      eligibilityDraft.generation === record.generation &&
      pevTokenEpoch === record.tokenEpoch &&
      !!eligibilityDraft.data;
    if (!samePanel) return;
    pevNotice = { kind: "rejected", message: pevErrorNoticeText(code) };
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
        return { status: status, text: read.text };
      });
    }).then(function (resp) {
      if (pevSubmission !== record) return;
      if (resp.status >= 200 && resp.status < 300) {
        var obj = pevParseJsonObject(resp.text);
        if (obj && pevConfirmationValid(obj, record.target)) {
          pevOnConfirmed(record, obj);
        } else {
          pevOnUncertain(record);
        }
        return;
      }
      var errObj = pevParseJsonObject(resp.text);
      var code = (errObj && pevPlainObject(errObj.error) &&
        typeof errObj.error.code === "string")
        ? errObj.error.code : null;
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

  function startPevAction(box, index) {
    if (!eligibilityDraft.data || !eligibilityDraft.artifactId) return;
    if (pevSubmission || pevMaterialInflight) return;
    stopPevPolling();
    var data = eligibilityDraft.data;
    var gap = data.perEvidenceGap;
    var artifact = data.artifact;
    var item = pevLookupRow(gap, box, index);
    if (!item) return;
    var evaluation = pevEvaluateAction(box, index, item, gap, data);
    if (evaluation.omit || !evaluation.hasControl || evaluation.disabled) {
      return;
    }
    if (!artifact || typeof artifact.id !== "string" ||
        typeof artifact.repositoryUri !== "string" ||
        typeof artifact.digest !== "string" ||
        typeof item.evidenceId !== "string" ||
        typeof item.statementSha256 !== "string" ||
        typeof item.predicateType !== "string") {
      pevNotice = { kind: "stale", message: "material incompatible/stale" };
      refreshPevActionState();
      return;
    }
    pevMaterialSeq += 1;
    var record = {
      seq: pevMaterialSeq,
      tokenEpoch: pevTokenEpoch,
      generation: eligibilityDraft.generation,
      artifactId: artifact.id,
      repositoryUri: artifact.repositoryUri,
      artifactDigest: artifact.digest,
      evidenceId: item.evidenceId,
      statementSha256: item.statementSha256,
      predicateType: item.predicateType,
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
      headers: { "X-CRL-Admin-Token": token },
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
    }).then(function (res) {
      if (!pevMaterialIsCurrent(record)) {
        pevCancelResponseBody(res);
        throw { stale: true };
      }
      var status = Number(res && res.status);
      return pevReadBoundedResponse(res).then(function (read) {
        if (!pevMaterialIsCurrent(record)) throw { stale: true };
        return { status: status, text: read.text };
      });
    }).then(function (resp) {
      if (!pevMaterialIsCurrent(record)) return;
      if (resp.status !== 200) {
        var errObj = pevParseJsonObject(resp.text);
        var code = (errObj && pevPlainObject(errObj.error) &&
          typeof errObj.error.code === "string")
          ? errObj.error.code : null;
        pevFinishMaterialFailure(record, {
          kind: "error",
          message: pevErrorNoticeText(code),
        });
        return;
      }
      var material = pevParseJsonObject(resp.text);
      if (!material) {
        pevFinishMaterialFailure(record, {
          kind: "error", message: pevGenericErrorText(),
        });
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
        pevFinishMaterialFailure(record, {
          kind: "error", message: pevGenericErrorText(),
        });
        return;
      }
      var currentData = eligibilityDraft.data;
      var currentArt = currentData && currentData.artifact;
      var currentGap = currentData && currentData.perEvidenceGap;
      var currentItem = pevLookupRow(currentGap, record.box, record.index);
      if (!currentArt ||
          currentArt.id !== record.artifactId ||
          currentArt.repositoryUri !== record.repositoryUri ||
          currentArt.digest !== record.artifactDigest ||
          !currentItem ||
          currentItem.evidenceId !== record.evidenceId ||
          currentItem.statementSha256 !== record.statementSha256 ||
          currentItem.predicateType !== record.predicateType) {
        pevFinishMaterialFailure(record, {
          kind: "stale", message: "material incompatible/stale",
        });
        return;
      }
      var expectedTarget = pevExpectedTarget(currentArt, record);
      if (!pevTargetMatches(material.target, expectedTarget)) {
        pevFinishMaterialFailure(record, {
          kind: "stale", message: "material incompatible/stale",
        });
        return;
      }
      var sanitized = pevSanitizeRequest(material, record, currentArt);
      if (!sanitized) {
        pevFinishMaterialFailure(record, {
          kind: "error",
          message: "Material response was invalid; nothing was submitted.",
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
        pevFinishMaterialFailure(record, {
          kind: "error", message: pevGenericErrorText(),
        });
        return;
      }
      var byteLength = pevUtf8ByteLength(bodyText);
      if (byteLength < 0 || byteLength > PEV_MATERIAL_MAX_BYTES) {
        pevFinishMaterialFailure(record, {
          kind: "error",
          message: "The request is too large to submit.",
        });
        return;
      }
      pevMaterialInflight = null;
      var key;
      try {
        key = generateIdempotencyKey();
      } catch (e) {
        pevNotice = { kind: "error", message: pevGenericErrorText() };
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
        generation: eligibilityDraft.generation,
        tokenEpoch: pevTokenEpoch,
        seq: nextSubmitSeq(),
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
      pevFinishMaterialFailure(record, {
        kind: "error", message: pevGenericErrorText(),
      });
    });
  }

  function retryPevUncertain() {
    if (!pevSubmission || pevSubmission.state !== "uncertain") return;
    if (!adminTokenHas()) return;
    if (!eligibilityDraft.data ||
        eligibilityDraft.artifactId !== pevSubmission.artifactId) return;
    pevSubmission.generation = eligibilityDraft.generation;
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
    var retry = drillDownClosest(
      e && e.target, artifactEvidencePerEvidence, "data-pev-action-retry");
    if (retry) {
      if (e && e.preventDefault) e.preventDefault();
      retryPevUncertain();
      return;
    }
    var discard = drillDownClosest(
      e && e.target, artifactEvidencePerEvidence, "data-pev-action-discard");
    if (discard) {
      if (e && e.preventDefault) e.preventDefault();
      discardPevUncertain();
      return;
    }
    var btn = drillDownClosest(
      e && e.target, artifactEvidencePerEvidence, "data-pev-action");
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
    var attrs = ["data-pev-action-retry", "data-pev-action-discard",
                 "data-pev-action"];
    for (var i = 0; i < attrs.length; i += 1) {
      var found = drillDownClosest(
        e.target, artifactEvidencePerEvidence, attrs[i]);
      if (found) { target = found; break; }
    }
    if (!target) return;
    if (e.preventDefault) e.preventDefault();
    handlePerEvidenceActionClick({ target: target });
  }

  function pevDebugState() {
    return {
      pendingState: pevSubmission ? pevSubmission.state : null,
      pendingUncertain: !!(pevSubmission &&
        pevSubmission.state === "uncertain"),
      pendingKeyPresent: !!(pevSubmission &&
        typeof pevSubmission.key === "string" &&
        pevSubmission.key.length > 0),
      pendingBodyPresent: !!(pevSubmission &&
        typeof pevSubmission.body === "string" &&
        pevSubmission.body.length > 0),
      materialState: pevMaterialInflight ? "inflight" : "idle",
      tokenEpoch: pevTokenEpoch,
      confirmationSummary: pevConfirmations.map(function (entry) {
        return {
          artifactId: entry.artifactId,
          evidenceId: entry.evidenceId,
          id: entry.id,
          status: entry.status,
        };
      }),
    };
  }

  function renderPerEvidenceVerification(gap) {
    if (!artifactEvidencePerEvidence) return;
    var shapeError = validatePerEvidenceGap(gap);
    if (shapeError) {
      artifactEvidencePerEvidence.innerHTML =
        '<div class="error-state pev-unavailable" data-pev-state="unavailable">' +
        "<p>" + escHtml(shapeError) + "</p></div>";
      return;
    }
    var manifest = gap.manifest;
    var members = gap.members;
    var evidence = gap.evidence;
    var html = '<div class="pev-block" data-pev-block="1">';
    html += '<p class="obs-note">Read-only per-evidence verification projection.</p>';

    html += '<h5>Manifest slot</h5><dl data-pev-group="manifest">';
    html += pevField("status", "manifest.status",
      pevStatusHtml(manifest.status));
    html += '<dt>Members verified</dt><dd data-pev-members-verified="1">' +
      pevText(manifest.memberVerifiedCount) + " / " +
      pevText(manifest.memberCount) + "</dd>";
    html += "</dl>";
    var manifestAdvanced = "";
    manifestAdvanced += pevField("currentAttemptId", "manifest.currentAttemptId",
      pevText(manifest.currentAttemptId));
    manifestAdvanced += pevField("currentAttemptStatus",
      "manifest.currentAttemptStatus",
      pevText(manifest.currentAttemptStatus));
    manifestAdvanced += pevField("signatureObjectSha256",
      "manifest.signatureObjectSha256",
      pevDigestHtml(manifest.signatureObjectSha256,
        "manifest.signatureObjectSha256"));
    manifestAdvanced += pevField("setDigest", "manifest.setDigest",
      pevDigestHtml(manifest.setDigest, "manifest.setDigest"));
    manifestAdvanced += pevField("setDigestVersion", "manifest.setDigestVersion",
      pevText(manifest.setDigestVersion));
    manifestAdvanced += pevField("memberCount", "manifest.memberCount",
      pevText(manifest.memberCount));
    manifestAdvanced += pevField("memberVerifiedCount",
      "manifest.memberVerifiedCount",
      pevText(manifest.memberVerifiedCount));
    manifestAdvanced += pevField("denominator", "manifest.denominator",
      pevText(manifest.denominator));
    html += '<details class="pev-advanced" data-pev-advanced="manifest">' +
      '<summary>Advanced details</summary><dl data-pev-group="manifest-advanced">' +
      manifestAdvanced + "</dl></details>";

    html += '<h5>Members</h5><dl data-pev-group="members-summary">';
    html += pevField("total", "members.total", pevText(members.total));
    html += pevField("denominator", "members.denominator",
      pevText(members.denominator));
    html += "</dl>";
    var memberItems = members.items;
    if (memberItems.length === 0) {
      html += '<p class="pev-empty" data-pev-empty="members">空集合：' +
        "members.items 为空（共 " + pevText(members.total) + " 个成员）</p>";
    } else {
      if (typeof members.total === "number" &&
          memberItems.length < members.total) {
        html += '<p class="pev-paging" data-pev-paging="members">已显示 ' +
          pevText(memberItems.length) + " / 共 " +
          pevText(members.total) + "</p>";
      }
      memberItems.forEach(function (rawItem, index) {
        var item = (rawItem && typeof rawItem === "object" &&
          !Array.isArray(rawItem)) ? rawItem : {};
        var prefix = "members.items[" + index + "].";
        html += '<details class="pev-row" open data-pev-row="member" ' +
          'data-pev-row-index="' + index + '"><summary>Member ' +
          (index + 1) + "</summary><dl>";
        html += pevField("status", prefix + "status",
          pevStatusHtml(item.status));
        html += pevField("predicateType", prefix + "predicateType",
          pevText(item.predicateType));
        html += pevField("verifiedAt", prefix + "verifiedAt",
          pevText(item.verifiedAt));
        html += pevField("observedAt", prefix + "observedAt",
          pevText(item.observedAt));
        html += pevField("errorCode", prefix + "errorCode",
          pevText(item.errorCode));
        html += "</dl></details>";
        var memberAdvanced = "";
        memberAdvanced += pevField("producerId", prefix + "producerId",
          pevText(item.producerId));
        memberAdvanced += pevField("statementSha256", prefix + "statementSha256",
          pevDigestHtml(item.statementSha256, prefix + "statementSha256"));
        memberAdvanced += pevField("evidenceId", prefix + "evidenceId",
          pevText(item.evidenceId, "未关联"));
        html += '<details class="pev-advanced" data-pev-advanced="member:' +
          index + '"><summary>Advanced details</summary><dl>' +
          memberAdvanced + "</dl></details>";
        html += pevActionBlockHtml(
          "member", index, item, gap, eligibilityDraft.data);
      });
    }

    var evidenceItems = [];
    evidence.items.forEach(function (rawItem, index) {
      if (rawItem && typeof rawItem === "object" &&
          !Array.isArray(rawItem) && rawItem.producer === "crl-observation") {
        return;
      }
      evidenceItems.push({ item: rawItem, index: index });
    });
    var hiddenCrlObservationCount =
      evidence.items.length - evidenceItems.length;
    html += "<h5>External evidence</h5>";
    if (hiddenCrlObservationCount > 0) {
      html += '<p class="obs-note" data-pev-external-hidden="' +
        pevText(hiddenCrlObservationCount) + '">' +
        "Showing " + pevText(evidenceItems.length) +
        " non-CRL external candidate(s); " +
        pevText(hiddenCrlObservationCount) +
        " CRL observation candidate(s) are hidden here and listed under " +
        "Members (candidateCount includes both).</p>";
    }
    if (evidenceItems.length === 0) {
      var emptyEvidenceText = evidence.items.length === 0
        ? "空集合：evidence.items 为空（共 " +
          pevText(evidence.candidateCount) + " 个候选）"
        : "当前没有非 CRL 外部证据。";
      html += '<p class="pev-empty" data-pev-empty="evidence">' +
        emptyEvidenceText + "</p>";
    } else {
      evidenceItems.forEach(function (entry, position) {
        var rawItem = entry.item;
        var index = entry.index;
        var item = (rawItem && typeof rawItem === "object" &&
          !Array.isArray(rawItem)) ? rawItem : {};
        var prefix = "evidence.items[" + index + "].";
        html += '<details class="pev-row" open data-pev-row="evidence" ' +
          'data-pev-row-index="' + index + '"><summary>Evidence ' +
          (position + 1) + "</summary><dl>";
        html += pevField("status", prefix + "status",
          pevStatusHtml(item.status));
        html += pevField("predicateType", prefix + "predicateType",
          pevText(item.predicateType));
        html += pevField("producer", prefix + "producer",
          pevText(item.producer));
        html += pevField("statementSha256", prefix + "statementSha256",
          pevDigestHtml(item.statementSha256, prefix + "statementSha256"));
        html += pevField("signatureObjectSha256",
          prefix + "signatureObjectSha256",
          pevDigestHtml(
            item.signatureObjectSha256, prefix + "signatureObjectSha256"));
        html += pevField("attemptScope", prefix + "attemptScope",
          pevText(item.attemptScope));
        html += pevField("kind", prefix + "kind", pevText(item.kind));
        html += pevField("currentAttemptId", prefix + "currentAttemptId",
          pevText(item.currentAttemptId));
        html += pevField("verifiedAt", prefix + "verifiedAt",
          pevText(item.verifiedAt));
        html += pevField("observedAt", prefix + "observedAt",
          pevText(item.observedAt));
        html += pevField("evidenceId", prefix + "evidenceId",
          pevText(item.evidenceId, "未关联"));
        html += pevField("errorCode", prefix + "errorCode",
          pevText(item.errorCode));
        html += pevField("setDigest", prefix + "setDigest",
          pevDigestHtml(item.setDigest, prefix + "setDigest"));
        html += "</dl></details>";
        html += pevActionBlockHtml(
          "evidence", index, item, gap, eligibilityDraft.data);
      });
    }

    if (evidence.basisAvailable === false) {
      html += '<p class="pev-basis-note" data-pev-basis-note="unavailable">' +
        "当前 basis 不可用 (basisAvailable=false)</p>";
    }
    html += '<details class="pev-advanced" data-pev-advanced="summary">' +
      '<summary>Summary (advanced)</summary><dl data-pev-group="summary">';
    html += pevField("basisAvailable", "evidence.basisAvailable",
      pevBasisHtml(evidence.basisAvailable));
    html += pevField("candidateCount (incl. CRL observations)",
      "evidence.candidateCount", pevText(evidence.candidateCount));
    html += pevField("verifiedEvidenceCount",
      "evidence.verifiedEvidenceCount",
      pevText(evidence.verifiedEvidenceCount));
    html += pevField("verifiedEvidenceSetDigest",
      "evidence.verifiedEvidenceSetDigest",
      pevDigestHtml(evidence.verifiedEvidenceSetDigest,
        "evidence.verifiedEvidenceSetDigest"));
    html += pevField("verifiedEvidenceSetDigestVersion",
      "evidence.verifiedEvidenceSetDigestVersion",
      pevText(evidence.verifiedEvidenceSetDigestVersion));
    html += pevField("manifestVerifiedCount",
      "evidence.manifestVerifiedCount",
      pevText(evidence.manifestVerifiedCount));
    html += pevField("manifestMemberVerifiedCount",
      "evidence.manifestMemberVerifiedCount",
      pevText(evidence.manifestMemberVerifiedCount, "不适用"));
    html += pevField("manifestMemberCount",
      "evidence.manifestMemberCount",
      pevText(evidence.manifestMemberCount));
    html += pevField("latestVerifiedObservedAt", "latestVerifiedObservedAt",
      pevText(gap.latestVerifiedObservedAt));
    html += pevField("latestObservedAt", "latestObservedAt",
      pevText(gap.latestObservedAt));
    html += "</dl></details>";
    html += pevStatusAreaHtml();
    html += "</div>";
    artifactEvidencePerEvidence.innerHTML = html;
  }

  function pevMarkCopied(el) {
    if (el && typeof el.setAttribute === "function") {
      try {
        el.setAttribute("data-pev-copied", "1");
      } catch (e) { /* non-fatal */ }
    }
  }

  function copyPerEvidenceValue(value, el) {
    if (typeof navigator === "undefined" || !navigator.clipboard ||
        typeof navigator.clipboard.writeText !== "function") {
      return;
    }
    try {
      var result = navigator.clipboard.writeText(value);
      if (result && typeof result.then === "function") {
        result.then(function () { pevMarkCopied(el); }, function () {});
      } else {
        pevMarkCopied(el);
      }
    } catch (e) { /* clipboard unavailable */ }
  }

  function handlePerEvidenceCopyClick(e) {
    if (!artifactEvidencePerEvidence) return;
    var btn = drillDownClosest(
      e && e.target, artifactEvidencePerEvidence, "data-pev-copy");
    if (!btn) return;
    var value = btn.getAttribute("data-pev-copy");
    if (typeof value !== "string" || !value) return;
    if (e && e.preventDefault) e.preventDefault();
    copyPerEvidenceValue(value, btn);
  }

  function handlePerEvidenceCopyKeydown(e) {
    if (!e || !artifactEvidencePerEvidence) return;
    if (e.key !== "Enter" && e.key !== " " && e.key !== "Spacebar") return;
    var btn = drillDownClosest(
      e.target, artifactEvidencePerEvidence, "data-pev-copy");
    if (!btn) return;
    var value = btn.getAttribute("data-pev-copy");
    if (typeof value !== "string" || !value) return;
    if (e.preventDefault) e.preventDefault();
    copyPerEvidenceValue(value, btn);
  }

  function renderEvidenceOperations(data) {
    if (!artifactEvidenceOperations) return;
    var ops = data.operations || [];
    var pendingActionKey = eligibilityDraft.submit
      ? eligibilityDraft.submit.actionKey : null;
    var html = "";
    ops.forEach(function (op) {
      if (op.operationType === "verify-artifact") return;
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
        rowHtml += ' <code>' + escHtml(op.activeOperation.id) + "</code>";
        rowHtml += "</dd>";
      }
      rowHtml += "</dl>";
      rowHtml += renderEvidenceOperationAction(op, pendingActionKey);
      rowHtml += "</div>";
      html += rowHtml;
    });
    html += renderSyncEvidenceAction(data, pendingActionKey);
    artifactEvidenceOperations.innerHTML = html;
  }

  // v0.1 scope-discovery-sync: repository-level "sync external evidence"
  // action.  It is NOT one of the five G5 completion entries (the eligibility
  // snapshot stays exactly five): it re-runs the repository's registry
  // discovery to import newly published external evidence.  Disabled when the
  // repository is not in scope or no Admin Token is connected.
  function renderSyncEvidenceAction(data, pendingActionKey) {
    var scope = (data && data.scope) || {};
    var inScope = scope.effective === true;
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
            inScope ? "success" : "warning") + "</dd></dl>";
    html += '<div class="form-actions">';
    html += '<button type="button" class="btn" data-sync-evidence="1"' +
      (disabled ? " disabled" : "") + ">" + escHtml(label) + "</button>";
    html += "</div></div>";
    return html;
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

  // v0.1 scope-discovery-sync: enqueue one repository-level follow Operation
  // that re-imports external evidence.  A fresh Idempotency-Key is generated
  // for each explicit action; an uncertain-outcome retry reuses the SAME key
  // so the server collapses it to one Operation.  The request body is empty —
  // the server derives adapter/application from the authoritative scope row.
  function submitSyncEvidence() {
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
    if (!data.scope || data.scope.effective !== true) {
      renderEvidenceStatusError("The artifact repository is not in scope.");
      return;
    }
    var actionKey = "sync-evidence";
    if (eligibilityDraft.submit && eligibilityDraft.submit.actionKey === actionKey) {
      return;
    }
    stopEligibilityPolling();
    var seq = nextSubmitSeq();
    var key = eligibilityDraft.idempotencyKeys[actionKey] || generateIdempotencyKey();
    eligibilityDraft.idempotencyKeys[actionKey] = key;
    var submit = {
      seq: seq,
      generation: eligibilityDraft.generation,
      artifactId: art.id,
      operationType: actionKey,
      actionKey: actionKey,
      key: key,
    };
    eligibilityDraft.submit = submit;
    renderEvidenceOperations(data);
    if (artifactEvidenceStatus) artifactEvidenceStatus.innerHTML = "";
    adminFetchJSON("/api/v1/artifacts/" + encodeURIComponent(String(art.id)) +
                   "/sync-evidence", "POST", {}, { idempotencyKey: key })
      .then(function (result) {
        if (!isSubmitCurrent(submit)) return;
        eligibilityDraft.idempotencyKeys[actionKey] = null;
        trackEvidenceCompletionOperation(result.data, submit);
      })
      .catch(function (err) {
        if (!isSubmitCurrent(submit)) return;
        eligibilityDraft.submit = null;
        eligibilityDraft.idempotencyKeys[actionKey] = key;
        renderEvidenceOperations(eligibilityDraft.data);
        var definite = err && typeof err.status === "number" &&
          err.status >= 400 && err.status < 500;
        if (definite) {
          renderEvidenceStatusError(
            operationErrorCopy(err.code) || err.message, err);
        } else {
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
  if (artifactEvidencePerEvidence && artifactEvidencePerEvidence.addEventListener) {
    artifactEvidencePerEvidence.addEventListener("click", handlePerEvidenceCopyClick);
    artifactEvidencePerEvidence.addEventListener("keydown", handlePerEvidenceCopyKeydown);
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

  // Phase G4: event delegation may only consume strictly-validated stable IDs.
  var OPERATION_ID_RE = /^op-[0-9a-f]{64}$/;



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
    var statusCopy = crlObservationAttestationCopy(att.latestStatus);
    var cls = "default";
    if (att.latestStatus === "precise_manifest_verified") {
      cls = "info";
    } else if (att.latestStatus === "signer_rejected" ||
               att.latestStatus === "precise_manifest_rejected") {
      cls = "danger";
    } else if (att.latestStatus === "signer_execution_error" ||
               att.latestStatus === "precise_manifest_execution_error" ||
               att.latestStatus === "precise_manifest_invalid" ||
               att.latestStatus === "stale") {
      cls = "warning";
    }
    var html = "<dt>CRL observation manifest signature</dt><dd>";
    html += badge(statusCopy, cls);
    if (att.signedAt) {
      html += ' <small class="obs-note">signed ' + escHtml(att.signedAt) + "</small>";
    }
    if (att.evidenceManifestSha256 || att.manifestSha256) {
      html += '<br><small class="obs-note">manifest ' +
        escHtml(String(att.manifestSha256 || att.evidenceManifestSha256).slice(0, 12)) +
        "…</small>";
    }
    html += '<br><small class="obs-note">Audit only — not a policy decision</small>';
    html += "</dd>";
    return html;
  }

  function crlObservationAttestationCopy(status) {
    var copies = {
      "precise_manifest_verified":
        "Manifest signed and verified by precise manifest verification",
      "signer_rejected":
        "Manifest signing request rejected by the independent signer",
      "signer_execution_error": "Manifest signing could not execute",
      "precise_manifest_rejected":
        "Manifest signature rejected by precise manifest verification",
      "precise_manifest_execution_error":
        "Precise manifest verification could not execute",
      "precise_manifest_invalid": "Manifest signature object is invalid",
      "stale": "Manifest signature is stale for the current observations",
      "missing": "No current manifest signature",
      "pending": "Manifest signing in progress",
      "rejected": "Manifest signing request rejected by the independent signer",
      "execution_error":
        "Manifest signing or precise verification could not execute",
      "verified_after_sign":
        "Manifest signed and verified by precise manifest verification",
      "verification_failed_after_sign":
        "Manifest signature rejected by precise manifest verification",
      "already_signed":
        "Manifest signed and verified by precise manifest verification",
      "signing_requested": "Manifest signing in progress",
      "signed": "Manifest signed; precise verification not recorded"
    };
    return copies[status] || status || "Unknown";
  }

  function g5AttestationReasonCopy(code) {
    var copies = {
      "signer_rejected":
        "Signer rejected the manifest signing request.",
      "signer_execution_error":
        "Manifest signing could not execute.",
      "verifier_rejected":
        "Precise manifest verification rejected the signature.",
      "precise_manifest_rejected":
        "Precise manifest verification rejected the signature.",
      "verifier_execution_error":
        "Precise manifest verification could not execute.",
      "precise_manifest_execution_error":
        "Precise manifest verification could not execute.",
      "verifier_basis_unavailable":
        "Precise verification basis is unavailable.",
      "attestation_stale":
        "Manifest signature is stale for the current observations.",
      "attestation_invalid":
        "Manifest signature object is invalid.",
      "manifest_object_mismatch":
        "Manifest signature object does not match the current record."
    };
    return copies[code] || "Manifest signature is not current.";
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

  function shortDigest(digest) {
    if (typeof digest !== "string") return "";
    if (digest.indexOf("sha256:") === 0) {
      return digest.slice(0, 19) + "\u2026";
    }
    return digest.slice(0, 12) + "\u2026";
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

  if (typeof window !== "undefined" && window.addEventListener) {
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
