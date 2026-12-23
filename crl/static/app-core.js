/**
 * CRL Core UI — pure presentation helpers.
 *
 * Loaded before app.js; contains only DOM-free escaping, formatting, badge,
 * signature-label, and Operation presentation helpers.
 */
(function (root) {
  "use strict";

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

  var OP_SELF_LINK_RE = /^\/api\/v1\/operations\/op-[0-9a-f]{64}$/;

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

  function evidenceLevelClass(level) {
    return { L0: "default", L1: "info", L2: "info", L3: "success" }[level] || "default";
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

  function shortDigest(digest) {
    if (typeof digest !== "string") return "";
    if (digest.indexOf("sha256:") === 0) {
      return digest.slice(0, 19) + "\u2026";
    }
    return digest.slice(0, 12) + "\u2026";
  }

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

  var ARTIFACT_ID_RE = /^art-[0-9a-f]{64}$/;
  var G5_SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
  var OPERATION_ID_RE = /^op-[0-9a-f]{64}$/;

  function isValidArtifactId(id) {
    return typeof id === "string" && ARTIFACT_ID_RE.test(id);
  }

  function isValidOperationId(id) {
    return typeof id === "string" && OPERATION_ID_RE.test(id);
  }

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
    return null;
  }

  function applicationLabel(slug) {
    return slug === "default" ? "Default (system)" : (slug || "");
  }

  function isSimpleApplicationSlug(slug) {
    return typeof slug === "string" &&
      /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(slug);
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

  root.CRLAppCore = {
    safeExternalUrl: safeExternalUrl,
    escHtml: escHtml,
    extLink: extLink,
    formatBytes: formatBytes,
    badge: badge,
    signatureProfileLabel: signatureProfileLabel,
    signatureBadgeClass: signatureBadgeClass,
    signatureBadge: signatureBadge,
    isOperationTerminal: isOperationTerminal,
    isOperationActive: isOperationActive,
    validateOperationSelfLink: validateOperationSelfLink,
    operationStatusBadgeClass: operationStatusBadgeClass,
    operationStatusLabel: operationStatusLabel,
    operationErrorCopy: operationErrorCopy,
    G5_OPERATION_TYPES: G5_OPERATION_TYPES,
    G5_OPERATION_LABELS: G5_OPERATION_LABELS,
    G5_GAP_LABELS: G5_GAP_LABELS,
    G5_GAP_STATUSES: G5_GAP_STATUSES,
    g5ReasonCopy: g5ReasonCopy,
    g5GapStatusLabel: g5GapStatusLabel,
    g5GapStatusBadgeClass: g5GapStatusBadgeClass,
    g5ValidStatusCounts: g5ValidStatusCounts,
    g5StatusCountsHtml: g5StatusCountsHtml,
    g5AttestationReasonCopy: g5AttestationReasonCopy,
    crlObservationSummary: crlObservationSummary,
    crlObservationAttestationLine: crlObservationAttestationLine,
    crlObservationAttestationCopy: crlObservationAttestationCopy,
    evidenceLevelClass: evidenceLevelClass,
    pathStatusClass: pathStatusClass,
    statusBadgeClassEvidence: statusBadgeClassEvidence,
    statusBadgeClassTrust: statusBadgeClassTrust,
    _predicateLabel: _predicateLabel,
    linkStatusBadgeClass: linkStatusBadgeClass,
    linkSourceLabel: linkSourceLabel,
    shortDigest: shortDigest,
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
    isValidArtifactId: isValidArtifactId,
    isValidOperationId: isValidOperationId,
    validateEligibilitySnapshot: validateEligibilitySnapshot,
    applicationLabel: applicationLabel,
    isSimpleApplicationSlug: isSimpleApplicationSlug,
    managementErrorText: managementErrorText,
    aebItemStatusLabel: aebItemStatusLabel,
    aebStepStatusLabel: aebStepStatusLabel,
    aebBatchStatusLabel: aebBatchStatusLabel,
    aebBatchReasonCopy: aebBatchReasonCopy,
    policyDecisionBadge: policyDecisionBadge,
    policyDecisionCopy: policyDecisionCopy,
  };
})(typeof window !== "undefined" ? window : globalThis);
