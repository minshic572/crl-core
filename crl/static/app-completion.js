window.createCompletionPage = function (pages, deps) {
  "use strict";

  const {
    adminFetchJSON, adminTokenHas, adminTokenStore, artifactEvidenceGaps,
    artifactEvidenceIdentity, artifactEvidenceOperations, artifactEvidencePanel,
    artifactEvidencePerEvidence, artifactEvidenceStatus,
    artifactEvidenceTitle, artifactOriginPathsPanel, artifactsList, drillDownClosest,
    fetchJSON, generateIdempotencyKey, renderOperationStatusUnknown, submitOperation
  } = deps;

  const {
    G5_GAP_LABELS, G5_GAP_STATUSES, G5_OPERATION_LABELS, G5_OPERATION_TYPES, badge,
    escHtml, g5AttestationReasonCopy, g5GapStatusBadgeClass, g5GapStatusLabel,
    g5ReasonCopy, isOperationTerminal,
    isValidArtifactId, operationErrorCopy, operationStatusBadgeClass,
    operationStatusLabel, validateOperationSelfLink
  } = window.CRLAppCore;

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
  const PEV_TYPES = new Map([
    ["sbom", {label: "SBOM", uri: "https://cyclonedx.org/bom"}],
    ["vuln", {label: "Vulnerability report", uri: "https://cosign.sigstore.dev/attestation/vuln/v1"}],
    ["provenance", {label: G5_GAP_LABELS.slsaProvenance, uri: "https://slsa.dev/provenance/v1"}],
  ]);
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
  var ASSESSMENT_MANIFEST_KEYS = ["sbom", "vuln", "application"];
  var signingLabels = {sbom: "SBOM", vuln: "Vulnerability", application: "Application"};
  function assessmentManifestOk(mf) {
    return assessmentObj(mf) &&
      (mf.inFlight === undefined || (assessmentObj(mf.inFlight) &&
        typeof mf.inFlight.id === "string" && ["queued", "running"].includes(mf.inFlight.status))) &&
      typeof mf.status === "string" && typeof mf.currentness === "string" &&
      typeof mf.source === "string" && assessmentNullableText(mf.verifiedAt) &&
      assessmentNullableText(mf.reason) &&
      (mf.attemptId === undefined || mf.attemptId === null || typeof mf.attemptId === "string");
  }
  function assessmentManifestsOk(manifests) {
    if (!assessmentObj(manifests)) return false;
    var keys = Object.keys(manifests);
    if (keys.length !== ASSESSMENT_MANIFEST_KEYS.length) return false;
    return ASSESSMENT_MANIFEST_KEYS.every(function (k) {
      return Object.prototype.hasOwnProperty.call(manifests, k) &&
        assessmentManifestOk(manifests[k]);
    });
  }
  function assessmentGapsManifestsOk(manifests) {
    if (!assessmentObj(manifests)) return false;
    var keys = Object.keys(manifests);
    if (keys.length !== ASSESSMENT_MANIFEST_KEYS.length) return false;
    return ASSESSMENT_MANIFEST_KEYS.every(function (k) {
      var g = manifests[k];
      return Object.prototype.hasOwnProperty.call(manifests, k) &&
        assessmentObj(g) && typeof g.status === "string";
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
    if (!assessmentObj(gaps) || !gaps.manifests || !gaps.vendor || !gaps.upstream ||
        !gaps.evidence || !gaps.evidence.sbom || !gaps.evidence.vuln) return false;
    return Object.keys(gaps).every(function (k) {
      var g = gaps[k];
      if (k === "manifests") return assessmentGapsManifestsOk(g);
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
    var ev = d.evidence;
    return assessmentObj(ev) && Array.isArray(ev.items) &&
      ev.items.every(function (it) { return assessmentItemOk(it, true); }) &&
      assessmentCountsOk(ev.counts) && typeof ev.candidateCount === "number" &&
      typeof ev.verifiedCount === "number" && ev.truncated === false &&
      ev.items.length <= 100 && ev.candidateCount <= 4096 &&
      assessmentNullableText(ev.latestObservedAt) && assessmentNullableText(ev.latestVerifiedObservedAt) &&
      assessmentMembersOk(d.members) && assessmentActionsOk(d.actions) &&
      assessmentManifestsOk(d.manifests);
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
    return fetch(url, {headers: {"Accept": "application/json", "X-Assessment-Version": "b3-artifact-assessment-v1"}, cache: "no-store", redirect: "error"})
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
  function setAssessmentState(state) {
    if (assessmentReadState && assessmentReadState.signingPoll) {
      assessmentReadState.signingPoll.stop();
    }
    assessmentReadState = state;
  }
  function assessmentCurrent(state) {
    return assessmentReadState === state &&
      assessmentView.artifactId === state.artifactId &&
      assessmentView.generation === state.gen;
  }
  function assessmentClear() {
    [artifactEvidenceIdentity, artifactEvidenceGaps,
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
    if (state.signingPoll) state.signingPoll.stop();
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
      startApplicationGap(state);
      followPendingAttestation(state);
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
      applicationGap: {loading: true, gap: null, error: false},
      unknownSignatures: new Set(),
      compat: null, clearSubmitOnApply: !!seed.clearSubmitOnApply
    };
  }
  function startAssessmentReloadInPlace(oldState, clearSubmit, completedSigningId) {
    if (!assessmentReadState || assessmentReadState !== oldState) return;
    var nextState = newAssessmentState(oldState.artifactId, oldState.gen, {
      slsaItems: oldState.slsaItems,
      provenanceNotice: oldState.provenanceNotice,
      clearSubmitOnApply: clearSubmit
    });
    nextState.completedSigningId = completedSigningId;
    oldState.provenanceGeneration += 1;
    setAssessmentState(nextState);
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
      if (raw.predicateType !== PEV_TYPES.get("provenance").uri) continue;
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
    var status = assessmentObj(snap.scope) && typeof snap.scope.status === "string"
      ? snap.scope.status : "unknown";
    var html = "<h3>Artifact identity</h3><dl>";
    html += "<dt>Repository</dt><dd><code class='break-all'>" +
      escHtml(snap.repositoryUri) + "</code></dd>";
    html += "<dt>Digest</dt><dd><code class='break-all'>" +
      escHtml(snap.digest) + "</code></dd>";
    html += "<dt>Status</dt><dd>" +
      badge(status, status === "active" ? "success" : "warning") + "</dd>";
    html += "</dl>";
    if (status !== "active") {
      html += '<p class="obs-note">Scope is not active; sync external evidence is disabled.</p>';
    }
    artifactEvidenceIdentity.innerHTML = html;
  }
  function renderEvidenceGaps(gaps, applicationGap, state) {
    if (!artifactEvidenceGaps) return;
    if (!assessmentObj(gaps) || !assessmentObj(gaps.evidence) ||
        !assessmentGapsManifestsOk(gaps.manifests) || !assessmentObj(gaps.upstream) ||
        !assessmentObj(gaps.vendor)) {
      artifactEvidenceGaps.innerHTML =
        '<div class="error-state"><p>Gap data is invalid.</p></div>';
      return;
    }
    function entry(key, label, gap) {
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
      if (key !== "upstreamOriginVerification" &&
          gap && typeof gap.reason === "string" && gap.reason) {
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
    function applicationGapEntry() {
      var label = G5_GAP_LABELS.artifactApplicationAnalysis;
      if (!applicationGap || applicationGap.loading) {
        return "<dt>" + escHtml(label) +
          '</dt><dd data-g5-gap-key="artifactApplicationAnalysis">' +
          badge("Loading…", "info") + "</dd>";
      }
      if (applicationGap.error || !applicationGap.gap) {
        var out = "<dt>" + escHtml(label) +
          '</dt><dd data-g5-gap-key="artifactApplicationAnalysis">' +
          badge("Unknown", "default") +
          ' <small class="obs-note" data-g5-gap-reason="application_gap_unavailable">' +
          "Application analysis gap is unavailable.</small></dd>";
        return out;
      }
      return entry(
        "artifactApplicationAnalysis", label, applicationGap.gap);
    }
    var html = "<dl>";
    html += entry("crlSbomObservation", G5_GAP_LABELS.crlSbomObservation, gaps.evidence.sbom);
    html += entry("crlVulnerabilityObservation", G5_GAP_LABELS.crlVulnerabilityObservation, gaps.evidence.vuln);
    if (gaps.evidence.provenance) {
      html += entry("slsaProvenance", G5_GAP_LABELS.slsaProvenance, gaps.evidence.provenance);
    }
    html += applicationGapEntry();
    ASSESSMENT_MANIFEST_KEYS.forEach(function (group) {
      var label = G5_GAP_LABELS.crlObservationAttestation + " (" + signingLabels[group] + ")";
      var flight = state && state.snapshot.manifests[group].inFlight;
      if (!flight) {
        html += entry("crlObservationAttestation", label, gaps.manifests[group]);
        return;
      }
      html += "<dt>" + escHtml(label) + '</dt><dd data-g5-gap-key="crlObservationAttestation">' +
        (state.unknownSignatures.has(flight.id) ? "Signing status unknown. Reopen the panel to refresh."
          : badge(operationStatusLabel(flight.status), "info")) +
        " <code>" + escHtml(flight.id) + "</code></dd>";
    });
    html += entry("upstreamOriginVerification", G5_GAP_LABELS.upstreamOriginVerification, gaps.upstream);
    html += entry("vendorOriginVerification", G5_GAP_LABELS.vendorOriginVerification, gaps.vendor);
    html += "</dl>";
    artifactEvidenceGaps.innerHTML = html;
  }
  function applicationGapRequest(artifactId) {
    return fetch(
      "/api/v1/artifacts/" + encodeURIComponent(String(artifactId)) +
        "/application-analysis-gap",
      {headers: {"Accept": "application/json"}, cache: "no-store", redirect: "error"}
    ).then(function (res) {
      if (!res || !res.ok) return {error: true};
      return res.json().then(
        function (data) { return {data: data}; },
        function () { return {error: true}; });
    }).catch(function () { return {error: true}; });
  }
  function applicationGapOk(data, state) {
    if (!assessmentObj(data) || data.artifactId !== state.artifactId) return false;
    if (data.repositoryUri !== state.snapshot.repositoryUri ||
        data.digest !== state.snapshot.digest) return false;
    if (!assessmentObj(data.gap) || typeof data.gap.status !== "string" ||
        !data.gap.status) return false;
    if (data.gap.counts !== undefined && !assessmentCountsOk(data.gap.counts)) {
      return false;
    }
    if (data.gap.nonVerifiedRefs !== undefined &&
        !Array.isArray(data.gap.nonVerifiedRefs)) return false;
    if (data.gap.nonVerifiedTruncated !== undefined &&
        typeof data.gap.nonVerifiedTruncated !== "boolean") return false;
    return true;
  }
  var applicationActionType = "analyze-artifact-application";
  function applicationAction(state) {
    var a = state && state.applicationGap && state.applicationGap.action;
    if (!assessmentObj(a) || a.actionType !== applicationActionType ||
        typeof a.qualified !== "boolean" || typeof a.suggested !== "boolean" ||
        !assessmentNullableText(a.cause) || (a.qualified && a.cause !== null) ||
        (a.inFlight !== null && (!assessmentObj(a.inFlight) || !a.inFlight.id ||
          typeof a.inFlight.id !== "string" || !["queued", "running"].includes(a.inFlight.status)))) {
      return null;
    }
    return a;
  }
  function startApplicationGap(state) {
    if (!state || !state.snapshot) return;
    state.applicationGap = {loading: true, gap: null, error: false};
    renderEvidenceGaps(state.snapshot.gaps, state.applicationGap, state);
    var gen = state.gen;
    applicationGapRequest(state.artifactId).then(function (res) {
      if (!assessmentCurrent(state) || state.gen !== gen ||
          !state.snapshot || state.error) return;
      if ("error" in res || !applicationGapOk(res.data, state)) {
        state.applicationGap = {loading: false, gap: null, error: true};
      } else {
        state.applicationGap = {
          loading: false, gap: res.data.gap, action: res.data.action,
          member: res.data.member, error: false};
      }
      renderEvidenceGaps(state.snapshot.gaps, state.applicationGap, state);
      renderEvidenceOperations(state);
      renderAssessmentEvidence(state);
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
  function manualSigningGroup(snapshot) {
    if (!snapshot.observations || !Array.isArray(snapshot.observations.items)) return null;
    var available = snapshot.observations.items.filter(function (row) {
      return assessmentObj(row) && row.status === "available" && ["sbom", "vuln"].includes(row.predicate) &&
        !snapshot.manifests[row.predicate].inFlight;
    });
    var selected = available.find(function (row) {
      return ["missing", "invalid", "rejected", "execution_error", "stale"]
        .includes(snapshot.gaps.manifests[row.predicate].status);
    }) || available[0];
    return selected && selected.predicate;
  }
  function renderEvidenceOperationAction(op, pendingActionKey) {
    var html = "";
    if (op.activeOperation) return html;
    if (!op.eligible || (op.operationType === "attest-crl-observation" && !op.group)) return html;
    var disabled = !!pendingActionKey || !adminTokenHas();
    var actionLabel = op.recommended ? "Run" : "Run again / Re-verify";
    if (op.operationType === applicationActionType && !op.recommended) actionLabel = "Run again";
    if (op.group) {
      actionLabel = (op.recommended ? "Sign " : "Re-sign ") + signingLabels[op.group];
    }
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
    var ops = state.snapshot.actions.items.slice();
    var analysis = applicationAction(state);
    if (analysis) ops.splice(2, 0, analysis);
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
      if (op.operationType === "attest-crl-observation" && op.eligible) {
        op.group = manualSigningGroup(state.snapshot);
      }
      var rowHtml = '<div class="evidence-op-row" data-evidence-row="' +
        escHtml(op.operationType) + '">';
      rowHtml += "<h4>" + escHtml(G5_OPERATION_LABELS[op.operationType] ||
                                  op.operationType) + "</h4>";
      if (op.operationType === applicationActionType) {
        rowHtml += '<p class="obs-note">Check Python application files' +
          (typeof raw.platform === "string" ? " on " + escHtml(raw.platform) : "") +
          ". Reports are queued for separate signing. Member verification is independent.</p>";
      }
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
      if (op.activeOperation && state.unknownSignatures.has(op.activeOperation.id)) {
        rowHtml += "<dt>Operation status</dt><dd>unknown — reopen the panel to refresh.</dd>";
      } else if (op.activeOperation) {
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
      return '<span class="pev-null">' + escHtml(nullText || "Not provided") + "</span>";
    }
    if (typeof value === "number") return escHtml(String(value));
    if (typeof value === "boolean") return value ? "true" : "false";
    if (typeof value === "string") return escHtml(value);
    return '<span class="pev-invalid-value">invalid</span>';
  }
  function pevManifestSourceLabel(source) {
    if (source === "single") return "verify-evidence manifest";
    if (source === "precise") return "CRL observation attestation";
    if (source === "object_only") return "stored manifest only";
    if (source === "none") return "none";
    return source;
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
  function pevEvidenceSourceHtml(source) {
    var kind = "unknown";
    var label = "Unknown";
    if (source === "member" || source === "crl") {
      kind = "crl";
      label = "CRL evidence";
    } else if (source === "external") {
      kind = "external";
      label = "External evidence";
    }
    return '<span data-pev-evidence-source="' + kind + '">' +
      escHtml(label) + "</span>";
  }
  function assessmentEvidenceRows(state) {
    var rows = [], seen = Object.create(null);
    var members = new Set(state.snapshot.members.items.map(function (x) { return x.evidenceId; }));
    var metadata = new Map((state.slsaItems || []).map(function (x) { return [x.evidenceId, x]; }));
    (state.items || []).forEach(function (item) {
      if (!item || typeof item.evidenceId !== "string" || seen[item.evidenceId]) return;
      seen[item.evidenceId] = true;
      var source = item.predicate === "provenance" ? "external" :
        item.source || (members.has(item.evidenceId) ? "member" : null);
      rows.push({source: "b2", item: item, evidenceSource: source,
        provenance: item.predicate === "provenance" && metadata.get(item.evidenceId)});
    });
    var member = state.applicationGap && state.applicationGap.member;
    if (assessmentObj(member) && member.predicate === "application" &&
        typeof member.evidenceId === "string" && member.evidenceId && !seen[member.evidenceId]) {
      rows.push({source: "application", item: member, evidenceSource: "member"});
    }
    return rows;
  }
  function pevMaterialGuidance(issue, item, state) {
    var snapshot = state.snapshot;
    if (issue === "manifest_member_not_current") {
      return "This observation is no longer current. Select the latest observation.";
    }
    if (issue === "evidence_object_missing") {
      return "External signature bundle missing. Run Sync evidence after the publisher supplies the signed evidence.";
    }
    if (issue !== "manifest_object_missing") return "";
    var manifest = snapshot.manifests[item.predicate];
    if (manifest && manifest.inFlight) {
      return state.unknownSignatures.has(manifest.inFlight.id)
        ? "Signing status unknown. Reopen the panel to refresh."
        : "Signing in progress. Wait for completion.";
    }
    var attest = snapshot.actions.items.find(function (a) { return a.actionType === "attest-crl-observation"; });
    if (attest && attest.cause === "signing_disabled") {
      return "Signature missing. Ask an administrator to enable signing before retrying.";
    }
    var gap = snapshot.gaps.manifests[item.predicate];
    var failed = gap && ["execution_error", "rejected"].includes(gap.status);
    var prefix = failed ? "Signing failed. Run " : "Signature missing. Run ";
    if (item.predicate === "application") {
      return prefix + G5_OPERATION_LABELS[applicationActionType] + " again to request signing.";
    }
    return prefix + G5_OPERATION_LABELS["attest-crl-observation"] + " for " +
      signingLabels[item.predicate] + ".";
  }
  function pevEvaluateAction(item, state) {
    var status = item && item.status;
    var label = pevActionLabelForStatus(status);
    var evidenceId = item ? item.evidenceId : null;
    if (typeof evidenceId !== "string" || evidenceId.length === 0) {
      return {hasControl: false, evidenceId: null,
        labelKind: label.kind, buttonText: label.text,
        disabled: true, reason: "evidence not linked"};
    }
    function disabled(reason) {
      return {hasControl: true, evidenceId: evidenceId,
        labelKind: label.kind, buttonText: label.text, disabled: true, reason: reason};
    }
    var guidance = pevMaterialGuidance(item.materialIssue, item, state);
    if (guidance) return disabled(guidance);
    var lock = pevPageLockReason();
    if (lock) return disabled(lock);
    if (!adminTokenHas()) return disabled("Admin Token required");
    var scope = state && state.snapshot && state.snapshot.scope;
    if (!assessmentObj(scope) || scope.status !== "active") {
      return disabled("repository not in scope");
    }
    if (status === null || status === undefined) return disabled("status unavailable");
    if (status === "missing") return disabled("status missing");
    if (status !== "verified" && !pevOwnTrue(PEV_EXECUTABLE_STATUSES, status)) {
      return disabled("unrecognized status");
    }
    return {hasControl: true, evidenceId: evidenceId,
      labelKind: label.kind, buttonText: label.text, disabled: false, reason: null};
  }
  function pevActionBlockHtml(box, index, item, state) {
    var evaluation = pevEvaluateAction(item, state);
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
  function pevStatusAreaHtml() {
    var html = pevNoticeHtml() + pevPendingHtml();
    html += '<p class="obs-note pev-static-hint" data-pev-static-hint="1">' +
      "Incomplete verification is not restored across page refreshes. " +
      "If a request was interrupted, check the operation records first.</p>";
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
  function pevExpectedPredicateForRow(item, rowInfo) {
    if (rowInfo.source === "application") return PEV_MANIFEST_PREDICATE;
    var type = PEV_TYPES.get(item.predicate);
    if (type) return type.uri;
    for (const known of PEV_TYPES.values()) {
      if (known.uri === item.predicate) return known.uri;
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
    var evaluation = pevEvaluateAction(item, state);
    if (!evaluation.hasControl || evaluation.disabled) return;
    var snap = state.snapshot;
    var expectedPredicate = pevExpectedPredicateForRow(item, rowInfo);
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
      isSlsa: item.predicate === "provenance",
      isApplication: rowInfo.source === "application",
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
        if (assessmentReadState === state && pevMaterialGuidance(material.reasonCode, item, state)) {
          item.materialIssue = material.reasonCode;
        }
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
        ? pevExpectedPredicateForRow(currentLookup.item, currentLookup.rowInfo)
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
      if ((record.isSlsa && kind !== "external-bundle") ||
          (record.isApplication && kind !== "crl-observation-manifest")) {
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
  function pevEvidenceRowHtml(row, index, state) {
    var item = row.item;
    var known = PEV_TYPES.get(item.predicate);
    var type = row.source === "application" ? G5_GAP_LABELS.artifactApplicationAnalysis :
      known ? known.label : item.predicate;
    var path = "evidence.items[" + index + "].";
    var html = '<details class="pev-row" open data-pev-row="evidence" ' +
      'data-pev-row-index="' + index + '" data-evidence-kind="' + row.source +
      '"><summary>Evidence ' + (index + 1) + " · " + escHtml(type) + "</summary><dl>";
    html += pevField("Evidence source", path + "source", pevEvidenceSourceHtml(row.evidenceSource));
    html += pevField("Evidence type", path + "predicate", pevText(type));
    html += pevField("Verification status", path + "status", pevStatusHtml(item.status));
    html += pevField("Observed at", path + "observedAt", pevText(item.observedAt));
    html += pevField("Verified at", path + "verifiedAt", pevText(item.verifiedAt));
    html += pevField("Evidence ID", path + "evidenceId", pevText(item.evidenceId));
    if (row.provenance) {
      html += pevField("Predicate URI", path + "predicateType", pevText(row.provenance.predicateType));
      html += pevField("Producer ID", path + "producer.id", pevText(row.provenance.producer.id));
    }
    return html + "</dl></details>" + pevActionBlockHtml("evidence", index, item, state);
  }
  function renderPerEvidenceVerification(state) {
    if (!artifactEvidencePerEvidence) return;
    if (!state || !state.snapshot) return;
    var d = state.snapshot;
    var rows = assessmentEvidenceRows(state);
    var html = '<div class="pev-block" data-pev-block="1">';
    html += '<p class="obs-note">Read-only per-evidence verification projection.</p>';
    html += '<h5>Manifest slot</h5><dl data-pev-group="manifest">';
    [["sbom", "SBOM"], ["vuln", "Vulnerability"], ["application", "Application"]]
      .forEach(function (manifest) {
        var kind = manifest[0], mf = d.manifests[kind];
        var path = "manifests." + kind + ".";
        html += '<dt data-pev-manifest="' + kind + '"><strong>' +
          escHtml(manifest[1]) + "</strong></dt>";
        html += pevField("status", path + "status", pevStatusHtml(mf.status));
        html += pevField("currentness", path + "currentness", pevText(mf.currentness));
        html += pevField("reason", path + "reason", pevText(mf.reason));
        html += pevField("source", path + "source",
          pevText(pevManifestSourceLabel(mf.source)));
        html += pevField("verifiedAt", path + "verifiedAt", pevText(mf.verifiedAt));
      });
    html += '<dt>Members verified</dt><dd data-pev-members-verified="1">' +
      pevText(d.members.verifiedCount) + " / " + pevText(d.members.memberCount) + "</dd>";
    html += "</dl>";
    html += "<h5>Evidence</h5>";
    if (state.provenanceNotice === "partial") {
      html += '<p class="obs-note" data-provenance-notice="partial">' +
        "Some SLSA provenance details are unreadable or invalid.</p>";
    } else if (state.provenanceNotice === "error") {
      html += '<p class="obs-note" data-provenance-notice="error">' +
        "Additional SLSA provenance details could not be loaded.</p>";
    }
    if (rows.length === 0) {
      html += '<p class="pev-empty" data-pev-empty="evidence">Empty set: evidence.items is empty (candidateCount: ' +
        pevText(d.evidence.candidateCount) + ").</p>";
    } else {
      rows.forEach(function (row, index) {
        html += pevEvidenceRowHtml(row, index, state);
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
    setAssessmentState(state);
    assessmentLoadPage(state, null, true);
  }
  function renderAssessmentDetails(state) {
    var d = state.snapshot;
    if (!d) return;
    if (artifactEvidenceTitle) {
      artifactEvidenceTitle.textContent = "Evidence completion — " + d.repositoryUri;
    }
    renderEvidenceIdentity(d);
    renderEvidenceGaps(d.gaps, state.applicationGap, state);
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
    if (status === "succeeded") {
      if ([applicationActionType, "generate-artifact-sbom", "scan-artifact-vulnerabilities"]
          .includes(op.operationType)) {
        html += "<dt>Report</dt><dd>Recorded. Check signing status in Evidence Gaps.</dd>";
      } else if (op.operationType === "attest-crl-observation") {
        html += "<dt>Signature</dt><dd>Signed. Use Verify on the evidence row to verify the observation.</dd>";
      }
    } else if (isOperationTerminal(status) && !code) {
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
  function followPendingAttestation(state) {
    var polls = [];
    var seen = new Set();
    state.signingPoll = {stop: function () {
      polls.forEach(function (poll) { poll.stop(); });
    }};
    function follow(flight) {
      if (!flight || !["queued", "running"].includes(flight.status) || seen.has(flight.id)) return;
      seen.add(flight.id);
      function unknown() {
        if (!assessmentCurrent(state)) return;
        state.unknownSignatures.add(flight.id);
        renderAssessmentDetails(state);
        renderAssessmentEvidence(state);
      }
      if (!PEV_OP_ID_RE.test(flight.id) || flight.id === state.completedSigningId) return unknown();
      polls.push(startEvidenceOperationPolling({
        id: flight.id, operationType: "attest-crl-observation"
      }, {
        deferDone: function () { return evidenceSubmit || pevPageLockReason() || state.loading; },
        onDone: function (op) {
          if (!assessmentCurrent(state)) return;
          if (op.status !== "succeeded" && artifactEvidenceStatus) {
            artifactEvidenceStatus.innerHTML = evidenceOperationStatusHtml(op);
          }
          startAssessmentReloadInPlace(state, false, flight.id);
        },
        onTimeout: unknown,
        onUnknown: unknown
      }));
    }
    ASSESSMENT_MANIFEST_KEYS.forEach(function (group) {
      follow(state.snapshot.manifests[group].inFlight);
    });
    var action = state.snapshot.actions.items.find(function (item) {
      return item.actionType === "attest-crl-observation";
    });
    if (action) follow(action.inFlight);
  }
  function startEvidenceOperationPolling(operation, handlers) {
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
          if (handlers.deferDone && handlers.deferDone()) return scheduleNext();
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
    submit.polling = startEvidenceOperationPolling(operation, {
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
    var group = null;
    if (operationType === "attest-crl-observation") {
      group = manualSigningGroup(snap);
      if (!group) return;
    }
    var actionKey = (group || operationType) + ":" + (upstreamId || "") + ":" + (repositoryPath || "");
    if (evidenceSubmit && evidenceSubmit.actionKey === actionKey) return;
    stopEvidenceSubmitPolling();
    var seq = nextEvidenceSubmitSeq();
    var key = evidenceIdempotencyKeys[actionKey] || generateIdempotencyKey();
    evidenceIdempotencyKeys[actionKey] = key;
    var artifact = {id: snap.artifactId, repositoryUri: snap.repositoryUri, digest: snap.digest};
    var payload = buildEvidenceCompletionPayload(operationType, artifact, upstreamId, repositoryPath);
    if (group) payload.observationGroup = group;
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
      pages.batch.updateAebToolbar();
      return;
    }
    if (evidenceSubmit) {
      pages.batch.updateAebToolbar();
      return;
    }
    renderEvidenceOperations(assessmentReadState);
    renderAssessmentEvidence(assessmentReadState);
    pages.batch.updateAebToolbar();
  }

  function openArtifactEvidenceCompletion(artifactId) {
    setAssessmentState(null);
    clearEvidenceSubmit();
    releasePevMaterial();
    stopPevPolling();
    pevNotice = null;
    evidenceIdempotencyKeys = Object.create(null);
    evidenceUpstream = null;
    pages.origins.nextOriginPathsGeneration();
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
    pages.origins.nextOriginPathsGeneration();
    clearEvidenceSubmit();
    releasePevMaterial();
    stopPevPolling();
    pevNotice = null;
    evidenceIdempotencyKeys = Object.create(null);
    evidenceUpstream = null;
    setAssessmentState(null);
    assessmentView.artifactId = null;
    nextAssessmentGeneration();
    if (artifactEvidencePanel) artifactEvidencePanel.className = "hidden";
    if (artifactOriginPathsPanel) artifactOriginPathsPanel.className = "hidden";
    if (artifactsList) artifactsList.className = "";
  }

  var PEV_HEX64_RE = /^[0-9a-f]{64}$/;
  var PEV_BUNDLE_MEDIA_TYPE =
    "application/vnd.dev.sigstore.bundle.v0.3+json";
  var PEV_MANIFEST_PREDICATE =
    "https://cyberresilience.local/attestations/crl-observation-manifest/v1";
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
      if (opType === applicationActionType) {
        var action = applicationAction(assessmentReadState);
        if (!action || !action.qualified || action.inFlight || evidenceSubmit ||
            assessmentReadState.snapshot.scope.status !== "active") return;
      }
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

  function adminSessionChanged() {
    pevTokenEpoch += 1;
    releasePevMaterial();
    stopPevPolling();
    refreshEvidenceAdminState();
  }

  function leaveEvidenceView() {
    clearEvidenceSubmit();
    releasePevMaterial();
    stopPevPolling();
    if (assessmentReadState) {
      setAssessmentState(null);
      assessmentView.artifactId = null;
      nextAssessmentGeneration();
      artifactEvidencePanel.className = "hidden";
      artifactsList.className = "";
    }
  }

  function invalidateAssessment() {
    setAssessmentState(null);
    assessmentView.artifactId = null;
    nextAssessmentGeneration();
  }

  return {
    adminSessionChanged, assessmentCountsOk, assessmentObj, assessmentText,
    backToArtifactsList, buildEvidenceCompletionPayload, handlePopState,
    invalidateAssessment, leaveEvidenceView, openArtifactEvidenceCompletion,
    pevDebugState, pevErrorNoticeText, pevMaterialUnavailableText,
    refreshEvidenceAdminState, renderEvidenceGaps, renderEvidenceIdentity,
    renderEvidenceOperationAction, renderEvidenceOperations,
    renderPerEvidenceVerification, renderSyncEvidenceAction,
    submitEvidenceCompletionOperation, submitSyncEvidence
  };
};
