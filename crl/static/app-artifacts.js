window.createArtifactsPage = function (pages, deps) {
  "use strict";

  const {
    artifactHideAbsent, artifactSearch, artifactsList, fetchJSON, getCurrentView
  } = deps;

  const {
    badge, escHtml, evidenceLevelClass, formatBytes, isValidArtifactId, shortDigest,
    signatureBadge
  } = window.CRLAppCore;

  var artifactTimer;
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
  function isSummaryManifest(value) {
    return pages.completion.assessmentObj(value) &&
      isSummaryText(value.status) && isSummaryText(value.currentness);
  }
  function isSummaryManifests(value) {
    if (!pages.completion.assessmentObj(value)) return false;
    if (Object.keys(value).length !== 3) return false;
    return ["sbom", "vuln", "application"].every(function (k) {
      return Object.prototype.hasOwnProperty.call(value, k) && isSummaryManifest(value[k]);
    });
  }
  function buildArtifactMap(arts) {
    var map = new Map();
    for (var art of arts || []) if (art && isValidArtifactId(art.id) && !map.has(art.id)) map.set(art.id, art);
    return map;
  }

  function assessmentSummaryFromItem(id, item, artById) {
    var s = item && item.summary, art = artById.get(id);
    var counts = s && s.evidence && s.evidence.counts;
    if (!pages.completion.assessmentObj(item) || item.artifactId !== id || item.status !== "available" || item.error || !art ||
        !isSummaryText(art.repositoryUri) || !isSummaryText(art.digest) || !pages.completion.assessmentObj(s) || s.artifactId !== id ||
        s.repositoryUri !== art.repositoryUri || s.digest !== art.digest || !pages.completion.assessmentObj(s.scope) || !isSummaryText(s.scope.status) ||
        !pages.completion.assessmentObj(s.evidence) || !pages.completion.assessmentObj(counts) || !pages.completion.assessmentCountsOk(counts) || !isSummaryCount(s.evidence.verifiedCount) ||
        !isSummaryCount(s.evidence.candidateCount) || s.evidence.verifiedCount > s.evidence.candidateCount ||
        (s.evidence.latestObservedAt !== null && !isSummaryTime(s.evidence.latestObservedAt)) ||
        (s.evidence.latestVerifiedObservedAt !== null && !isSummaryTime(s.evidence.latestVerifiedObservedAt)) ||
        !isSummaryTime(s.evaluatedAt) ||
        !isSummaryManifests(s.manifests) ||
        !pages.completion.assessmentObj(s.members) || !isSummaryCount(s.members.verifiedCount) || !isSummaryCount(s.members.memberCount) ||
        s.members.verifiedCount > s.members.memberCount) return { status: "unavailable" };
    return { status: "available", summary: s };
  }

  function artifactStatusBadge(art) {
    var entry = assessmentSummaryEntries[art.id];
    if (!entry || entry.status === "loading") return badge("Loading", "default");
    if (entry.status !== "available" || !entry.summary ||
        !entry.summary.scope || typeof entry.summary.scope.status !== "string" ||
        entry.summary.digest !== art.digest ||
        entry.summary.repositoryUri !== art.repositoryUri) {
      return badge("Unknown", "default");
    }
    var status = entry.summary.scope.status;
    return badge(status, status === "active" ? "success" : "warning");
  }

  function assessmentSummaryLine(art) {
    var entry = assessmentSummaryEntries[art.id];
    if (!entry) return "<dt>Assessment</dt><dd>Assessment unavailable</dd>";
    var html = "<dt>Assessment</dt><dd>";
    if (entry.status === "loading") html += "Loading assessment";
    else if (entry.status !== "available" || entry.summary.digest !== art.digest ||
             entry.summary.repositoryUri !== art.repositoryUri) html += "Assessment unavailable";
    else {
      var s = entry.summary, e = s.evidence, mem = s.members;
      html += "<div>Scope: " + pages.completion.assessmentText(s.scope.status) + "</div>";
      html += "<div>Evidence: " + pages.completion.assessmentText(e.verifiedCount) + " / " + pages.completion.assessmentText(e.candidateCount) + " verified</div>";
      html += "<div>Members: " + pages.completion.assessmentText(mem.verifiedCount) + " / " + pages.completion.assessmentText(mem.memberCount) + " verified</div>";
      [["sbom", "SBOM"], ["vuln", "Vulnerability"], ["application", "Application"]]
        .forEach(function (manifest) {
          var m = s.manifests[manifest[0]];
          html += "<div>Manifest (" + manifest[1] + "): " +
            pages.completion.assessmentText(m.status) + " / " +
            pages.completion.assessmentText(m.currentness) + "</div>";
        });
      html += "<div>Latest observed: " + pages.completion.assessmentText(e.latestObservedAt) + "</div>";
      html += "<div>Latest verified observation: " + pages.completion.assessmentText(e.latestVerifiedObservedAt) + "</div>";
      html += "<div>Evaluated at: " + pages.completion.assessmentText(s.evaluatedAt) + "</div>";
    }
    return html + "</dd>";
  }

  function applyAssessmentSummaries(batch, data, artById) {
    var items = data && Array.isArray(data.items) ? data.items : null;
    if (!items) return batch.forEach(assessmentSummaryUnavailable);
    var byId = new Map();
    items.forEach(function (item) {
      if (pages.completion.assessmentObj(item) && isValidArtifactId(item.artifactId))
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
    var currentView = getCurrentView();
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
      var selected = pages.batch.aebSelectionHas(art.id);
      html += '<div class="detail-card' + (selected ? " aeb-card-selected" : "") +
        '" data-artifact-card-id="' + escHtml(art.id) + '">';
      html += '<div class="aeb-card-check"><label class="aeb-check-label">' +
        '<input type="checkbox" class="aeb-select-checkbox" data-aeb-check="' +
        escHtml(art.id) + '"' + (selected ? " checked" : "") + '> ' +
        "Select for batch</label></div>";
      html += "<dl>";
      html += "<dt>Repository</dt><dd><code>" + escHtml(art.repositoryUri) + "</code></dd>";
      html += '<dt>Digest</dt><dd><code class="break-all">' + escHtml(art.digest) + "</code></dd>";
      html += "<dt>Status</dt><dd>" + artifactStatusBadge(art) + "</dd>";
      html += "<dt>Kind</dt><dd>" + escHtml(art.artifactKind) + "</dd>";
      if (art.sourceProvider || art.registryPresence) {
        html += "<dt>Source</dt><dd>";
        if (art.sourceProvider) {
          html += badge(art.sourceProvider, art.sourceProvider);
        }
        if (art.registryPresence) {
          html += (art.sourceProvider ? " " : "") +
            registryPresenceBadge(art.registryPresence);
        }
        html += "</dd>";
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

      var analysis = art.applicationAnalysis;
      if (analysis && analysis.coverage) {
        var coverage = analysis.coverage;
        html += "<dt>Application Code Analysis</dt><dd>" +
          badge(coverage.status, coverage.status === "complete" ? "info" : "warning") +
          " " + escHtml(String(coverage.checked)) + " / " + escHtml(String(coverage.required)) +
          " files checked · " + escHtml(String(analysis.findingCount)) +
          (analysis.findingCount === 1 ? " finding" : " findings") +
          " in checked files<br><small class='obs-note'>Latest CRL observation · " +
          escHtml(analysis.platform) + "</small></dd>";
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
      html += pages.origins.renderOrigin(art.origin);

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
      html += pages.origins.vendorSignerStateLine(art);

      html += assessmentSummaryLine(art);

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


  function leaveArtifactList() {
    clearTimeout(artifactTimer);
    artifactListGeneration++;
    if (artifactsListPending) {
      artifactsListPending = false;
      artifactsCache = [];
    }
    clearAssessmentSummaries();
  }

  function bindArtifactSearch() {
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
  }

  function listedArtifacts() { return artifactsCache; }

  return {
    bindArtifactSearch, leaveArtifactList, listedArtifacts, loadArtifacts,
    registryPresenceBadge, renderArtifacts
  };
};
