window.createReportsPage = function (pages, deps) {
  "use strict";

  const {
    dqIssuesList, evidenceList, fetchJSON, sourceLinksList, syncStatusList
  } = deps;

  const {
    badge, escHtml, formatBytes, linkSourceLabel,
    linkStatusBadgeClass, signatureBadge, statusBadgeClassEvidence
  } = window.CRLAppCore;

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
    evidenceContentCache = Object.create(null);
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

  var evidenceContentCache = Object.create(null);
  var EVIDENCE_CONTENT_PAGE_SIZE = 25;

  var EVIDENCE_PREDICATE = {
    SBOM: "https://cyclonedx.org/bom",
    VULN: "https://cosign.sigstore.dev/attestation/vuln/v1",
    SLSA: "https://slsa.dev/provenance/v1",
    MANIFEST: "https://cyberresilience.local/attestations/evidence-manifest/v1",
    APPLICATION_ANALYSIS:
      "https://cyberresilience.local/attestations/application-analysis/v1",
  };

  function evidenceCount(value) {
    return typeof value === "number" && isFinite(value) &&
      Math.floor(value) === value && value >= 0;
  }

  function evidenceSource(ev) {
    var method = ev && typeof ev.discoveryMethod === "string"
      ? ev.discoveryMethod : "";
    var producerId = ev && ev.producer && typeof ev.producer.id === "string"
      ? ev.producer.id : "";
    var crl = method === "crl_observation" || producerId === "crl-observation";
    return {
      kind: crl ? "crl" : "external",
      label: crl ? "CRL" : "External",
    };
  }

  function evidenceDiscoveryLabel(status) {
    var labels = {
      discovered_unverified: "Discovered",
      verified: "Verified",
      rejected: "Rejected",
      execution_error: "Execution error",
    };
    return labels[status] || status || "Unknown";
  }

  function evidenceVerificationHtml(ev) {
    var record = ev && ev.verificationRecord;
    if (!record || typeof record !== "object" || typeof record.status !== "string") {
      return badge("Not verified", "default");
    }
    var labels = {
      verified: "Verified",
      rejected: "Rejected",
      execution_error: "Execution error",
    };
    var kindLabels = {
      "crl-observation-manifest": "CRL manifest",
      "external-bundle": "External bundle",
    };
    var html = badge(labels[record.status] || record.status,
      statusBadgeClassEvidence(record.status));
    if (record.status === "verified") return html;
    var parts = [];
    if (kindLabels[record.kind]) parts.push(kindLabels[record.kind]);
    if (typeof record.verifiedAt === "string" && record.verifiedAt) {
      parts.push(record.verifiedAt);
    }
    if (typeof record.errorCode === "string" && record.errorCode) {
      parts.push(record.errorCode);
    }
    if (parts.length) {
      html += '<span class="matrix-sub">' + escHtml(parts.join(" · ")) + "</span>";
    }
    return html;
  }

  function evidenceBuildTypeLabel(value) {
    if (typeof value !== "string" || !value) return "";
    var parts = value.replace(/\/+$/, "").split("/").filter(Boolean);
    if (parts.length >= 2 && parts[parts.length - 1] === "v1") {
      return parts[parts.length - 2];
    }
    return parts[parts.length - 1] || value;
  }

  function evidenceSummaryHtml(ev) {
    var s = ev && ev.summary && typeof ev.summary === "object" &&
      !Array.isArray(ev.summary) ? ev.summary : {};
    var predicate = ev && ev.predicateType || "";
    var facts = [];
    function add(text) { facts.push(text); }
    function textFact(label, value) {
      if (typeof value === "string" && value) {
        add(escHtml(label + value));
      }
    }
    if (predicate === EVIDENCE_PREDICATE.VULN) {
      var severityKeys = ["critical", "high", "medium", "low", "unknown"];
      var severityParts = [];
      var hasSeverity = false;
      severityKeys.forEach(function (key) {
        if (evidenceCount(s[key])) {
          hasSeverity = true;
          if (s[key] > 0) severityParts.push(escHtml(s[key] + " " + key));
        }
      });
      if (hasSeverity) {
        add(severityParts.length ? severityParts.join(" · ") : "0 vulnerabilities");
      } else if (evidenceCount(s.resultCount)) {
        add(escHtml(s.resultCount + " results"));
      }
      if (typeof s.scannerName === "string" && s.scannerName) {
        var scanner = s.scannerName;
        if (typeof s.scannerVersion === "string" && s.scannerVersion) {
          scanner += " " + s.scannerVersion;
        }
        add(escHtml("Scanner " + scanner));
      }
    } else if (predicate === EVIDENCE_PREDICATE.SBOM) {
      if (evidenceCount(s.totalComponents)) {
        add(escHtml(s.totalComponents + " components"));
      } else if (evidenceCount(s.componentCount)) {
        add(escHtml(s.componentCount + " components"));
      }
      if (s.componentTypes && typeof s.componentTypes === "object" &&
          !Array.isArray(s.componentTypes)) {
        var typeParts = Object.keys(s.componentTypes).filter(function (key) {
          return evidenceCount(s.componentTypes[key]);
        }).sort(function (a, b) {
          return s.componentTypes[b] - s.componentTypes[a] || a.localeCompare(b);
        }).slice(0, 4).map(function (key) {
          return escHtml(key + " " + s.componentTypes[key]);
        });
        if (typeParts.length) add(typeParts.join(" · "));
      }
    } else if (predicate === EVIDENCE_PREDICATE.SLSA) {
      textFact("Builder ", s.builderId);
      textFact("Build type ", evidenceBuildTypeLabel(s.buildType));
    } else if (predicate === EVIDENCE_PREDICATE.MANIFEST) {
      if (evidenceCount(s.artifactCount)) {
        add(escHtml(s.artifactCount + " artifacts"));
      }
      textFact("", s.schemaVersion);
    } else if (predicate === EVIDENCE_PREDICATE.APPLICATION_ANALYSIS) {
      var coverage = s.coverage && typeof s.coverage === "object" &&
        !Array.isArray(s.coverage) ? s.coverage : null;
      if (coverage && typeof coverage.status === "string") {
        var coverageLabel = coverage.status === "complete"
          ? "Complete coverage" : coverage.status === "partial"
            ? "Partial coverage" : coverage.status + " coverage";
        add(escHtml(coverageLabel));
        if (evidenceCount(coverage.checked) &&
            evidenceCount(coverage.required)) {
          add(escHtml(coverage.checked + "/" + coverage.required + " checked"));
        }
      }
      if (evidenceCount(s.findingCount)) {
        add(escHtml(s.findingCount +
          (s.findingCount === 1 ? " finding" : " findings")));
      }
      if (s.findingsBySeverity && typeof s.findingsBySeverity === "object" &&
          !Array.isArray(s.findingsBySeverity)) {
        var severityParts = [];
        ["HIGH", "MEDIUM", "LOW", "UNDEFINED"].forEach(function (level) {
          if (evidenceCount(s.findingsBySeverity[level]) &&
              s.findingsBySeverity[level] > 0) {
            severityParts.push(escHtml(s.findingsBySeverity[level] + " " + level));
          }
        });
        if (severityParts.length) add(severityParts.join(" · "));
      }
      if (Array.isArray(s.findingsByRule) && s.findingsByRule.length) {
        var rules = s.findingsByRule.slice().sort(function (a, b) {
          return (b.count - a.count) || String(a.ruleId).localeCompare(String(b.ruleId));
        });
        rules.slice(0, 3).forEach(function (rule) {
          var text = rule.ruleId + " ×" + rule.count;
          if (typeof rule.description === "string" && rule.description) {
            text += " — " + rule.description;
          }
          add(escHtml(text));
        });
        if (rules.length > 3) {
          add(escHtml("+" + (rules.length - 3) + " more rule(s)"));
        }
      }
    }
    textFact("Platform ", typeof s.platform === "string" ? s.platform : null);
    if (!facts.length) return '<span class="obs-note">—</span>';
    return '<span class="mono-small">' + facts.join(" · ") + "</span>";
  }

  function evidenceProducerSignatureHtml(ev) {
    var p = ev && ev.producer ? ev.producer : {};
    var obs = ev && ev.crlObservation;
    var toolVersion = obs && typeof obs.toolVersion === "string"
      ? obs.toolVersion : "";
    var producerVersion = typeof p.version === "string" ? p.version : "";
    var showVersion = !!producerVersion && producerVersion !== toolVersion;
    var producer = typeof p.id === "string" && p.id && p.id !== "unknown"
      ? p.id : "Unknown producer";
    var html = "<div>" + escHtml(producer) + "</div>";
    if (typeof p.name === "string" && p.name && p.name !== producer) {
      var name = p.name;
      if (showVersion) name += " " + producerVersion;
      html += '<span class="matrix-sub">' + escHtml(name) + "</span>";
    } else if (showVersion) {
      html += '<span class="matrix-sub">version ' + escHtml(producerVersion) + "</span>";
    }
    if (obs && (obs.toolName || obs.toolVersion)) {
      var tool = obs.toolName || "Unknown tool";
      if (obs.toolVersion) tool += " " + obs.toolVersion;
      html += '<span class="matrix-sub">Tool: ' + escHtml(tool) + "</span>";
    }
    html += "<div>" + signatureBadge(ev && ev.signatureProfile) + "</div>";
    if (ev && typeof ev.signatureIdentity === "string" && ev.signatureIdentity) {
      html += '<span class="matrix-sub"><code class="mono-small">' +
        escHtml(ev.signatureIdentity) + "</code></span>";
    }
    return html;
  }

  function evidenceObservedHtml(ev) {
    var html = escHtml(ev && ev.observedAt ? ev.observedAt : "—");
    if (ev && ev.lastSeenAt && ev.lastSeenAt !== ev.observedAt) {
      html += '<span class="matrix-sub">Last seen ' + escHtml(ev.lastSeenAt) + "</span>";
    }
    return html;
  }

  function evidenceContentUrl(kind, artifactId, offset) {
    var base = "/api/v1/artifacts/" + encodeURIComponent(artifactId);
    base += kind === "sbom" ? "/sbom/components" : "/vulnerabilities";
    return base + "?limit=" + EVIDENCE_CONTENT_PAGE_SIZE + "&offset=" + offset;
  }

  function evidenceSeverityBadgeClass(severity) {
    var value = typeof severity === "string" ? severity.toLowerCase() : "";
    if (value === "critical") return "danger";
    if (value === "high") return "warning";
    if (value === "medium") return "info";
    return "default";
  }

  function evidenceContentHtml(id, state) {
    var html = '<div class="evidence-content">';
    if (state.kind === "application") {
      var data = state.data || {};
      var coverage = data.coverage && typeof data.coverage === "object"
        ? data.coverage : {};
      var findings = Array.isArray(data.findings) ? data.findings : [];
      var files = Array.isArray(data.files) ? data.files : [];
      var filePaths = Object.create(null);
      var hasFilePaths = false;
      files.forEach(function (file) {
        if (file && typeof file.file === "string" &&
            typeof file.path === "string" && file.path) {
          filePaths[file.file] = file.path;
          hasFilePaths = true;
        }
      });
      function fileLabel(code) {
        if (typeof code !== "string" || !code) return "—";
        return filePaths[code] ? code + " — " + filePaths[code] : code;
      }
      var severityCounts = {HIGH: 0, MEDIUM: 0, LOW: 0, UNDEFINED: 0};
      findings.forEach(function (finding) {
        if (finding && typeof finding.severity === "string" &&
            Object.prototype.hasOwnProperty.call(severityCounts, finding.severity)) {
          severityCounts[finding.severity] += 1;
        }
      });
      var severitySummary = ["HIGH", "MEDIUM", "LOW", "UNDEFINED"].filter(
        function (level) { return severityCounts[level] > 0; }
      ).map(function (level) {
        return severityCounts[level] + " " + level;
      }).join(", ");
      html += '<p class="obs-note" data-application-coverage="1">Coverage: ' +
        escHtml(coverage.status || "unknown") +
        " · " + escHtml(String(coverage.checked)) + "/" +
        escHtml(String(coverage.required)) + " checked · " +
        escHtml(String(coverage.errors)) + " errors · " +
        escHtml(String(coverage.skipped)) + " skipped · " +
        escHtml(String(findings.length)) +
        (findings.length === 1 ? " finding" : " findings") +
        (severitySummary ? " (" + escHtml(severitySummary) + ")" : "") + "</p>";
      html += '<p class="obs-note" data-application-file-codes="1">' +
        "File codes (F1, F2, …) refer to entries in the frozen analysis " +
        "manifest. " +
        (hasFilePaths
          ? "Relative in-image paths come from a derived index bound to this " +
            "evidence, not from the signed statement."
          : "Source file paths are not included in this evidence; showing " +
            "file codes only.") + "</p>";
      var limitations = Array.isArray(coverage.limitations)
        ? coverage.limitations : [];
      if (limitations.length) {
        var limitParts = limitations.slice(0, 20).map(function (item) {
          if (!item || typeof item !== "object") return "";
          var part = typeof item.reason === "string" ? item.reason : "unknown";
          if (typeof item.file === "string" && item.file) {
            part = item.file + ":" + part;
          }
          return escHtml(part);
        }).filter(Boolean);
        if (limitParts.length) {
          html += '<p class="obs-note" data-application-limitations="1">' +
            "Limitations: " + limitParts.join(" · ") + "</p>";
        }
      }
      if (!findings.length) {
        html += '<p class="obs-note">No findings in checked files.</p>';
      } else {
        html += '<div class="table-scroll"><table class="matrix-table evidence-content-table">';
        html += "<thead><tr><th>Rule</th><th>Issue</th><th>Severity</th><th>Confidence</th>" +
          "<th>File</th><th>Lines</th></tr></thead><tbody>";
        findings.forEach(function (finding) {
          html += "<tr>";
          html += '<td><code class="mono-small">' +
            escHtml(finding.ruleId || "—") + "</code></td>";
          html += "<td>" + escHtml(finding.description || "Bandit security rule.") + "</td>";
          html += "<td>" + badge(finding.severity || "UNKNOWN",
            evidenceSeverityBadgeClass(finding.severity)) + "</td>";
          html += "<td>" + escHtml(finding.confidence || "—") + "</td>";
          html += "<td>" + escHtml(fileLabel(finding.file)) + "</td>";
          html += "<td>" + escHtml(String(finding.startLine)) +
            (finding.endLine !== finding.startLine
              ? "–" + escHtml(String(finding.endLine)) : "") + "</td>";
          html += "</tr>";
        });
        html += "</tbody></table></div>";
      }
      if (files.length) {
        var shownFiles = files.slice(0, 200);
        html += '<details class="application-files"><summary>Files (' +
          escHtml(String(files.length)) + ")</summary>";
        html += '<div class="table-scroll"><table class="matrix-table evidence-content-table">';
        html += "<thead><tr><th>File</th><th>Status</th><th>SHA-256</th></tr></thead><tbody>";
        shownFiles.forEach(function (file) {
          html += "<tr><td>" + escHtml(fileLabel(file.file)) + "</td><td>" +
            escHtml(file.status || "—") + "</td><td><code class=\"mono-small break-all\">" +
            escHtml(file.sha256 || "—") + "</code></td></tr>";
        });
        html += "</tbody></table></div>";
        if (files.length > shownFiles.length) {
          html += '<p class="obs-note">Showing first ' +
            escHtml(String(shownFiles.length)) + " files.</p>";
        }
        html += "</details>";
      }
      html += "</div>";
      return html;
    }
    var kindLabel = state.kind === "sbom" ? "components" : "vulnerabilities";
    html += '<p class="obs-note">Showing ' + state.items.length + " of " +
      state.total + " " + kindLabel + "</p>";
    if (!state.items.length) {
      html += '<p class="obs-note">No ' + kindLabel + " found in this evidence.</p>";
    } else if (state.kind === "sbom") {
      html += '<div class="table-scroll"><table class="matrix-table evidence-content-table">';
      html += "<thead><tr><th>Component</th><th>Version</th><th>Type</th>" +
        "<th>Licenses</th><th>PURL</th></tr></thead><tbody>";
      state.items.forEach(function (component) {
        html += "<tr>";
        html += "<td><strong>" + escHtml(component.name || "—") + "</strong>";
        if (component.supplier) {
          html += '<span class="matrix-sub">' + escHtml(component.supplier) + "</span>";
        }
        html += "</td>";
        html += "<td>" + escHtml(component.version || "—") + "</td>";
        html += "<td>" + escHtml(component.type || "—") + "</td>";
        var licenses = Array.isArray(component.licenses) && component.licenses.length
          ? component.licenses.map(function (license) { return escHtml(license); }).join(", ")
          : '<span class="obs-note">—</span>';
        html += "<td>" + licenses + "</td>";
        html += "<td>" + (component.purl
          ? '<code class="break-all">' + escHtml(component.purl) + "</code>"
          : '<span class="obs-note">—</span>') + "</td>";
        html += "</tr>";
      });
      html += "</tbody></table></div>";
    } else {
      html += '<div class="table-scroll"><table class="matrix-table evidence-content-table">';
      html += "<thead><tr><th>CVE</th><th>Severity</th><th>Package</th>" +
        "<th>Installed</th><th>Fixed</th><th>Fixable</th><th>Ecosystem</th></tr></thead><tbody>";
      state.items.forEach(function (vuln) {
        html += "<tr>";
        html += '<td><code class="mono-small">' + escHtml(vuln.id || "—") + "</code></td>";
        html += "<td>" + badge(vuln.severity || "Unknown",
          evidenceSeverityBadgeClass(vuln.severity)) + "</td>";
        html += "<td><strong>" + escHtml(vuln.packageName || "—") + "</strong></td>";
        html += "<td>" + escHtml(vuln.installedVersion || "—") + "</td>";
        html += "<td>" + escHtml(vuln.fixedVersion || "—") + "</td>";
        html += "<td>" + (vuln.fixable ? "Yes" : "No") + "</td>";
        html += "<td>" + escHtml(vuln.ecosystem || "—") + "</td>";
        html += "</tr>";
      });
      html += "</tbody></table></div>";
    }
    if (state.items.length < state.total) {
      if (state.loadingMore) {
        html += '<p class="obs-note">Loading more&hellip;</p>';
      } else {
        html += '<p><button type="button" class="btn evidence-content-more" ' +
          'data-evidence-content-more="' + escHtml(id) + '">Load more</button></p>';
      }
    }
    if (state.error) {
      html += '<p class="obs-note">' + escHtml(state.error) + "</p>";
    }
    html += "</div>";
    return html;
  }

  function evidenceContentCell(id) {
    if (typeof document === "undefined" || !document.getElementById) return null;
    return document.getElementById("evidence-detail-" + encodeURIComponent(id));
  }

  function fetchEvidenceContentPage(id, kind, artifactId, offset) {
    return fetchJSON(evidenceContentUrl(kind, artifactId, offset)).then(function (data) {
      if (!data || typeof data !== "object" || !Array.isArray(data.items) ||
          typeof data.total !== "number" || data.total < 0 ||
          typeof data.evidenceId !== "string" || !data.evidenceId) {
        throw new Error("invalid");
      }
      if (data.evidenceId !== id) {
        var err = new Error("mismatch");
        err.mismatch = true;
        throw err;
      }
      return data;
    });
  }

  function loadApplicationAnalysisContent(id) {
    return fetchJSON(
      "/api/v1/evidence/" + encodeURIComponent(id) + "/application-analysis"
    ).then(function (data) {
      if (!data || typeof data !== "object" ||
          data.evidenceId !== id || !data.coverage ||
          typeof data.coverage !== "object" ||
          !Array.isArray(data.findings) || !Array.isArray(data.files)) {
        throw new Error("invalid");
      }
      return data;
    });
  }

  function loadMoreEvidenceContent(id) {
    var state = evidenceContentCache[id];
    var cell = evidenceContentCell(id);
    if (!state || !cell || state.loadingMore || state.items.length >= state.total) return;
    state.loadingMore = true;
    state.error = null;
    cell.innerHTML = evidenceContentHtml(id, state);
    fetchEvidenceContentPage(id, state.kind, state.artifactId, state.nextOffset).then(function (data) {
      state.items = state.items.concat(data.items);
      state.total = data.total;
      state.nextOffset += data.items.length;
      state.loadingMore = false;
      cell.innerHTML = evidenceContentHtml(id, state);
    }).catch(function (err) {
      state.loadingMore = false;
      state.error = err && err.mismatch
        ? "Content is available only for the latest valid evidence of this type."
        : "Failed to load more evidence content.";
      cell.innerHTML = evidenceContentHtml(id, state);
    });
  }

  function evidenceTargetByAttr(target, attr) {
    var el = target;
    while (el && el !== evidenceList) {
      if (el.getAttribute) {
        var value = el.getAttribute(attr);
        if (value) return el;
      }
      el = el.parentNode;
    }
    return null;
  }

  function toggleEvidenceDetail(btn, id) {
    var cell = evidenceContentCell(id);
    if (!cell) return;
    var hidden = cell.classList.contains("hidden");
    if (!hidden) {
      cell.classList.add("hidden");
      btn.setAttribute("aria-expanded", "false");
      btn.setAttribute("aria-label", "Show evidence content");
      btn.innerHTML = "&#9656;";
      return;
    }
    cell.classList.remove("hidden");
    btn.setAttribute("aria-expanded", "true");
    btn.setAttribute("aria-label", "Hide evidence content");
    btn.innerHTML = "&#9662;";
    if (evidenceContentCache[id]) {
      cell.innerHTML = evidenceContentHtml(id, evidenceContentCache[id]);
      return;
    }
    if (cell.getAttribute && cell.getAttribute("data-evidence-loading") === "1") {
      return;
    }
    var kind = btn.getAttribute("data-evidence-content-kind");
    var artifactId = btn.getAttribute("data-evidence-content-artifact");
    if (!artifactId) {
      cell.innerHTML = '<p class="obs-note">Content is not available for this evidence type.</p>';
      return;
    }
    if (cell.setAttribute) cell.setAttribute("data-evidence-loading", "1");
    cell.innerHTML = '<p class="obs-note">Loading evidence content&hellip;</p>';
    if (kind === "application") {
      loadApplicationAnalysisContent(id).then(function (data) {
        var state = {
          kind: kind, artifactId: artifactId, data: data,
          items: [], total: 0, nextOffset: 0,
          loadingMore: false, error: null,
        };
        evidenceContentCache[id] = state;
        if (cell.setAttribute) cell.setAttribute("data-evidence-loading", "0");
        cell.innerHTML = evidenceContentHtml(id, state);
      }).catch(function () {
        if (cell.setAttribute) cell.setAttribute("data-evidence-loading", "0");
        cell.innerHTML = '<p class="obs-note">Failed to load evidence content.</p>';
      });
      return;
    }
    if (kind !== "sbom" && kind !== "vuln") {
      if (cell.setAttribute) cell.setAttribute("data-evidence-loading", "0");
      cell.innerHTML = '<p class="obs-note">Content is not available for this evidence type.</p>';
      return;
    }
    fetchEvidenceContentPage(id, kind, artifactId, 0).then(function (data) {
      var state = {
        kind: kind,
        artifactId: artifactId,
        items: data.items.slice(),
        total: data.total,
        nextOffset: data.items.length,
        loadingMore: false,
        error: null,
      };
      evidenceContentCache[id] = state;
      if (cell.setAttribute) cell.setAttribute("data-evidence-loading", "0");
      cell.innerHTML = evidenceContentHtml(id, state);
    }).catch(function (err) {
      if (cell.setAttribute) cell.setAttribute("data-evidence-loading", "0");
      cell.innerHTML = '<p class="obs-note">' + (err && err.mismatch
        ? "Content is available only for the latest valid evidence of this type."
        : "Failed to load evidence content.") + "</p>";
    });
  }

  function renderEvidence(items) {
    if (!evidenceList) return;
    if (!items.length) {
      evidenceList.innerHTML =
        '<div class="empty-state"><h3>No Evidence</h3><p>Run evidence discovery to populate this page.</p></div>';
      return;
    }

    var groups = [];
    var byKey = Object.create(null);
    items.forEach(function (ev) {
      if (!ev || typeof ev !== "object") return;
      var subject = ev.subject && typeof ev.subject === "object" ? ev.subject : {};
      var digest = subject.digest && typeof subject.digest.sha256 === "string"
        ? subject.digest.sha256 : "";
      var uri = typeof subject.uri === "string" ? subject.uri : "";
      var artifactId = typeof ev.artifactId === "string" ? ev.artifactId : "";
      var key = artifactId || (uri + "|" + digest);
      if (!byKey[key]) {
        byKey[key] = {
          key: key, artifactId: artifactId, uri: uri,
          digest: digest, items: [],
        };
        groups.push(byKey[key]);
      }
      byKey[key].items.push(ev);
    });
    if (!groups.length) {
      evidenceList.innerHTML =
        '<div class="empty-state"><h3>No Evidence</h3><p>Run evidence discovery to populate this page.</p></div>';
      return;
    }

    var html = '<p class="obs-note evidence-overview" data-evidence-overview="1">' +
      escHtml(groups.length + (groups.length === 1 ? " artifact" : " artifacts") +
        " · " + items.length + (items.length === 1 ? " evidence item" : " evidence items")) +
      "</p>" +
      '<p class="obs-note" data-evidence-signature-note="1">CRL raw observations are ' +
      "unsigned and verified through the CRL manifest; " +
      "external evidence keeps its upstream signature.</p>";
    groups.forEach(function (group) {
      var crlCount = 0;
      var externalCount = 0;
      var latestByKind = { sbom: null, vuln: null, application: null };
      group.items.forEach(function (ev) {
        if (evidenceSource(ev).kind === "crl") crlCount += 1;
        else externalCount += 1;
        if (typeof ev.id === "string" && ev.id) {
          if (ev.predicateType === EVIDENCE_PREDICATE.SBOM && !latestByKind.sbom) {
            latestByKind.sbom = ev.id;
          } else if (ev.predicateType === EVIDENCE_PREDICATE.VULN && !latestByKind.vuln) {
            latestByKind.vuln = ev.id;
          } else if (ev.predicateType === EVIDENCE_PREDICATE.APPLICATION_ANALYSIS &&
                     !latestByKind.application) {
            latestByKind.application = ev.id;
          }
        }
      });
      html += '<div class="detail-card evidence-artifact-card" data-evidence-artifact-id="' +
        escHtml(group.artifactId) + '">';
      html += '<h3><code class="mono-block">' +
        escHtml(group.uri || "Unknown repository") + "</code></h3>";
      html += "<dl>";
      html += '<dt>Digest</dt><dd><code class="break-all">' +
        escHtml(group.digest ? "sha256:" + group.digest : "Unknown digest") +
        "</code></dd>";
      html += "<dt>Evidence</dt><dd>" + group.items.length +
        (group.items.length === 1 ? " item" : " items");
      if (crlCount) html += " " + badge(crlCount + " CRL", "info");
      if (externalCount) {
        html += " " + badge(externalCount + " external", "default");
      }
      html += "</dd></dl>";
      html += '<div class="table-scroll"><table class="matrix-table evidence-table">';
      html += "<thead><tr>";
      html += "<th>Evidence</th><th>Source</th><th>Key facts</th>";
      html += "<th>Producer / signature</th><th>Discovery</th>";
      html += "<th>Verification</th><th>Observed</th>";
      html += "</tr></thead><tbody>";
      group.items.forEach(function (ev) {
        var src = evidenceSource(ev);
        var evidenceId = typeof ev.id === "string" ? ev.id : "";
        var contentKind = null;
        if (evidenceId && group.artifactId) {
          if (ev.predicateType === EVIDENCE_PREDICATE.SBOM &&
              evidenceId === latestByKind.sbom) {
            contentKind = "sbom";
          } else if (ev.predicateType === EVIDENCE_PREDICATE.VULN &&
                     evidenceId === latestByKind.vuln) {
            contentKind = "vuln";
          } else if (ev.predicateType === EVIDENCE_PREDICATE.APPLICATION_ANALYSIS &&
                     evidenceId === latestByKind.application) {
            contentKind = "application";
          }
        }
        html += '<tr data-evidence-id="' + escHtml(evidenceId) + '">';
        html += "<td>";
        if (contentKind) {
          html += '<button type="button" class="evidence-detail-toggle" ' +
            'data-evidence-toggle="' + escHtml(evidenceId) + '" ' +
            'data-evidence-content-kind="' + contentKind + '" ' +
            'data-evidence-content-artifact="' + escHtml(group.artifactId) + '" ' +
            'aria-expanded="false" aria-label="Show evidence content">&#9656;</button>';
        }
        html += "<strong>" +
          escHtml(ev.predicateName || ev.predicateType || "Unknown evidence") +
          "</strong>";
        if (ev.statement && evidenceCount(ev.statement.sizeBytes)) {
          html += '<span class="matrix-sub">Statement ' +
            escHtml(formatBytes(ev.statement.sizeBytes)) + "</span>";
        }
        html += "</td>";
        html += "<td>" + badge(src.label, src.kind === "crl" ? "info" : "default") +
          "</td>";
        html += "<td>" + evidenceSummaryHtml(ev) + "</td>";
        html += "<td>" + evidenceProducerSignatureHtml(ev) + "</td>";
        html += "<td>" +
          badge(evidenceDiscoveryLabel(ev.status), statusBadgeClassEvidence(ev.status)) +
          "</td>";
        html += "<td>" + evidenceVerificationHtml(ev) + "</td>";
        html += "<td>" + evidenceObservedHtml(ev) + "</td>";
        html += "</tr>";
        if (contentKind) {
          html += '<tr class="evidence-detail-row"><td class="hidden" colspan="7" ' +
            'id="evidence-detail-' + escHtml(encodeURIComponent(evidenceId)) +
            '"></td></tr>';
        }
      });
      html += "</tbody></table></div>";
      html += "</div>";
    });

    evidenceList.innerHTML = html;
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

  if (evidenceList && typeof evidenceList.addEventListener === "function") {
    evidenceList.addEventListener("click", function (e) {
      var more = evidenceTargetByAttr(e && e.target, "data-evidence-content-more");
      if (more) {
        if (e.preventDefault) e.preventDefault();
        var moreId = more.getAttribute("data-evidence-content-more");
        if (typeof moreId === "string" && moreId) loadMoreEvidenceContent(moreId);
        return;
      }
      var btn = evidenceTargetByAttr(e && e.target, "data-evidence-toggle");
      if (!btn) return;
      if (e.preventDefault) e.preventDefault();
      var id = btn.getAttribute("data-evidence-toggle");
      if (typeof id === "string" && id) toggleEvidenceDetail(btn, id);
    });
  }

  return {
    loadDataQuality, loadEvidence, loadSourceLinks, loadSyncStatus,
    renderDataQuality, renderEvidence, renderSourceLinks, renderSyncStatus
  };
};
