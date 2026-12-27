window.createReportsPage = function (pages, deps) {
  "use strict";

  const {
    dqIssuesList, evidenceList, fetchJSON, sourceLinksList, syncStatusList,
    trustList
  } = deps;

  const {
    _predicateLabel, badge, crlObservationSummary, escHtml, linkSourceLabel,
    linkStatusBadgeClass, signatureBadge, statusBadgeClassEvidence,
    statusBadgeClassTrust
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
      html += pages.origins.renderOrigin(t.origin);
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

  return {
    loadDataQuality, loadEvidence, loadSourceLinks, loadSyncStatus, loadTrust,
    renderDataQuality, renderEvidence, renderSourceLinks, renderSyncStatus,
    renderTrust
  };
};
