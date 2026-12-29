window.createOriginsPage = function (pages, deps) {
  "use strict";

  const {
    artifactEvidencePanel, artifactOriginPathsList, artifactOriginPathsPanel,
    artifactOriginPathsSummary, artifactOriginPathsTitle, artifactsList, fetchJSON,
    trustedVendorsList
  } = deps;

  const {
    badge, escHtml, evidenceLevelClass, extLink, linkSourceLabel,
    linkStatusBadgeClass, pathStatusClass, safeExternalUrl, shortDigest
  } = window.CRLAppCore;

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

  // ---- External-Origin Phase 6: Origin path detail panel (read-only) ------

  var originPathsGen = 0;
  function nextOriginPathsGeneration() { return ++originPathsGen; }

  function openArtifactOriginPaths(artifactId) {
    pages.completion.invalidateAssessment();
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

  // ---- origin rendering (Phase A) -----------------------------------------

  function originReference(origin) {
    var ref = origin && origin.originReference;
    return (ref && typeof ref === "object" && !Array.isArray(ref)) ? ref : {};
  }

  function upstreamLocation(origin) {
    var ref = originReference(origin);
    var registry = typeof ref.source_registry === "string"
      ? ref.source_registry.trim() : "";
    var repository = typeof ref.source_repository === "string"
      ? ref.source_repository.trim() : "";
    var upstreamId = typeof ref.trusted_source_policy === "string"
      ? ref.trusted_source_policy : "";
    if ((!registry || !repository) && origin && Array.isArray(origin.verifiedPaths)) {
      for (var i = 0; i < origin.verifiedPaths.length; i++) {
        var path = origin.verifiedPaths[i];
        if (!path || path.type !== "upstream-mirrored") continue;
        if (!registry && typeof path.sourceRegistry === "string") {
          registry = path.sourceRegistry.trim();
        }
        if (!repository && typeof path.sourceRepository === "string") {
          repository = path.sourceRepository.trim();
        }
        if (!upstreamId && typeof path.upstreamId === "string") {
          upstreamId = path.upstreamId;
        }
        if (registry && repository) break;
      }
    }
    if (!registry || !repository) return null;
    if (/[\s<>"']/.test(registry + repository)) return null;
    var base = /^https?:\/\//i.test(registry) ? registry : "https://" + registry;
    var url = safeExternalUrl(base.replace(/\/+$/, "") + "/" +
      repository.replace(/^\/+/, ""));
    if (!url) return null;
    return { url: url, upstreamId: upstreamId };
  }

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
      var status = origin.originVerification.status;
      html += " " + badge(status, vMap[status] || "default");
      var hideReason = status === "verified" &&
        (origin.originClass === "platform-built" ||
         origin.originClass === "upstream-mirrored");
      if (!hideReason && origin.originVerification.reason) {
        html += " " + escHtml(origin.originVerification.reason);
      }
    }
    if (origin.originClass === "upstream-mirrored") {
      var up = upstreamLocation(origin);
      if (up) {
        html += "<br><span class='obs-note'>Upstream repository:</span> ";
        if (up.upstreamId) {
          html += "<span class='obs-note'>" + escHtml(up.upstreamId) + "</span> ";
        }
        html += "<code class='break-all'>" + escHtml(up.url) + "</code>" +
          extLink(up.url);
      }
    }
    // Link-C: platform-built source-link details.
    if (origin.originClass === "platform-built") {
      var ref = originReference(origin);
      var sl = origin.sourceLink;
      if (!sl && (ref.source_repository_uri || ref.commit_sha)) {
        sl = {
          sourceRepositoryUri: ref.source_repository_uri,
          commitSha: ref.commit_sha,
          linkSource: ref.link_source,
          linkStatus: ref.link_status,
          buildRunId: ref.build_run_id,
          evidenceRecordId: ref.evidence_record_id,
          verificationRecordId: ref.verification_record_id,
        };
      }
      if (sl) {
        if (sl.sourceRepositoryUri) {
          html += "<br><span class='obs-note'>Source repository:</span> " +
            "<code class='break-all'>" + escHtml(sl.sourceRepositoryUri) + "</code>";
        }
        if (sl.commitSha) {
          html += "<br><span class='obs-note'>Commit:</span> " +
            "<code class='break-all'>" + escHtml(sl.commitSha) + "</code>";
        }
        if (sl.buildRunId || ref.build_run_num) {
          html += "<br><span class='obs-note'>Build run:</span> ";
          if (ref.build_run_num) {
            html += "#" + escHtml(String(ref.build_run_num));
          }
          if (sl.buildRunId) {
            html += (ref.build_run_num ? " " : "") +
              "<code class='break-all'>" + escHtml(sl.buildRunId) + "</code>";
          }
        }
        if (sl.linkSource || sl.linkStatus) {
          html += "<br><span class='obs-note'>Source link:</span>";
          if (sl.linkSource) {
            html += " " + badge(linkSourceLabel(sl.linkSource), "info");
          }
          if (sl.linkStatus) {
            html += " " + badge(sl.linkStatus,
              linkStatusBadgeClass(sl.linkStatus));
          }
        }
        var evidenceId = sl.evidenceRecordId || ref.evidence_record_id || null;
        if (evidenceId) {
          html += "<br><span class='obs-note'>Evidence ID:</span> <code>" +
            escHtml(evidenceId) + "</code>";
        }
        if (sl.verificationRecordId) {
          html += "<br><span class='obs-note'>Verification ID:</span> <code>" +
            escHtml(sl.verificationRecordId) + "</code>";
        }
      }
    }
    // Reference summary (structured classes above render their own details).
    if (origin.referenceSummary && origin.originClass !== "platform-built" &&
        origin.originClass !== "upstream-mirrored") {
      html += "<br><code class='mono-block'>" +
        escHtml(origin.referenceSummary) + "</code>";
    }
    if (origin.observedAt) {
      html += "<br><small class='obs-note'>Observed: " +
        escHtml(origin.observedAt) + "</small>";
    }
    html += "</dd>";
    return html;
  }

  return {
    loadTrustedVendors, nextOriginPathsGeneration, openArtifactOriginPaths,
    renderOrigin, renderOriginPathsList, renderOriginPathsSummary,
    renderTrustedVendors, vendorSignerStateLine
  };
};
