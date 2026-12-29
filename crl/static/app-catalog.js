window.createCatalogPage = function (deps) {
  "use strict";

  const {
    adminFetchJSON, adminTokenHas, applicationCreateForm, applicationCreateSlug,
    applicationWriteStatus, applicationsList, buildsList, fetchJSON,
    generateIdempotencyKey, getCurrentView, repositoriesList,
    repositoryFilterApplication, repositoryFilterApply, repositoryFilterPath,
    repositoryFilterReset, repositoryFilterStatus, repositoryFilterUri,
    repositoryLimit, repositoryNext, repositoryPageInfo, repositoryPrev,
    repositoryWriteStatus, revisionsList, startOperationPolling, viewRepositories
  } = deps;

  const {
    applicationLabel, badge, escHtml, extLink, isSimpleApplicationSlug,
    managementErrorText
  } = window.CRLAppCore;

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
    if (getCurrentView() === viewRepositories) loadRepositories();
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
      html += '<td><div class="repo-actions" style="display:inline-flex;' +
        'align-items:center;flex-wrap:nowrap;margin-top:0;white-space:nowrap">' +
        repositoryStatusBadge(repo.status);
      html += '<button type="button" class="btn repository-status-toggle" ' +
        'style="white-space:nowrap;flex:none" data-uri="' +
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

  return {
    loadApplications, loadBuilds, loadRepositories, loadRevisions,
    renderApplications, renderBuilds, renderRepositories, renderRevisions,
    statusBadgeClass, submitManagementAction
  };
};
