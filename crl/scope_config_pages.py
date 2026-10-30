"""Management page rendering — P2-I (R2 §3.3, §6).

Semantic HTML forms only: no inline <script>, no event-handler
attributes, no <style> blocks or attributes, no stylesheets, images,
fonts, fetch/XHR, and zero external links (help text is inline).
Every repository/tag/digest/error string passes through :func:`_esc`,
whose output matches the production ``escHtml`` convention
(``&`` → ``&amp;``, ``<`` → ``&lt;``, ``>`` → ``&gt;``,
``"`` → ``&quot;``; stdlib ``html.escape`` additionally encodes the
apostrophe, which renders identically and stays fail-closed).

Every response — pages, errors, and downloads — carries the frozen
security headers from :data:`SECURITY_HEADERS`.
"""

from __future__ import annotations

import html

# Frozen response headers for every management response (task
# contract_invariants.security_headers_csp).
SECURITY_HEADERS = (
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Cache-Control", "no-store"),
    ("Content-Security-Policy",
     "default-src 'none'; script-src 'none'; style-src 'none'; "
     "img-src 'none'; font-src 'none'; connect-src 'none'; "
     "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
)

HTML_CONTENT_TYPE = "text/html; charset=utf-8"
JSON_DOWNLOAD_TYPE = "application/json"

# The console is mounted by the API process under a single path prefix; every
# form action and internal link is an absolute same-origin /scope/... path.
MOUNT_PREFIX = "/scope"

# Static long-operation copy (R1a A-1, updated by the 8090 merge): the console
# shares the API's single request thread, so one inventory walk occupies it
# for minutes.  Inbound request reads are capped by the process read deadline;
# the walk itself stops starting new logical GETs once it passes the soft walk
# budget and returns a non-authoritative partial.  Completion time is NOT
# bounded (accepted residual).  This is static guidance text only — no live
# in-flight busy response is claimed anywhere.
LONG_OPERATION_NOTE = (
    "The scope console runs on the API's single request thread: inventory "
    "walks the registry serially and may occupy that thread for minutes. "
    "Inbound request reads are capped by the server read deadline; a walk "
    "stops starting new logical requests once it passes the soft walk budget "
    "and returns a non-authoritative partial. Completion time is not bounded; "
    "submit Refetch once and wait instead of resubmitting."
)


def _esc(value: object) -> str:
    """Escape external text for HTML (production escHtml convention)."""
    return html.escape("" if value is None else str(value), quote=True)


def page(title: str, body: str) -> str:
    """Wrap *body* (already-escaped fragments) in a minimal document."""
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<title>{_esc(title)}</title>\n"
        "</head>\n<body>\n"
        "<nav><a href=\"/\">Dashboard</a> · "
        f"<a href=\"{MOUNT_PREFIX}\">Scope home</a></nav>\n"
        f"<h1>{_esc(title)}</h1>\n"
        f"{body}\n"
        "</body>\n</html>\n"
    )


def error_page(
    code: str,
    reason: str,
    *,
    status_note: str = "",
    rejected_value: str | None = None,
    allowed_keys: list[str] | None = None,
    allowed_total: int | None = None,
    return_path: str | None = None,
) -> str:
    """Fail-closed error page: stable code, optional bounded context."""
    extra = f"<p>Status: {_esc(status_note)}</p>\n" if status_note else ""
    rejected = ""
    if rejected_value is not None:
        bounded = "".join(
            "?" if ord(ch) < 0x20 or ord(ch) == 0x7F else ch
            for ch in rejected_value[:128])
        suffix = "…" if len(rejected_value) > 128 else ""
        rejected = (
            f"<p>Rejected value: <code>{_esc(bounded)}{suffix}</code></p>\n")
    allowed = ""
    if allowed_keys:
        total = allowed_total if allowed_total is not None else len(allowed_keys)
        items = "".join(
            f"<li><code>{_esc(key)}</code></li>\n" for key in allowed_keys)
        truncated = ""
        if total > len(allowed_keys):
            truncated = (
                f"<p>{_esc(total - len(allowed_keys))} more key(s) not shown."
                f"</p>\n")
        allowed = (
            "<h3>Available application keys</h3>\n"
            f"<ul>\n{items}</ul>\n{truncated}")
    back = return_path or f"{MOUNT_PREFIX}/"
    back_label = "Back to selection" if return_path else "Back to start"
    return page(
        "Scope configuration operator",
        f"<h2>Request refused</h2>\n"
        f"<p>Error code: <code>{_esc(code)}</code></p>\n"
        f"<p>Reason: {_esc(reason)}</p>\n"
        f"{rejected}{allowed}{extra}"
        f"<p><a href=\"{_esc(back)}\">{_esc(back_label)}</a></p>\n",
    )


def _hidden_csrf(csrf_token: str) -> str:
    return (
        f"<input type=\"hidden\" name=\"csrf_token\" "
        f"value=\"{_esc(csrf_token)}\">\n"
    )


def _hidden_idempotency(token: str) -> str:
    return (
        f"<input type=\"hidden\" name=\"idempotency_token\" "
        f"value=\"{_esc(token)}\">\n"
    )


def _start_new_form(csrf_token: str) -> str:
    return (
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/clear\">\n"
        f"{_hidden_csrf(csrf_token)}"
        "<p><button type=\"submit\">Start new selection</button></p>\n"
        "</form>\n"
    )


def _confirmed_fragment(csrf_token: str) -> str:
    return (
        "<p><strong>Selection confirmed and enqueued.</strong></p>\n"
        f"<p><a href=\"{MOUNT_PREFIX}/status\">View status</a> · "
        f"<a href=\"{MOUNT_PREFIX}/export\">Download export</a></p>\n"
        f"{_start_new_form(csrf_token)}"
    )


def start_page(
    adapters: list[tuple[str, str, str]],
    applications: list[str],
    csrf_token: str,
    notice: str | None = None,
    *,
    show_continue: bool = False,
    current_adapter: str | None = None,
    confirmed: bool = False,
) -> str:
    """Adapter choice (GET /): no network, no mutation.

    The current adapter comes only from server-side session state; changing
    the select does not take effect until the Choose button is submitted.
    """
    del applications
    note = f"<p>{_esc(notice)}</p>\n" if notice and not confirmed else ""
    current = (
        f"<p>Current adapter: <strong>{_esc(current_adapter)}</strong></p>\n"
        if current_adapter else
        "<p>Current adapter: <strong>(none)</strong></p>\n"
    )
    confirmed_html = _confirmed_fragment(csrf_token) if confirmed else ""
    forward = (
        f"<p><a href=\"{MOUNT_PREFIX}/candidates\">"
        "Continue to candidates</a></p>\n"
        if show_continue else ""
    )
    options = "\n".join(
        f"<option value=\"{_esc(adapter_id)}\""
        f"{' selected' if adapter_id == current_adapter else ''}>"
        f"{_esc(adapter_id)} ({_esc(implementation)}; {_esc(origin)})"
        f"</option>"
        for adapter_id, implementation, origin in adapters
    )
    return page(
        "Scope configuration operator",
        f"<p>Selection and preview happen only in the server-side session. "
        f"Confirm enqueues the inclusion Operation; the Worker then writes "
        f"scope, creates the application and imports artifacts. Export is "
        f"only an optional copy.</p>\n{note}{current}{confirmed_html}"
        f"<h2>1. Choose adapter</h2>\n"
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/select\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"<p><label>Registry adapter "
        f"<select name=\"adapter_id\">\n{options}\n</select></label> "
        f"<button type=\"submit\">Choose</button></p>\n"
        f"<p>Changing this list does not take effect until you press "
        f"Choose.</p>\n"
        f"</form>\n"
        f"{forward}"
        f"{_start_new_form(csrf_token) if not confirmed else ''}",
    )


def _application_datalist(applications: list[str]) -> str:
    options = "\n".join(
        f"<option value=\"{_esc(slug)}\"></option>" for slug in applications)
    return f"<datalist id=\"scope-applications\">\n{options}\n</datalist>\n"


def _summary_fragment(summary: dict | None) -> str:
    if not summary:
        return ""
    errors = summary.get("error_lines") or []
    details = ""
    if summary.get("errors", 0) > 0 and errors:
        lines = "".join(f"<li>{_esc(line)}</li>\n" for line in errors)
        details = f"<h4>Error/collision details</h4>\n<ul>\n{lines}</ul>\n"
    return (
        "<h3>Selection summary</h3>\n<ul>\n"
        f"<li>Will be included/re-confirmed: "
        f"{_esc(summary.get('targets', 0))}</li>\n"
        f"<li>Already managed, unchanged: "
        f"{_esc(summary.get('already_managed', 0))}</li>\n"
        f"<li>Observed, not selected: "
        f"{_esc(summary.get('observed_not_selected', 0))}</li>\n"
        f"<li>Errors/collisions: {_esc(summary.get('errors', 0))}</li>\n"
        "</ul>\n"
        f"{details}")


def _continue_link(summary: dict | None) -> str:
    if not summary or summary.get("targets", 0) <= 0:
        return ""
    return (
        f"<p><a href=\"{MOUNT_PREFIX}/preview\">"
        "Continue to preview</a></p>\n")


def _tree_layout(nodes: list[dict]) -> tuple[dict[str, dict], dict[str, list[str]], list[str]]:
    """Build parent/child maps and a deterministic pre-order from flat nodes."""
    by_prefix = {node["prefix"]: node for node in nodes}
    children: dict[str, list[str]] = {prefix: [] for prefix in by_prefix}
    roots: list[str] = []
    for prefix in by_prefix:
        if not prefix:
            roots.append(prefix)
            continue
        parent = prefix.rsplit("/", 1)[0] if "/" in prefix else ""
        if parent in by_prefix:
            children[parent].append(prefix)
        else:
            roots.append(prefix)
    for prefix in children:
        children[prefix].sort()
    roots.sort()
    ordered: list[str] = []

    def walk(prefix: str) -> None:
        ordered.append(prefix)
        for child in children.get(prefix, ()):
            walk(child)

    for root in roots:
        walk(root)
    return by_prefix, children, ordered


def inventory_prefix_fragment(
    nodes: list[dict],
    csrf_token: str,
    applications: list[str],
    *,
    idempotency_token: str | None = None,
    scope_projection_ok: bool = True,
    summary: dict | None = None,
) -> str:
    """Prefix-folded inventory fragment with per-group application inputs.

    *nodes* is the display-only path-prefix tree: each node carries its
    ``prefix``/``depth``, subtree ``included``/``not_included`` counts, the
    group ``application`` input value and the node's direct ``repos`` rows.
    Grouping and folding are display only — every selection is an explicit
    per-repository value and no prefix ever authorizes.  Nested native
    ``<details>`` elements render the hierarchy; each group's form lives
    outside the tree and controls associate with it through ``form="g-N"``.
    Already-included rows are read-only text (``[included] <repo>``); only
    non-included rows carry checkboxes and can be selected/deselected.
    """
    idem = _hidden_idempotency(idempotency_token) \
        if idempotency_token else ""
    by_prefix, children, ordered = _tree_layout(nodes)
    form_ids = {prefix: f"g-{index}"
                for index, prefix in enumerate(ordered)}
    group_forms: list[str] = []
    for prefix in ordered:
        group_forms.append(
            f"<form id=\"{form_ids[prefix]}\" method=\"post\" "
            f"action=\"{MOUNT_PREFIX}/select\">\n"
            f"{_hidden_csrf(csrf_token)}"
            f"<input type=\"hidden\" name=\"group\" "
            f"value=\"{_esc(prefix)}\">\n"
            "</form>\n")

    def render(prefix: str, *, is_open: bool = False) -> str:
        node = by_prefix[prefix]
        form_id = form_ids[prefix]
        label = prefix if prefix else "(root)"
        suggested = node.get("placeholder") or "default"
        body = [
            f"<p><label>Application for newly included rows in this group "
            f"(blank = default; included rows keep their original "
            f"application; a key is neither identity nor "
            f"authorization)<br>\n"
            f"<input type=\"text\" name=\"application\" size=\"32\" "
            f"form=\"{form_id}\" "
            f"value=\"{_esc(node['application'])}\" "
            f"placeholder=\"{_esc(suggested)}\" "
            f"list=\"scope-applications\"></label></p>\n",
            f"<p><label>Optional nickname for newly included rows in this "
            f"group (display only; may repeat; not identity; not "
            f"authorization)<br>\n"
            f"<input type=\"text\" name=\"display_name\" size=\"32\" "
            f"form=\"{form_id}\" "
            f"value=\"{_esc(node.get('display_name', ''))}\"></label></p>\n",
        ]
        for repo in node["repos"]:
            repository = repo["repository"]
            tag_text = ", ".join(repo["tags"][:20])
            if len(repo["tags"]) > 20:
                tag_text += f", … ({len(repo['tags'])} total)"
            if repo["included"]:
                body.append(
                    f"<p><span>[included] {_esc(repository)}</span><br>\n"
                    f"<span>Tags: {_esc(tag_text)}</span></p>\n")
                continue
            checked = " checked" if repo["selected"] else ""
            body.append(
                f"<p><label><input type=\"checkbox\" name=\"repo\" "
                f"form=\"{form_id}\" "
                f"value=\"{_esc(repository)}\"{checked}> "
                f"{_esc(repository)}</label><br>\n"
                f"<span>Tags: {_esc(tag_text)}</span></p>\n")
        body.append(
            f"<p><button type=\"submit\" form=\"{form_id}\" "
            f"name=\"select_group\" value=\"1\">"
            f"Select all not-included under this prefix "
            f"({node['not_included']})</button> "
            f"<button type=\"submit\" form=\"{form_id}\">"
            f"Apply checked rows in this group</button></p>\n")
        open_attr = " open" if is_open else ""
        child_html = "".join(
            render(child) for child in children.get(prefix, ()))
        return (
            f"<details{open_attr}>\n"
            f"<summary>{_esc(label)} "
            f"({node['included']} included, "
            f"{node['not_included']} not included, "
            f"{node.get('selected', 0)} selected)</summary>\n"
            f"{''.join(body)}{child_html}"
            "</details>\n")

    degradation = "" if scope_projection_ok else (
        "<p>The authoritative scope projection is unavailable; the included "
        "counts below are fail-closed and may be incomplete. Selection that "
        "depends on them is refused.</p>\n")
    parts = [
        "<h2>2. Repositories by path prefix</h2>\n",
        "<p>Grouping is display-only; selection is per repository.</p>\n",
        _continue_link(summary),
        degradation,
        f"<p>{_esc(LONG_OPERATION_NOTE)}</p>\n",
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/inventory\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"{idem}"
        f"<p><button type=\"submit\" name=\"refetch\" value=\"1\">"
        f"Refetch inventory</button></p>\n"
        f"</form>\n",
        _application_datalist(applications),
        "".join(group_forms),
    ]
    roots = [
        prefix for prefix in by_prefix
        if not prefix or (
            prefix.rsplit("/", 1)[0] if "/" in prefix else "")
        not in by_prefix
    ]
    parts.extend(
        render(prefix, is_open=(index == 0))
        for index, prefix in enumerate(sorted(roots)))
    return "".join(parts)


def inventory_page(
    adapter_id: str,
    nodes: list[dict],
    csrf_token: str,
    applications: list[str],
    notice: str | None = None,
    *,
    idempotency_token: str | None = None,
    scope_projection_ok: bool = True,
    summary: dict | None = None,
) -> str:
    """Inventory entry page with unchecked boxes and prefix folding.

    Also serves the fresh-session first-run entry: with empty ``nodes`` the
    Refetch form plus the static long-operation note still render, so a new
    session always has a UI path to start inventory.
    """
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    context = f"<p>Adapter: {_esc(adapter_id)}</p>\n"
    return page(
        "Scope configuration operator",
        context + note + inventory_prefix_fragment(
            nodes, csrf_token, applications,
            idempotency_token=idempotency_token,
            scope_projection_ok=scope_projection_ok,
            summary=summary)
        + _summary_fragment(summary) + _continue_link(summary))


def manual_page(
    adapter_id: str,
    application: str,
    csrf_token: str,
    report_lines: list[str],
    notice: str | None = None,
) -> str:
    """Generic-OCI manual import: single, bulk, and file inputs."""
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    report = "".join(f"<li>{_esc(line)}</li>\n" for line in report_lines)
    return page(
        "Scope configuration operator",
        f"<p>Adapter: {_esc(adapter_id)}; "
        f"application: {_esc(application)}</p>\n{note}"
        f"<h2>2. Manual repository input (no catalog probing)</h2>\n"
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/select\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"<p><label>Single repository path<br>\n"
        f"<input type=\"text\" name=\"single\" size=\"64\"></label></p>\n"
        f"<p><label>Bulk input (one repository path per line)<br>\n"
        f"<textarea name=\"bulk\" rows=\"8\" cols=\"64\"></textarea>"
        f"</label></p>\n"
        f"<p><button type=\"submit\">Import single/bulk</button></p>\n"
        f"</form>\n"
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/select\" "
        f"enctype=\"multipart/form-data\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"<p><label>Repository file (text, one path per line)<br>\n"
        f"<input type=\"file\" name=\"repositories_file\"></label></p>\n"
        f"<p><button type=\"submit\">Import file</button></p>\n"
        f"</form>\n"
        f"<h2>Import report</h2>\n<ul>\n{report}</ul>\n",
    )


def _target_list_fragment(targets: list[dict] | None) -> str:
    if targets is None:
        return ""
    grouped: dict[str, list[str]] = {}
    for target in targets:
        application = str(target.get("application", ""))
        locator = target.get("locator") or {}
        repository = str(locator.get("repository", ""))
        grouped.setdefault(application, []).append(repository)
    rows: list[str] = []
    for application in sorted(grouped):
        rows.append(f"<h3>Application: <code>{_esc(application)}</code></h3>\n<ul>\n")
        for repository in sorted(grouped[application]):
            rows.append(
                f"<li>application <code>{_esc(application)}</code> · "
                f"repository <code>{_esc(repository)}</code></li>\n")
        rows.append("</ul>\n")
    return "".join(rows)


def confirm_form(
    repos: int,
    csrf_token: str,
    version: int,
    idempotency_token: str,
    *,
    batches: int | None = None,
    targets: list[dict] | None = None,
    error_lines: list[str] | None = None,
) -> str:
    """Merged 3. Review and confirm section.

    The exact repository list is built from the same server-derived targets
    that are enqueued.  ``required`` is browser UX only; the server-side ack
    check remains authoritative.
    """
    target_count = len(targets) if targets is not None else repos
    batch_note = ""
    if batches is not None and batches > 1:
        batch_note = (
            f"<p>This will enqueue {_esc(batches)} Operations "
            f"(batches of up to 256).</p>\n")
    error_note = ""
    if error_lines:
        items = "".join(f"<li>{_esc(line)}</li>\n" for line in error_lines)
        error_note = f"<h3>Errors</h3>\n<ul>\n{items}</ul>\n"
    if target_count == 0:
        list_body = "<p>No repositories selected</p>\n"
        actions = (
            f"<p><a href=\"{MOUNT_PREFIX}/candidates\">"
            "Back to selection</a></p>\n")
    else:
        list_body = _target_list_fragment(targets)
        actions = (
            f"<form method=\"post\" action=\"{MOUNT_PREFIX}/confirm\">\n"
            f"{_hidden_csrf(csrf_token)}"
            f"{_hidden_idempotency(idempotency_token)}"
            f"<input type=\"hidden\" name=\"version\" value=\"{version}\">\n"
            f"<p><label><input type=\"checkbox\" name=\"confirm_ack\" "
            f"value=\"on\" required> I have reviewed the selection and confirm "
            f"enqueuing the inclusion Operation.</label></p>\n"
            f"<p><button type=\"submit\">Confirm</button></p>\n"
            f"</form>\n"
            f"<form method=\"post\" action=\"{MOUNT_PREFIX}/clear\">\n"
            f"{_hidden_csrf(csrf_token)}"
            f"<p><button type=\"submit\">Clear pending selection "
            f"(does not remove managed scope)</button></p>\n"
            f"</form>\n"
            f"<p><a href=\"{MOUNT_PREFIX}/candidates\">"
            "Back to selection</a></p>\n")
    return (
        f"<h2>3. Review and confirm</h2>\n"
        f"<details open><summary>{_esc(target_count)} repositories"
        "</summary>\n"
        f"{list_body}"
        "</details>\n"
        f"{error_note}{batch_note}{actions}"
    )


def preview_page(
    report_lines: list[str],
    diff_text: str,
    confirm_fragment: str = "",
    notice: str | None = None,
    export_ready: bool = False,
    *,
    summary: dict | None = None,
    diff_link_only: bool = False,
) -> str:
    """Read-only preview/diff page.

    When *confirm_fragment* is present it already contains the merged
    ``3. Review and confirm`` section; this wrapper adds the notice, diff
    link/content and optional export link without repeating the target list.
    """
    del report_lines, summary
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    if diff_link_only:
        diff = (
            f"<h2>Generated configuration diff</h2>\n"
            f"<p><a href=\"{MOUNT_PREFIX}/diff\">"
            "View generated configuration diff</a></p>\n"
            "<p>This is a configuration target preview, not written "
            "scope.</p>\n")
    else:
        diff = (
            f"<h2>Generated configuration diff (context: 3 lines)</h2>\n"
            f"<pre>{_esc(diff_text) if diff_text else '(no changes)'}</pre>\n")
    download = (
        f"<p>Next: <a href=\"{MOUNT_PREFIX}/export\">Download export</a></p>\n"
        if export_ready else ""
    )
    return page(
        "Scope configuration operator",
        f"{note}{confirm_fragment}{diff}{download}",
    )


def candidates_page(
    adapter_id: str | None,
    report_lines: list[str],
    notice: str | None = None,
    groups_fragment: str = "",
    *,
    summary: dict | None = None,
    csrf_token: str | None = None,
    confirmed: bool = False,
) -> str:
    """Read-only rendering of the current in-memory selection state."""
    note = f"<p>{_esc(notice)}</p>\n" if notice and not confirmed else ""
    context = f"<p>Adapter: {_esc(adapter_id or '(none)')}</p>\n"
    if summary is not None:
        report = _summary_fragment(summary)
    else:
        report = (
            "<ul>\n" + "".join(
                f"<li>{_esc(line)}</li>\n" for line in report_lines)
            + "</ul>\n")
    confirmed_html = _confirmed_fragment(csrf_token) \
        if confirmed and csrf_token else ""
    start_new = _start_new_form(csrf_token) \
        if csrf_token and not confirmed else ""
    return page(
        "Scope configuration operator",
        f"{context}{note}{confirmed_html}{groups_fragment}"
        f"<h2>Current candidates</h2>\n{report}"
        f"{_continue_link(summary)}{start_new}"
        f"<p><a href=\"{MOUNT_PREFIX}/\">Back to start</a></p>\n",
    )


def status_page(
    detail: dict | None, notice: str | None = None,
    *, csrf_token: str | None = None,
) -> str:
    """Read-only Operation status view (v0.1 Slice 1 §6).

    *detail* is the bounded, server-side projection of the enqueued
    ``sync-repository-selection`` Operation (id / status / error code /
    timestamps / recent events) or ``None`` when no Operation was enqueued in
    this session.  Every field is escaped; no external text is rendered raw.
    """
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    start_new = _start_new_form(csrf_token) if csrf_token else ""
    if not detail:
        return page(
            "Scope configuration operator",
            f"{note}<h2>Sync operation</h2>\n"
            f"<p>No sync Operation was enqueued in this session.</p>\n"
            f"<p><a href=\"{MOUNT_PREFIX}/preview\">Back to preview</a> · "
            f"<a href=\"{MOUNT_PREFIX}/\">Back to start</a></p>\n"
            f"{start_new}",
        )
    events = detail.get("events", [])
    rows = "".join(
        f"<li>{_esc(ev.get('sequence'))}. [{_esc(ev.get('status'))}] "
        f"{_esc(ev.get('eventType'))} {_esc(ev.get('createdAt'))}</li>\n"
        for ev in events
    )
    error = detail.get("errorCode")
    error_line = (
        f"<p>Error code: <code>{_esc(error)}</code></p>\n" if error else "")
    return page(
        "Scope configuration operator",
        f"{note}<h2>Sync operation</h2>\n"
        f"<p>Operation id: <code>{_esc(detail.get('id'))}</code></p>\n"
        f"<p>Status: <strong>{_esc(detail.get('status'))}</strong></p>\n"
        f"{error_line}"
        f"<p>Adapter: {_esc(detail.get('adapterId') or '(unknown)')}</p>\n"
        f"<p>Targets: {_esc(detail.get('targetCount'))}</p>\n"
        f"<p>Created: {_esc(detail.get('createdAt'))}; "
        f"updated: {_esc(detail.get('updatedAt'))}</p>\n"
        f"<h3>Recent events</h3>\n<ul>\n{rows}</ul>\n"
        f"<p><a href=\"{MOUNT_PREFIX}/status\">Refresh</a> · "
        f"<a href=\"{MOUNT_PREFIX}/preview\">Back to preview</a> · "
        f"<a href=\"{MOUNT_PREFIX}/\">Back to start</a></p>\n"
        f"{start_new}",
    )
