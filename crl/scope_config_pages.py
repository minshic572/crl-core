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
        f"<h1>{_esc(title)}</h1>\n"
        f"{body}\n"
        "</body>\n</html>\n"
    )


def error_page(code: str, reason: str, *, status_note: str = "") -> str:
    """Fail-closed error page: stable code plus a value-free reason."""
    extra = f"<p>Status: {_esc(status_note)}</p>\n" if status_note else ""
    return page(
        "Scope configuration operator",
        f"<h2>Request refused</h2>\n"
        f"<p>Error code: <code>{_esc(code)}</code></p>\n"
        f"<p>Reason: {_esc(reason)}</p>\n"
        f"{extra}"
        f"<p><a href=\"{MOUNT_PREFIX}/\">Back to start</a></p>\n",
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


def start_page(
    adapters: list[tuple[str, str, str]],
    applications: list[str],
    csrf_token: str,
    notice: str | None = None,
    *,
    show_continue: bool = False,
) -> str:
    """Adapter/application choice (GET /): no network, no mutation."""
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    forward = (
        f"<p><a href=\"{MOUNT_PREFIX}/candidates\">Continue to candidates</a>"
        f"</p>\n"
        if show_continue else ""
    )
    options = "\n".join(
        f"<option value=\"{_esc(adapter_id)}\">"
        f"{_esc(adapter_id)} ({_esc(implementation)}; {_esc(origin)})"
        f"</option>"
        for adapter_id, implementation, origin in adapters
    )
    apps = "\n".join(
        f"<option value=\"{_esc(slug)}\">{_esc(slug)}</option>"
        for slug in applications
    )
    return page(
        "Scope configuration operator",
        f"<p>Explicit-scope configuration assistant. This tool only builds "
        f"candidate configuration fragments in memory; nothing is written "
        f"anywhere until an administrator downloads and reviews the output."
        f"</p>\n{note}{forward}"
        f"<h2>1. Choose adapter and application</h2>\n"
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/select\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"<p><label>Registry adapter<br>\n"
        f"<select name=\"adapter_id\">\n{options}\n</select></label></p>\n"
        f"<p><label>Application<br>\n"
        f"<select name=\"application\">\n{apps}\n</select></label></p>\n"
        f"<p><button type=\"submit\">Choose</button></p>\n"
        f"</form>\n",
    )


def inventory_groups_fragment(
    groups: list[tuple[str, list[tuple[str, tuple[str, ...], bool]],
                       str | None]],
    csrf_token: str,
    *,
    idempotency_token: str | None = None,
) -> str:
    """Inventory selection fragment (shared by the grouped view).

    ``groups`` is ``[(project, [(repository, tags, selected)], error)]``
    where ``error`` is an optional per-project frozen code shown inline.
    Repository boxes default unchecked; previously selected rows stay
    checked (explicit administrator state, never a default-select-all).
    """
    idem = _hidden_idempotency(idempotency_token) \
        if idempotency_token else ""
    parts = [
        f"<h2>2. Harbor inventory (project grouping is display only)</h2>\n",
        f"<p>{_esc(LONG_OPERATION_NOTE)}</p>\n",
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/inventory\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"{idem}"
        f"<p><button type=\"submit\" name=\"refetch\" value=\"1\">"
        f"Refetch inventory</button></p>\n"
        f"</form>\n",
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/select\">\n"
        f"{_hidden_csrf(csrf_token)}",
    ]
    for project, rows, error in groups:
        parts.append(
            f"<h3>Project: {_esc(project)} ({len(rows)} repositories)</h3>\n")
        if error:
            parts.append(f"<p>Project error: <code>{_esc(error)}</code></p>\n")
        parts.append("<ul>\n")
        for repository, tags, selected in rows:
            checked = " checked" if selected else ""
            tag_text = ", ".join(tags[:20])
            if len(tags) > 20:
                tag_text += f", … ({len(tags)} total)"
            parts.append(
                f"<li><label><input type=\"checkbox\" name=\"repo\" "
                f"value=\"{_esc(repository)}\"{checked}> "
                f"{_esc(repository)}</label><br>\n"
                f"<span>Tags: {_esc(tag_text)}</span></label></li>\n")
        parts.append("</ul>\n")
    parts.append(
        "<p><label>Withdraw a repository from the selection<br>\n"
        "<input type=\"text\" name=\"withdraw\" size=\"48\"></label></p>\n"
        "<p><button type=\"submit\">Update selection</button></p>\n"
        f"<p>After updating, continue to "
        f"<a href=\"{MOUNT_PREFIX}/preview\">preview</a> "
        "to review the candidate diff.</p>\n"
        "</form>\n")
    return "".join(parts)


def inventory_flat_fragment(
    rows: list[tuple[str, tuple[str, ...], bool]],
    csrf_token: str,
    *,
    idempotency_token: str | None = None,
) -> str:
    """Flat inventory selection fragment for a generic OCI catalog walk.

    ``rows`` is ``[(repository, tags, selected)]`` with no project grouping
    and no per-repository inline error: the generic catalog path only has a
    whole-table partial judgement.  Boxes default unchecked; previously
    selected rows stay checked (explicit administrator state).
    """
    idem = _hidden_idempotency(idempotency_token) \
        if idempotency_token else ""
    parts = [
        "<h2>2. Repositories (flat namespace; display only)</h2>\n",
        f"<p>{_esc(LONG_OPERATION_NOTE)}</p>\n",
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/inventory\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"{idem}"
        f"<p><button type=\"submit\" name=\"refetch\" value=\"1\">"
        f"Refetch inventory</button></p>\n"
        f"</form>\n",
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/select\">\n"
        f"{_hidden_csrf(csrf_token)}",
        "<ul>\n",
    ]
    for repository, tags, selected in rows:
        checked = " checked" if selected else ""
        tag_text = ", ".join(tags[:20])
        if len(tags) > 20:
            tag_text += f", … ({len(tags)} total)"
        parts.append(
            f"<li><label><input type=\"checkbox\" name=\"repo\" "
            f"value=\"{_esc(repository)}\"{checked}> "
            f"{_esc(repository)}</label><br>\n"
            f"<span>Tags: {_esc(tag_text)}</span></label></li>\n")
    parts.append("</ul>\n")
    parts.append(
        "<p><label>Withdraw a repository from the selection<br>\n"
        "<input type=\"text\" name=\"withdraw\" size=\"48\"></label></p>\n"
        "<p><button type=\"submit\">Update selection</button></p>\n"
        f"<p>After updating, continue to "
        f"<a href=\"{MOUNT_PREFIX}/preview\">preview</a> "
        "to review the candidate diff.</p>\n"
        "</form>\n")
    return "".join(parts)


def inventory_page(
    adapter_id: str,
    application: str,
    groups: list[tuple[str, list[tuple[str, tuple[str, ...], bool]],
                       str | None]],
    csrf_token: str,
    notice: str | None = None,
    *,
    idempotency_token: str | None = None,
    flat: bool = False,
) -> str:
    """Inventory entry page with unchecked boxes.

    ``groups`` is ``[(project, [(repository, tags, selected)], error)]``
    where ``error`` is an optional per-project frozen code shown inline.
    Also serves the fresh-session first-run entry: with empty ``groups``
    the Refetch form plus the static long-operation note still render,
    so a new session always has a UI path to start inventory.  ``flat``
    swaps the Harbor project grouping for the generic-OCI flat namespace.
    """
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    context = (
        f"<p>Adapter: {_esc(adapter_id)}; "
        f"application: {_esc(application)}</p>\n")
    if flat:
        rows = [row for _project, group, _error in groups for row in group]
        fragment = inventory_flat_fragment(
            rows, csrf_token, idempotency_token=idempotency_token)
        return page(
            "Scope configuration operator", context + note + fragment)
    return page(
        "Scope configuration operator",
        context + note + inventory_groups_fragment(
            groups, csrf_token, idempotency_token=idempotency_token))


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


def resolve_page(
    adapter_id: str,
    application: str,
    origin: str,
    rows: list[tuple[str, tuple[str, ...], str | None]],
    csrf_token: str,
    idempotency_token: str,
    notice: str | None = None,
    groups_fragment: str = "",
) -> str:
    """Tag/digest resolution form (explicit resolve button, never default)."""
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    parts = [
        f"<p>Adapter: {_esc(adapter_id)}; "
        f"application: {_esc(application)}; "
        f"origin: {_esc(origin)}</p>\n",
        note,
        "<h2>3. Resolve tags to digests (explicit action only)</h2>\n",
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/resolve\">\n",
        _hidden_csrf(csrf_token),
        _hidden_idempotency(idempotency_token),
    ]
    for repository, tags, row_error in rows:
        err = (f"<p>Resolve error: <code>{_esc(row_error)}</code></p>\n"
               if row_error else "")
        parts.append(
            f"<h3>{_esc(repository)}</h3>\n{err}"
            f"<p>Known tags: {_esc(', '.join(tags))}</p>\n"
            f"<p><label>Tags to resolve (comma separated)<br>\n"
            f"<input type=\"text\" name=\"tags:{_esc(repository)}\" "
            f"size=\"64\"></label></p>\n"
            f"<p><label>Explicit digests (comma separated "
            f"sha256:… values)<br>\n"
            f"<input type=\"text\" name=\"digests:{_esc(repository)}\" "
            f"size=\"64\"></label></p>\n"
            f"<p><label><input type=\"checkbox\" "
            f"name=\"list_tags:{_esc(repository)}\" value=\"1\"> "
            f"Refresh tag options from the registry "
            f"(explicit named list only)</label></p>\n")
    parts.append(
        "<p><label><input type=\"checkbox\" name=\"resolve_now\" "
        "value=\"1\"> Resolve the selected tags to digests now "
        "(verified manifest fetch per tag)</label></p>\n"
        "<p><button type=\"submit\">Apply</button></p>\n"
        "</form>\n")
    parts.append(
        f"<p>Next: <a href=\"{MOUNT_PREFIX}/preview\">"
        "Continue to preview</a></p>\n")
    parts.append(groups_fragment)
    return page("Scope configuration operator", "".join(parts))


def confirm_form(
    counts: tuple[int, int, int],
    csrf_token: str,
    version: int,
    idempotency_token: str,
) -> str:
    """Confirmation gate fragment (embedded in the preview page)."""
    repos, tags, digests = counts
    return (
        f"<h2>4. Confirm selection</h2>\n"
        f"<p>{repos} repositories / {tags} tags / {digests} digests "
        f"selected.</p>\n"
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/confirm\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"{_hidden_idempotency(idempotency_token)}"
        f"<input type=\"hidden\" name=\"version\" value=\"{version}\">\n"
        f"<p><label><input type=\"checkbox\" name=\"confirm_ack\" "
        f"value=\"on\"> I have reviewed the selection above and confirm "
        f"it as a download-only candidate.</label></p>\n"
        f"<p><button type=\"submit\">Confirm</button></p>\n"
        f"</form>\n"
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/clear\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"<p><button type=\"submit\">Clear session</button></p>\n"
        f"</form>\n"
    )


def preview_page(
    report_lines: list[str], diff_text: str, confirm_fragment: str = "",
    notice: str | None = None, export_ready: bool = False,
) -> str:
    """Read-only preview: selection report, deterministic diff, confirm gate."""
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    report = "".join(f"<li>{_esc(line)}</li>\n" for line in report_lines)
    download = (
        f"<p>Next: <a href=\"{MOUNT_PREFIX}/export\">Download export</a></p>\n"
        if export_ready else ""
    )
    return page(
        "Scope configuration operator",
        f"{note}"
        f"<h2>Selection report</h2>\n<ul>\n{report}</ul>\n"
        f"<h2>Candidate diff (context: 3 lines)</h2>\n"
        f"<pre>{_esc(diff_text) if diff_text else '(no changes)'}</pre>\n"
        f"{confirm_fragment}{download}",
    )


def candidates_page(
    adapter_id: str | None,
    application: str | None,
    report_lines: list[str],
    notice: str | None = None,
    groups_fragment: str = "",
) -> str:
    """Read-only rendering of the current in-memory selection state."""
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    context = (
        f"<p>Adapter: {_esc(adapter_id or '(none)')}; "
        f"application: {_esc(application or '(none)')}</p>\n")
    report = "".join(f"<li>{_esc(line)}</li>\n" for line in report_lines)
    return page(
        "Scope configuration operator",
        f"{context}{note}{groups_fragment}"
        f"<h2>Current candidates</h2>\n<ul>\n{report}</ul>\n"
        f"<p><a href=\"{MOUNT_PREFIX}/\">Back to start</a></p>\n",
    )


def status_page(detail: dict | None, notice: str | None = None) -> str:
    """Read-only Operation status view (v0.1 Slice 1 §6).

    *detail* is the bounded, server-side projection of the enqueued
    ``sync-repository-selection`` Operation (id / status / error code /
    timestamps / recent events) or ``None`` when no Operation was enqueued in
    this session.  Every field is escaped; no external text is rendered raw.
    """
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    if not detail:
        return page(
            "Scope configuration operator",
            f"{note}<h2>Sync operation</h2>\n"
            f"<p>No sync Operation was enqueued in this session.</p>\n"
            f"<p><a href=\"{MOUNT_PREFIX}/preview\">Back to preview</a> · "
            f"<a href=\"{MOUNT_PREFIX}/\">Back to start</a></p>\n",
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
        f"<a href=\"{MOUNT_PREFIX}/\">Back to start</a></p>\n",
    )
