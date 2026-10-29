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


def start_page(
    adapters: list[tuple[str, str, str]],
    applications: list[str],
    csrf_token: str,
    notice: str | None = None,
    *,
    show_continue: bool = False,
) -> str:
    """Adapter choice (GET /): no network, no mutation.

    v0.1 scope-grouped-selection: the first step chooses the adapter only; the
    application is a per-group input on the candidates page.  ``applications``
    is retained for call-site compatibility and is not rendered here.
    """
    del applications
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
    return page(
        "Scope configuration operator",
        f"<p>Explicit-scope configuration assistant. This tool only builds "
        f"candidate configuration fragments in memory; nothing is written "
        f"anywhere until an administrator downloads and reviews the output."
        f"</p>\n{note}{forward}"
        f"<h2>1. Choose adapter</h2>\n"
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/select\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"<p><label>Registry adapter<br>\n"
        f"<select name=\"adapter_id\">\n{options}\n</select></label></p>\n"
        f"<p><button type=\"submit\">Choose</button></p>\n"
        f"</form>\n",
    )


def _application_datalist(applications: list[str]) -> str:
    options = "\n".join(
        f"<option value=\"{_esc(slug)}\"></option>" for slug in applications)
    return f"<datalist id=\"scope-applications\">\n{options}\n</datalist>\n"


def inventory_prefix_fragment(
    nodes: list[dict],
    csrf_token: str,
    applications: list[str],
    *,
    idempotency_token: str | None = None,
    scope_projection_ok: bool = True,
) -> str:
    """Prefix-folded inventory fragment with per-group application inputs.

    *nodes* is the display-only path-prefix tree: each node carries its
    ``prefix``/``depth``, subtree ``included``/``not_included`` counts, the
    group ``application`` input value and the node's direct ``repos`` rows.
    Counts and folding are display only — every selection is an explicit
    per-repository value and no prefix ever authorizes.  Each node renders its
    own form so the group application input and the checked rows bind
    unambiguously; repository boxes default unchecked.  Already-included rows
    stay visible and re-selectable: an explicit re-confirmation of that exact
    URI under a (possibly new) application, never a removal.
    """
    idem = _hidden_idempotency(idempotency_token) \
        if idempotency_token else ""
    degradation = "" if scope_projection_ok else (
        "<p>The authoritative scope projection is unavailable; the included "
        "counts below are fail-closed and may be incomplete. Selection that "
        "depends on them is refused.</p>\n")
    parts = [
        "<h2>2. Repositories by path prefix (display only)</h2>\n",
        degradation,
        f"<p>{_esc(LONG_OPERATION_NOTE)}</p>\n",
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/inventory\">\n"
        f"{_hidden_csrf(csrf_token)}"
        f"{idem}"
        f"<p><button type=\"submit\" name=\"refetch\" value=\"1\">"
        f"Refetch inventory</button></p>\n"
        f"</form>\n",
        _application_datalist(applications),
    ]
    for node in nodes:
        prefix = node["prefix"]
        depth = node["depth"]
        label = prefix if prefix else "(root)"
        suggested = node.get("placeholder") or "default"
        indent = "&nbsp;" * (depth * 2)
        parts.append(
            f"<h3>{indent}Prefix: {_esc(label)} "
            f"({node['included']} included, "
            f"{node['not_included']} not included)</h3>\n")
        parts.append(
            f"<form method=\"post\" action=\"{MOUNT_PREFIX}/select\">\n"
            f"{_hidden_csrf(csrf_token)}"
            f"<input type=\"hidden\" name=\"group\" "
            f"value=\"{_esc(prefix)}\">\n"
            f"<p><label>Application for this group (blank = default)<br>\n"
            f"<input type=\"text\" name=\"application\" size=\"32\" "
            f"value=\"{_esc(node['application'])}\" "
            f"placeholder=\"{_esc(suggested)}\" "
            f"list=\"scope-applications\"></label></p>\n"
            f"<p><label>Optional nickname for this group<br>\n"
            f"<input type=\"text\" name=\"display_name\" size=\"32\" "
            f"value=\"{_esc(node.get('display_name', ''))}\"></label></p>\n")
        for repo in node["repos"]:
            repository = repo["repository"]
            checked = " checked" if repo["selected"] else ""
            marker = " (already included; re-confirm only)" \
                if repo["included"] else ""
            tag_text = ", ".join(repo["tags"][:20])
            if len(repo["tags"]) > 20:
                tag_text += f", … ({len(repo['tags'])} total)"
            parts.append(
                f"<p><label><input type=\"checkbox\" name=\"repo\" "
                f"value=\"{_esc(repository)}\"{checked}> "
                f"{_esc(repository)}{_esc(marker)}</label><br>\n"
                f"<span>Tags: {_esc(tag_text)}</span></p>\n")
        parts.append(
            f"<p><button type=\"submit\" name=\"select_group\" value=\"1\">"
            f"Select all not-included under this prefix "
            f"({node['not_included']})</button> "
            f"<button type=\"submit\">Update selection</button></p>\n"
            "</form>\n")
    parts.append(
        f"<form method=\"post\" action=\"{MOUNT_PREFIX}/select\">\n"
        f"{_hidden_csrf(csrf_token)}"
        "<p><label>Withdraw a repository from the selection<br>\n"
        "<input type=\"text\" name=\"withdraw\" size=\"48\"></label></p>\n"
        "<p><button type=\"submit\">Withdraw</button></p>\n"
        "</form>\n"
        f"<p>After updating, continue to "
        f"<a href=\"{MOUNT_PREFIX}/preview\">preview</a> "
        "to review the candidate diff.</p>\n")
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
            scope_projection_ok=scope_projection_ok))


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


def confirm_form(
    repos: int,
    csrf_token: str,
    version: int,
    idempotency_token: str,
) -> str:
    """Confirmation gate fragment (embedded in the preview page).

    v0.1 scope-discovery-sync: confirmation is repository-level (each selected
    repository is followed for all of its CURRENT tags), so only the repository
    count is shown — tags/digests are no longer a selection input.
    """
    return (
        f"<h2>4. Confirm selection</h2>\n"
        f"<p>{repos} repositories selected (all current tags of each).</p>\n"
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
    report_lines: list[str],
    notice: str | None = None,
    groups_fragment: str = "",
) -> str:
    """Read-only rendering of the current in-memory selection state."""
    note = f"<p>{_esc(notice)}</p>\n" if notice else ""
    context = f"<p>Adapter: {_esc(adapter_id or '(none)')}</p>\n"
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
