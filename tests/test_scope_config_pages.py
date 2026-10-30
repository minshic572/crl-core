"""Management page rendering tests — P2-I M1 (S1).

Frozen headers/CSP set, semantic-HTML-only surface (no inline script,
handlers, styles, stylesheets, images, fonts, fetch/XHR), zero external
links/resources, CSRF hidden fields, unchecked-by-default boxes, and
production-convention escaping of hostile repository/tag/error text.
"""

from __future__ import annotations

import os
import sys
import unittest
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.scope_config_pages import (
    HTML_CONTENT_TYPE,
    LONG_OPERATION_NOTE,
    SECURITY_HEADERS,
    _esc,
    candidates_page,
    confirm_form,
    error_page,
    inventory_page,
    inventory_prefix_fragment,
    manual_page,
    page,
    preview_page,
    start_page,
    status_page,
)

HOSTILE = "<script>alert(1)</script>&\"quoted\""


def _node(prefix="team", repos=(), *, depth=1, included=0, not_included=None,
          application=""):
    rows = [
        {"repository": repo, "tags": tuple(tags), "selected": selected,
         "included": include, "observed": True}
        for repo, tags, selected, include in repos
    ]
    if not_included is None:
        not_included = sum(1 for r in rows if not r["included"])
    return {
        "prefix": prefix, "depth": depth,
        "included": included, "not_included": not_included,
        "application": application, "repos": rows,
    }


class HeaderSetTests(unittest.TestCase):

    def test_frozen_header_names(self):
        names = [name for name, _value in SECURITY_HEADERS]
        self.assertEqual(
            names,
            ["X-Frame-Options", "X-Content-Type-Options", "Cache-Control",
             "Content-Security-Policy"])

    def test_csp_denies_everything_external(self):
        csp = dict(SECURITY_HEADERS)["Content-Security-Policy"]
        for token in ("default-src 'none'", "script-src 'none'",
                      "style-src 'none'", "img-src 'none'",
                      "font-src 'none'", "connect-src 'none'",
                      "form-action 'self'", "frame-ancestors 'none'",
                      "base-uri 'none'"):
            self.assertIn(token, csp)

    def test_deny_and_no_store(self):
        headers = dict(SECURITY_HEADERS)
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_html_content_type_constant(self):
        self.assertEqual(HTML_CONTENT_TYPE, "text/html; charset=utf-8")


class EscapingTests(unittest.TestCase):

    def test_production_convention_characters(self):
        self.assertEqual(
            _esc("<a href=\"x\">&"), "&lt;a href=&quot;x&quot;&gt;&amp;")

    def test_hostile_text_neutralized_everywhere(self):
        hostile_node = _node(repos=[(HOSTILE, (HOSTILE,), False, False)])
        for html_text in (
            error_page("operator_input_rejected", HOSTILE),
            start_page([("oci.x", "builtin.oci-distribution.v1",
                         "http://127.0.0.1:1")], ["example"],
                       "csrf", notice=HOSTILE),
            inventory_page("oci.x", [hostile_node], "csrf", ["example"],
                           notice=HOSTILE),
            manual_page("oci.x", "example", "csrf", [HOSTILE]),
            preview_page([HOSTILE], "diff " + HOSTILE),
            preview_page([HOSTILE], "diff " + HOSTILE),
            candidates_page("oci.x", [HOSTILE]),
        ):
            self.assertNotIn("<script>", html_text)
            self.assertIn("&lt;script&gt;", html_text)

    def test_no_inline_script_style_or_handlers(self):
        bodies = [
            start_page([("a", "b", "c")], ["app"], "csrf"),
            inventory_page("a", [], "csrf", []),
            manual_page("a", "b", "csrf", []),
            confirm_form(0, "csrf", 0, "idem"),
            preview_page([], "", confirm_form(0, "csrf", 0, "x")),
            preview_page([], ""),
            candidates_page(None, []),
        ]
        for html_text in bodies:
            lowered = html_text.lower()
            self.assertNotIn("<script", lowered)
            self.assertNotIn("onload=", lowered)
            self.assertNotIn("onclick=", lowered)
            self.assertNotIn("<style", lowered)
            self.assertNotIn("style=", lowered)
            self.assertNotIn("<link", lowered)
            self.assertNotIn("<img", lowered)

    def test_zero_external_links_or_resources(self):
        bodies = [
            start_page([("a", "b", "c")], ["app"], "csrf"),
            manual_page("a", "b", "csrf", []),
            preview_page([], ""),
        ]
        for html_text in bodies:
            self.assertNotIn("http://", html_text)
            self.assertNotIn("https://", html_text)
            self.assertNotIn("src=", html_text.lower())


class FormSemanticsTests(unittest.TestCase):

    def test_forms_carry_csrf_token(self):
        html_text = start_page(
            [("oci.x", "impl", "http://127.0.0.1:1")], ["example"], "TOKEN")
        self.assertIn("name=\"csrf_token\" value=\"TOKEN\"", html_text)

    def test_start_page_has_no_application_choice(self):
        html_text = start_page(
            [("oci.x", "impl", "http://127.0.0.1:1")], ["example"], "TOKEN")
        self.assertNotIn("name=\"application\"", html_text)

    def test_inventory_boxes_default_unchecked(self):
        node = _node(repos=[("team/app", ("stable",), False, False)])
        fragment = inventory_prefix_fragment([node], "csrf", ["app"])
        self.assertIn("type=\"checkbox\" name=\"repo\"", fragment)
        self.assertNotIn(
            "type=\"checkbox\" name=\"repo\" value=\"team/app\" checked",
            fragment)
        html_text = inventory_page("oci.x", [node], "csrf", ["app"])
        self.assertIn("type=\"checkbox\" name=\"repo\"", html_text)
        self.assertNotIn(
            "type=\"checkbox\" name=\"repo\" value=\"team/app\" checked",
            html_text)

    def test_inventory_has_no_application_or_nickname_input(self):
        node = _node(repos=[("team/app", ("stable",), False, False)])
        fragment = inventory_prefix_fragment([node], "csrf", ["app"])
        self.assertNotIn('name="application"', fragment)
        self.assertNotIn('name="display_name"', fragment)
        self.assertNotIn("<datalist", fragment)
        self.assertNotIn("scope-applications", fragment)
        self.assertIn("name=\"group\" value=\"team\"", fragment)
        self.assertIn("Select all not-included under this prefix", fragment)

    def test_inventory_included_rows_are_read_only(self):
        node = _node(
            repos=[("team/app", ("stable",), False, True)],
            included=1, not_included=0)
        fragment = inventory_prefix_fragment([node], "csrf", ["app"])
        # Included rows are read-only text: no checkbox, no Re-confirm, no
        # delete control.
        self.assertNotIn('name="repo"', fragment)
        self.assertNotIn('name="withdraw"', fragment)
        self.assertNotIn("Re-confirm", fragment)
        self.assertIn("[included] team/app", fragment)
        self.assertIn("0 not included", fragment)

    def test_confirm_requires_ack_checkbox_and_version(self):
        html_text = confirm_form(2, "csrf", 7, "idem")
        self.assertIn("3. Review and confirm", html_text)
        self.assertIn("2 repositories", html_text)
        self.assertNotIn("4. Confirm selection", html_text)
        self.assertIn("name=\"confirm_ack\"", html_text)
        self.assertIn("name=\"version\" value=\"7\"", html_text)
        self.assertNotIn("name=\"tags:", html_text)
        self.assertNotIn("name=\"digests:", html_text)
        self.assertNotIn("resolve", html_text)

    def test_file_form_uses_multipart(self):
        html_text = manual_page("a", "b", "csrf", [])
        self.assertIn("enctype=\"multipart/form-data\"", html_text)
        self.assertIn("name=\"repositories_file\"", html_text)

    def test_no_resolve_form_remains(self):
        bodies = [
            confirm_form(1, "csrf", 1, "IDEM"),
            preview_page([], ""),
            candidates_page("a", []),
        ]
        for html_text in bodies:
            self.assertNotIn("/scope/resolve", html_text)
            self.assertNotIn("resolve_now", html_text)
            self.assertNotIn("list_tags", html_text)
            self.assertNotIn("tags:", html_text)
            self.assertNotIn("digests:", html_text)


class R1aFirstRunAndGuidanceTests(unittest.TestCase):
    """R1a A-1/A-2 (S1): first-run entry, static copy, forward guidance."""

    def test_start_page_continue_only_with_context(self):
        plain = start_page(
            [("oci.x", "impl", "http://127.0.0.1:1")], ["example"], "csrf")
        self.assertNotIn("Continue to candidates", plain)
        guided = start_page(
            [("oci.x", "impl", "http://127.0.0.1:1")], ["example"], "csrf",
            show_continue=True)
        self.assertIn("Continue to candidates", guided)
        self.assertIn("href=\"/scope/candidates\"", guided)

    def test_empty_inventory_page_is_first_run_entry_with_refetch(self):
        html_text = inventory_page("oci.x", [], "csrf", ["example"])
        self.assertIn("Refetch inventory", html_text)
        self.assertIn("action=\"/scope/inventory\"", html_text)
        self.assertIn(_esc(LONG_OPERATION_NOTE), html_text)

    def test_fragment_carries_long_operation_note_and_preview_guidance(self):
        node = _node(repos=[("team/app", ("stable",), False, False)])
        fragment = inventory_prefix_fragment([node], "csrf", ["app"])
        self.assertIn("Refetch inventory", fragment)
        self.assertIn(_esc(LONG_OPERATION_NOTE), fragment)
        self.assertIn("Apply checked rows in this group", fragment)
        self.assertNotIn("Update selection", fragment)
        self.assertNotIn("idempotency_token", fragment)

    def test_fragment_refetch_carries_idempotency_token_when_given(self):
        fragment = inventory_prefix_fragment(
            [], "csrf", [], idempotency_token="IDEM")
        self.assertIn(
            "name=\"idempotency_token\" value=\"IDEM\"", fragment)
        self.assertIn("Refetch inventory", fragment)

    def test_prefix_fragment_has_counts_and_no_project_grouping(self):
        node = _node(
            repos=[("team/app", ("stable",), False, False)],
            not_included=1)
        fragment = inventory_prefix_fragment([node], "csrf", ["app"])
        self.assertNotIn("Project:", fragment)
        self.assertNotIn("flat namespace", fragment)
        self.assertIn("<summary>team ", fragment)
        self.assertIn("0 included, 1 not included", fragment)
        self.assertIn("team/app", fragment)

    def test_root_prefix_label_for_repo_without_slash(self):
        node = _node(prefix="", depth=0,
                     repos=[("app", ("stable",), False, False)])
        fragment = inventory_prefix_fragment([node], "csrf", ["app"])
        self.assertIn("<summary>(root) ", fragment)

    def test_new_copy_has_no_script_style_handlers_or_external_links(self):
        node = _node(repos=[("team/app", ("stable",), False, False)])
        bodies = [
            start_page([("a", "b", "c")], ["app"], "csrf",
                       show_continue=True),
            inventory_page("a", [node], "csrf", ["app"],
                           idempotency_token="IDEM"),
            inventory_prefix_fragment([], "csrf", [],
                                      idempotency_token="IDEM"),
        ]
        for html_text in bodies:
            lowered = html_text.lower()
            self.assertNotIn("<script", lowered)
            self.assertNotIn("onload=", lowered)
            self.assertNotIn("onclick=", lowered)
            self.assertNotIn("<style", lowered)
            self.assertNotIn("style=", lowered)
            self.assertNotIn("http://", html_text)
            self.assertNotIn("https://", html_text)

    def test_hostile_context_still_escaped_with_guidance(self):
        html_text = start_page(
            [(HOSTILE, HOSTILE, "http://127.0.0.1:1")], ["example"],
            "csrf", notice=HOSTILE, show_continue=True)
        self.assertNotIn("<script>", html_text)
        self.assertIn("&lt;script&gt;", html_text)
        self.assertIn("Continue to candidates", html_text)


class ForwardLinkTests(unittest.TestCase):
    """A-2: candidates -> preview, and preview -> export once confirmed."""

    def test_candidates_page_keeps_repository_only_selection(self):
        html_text = candidates_page("a", ["selected a/team/app"])
        self.assertNotIn("/scope/resolve", html_text)
        self.assertNotIn("name=\"tags:", html_text)

    def test_preview_shows_export_link_only_when_ready(self):
        self.assertNotIn("href=\"/scope/export\"", preview_page([], ""))
        ready = preview_page([], "", export_ready=True)
        self.assertIn("Download export", ready)
        self.assertIn("href=\"/scope/export\"", ready)


class Batch1PageTests(unittest.TestCase):
    """Batch 1 (N1/N3/N4/N5) page structure and copy."""

    def test_navigation_on_all_pages(self):
        bodies = [
            page("T", "body"),
            start_page([("a", "impl", "http://127.0.0.1:1")], [], "csrf"),
            candidates_page(None, []),
            preview_page([], ""),
            status_page(None),
            error_page("operator_input_rejected", "bad"),
        ]
        for html_text in bodies:
            self.assertIn("<a href=\"/\">Dashboard</a>", html_text)
            self.assertIn("<a href=\"/scope\">Scope home</a>", html_text)

    def test_start_page_current_adapter_and_two_stage_copy(self):
        html_text = start_page(
            [("harbor.registry", "builtin.harbor.v1", "http://h"),
             ("oci.registry", "builtin.oci-distribution.v1", "http://o")],
            [], "csrf", show_continue=True,
            current_adapter="harbor.registry")
        self.assertIn("Current adapter: <strong>harbor.registry</strong>",
                      html_text)
        self.assertIn("value=\"harbor.registry\" selected", html_text)
        self.assertNotIn("value=\"oci.registry\" selected", html_text)
        self.assertIn("</select></label> <button type=\"submit\">Choose",
                      html_text)
        self.assertLess(html_text.index("</form>"),
                        html_text.index("Continue to candidates"))
        self.assertIn("Confirm enqueues the inclusion Operation", html_text)
        self.assertIn("Worker then writes scope", html_text)
        self.assertIn("Changing this list does not take effect until you "
                      "press Choose.", html_text)

    def test_summary_and_continue_links(self):
        summary = {
            "targets": 6, "already_managed": 30,
            "observed_not_selected": 2, "errors": 1,
            "error_lines": ["key_collisions: oci:team--app"],
        }
        html_text = inventory_page(
            "oci.x", [], "csrf", [], summary=summary)
        self.assertIn("Will be included/re-confirmed: 6", html_text)
        self.assertIn("Already managed, unchanged: 30", html_text)
        self.assertIn("Observed, not selected: 2", html_text)
        self.assertIn("Errors/collisions: 1", html_text)
        self.assertIn("key_collisions: oci:team--app", html_text)
        self.assertEqual(html_text.count("Continue to preview"), 2)
        empty = inventory_page(
            "oci.x", [], "csrf", [],
            summary={"targets": 0, "already_managed": 30,
                     "observed_not_selected": 2, "errors": 0})
        self.assertNotIn("Continue to preview", empty)

    def test_preview_and_confirm_structure(self):
        summary = {"targets": 300, "already_managed": 0,
                   "observed_not_selected": 0, "errors": 0}
        targets = [
            {"application": "app-a",
             "locator": {"repository": "team/a"}},
            {"application": "app-a",
             "locator": {"repository": "team/b"}},
            {"application": "default",
             "locator": {"repository": "team/c"}},
        ]
        fragment = confirm_form(
            3, "csrf", 3, "idem", batches=2, targets=targets,
            error_lines=["key_collisions: oci:team--a"])
        html_text = preview_page(
            [], "diff", fragment, summary=summary, diff_link_only=True)
        self.assertIn("3. Review and confirm", html_text)
        self.assertNotIn("4. Confirm selection", html_text)
        self.assertNotIn("Selection report", html_text)
        self.assertNotIn("Already managed, unchanged", html_text)
        self.assertIn("<details open><summary>3 repositories</summary>",
                      html_text)
        self.assertEqual(html_text.count("repository <code>"), 0)
        self.assertEqual(html_text.count("<li><code>team/"), 3)
        self.assertIn("<code>team/a</code>", html_text)
        self.assertNotIn("name=\"application\"", html_text)
        self.assertNotIn("name=\"display_name\"", html_text)
        self.assertNotIn("<datalist", html_text)
        self.assertIn("key_collisions: oci:team--a", html_text)
        self.assertIn("Back to selection", html_text)
        self.assertIn("View generated configuration diff", html_text)
        self.assertIn("href=\"/scope/diff\"", html_text)
        self.assertNotIn("<pre>", html_text)
        self.assertIn("name=\"confirm_ack\" value=\"on\" required",
                      html_text)
        self.assertIn("confirm enqueuing the inclusion Operation",
                      html_text)
        self.assertIn("Clear pending selection (does not remove managed "
                      "scope)", html_text)
        self.assertIn("This will enqueue 2 Operations", html_text)

    def test_zero_target_preview_is_actionable_without_confirm(self):
        fragment = confirm_form(0, "csrf", 4, "idem")
        html_text = preview_page(
            [], "diff", fragment, diff_link_only=True)
        self.assertIn("3. Review and confirm", html_text)
        self.assertIn("<details open><summary>0 repositories</summary>",
                      html_text)
        self.assertIn("No repositories selected", html_text)
        self.assertIn("Back to selection", html_text)
        self.assertNotIn("name=\"confirm_ack\"", html_text)
        self.assertNotIn("<button type=\"submit\">Confirm</button>",
                         html_text)
        self.assertNotIn("Clear pending selection", html_text)
        self.assertNotIn("<script", html_text)
        self.assertNotIn("<style", html_text)
        self.assertNotIn("style=", html_text)

    def test_confirmed_state_and_start_new_entry(self):
        start = start_page(
            [("a", "impl", "http://127.0.0.1:1")], [], "csrf",
            notice="Enqueued 1 sync Operation(s)", show_continue=True,
            current_adapter="a", confirmed=True)
        self.assertIn("Selection confirmed and enqueued", start)
        self.assertNotIn("Enqueued 1 sync Operation(s)", start)
        self.assertIn("View status", start)
        self.assertIn("Download export", start)
        self.assertIn("Start new selection", start)
        self.assertIn('action="/scope/clear"', start)
        candidates = candidates_page(
            "a", [], notice="Enqueued 1 sync Operation(s)",
            csrf_token="csrf", confirmed=True)
        self.assertIn("Selection confirmed and enqueued", candidates)
        self.assertNotIn("Enqueued 1 sync Operation(s)", candidates)
        self.assertIn("Start new selection", candidates)
        status = status_page(None, csrf_token="csrf")
        self.assertIn("Start new selection", status)
        for html_text in (start, candidates, status):
            self.assertNotIn("<script", html_text)
            self.assertNotIn("<style", html_text)
            self.assertNotIn("style=", html_text)

    def test_no_script_style_or_inline_handlers(self):
        html_text = start_page(
            [("a", "impl", "http://127.0.0.1:1")], [], "csrf",
            current_adapter="a")
        self.assertNotIn("<script", html_text)
        self.assertNotIn("<style", html_text)
        self.assertNotIn("style=", html_text)
        self.assertNotIn("onclick=", html_text)
        self.assertNotIn("onload=", html_text)


class _TreeParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.details: list[dict] = []
        self.forms: list[dict] = []
        self.controls: list[dict] = []
        self.nested_forms = 0
        self._details_stack: list[dict] = []
        self._form_depth = 0
        self._in_summary = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "details":
            record = {
                "open": "open" in attrs,
                "depth": len(self._details_stack),
                "summary": "",
            }
            self.details.append(record)
            self._details_stack.append(record)
        elif tag == "summary":
            self._in_summary = True
        elif tag == "form":
            if self._form_depth:
                self.nested_forms += 1
            self._form_depth += 1
            self.forms.append({
                "id": attrs.get("id"),
                "action": attrs.get("action"),
                "inputs": [],
            })
        elif tag in ("input", "button"):
            if self._form_depth:
                self.forms[-1]["inputs"].append(attrs.get("name"))
            if attrs.get("name") in ("repo", "select_group"):
                self.controls.append({"tag": tag, **attrs})

    def handle_endtag(self, tag):
        if tag == "summary":
            self._in_summary = False
        elif tag == "details":
            self._details_stack.pop()
        elif tag == "form":
            self._form_depth -= 1

    def handle_data(self, data):
        if self._in_summary and self._details_stack:
            self._details_stack[-1]["summary"] += data


def _tree_nodes() -> list[dict]:
    def node(prefix, depth, included, not_included, repos):
        return {
            "prefix": prefix, "depth": depth,
            "included": included, "not_included": not_included,
            "repos": [
                {"repository": repo, "tags": ("stable",),
                 "selected": selected, "included": is_included}
                for repo, selected, is_included in repos
            ],
        }

    return [
        node("", 0, 1, 2, [
            ("team/app", False, True),
        ]),
        node("cyber-resilience", 1, 1, 1, []),
        node("cyber-resilience/cilium", 2, 0, 1, [
            ("cyber-resilience/cilium/app", True, False),
        ]),
        node("cyber-resilience/cilium/app", 3, 0, 0, []),
    ]


class Batch2TreeTests(unittest.TestCase):
    def setUp(self):
        self.fragment = inventory_prefix_fragment(
            _tree_nodes(), "csrf", ["default"],
            idempotency_token="IDEM")
        self.parser = _TreeParser()
        self.parser.feed(self.fragment)

    def test_tree_levels_root_open_others_closed(self):
        self.assertEqual(
            [item["depth"] for item in self.parser.details], [0, 1, 2, 3])
        self.assertTrue(self.parser.details[0]["open"])
        for item in self.parser.details[1:]:
            self.assertFalse(item["open"])
        summaries = [item["summary"] for item in self.parser.details]
        self.assertTrue(summaries[0].startswith("(root)"))
        self.assertIn("cyber-resilience (1 included, 1 not included, "
                      "0 selected)", summaries)
        self.assertIn(
            "cyber-resilience/cilium (0 included, 1 not included, "
            "0 selected)", summaries)
        # Select-all count is the subtree count, not the direct-row count.
        self.assertIn("Select all not-included under this prefix (2)",
                      self.fragment)

    def test_no_nested_forms_and_group_form_association(self):
        self.assertEqual(self.parser.nested_forms, 0)
        form_ids = {form["id"] for form in self.parser.forms if form["id"]}
        self.assertEqual(form_ids, {"g-0", "g-1", "g-2", "g-3"})
        for form in self.parser.forms:
            if not form["id"]:
                continue
            self.assertEqual(form["action"], "/scope/select")
            self.assertEqual(sorted(form["inputs"]), ["csrf_token", "group"])
        self.assertEqual(len(self.parser.controls), 5)
        for control in self.parser.controls:
            self.assertIn(control.get("form"), form_ids)

    def test_included_marker_and_no_delete_control(self):
        self.assertIn("[included] team/app", self.fragment)
        self.assertIn("cyber-resilience/cilium/app", self.fragment)
        self.assertNotIn('name="delete"', self.fragment)
        self.assertNotIn('value="delete"', self.fragment)

    def test_collapsed_checkbox_is_associated_and_not_disabled(self):
        parser = _TreeParser()
        parser.feed(self.fragment)
        repo_controls = [
            item for item in parser.controls if item.get("name") == "repo"]
        self.assertEqual(len(repo_controls), 1)
        for control in repo_controls:
            self.assertIn("form", control)
            self.assertNotIn("disabled", control)
            self.assertIsNone(control.get("disabled"))
        self.assertIn('value="cyber-resilience/cilium/app" checked',
                      self.fragment)

    def test_group_form_has_no_idempotency_but_other_forms_do(self):
        node = _node(repos=[("team/app", ("stable",), False, False)])
        fragment = inventory_prefix_fragment(
            [node], "csrf", ["app"], idempotency_token="IDEM")
        parser = _TreeParser()
        parser.feed(fragment)
        group_forms = [form for form in parser.forms if form["id"]]
        self.assertEqual(len(group_forms), 1)
        self.assertEqual(
            sorted(group_forms[0]["inputs"]), ["csrf_token", "group"])
        self.assertNotIn("idempotency_token", group_forms[0]["inputs"])
        self.assertIn('name="idempotency_token"', fragment)
        confirm = confirm_form(1, "csrf", 1, "IDEM")
        self.assertIn('name="idempotency_token"', confirm)

    def test_no_script_style_csp_surface(self):
        lowered = self.fragment.lower()
        self.assertNotIn("<script", lowered)
        self.assertNotIn("<style", lowered)
        self.assertNotIn("style=", lowered)
        self.assertNotIn("onclick=", lowered)
        self.assertNotIn("onload=", lowered)


if __name__ == "__main__":
    unittest.main()
