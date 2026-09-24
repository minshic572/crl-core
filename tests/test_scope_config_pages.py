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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.scope_config_pages import (
    HTML_CONTENT_TYPE,
    LONG_OPERATION_NOTE,
    SECURITY_HEADERS,
    _esc,
    candidates_page,
    confirm_form,
    error_page,
    inventory_flat_fragment,
    inventory_groups_fragment,
    inventory_page,
    manual_page,
    page,
    preview_page,
    start_page,
)

HOSTILE = "<script>alert(1)</script>&\"quoted\""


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
        for html_text in (
            error_page("operator_input_rejected", HOSTILE),
            start_page([("oci.x", "builtin.oci-distribution.v1",
                         "http://127.0.0.1:1")], ["example"],
                       "csrf", notice=HOSTILE),
            inventory_page("oci.x", "example",
                           [("proj", [(HOSTILE, (HOSTILE,), False)], HOSTILE)],
                           "csrf", notice=HOSTILE),
            manual_page("oci.x", "example", "csrf", [HOSTILE]),
            preview_page([HOSTILE], "diff " + HOSTILE),
            preview_page([HOSTILE], "diff " + HOSTILE),
            candidates_page("oci.x", "example", [HOSTILE]),
        ):
            self.assertNotIn("<script>", html_text)
            self.assertIn("&lt;script&gt;", html_text)

    def test_no_inline_script_style_or_handlers(self):
        bodies = [
            start_page([("a", "b", "c")], ["app"], "csrf"),
            inventory_page("a", "b", [], "csrf"),
            manual_page("a", "b", "csrf", []),
            confirm_form(0, "csrf", 0, "idem"),
            preview_page([], "", confirm_form(0, "csrf", 0, "x")),
            preview_page([], ""),
            candidates_page(None, None, []),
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

    def test_inventory_boxes_default_unchecked(self):
        from crl.scope_config_pages import inventory_groups_fragment
        fragment = inventory_groups_fragment(
            [("proj", [("team/app", ("stable",), False)], None)], "csrf")
        self.assertIn("type=\"checkbox\" name=\"repo\"", fragment)
        self.assertNotIn("checked", fragment)
        html_text = inventory_page(
            "oci.x", "example",
            [("proj", [("team/app", ("stable",), False)], None)], "csrf")
        self.assertIn("type=\"checkbox\" name=\"repo\"", html_text)
        self.assertNotIn("checked", html_text)

    def test_confirm_requires_ack_checkbox_and_version(self):
        html_text = confirm_form(2, "csrf", 7, "idem")
        self.assertIn("2 repositories selected", html_text)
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
            candidates_page("a", "b", []),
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
        html_text = inventory_page("oci.x", "example", [], "csrf")
        self.assertIn("Refetch inventory", html_text)
        self.assertIn("action=\"/scope/inventory\"", html_text)
        self.assertIn(_esc(LONG_OPERATION_NOTE), html_text)

    def test_fragment_carries_long_operation_note_and_preview_guidance(self):
        fragment = inventory_groups_fragment(
            [("proj", [("team/app", ("stable",), False)], None)], "csrf")
        self.assertIn("Refetch inventory", fragment)
        self.assertIn(_esc(LONG_OPERATION_NOTE), fragment)
        self.assertIn("Update selection", fragment)
        self.assertIn("href=\"/scope/preview\"", fragment)
        self.assertNotIn("idempotency_token", fragment)

    def test_fragment_refetch_carries_idempotency_token_when_given(self):
        fragment = inventory_groups_fragment([], "csrf",
                                             idempotency_token="IDEM")
        self.assertIn(
            "name=\"idempotency_token\" value=\"IDEM\"", fragment)
        self.assertIn("Refetch inventory", fragment)

    def test_flat_fragment_has_no_project_grouping_or_zero_projects(self):
        fragment = inventory_flat_fragment(
            [("team/app", ("stable",), False)], "csrf",
            idempotency_token="IDEM")
        self.assertIn("Refetch inventory", fragment)
        self.assertIn("team/app", fragment)
        self.assertIn("name=\"idempotency_token\" value=\"IDEM\"", fragment)
        self.assertNotIn("Project:", fragment)
        self.assertNotIn("0 projects", fragment)
        self.assertIn("flat namespace", fragment)
        self.assertIn("href=\"/scope/preview\"", fragment)

    def test_flat_inventory_page_first_run_has_no_harbor_header(self):
        html_text = inventory_page(
            "oci.x", "example", [], "csrf", flat=True)
        self.assertIn("Refetch inventory", html_text)
        self.assertNotIn("Harbor inventory", html_text)
        self.assertNotIn("Project:", html_text)

    def test_new_copy_has_no_script_style_handlers_or_external_links(self):
        bodies = [
            start_page([("a", "b", "c")], ["app"], "csrf",
                       show_continue=True),
            inventory_page("a", "b", [], "csrf", idempotency_token="IDEM"),
            inventory_groups_fragment([], "csrf", idempotency_token="IDEM"),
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
        html_text = candidates_page("a", "b", ["selected a/team/app"])
        self.assertNotIn("/scope/resolve", html_text)
        self.assertNotIn("name=\"tags:", html_text)

    def test_preview_shows_export_link_only_when_ready(self):
        self.assertNotIn("href=\"/scope/export\"", preview_page([], ""))
        ready = preview_page([], "", export_ready=True)
        self.assertIn("Download export", ready)
        self.assertIn("href=\"/scope/export\"", ready)


if __name__ == "__main__":
    unittest.main()
