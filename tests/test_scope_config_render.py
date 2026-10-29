"""Render/normalization/self-check unit tests — P2-I M1 (S0/S1).

Normalization goldens, key-collision vectors, self-check accept/reject
vectors, empty-selection behavior, deterministic rendering, fixed-context
diff, and selection-report line shapes.  Pure functions only.
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.config_v2 import validate_and_build_config_v2
from crl.scope_config_render import (
    OutputLimitError,
    RenderInputError,
    SelfCheckError,
    make_target_key,
    normalize_digest,
    normalize_repository,
    normalize_tag,
    render_candidate_targets,
    render_follow_candidate_targets,
    render_full_document,
    resolve_collection_adapter,
    selection_report,
    self_check,
    unified_diff,
)
from crl.scope_config_session import RepositoryCandidate


def _candidate(repository="team/app", **overrides):
    base = dict(
        registry_origin="http://127.0.0.1:5199",
        repository=repository,
        source="manual-single",
        observed_at="2026-09-06T00:00:00+00:00",
        completeness="partial",
        selected=True,
    )
    base.update(overrides)
    return RepositoryCandidate(**base)


def _base_raw():
    return {
        "config_version": 2,
        "runtime": {"data_dir": "data", "listen_host": "127.0.0.1",
                    "listen_port": 8080},
        "limits": {"request_timeout_seconds": 5, "max_response_bytes": 1 << 20,
                   "max_pages": 4, "page_size": 10, "max_attempts": 2},
        "adapters": [{
            "id": "oci.shop",
            "implementation": "builtin.oci-distribution.v1",
            "registry_origin": "http://127.0.0.1:5199",
            "allow_http": True,
            "registry_credential": {"type": "none"},
            "token_realms": [],
        }],
        "applications": [{"slug": "127.0.0.1:5199/shop"}],
        "targets": [],
        "verification_policies": [],
    }


class NormalizationGoldenTests(unittest.TestCase):
    """S0: one normalization golden vector per input kind."""

    def test_repository_golden(self):
        self.assertEqual(normalize_repository("team/app"), "team/app")
        for bad in ("", "Team/app", "team//app", "a/" * 9 + "x",
                    "team/.hidden", "team/a..b", "x" * 513):
            with self.assertRaises(RenderInputError, msg=bad):
                normalize_repository(bad)

    def test_tag_golden(self):
        self.assertEqual(normalize_tag("stable-v1.2"), "stable-v1.2")
        self.assertEqual(normalize_tag("x" * 64), "x" * 64)
        for bad in ("", "has space", "x" * 65, "-lead", ".lead"):
            with self.assertRaises(RenderInputError, msg=bad):
                normalize_tag(bad)

    def test_digest_golden(self):
        good = "sha256:" + "a" * 64
        self.assertEqual(normalize_digest(good), good)
        for bad in ("", "sha256:" + "A" * 64, "sha256:" + "a" * 63,
                    "md5:" + "a" * 32):
            with self.assertRaises(RenderInputError, msg=bad):
                normalize_digest(bad)


class KeyRuleTests(unittest.TestCase):
    """S0: key-collision vector plus deterministic assignment."""

    def test_key_shape(self):
        self.assertEqual(
            make_target_key("team/app", set()), "oci:team--app")

    def test_key_collision_appends_suffixes_in_order(self):
        taken = {"oci:team--app", "oci:team--app-2"}
        self.assertEqual(
            make_target_key("team/app", taken), "oci:team--app-3")

    def test_key_too_long_rejected_never_truncated(self):
        with self.assertRaises(RenderInputError):
            make_target_key("a" * 300, set())


class RenderShapeTests(unittest.TestCase):

    def test_target_field_order_and_defaults(self):
        candidate = _candidate(selected_tags=("stable",))
        targets, excluded, collisions = render_candidate_targets(
            [candidate], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        self.assertEqual(excluded, [])
        self.assertEqual(collisions, [])
        self.assertEqual(len(targets), 1)
        target = targets[0]
        self.assertEqual(
            list(target.keys()),
            ["key", "kind", "application", "adapter", "locator",
             "evidence_sources", "verification_bindings"])
        self.assertEqual(target["key"], "oci:team--app")
        self.assertEqual(target["kind"], "oci_repository")
        self.assertEqual(
            list(target["locator"].keys()),
            ["repository", "tags", "digests", "include_index_children",
             "max_index_children"])
        self.assertFalse(target["locator"]["include_index_children"])
        self.assertEqual(target["evidence_sources"], [{"adapter": "oci.shop"}])
        self.assertEqual(target["verification_bindings"], [])

    def test_targets_sort_by_key(self):
        first = _candidate("zeta/app", selected_tags=("a",))
        second = _candidate("alpha/app", selected_tags=("a",))
        targets, _, _ = render_candidate_targets(
            [first, second], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        self.assertEqual(
            [t["key"] for t in targets], ["oci:alpha--app", "oci:zeta--app"])

    def test_empty_selection_renders_nothing(self):
        candidate = _candidate()
        targets, excluded, _ = render_candidate_targets(
            [candidate], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        self.assertEqual(targets, [])
        self.assertEqual(len(excluded), 1)
        self.assertIn("no selectors", excluded[0])

    def test_over_cap_entry_excluded_never_truncated(self):
        candidate = _candidate(
            selected_tags=tuple(f"t{i:02d}" for i in range(65)))
        targets, excluded, _ = render_candidate_targets(
            [candidate], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        self.assertEqual(targets, [])
        self.assertIn("64", excluded[0])


class DeterministicRenderingTests(unittest.TestCase):

    def test_render_is_byte_stable_with_trailing_newline(self):
        candidate = _candidate(selected_tags=("stable",))
        targets, _, _ = render_candidate_targets(
            [candidate], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        first = render_full_document(_base_raw(), targets)
        second = render_full_document(_base_raw(), targets)
        self.assertEqual(first, second)
        self.assertTrue(first.endswith("}\n"))
        parsed = json.loads(first)
        self.assertEqual(parsed["targets"][0]["key"], "oci:team--app")


class SelfCheckTests(unittest.TestCase):
    """S0: self-check accept vector plus crafted-illegal rejection."""

    def test_self_check_accepts_rendered_candidates(self):
        candidate = _candidate(
            selected_tags=("stable",),
            selected_digests=("sha256:" + "b" * 64,))
        targets, _, _ = render_candidate_targets(
            [candidate], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        text = self_check(_base_raw(), targets)
        self.assertIn("oci:team--app", text)

    def test_self_check_rejects_unknown_adapter(self):
        bad = [{
            "key": "oci:team--app", "kind": "oci_repository",
            "application": "127.0.0.1:5199/shop", "adapter": "oci.ghost",
            "locator": {"repository": "team/app", "tags": ["stable"],
                        "digests": [], "include_index_children": False,
                        "max_index_children": 16},
            "evidence_sources": [{"adapter": "oci.ghost"}],
            "verification_bindings": [],
        }]
        with self.assertRaises(SelfCheckError):
            self_check(_base_raw(), bad)

    def test_self_check_rejects_bad_digest(self):
        bad = [{
            "key": "oci:team--app", "kind": "oci_repository",
            "application": "127.0.0.1:5199/shop", "adapter": "oci.shop",
            "locator": {"repository": "team/app", "tags": [],
                        "digests": ["sha256:SHORT"],
                        "include_index_children": False,
                        "max_index_children": 16},
            "evidence_sources": [{"adapter": "oci.shop"}],
            "verification_bindings": [],
        }]
        with self.assertRaises(SelfCheckError):
            self_check(_base_raw(), bad)

    def test_output_limit_exact_boundary_and_precedence(self):
        exact = "x" * 1048575 + "\n"
        over = "x" * 1048576 + "\n"
        with patch("crl.scope_config_render.render_full_document",
                   return_value=exact), patch(
                       "crl.scope_config_render.validate_and_build_config_v2") as validate:
            self.assertEqual(self_check(_base_raw(), []), exact)
            validate.assert_called_once()
        with patch("crl.scope_config_render.render_full_document",
                   return_value=over), patch(
                       "crl.scope_config_render.validate_and_build_config_v2") as validate:
            with self.assertRaises(OutputLimitError):
                self_check(_base_raw(), [{"invalid": True}])
            validate.assert_not_called()


class DiffTests(unittest.TestCase):

    def test_unified_diff_fixed_three_line_context(self):
        old = "a\nb\nc\nd\ne\nf\ng\n"
        new = "a\nb\nc\nd\nE\nf\ng\n"
        diff = unified_diff(old, new)
        self.assertIn("@@ ", diff)
        self.assertIn("-e\n", diff)
        self.assertIn("+E\n", diff)
        self.assertEqual(unified_diff(old, old), "")


class SelectionReportTests(unittest.TestCase):

    def test_report_line_shapes(self):
        candidate = _candidate(selected_tags=("stable",))
        lines = selection_report(
            selected=[candidate],
            excluded_lines=["excluded x/y: no selectors chosen"],
            withdrawn_lines=["withdrawn x/z: removed from selection "
                             "(display only, no delete instruction)"],
            collision_lines=[],
            redrift_lines=["tag_redrifted stable: sha256:" + "a" * 64
                           + " -> sha256:" + "b" * 64,
                           "edge: newly_resolved sha256:" + "c" * 64],
            resolved_at="2026-09-06T00:00:01+00:00",
        )
        text = "\n".join(lines)
        self.assertIn("selected http://127.0.0.1:5199/team/app", text)
        self.assertIn("key_collisions: none", text)
        self.assertIn("tag_redrifted stable: sha256:", text)
        self.assertIn("resolved_at 2026-09-06T00:00:01+00:00", text)

    def test_report_preserves_inventory_lineage_for_excluded_partial(self):
        candidate = _candidate(
            source="harbor-inventory", completeness="partial",
            error="inventory_partial", selected=False)
        lines = selection_report(
            selected=[candidate],
            excluded_lines=["excluded http://127.0.0.1:5199/team/app: not selected"],
            withdrawn_lines=[], collision_lines=[], redrift_lines=[],
            resolved_at=None,
        )
        text = "\n".join(lines)
        self.assertIn("source=harbor-inventory", text)
        self.assertIn("completeness=partial", text)
        self.assertIn("error=inventory_partial", text)

    def test_report_carries_oci_catalog_source(self):
        candidate = _candidate(
            source="oci-catalog", completeness="partial",
            error=None, selected=True)
        lines = selection_report(
            selected=[candidate],
            excluded_lines=[], withdrawn_lines=[], collision_lines=[],
            redrift_lines=[], resolved_at=None,
        )
        text = "\n".join(lines)
        self.assertIn("source=oci-catalog", text)
        self.assertIn("completeness=partial", text)
        self.assertNotIn("harbor-inventory", text)


class FollowTargetGeneratorTests(unittest.TestCase):
    """C-1: pure follow-target generator shape and determinism.

    The generator is route/session-free: it emits only follow-repository-tags
    target dictionaries for explicitly selected repository candidates, with
    empty tag/digest lists, an explicit ``include_index_children=false`` and
    no wiring into any operator Preview/Apply/Worker surface.
    """

    def test_follow_target_shape(self):
        candidate = _candidate(repository="team/app")
        targets, excluded = render_follow_candidate_targets(
            [candidate], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        self.assertEqual(excluded, [])
        self.assertEqual(len(targets), 1)
        target = targets[0]
        self.assertEqual(
            list(target.keys()),
            ["key", "kind", "application", "adapter", "locator",
             "evidence_sources", "verification_bindings"])
        self.assertEqual(target["key"], "oci:team--app")
        self.assertEqual(target["kind"], "oci_repository")
        self.assertEqual(target["application"], "127.0.0.1:5199/shop")
        self.assertEqual(target["adapter"], "oci.shop")
        locator = target["locator"]
        self.assertEqual(
            list(locator.keys()),
            ["repository", "tags", "digests", "follow_repository_tags",
             "include_index_children", "max_index_children"])
        self.assertEqual(locator["repository"], "team/app")
        self.assertEqual(locator["tags"], [])
        self.assertEqual(locator["digests"], [])
        self.assertIs(locator["follow_repository_tags"], True)
        self.assertIs(locator["include_index_children"], False)
        self.assertEqual(locator["max_index_children"], 16)
        self.assertEqual(target["evidence_sources"], [{"adapter": "oci.shop"}])
        self.assertEqual(target["verification_bindings"], [])

    def test_follow_target_row_applications_override_per_row(self):
        first = _candidate("team/app")
        second = _candidate("team/web")
        targets, excluded = render_follow_candidate_targets(
            [first, second], adapter_id="oci.shop", application="default",
            taken_keys=set(),
            row_applications={
                first.identity: "shop",
                second.identity: "default",
            })
        self.assertEqual(excluded, [])
        by_repo = {t["locator"]["repository"]: t["application"]
                   for t in targets}
        self.assertEqual(by_repo, {"team/app": "shop", "team/web": "default"})

    def test_follow_targets_sort_and_are_deterministic(self):
        first = _candidate("zeta/app")
        second = _candidate("alpha/app")
        targets1, _ = render_follow_candidate_targets(
            [first, second], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        targets2, _ = render_follow_candidate_targets(
            [second, first], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        self.assertEqual(targets1, targets2)
        self.assertEqual(
            [t["key"] for t in targets1],
            ["oci:alpha--app", "oci:zeta--app"])

    def test_unselected_candidate_excluded_not_emitted(self):
        candidate = _candidate("team/app", selected=False)
        targets, excluded = render_follow_candidate_targets(
            [candidate], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        self.assertEqual(targets, [])
        self.assertEqual(len(excluded), 1)
        self.assertIn("not selected", excluded[0])

    def test_invalid_repository_excluded_never_emitted(self):
        candidate = _candidate("Team/App")
        targets, excluded = render_follow_candidate_targets(
            [candidate], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        self.assertEqual(targets, [])
        self.assertEqual(len(excluded), 1)

    def test_follow_target_passes_validator_self_check(self):
        candidate = _candidate("team/app")
        targets, _ = render_follow_candidate_targets(
            [candidate], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        text = self_check(_base_raw(), targets)
        parsed = json.loads(text)
        follow_target = parsed["targets"][0]
        self.assertIs(
            follow_target["locator"]["follow_repository_tags"], True)
        self.assertIs(
            follow_target["locator"]["include_index_children"], False)

    def test_follow_generator_does_not_reuse_old_renderer(self):
        # render_candidate_targets behavior is unchanged: an empty-selector
        # candidate is still excluded (no manufacture of a follow target).
        candidate = _candidate("team/app")
        targets, excluded, _ = render_candidate_targets(
            [candidate], adapter_id="oci.shop", application="127.0.0.1:5199/shop",
            taken_keys=set())
        self.assertEqual(targets, [])
        self.assertIn("no selectors", excluded[0])


class CollectionAdapterBindingTests(unittest.TestCase):
    """MT-F08: export must bind the same-registry collect adapter."""

    def _raw(self, *, with_collect=True):
        raw = _base_raw()
        adapters = [{
            "id": "harbor.inventory",
            "implementation": "builtin.harbor.v1",
            "registry_origin": "http://127.0.0.1:5199",
            "allow_http": True,
            "registry_credential": {"type": "none"},
        }]
        if with_collect:
            adapters.append({
                "id": "harbor.registry",
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": "http://127.0.0.1:5199",
                "allow_http": True,
                "registry_credential": {"type": "none"},
                "token_realms": [],
            })
        raw["adapters"] = adapters
        return raw

    def test_resolves_same_registry_collect_adapter(self):
        doc = validate_and_build_config_v2(self._raw())
        self.assertEqual(
            resolve_collection_adapter(doc, "harbor.inventory"),
            "harbor.registry")

    def test_missing_collect_adapter_fails_closed(self):
        doc = validate_and_build_config_v2(self._raw(with_collect=False))
        self.assertIsNone(
            resolve_collection_adapter(doc, "harbor.inventory"))
        self.assertIsNone(resolve_collection_adapter(doc, "unknown.adapter"))

    def test_export_binds_collect_adapter_and_self_check_passes(self):
        raw = self._raw()
        doc = validate_and_build_config_v2(raw)
        collection = resolve_collection_adapter(doc, "harbor.inventory")
        candidate = _candidate(selected_tags=("stable",))
        targets, excluded, _collisions = render_candidate_targets(
            [candidate], adapter_id=collection, application="127.0.0.1:5199/shop",
            taken_keys=set())
        self.assertEqual(excluded, [])
        self.assertEqual(targets[0]["adapter"], "harbor.registry")
        self.assertEqual(
            targets[0]["evidence_sources"], [{"adapter": "harbor.registry"}])
        self_check(raw, targets)  # must not raise


if __name__ == "__main__":
    unittest.main()
