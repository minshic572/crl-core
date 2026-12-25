import copy
import hashlib
import json
from pathlib import Path
import unittest

from tests import b1_vectors as bv

ROOT = Path(__file__).resolve().parents[1]
VECTORS_PATH = ROOT / "docs" / "contracts" / "artifact-assessment" / "vectors.json"
TARGET_ID = "V-B1-AC01-FULL-CURRENT"
MISSING_VARIANT_ID = "V-B1-AC02-OBJECT-MISSING-NO-FALLBACK"
J9_PAGE_ID = "V-B1-J9-PAGE-TRUNCATION-COUNTS-INDEPENDENT"
J9_BOUNDARY_REASONS = {
    "V-B1-J9-BOUNDARY-CROSS-ARTIFACT-CURSOR-REJECTED": "cross_artifact",
    "V-B1-J9-BOUNDARY-TAMPERED-CURSOR-REJECTED": "tampered",
    "V-B1-J9-BOUNDARY-CONTEXT-MISMATCH-REJECTED": "context_mismatch",
    "V-B1-J9-BOUNDARY-COLLECTION-MISMATCH-REJECTED": "collection_mismatch",
    "V-B1-J9-BOUNDARY-EXPIRED-CURSOR-REJECTED": "expired",
    "V-B1-J9-BOUNDARY-OUT-OF-RANGE-CURSOR-REJECTED": "out_of_range",
}


def _load_rows():
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def _canonical_bytes(rows):
    return json.dumps(
        rows,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _find(rows, vector_id):
    for row in rows:
        if row["id"] == vector_id:
            return row
    raise AssertionError(f"vector not found: {vector_id}")


class B1VectorContractTests(unittest.TestCase):
    def assert_vector_failure(self, rows, expected_message):
        with self.assertRaises(ValueError) as caught:
            bv.check_vectors(rows)
        self.assertEqual(str(caught.exception), expected_message)

    def test_frozen_vectors_pass(self):
        rows = _load_rows()
        self.assertIsNone(bv.check_vectors(rows))

    def test_required_variant_ids_exactly_match_frozen_specs(self):
        rows = _load_rows()
        ids = [row["id"] for row in rows]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), set(bv.FROZEN_SPECS))

    def test_canonical_sha256_pin(self):
        rows = _load_rows()
        self.assertRegex(bv.VECTORS_SHA256, r"^[0-9a-f]{64}$")
        self.assertEqual(
            hashlib.sha256(_canonical_bytes(rows)).hexdigest(),
            bv.VECTORS_SHA256,
        )

    def test_vectors_file_is_json_array_with_one_object_per_line(self):
        rows = _load_rows()
        text = VECTORS_PATH.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertGreaterEqual(len(lines), 2)
        self.assertEqual(lines[0], "[")
        self.assertEqual(lines[-1], "]")
        object_lines = lines[1:-1]
        self.assertEqual(len(object_lines), len(rows))
        for index, line in enumerate(object_lines):
            self.assertTrue(line)
            self.assertEqual(line, line.strip())
            if index < len(object_lines) - 1:
                self.assertTrue(line.endswith(","))
                encoded = line[:-1]
            else:
                self.assertFalse(line.endswith(","))
                encoded = line
            parsed = json.loads(encoded)
            self.assertIsInstance(parsed, dict)
            self.assertEqual(parsed, rows[index])
        self.assertEqual(json.loads(text), rows)

    def test_check_vectors_does_not_mutate_input(self):
        rows = _load_rows()
        before = copy.deepcopy(rows)
        self.assertIsNone(bv.check_vectors(rows))
        self.assertEqual(rows, before)

    def test_rows_not_list_rejected(self):
        self.assert_vector_failure({"id": "x"}, "VEC_ROWS_NOT_LIST")

    def test_empty_rows_rejected(self):
        self.assert_vector_failure([], "VEC_ROWS_EMPTY")

    def test_non_object_row_rejected(self):
        rows = _load_rows()
        rows[3] = "not-an-object"
        self.assert_vector_failure(rows, "VEC_ROW_NOT_OBJECT:3")

    def test_row_fields_removed_rejected(self):
        rows = _load_rows()
        del _find(rows, TARGET_ID)["source"]
        self.assert_vector_failure(rows, f"VEC_ROW_FIELDS:{TARGET_ID}")

    def test_row_fields_extra_rejected(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["extra"] = True
        self.assert_vector_failure(rows, f"VEC_ROW_FIELDS:{TARGET_ID}")

    def test_bad_id_format_rejected(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["id"] = "bad id"
        with self.assertRaises(ValueError) as caught:
            bv.check_vectors(rows)
        self.assertTrue(str(caught.exception).startswith("VEC_ID_FORMAT:"))

    def test_duplicate_id_rejected(self):
        rows = _load_rows()
        rows.append(copy.deepcopy(rows[0]))
        self.assert_vector_failure(rows, f"VEC_DUPLICATE_ID:{TARGET_ID}")

    def test_source_empty_rejected(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["source"] = "  "
        self.assert_vector_failure(rows, f"VEC_SOURCE_INVALID:{TARGET_ID}")

    def test_input_not_object_rejected(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["input"] = []
        self.assert_vector_failure(rows, f"VEC_INPUT_NOT_OBJECT:{TARGET_ID}")

    def test_input_empty_rejected(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["input"] = {}
        self.assert_vector_failure(rows, f"VEC_INPUT_EMPTY:{TARGET_ID}")

    def test_expected_not_object_rejected(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["expected"] = []
        self.assert_vector_failure(rows, f"VEC_EXPECTED_NOT_OBJECT:{TARGET_ID}")

    def test_expected_empty_rejected(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["expected"] = {}
        self.assert_vector_failure(rows, f"VEC_EXPECTED_EMPTY:{TARGET_ID}")

    def test_expected_must_be_flat_map(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["expected"]["bad"] = {"nested": 1}
        self.assert_vector_failure(rows, f"VEC_EXPECTED_NOT_FLAT:{TARGET_ID}:bad")

    def test_expected_list_must_be_flat(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["expected"]["bad"] = [["nested"]]
        self.assert_vector_failure(rows, f"VEC_EXPECTED_NOT_FLAT:{TARGET_ID}:bad")

    def test_required_variant_deleted_rejected(self):
        rows = _load_rows()
        rows[:] = [row for row in rows if row["id"] != MISSING_VARIANT_ID]
        self.assert_vector_failure(
            rows,
            f"VEC_REQUIRED_VARIANT_MISSING:{MISSING_VARIANT_ID}",
        )

    def test_required_variant_renamed_rejected(self):
        rows = _load_rows()
        _find(rows, MISSING_VARIANT_ID)["id"] = MISSING_VARIANT_ID + "-RENAMED"
        self.assert_vector_failure(
            rows,
            f"VEC_REQUIRED_VARIANT_MISSING:{MISSING_VARIANT_ID}",
        )

    def test_unexpected_extra_variant_rejected(self):
        rows = _load_rows()
        extra = copy.deepcopy(rows[0])
        extra["id"] = "V-B1-EXTRA-VARIANT"
        rows.append(extra)
        self.assert_vector_failure(rows, "VEC_UNEXPECTED_VARIANT:V-B1-EXTRA-VARIANT")

    def test_source_tamper_rejected(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["source"] = "R9:0"
        self.assert_vector_failure(rows, f"VEC_FROZEN_SOURCE_MISMATCH:{TARGET_ID}")

    def test_decisive_input_tamper_rejected(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["input"]["observations"]["crl_sbom"] = "invalid"
        self.assert_vector_failure(
            rows,
            f"VEC_FROZEN_INPUT_MISMATCH:{TARGET_ID}:observations.crl_sbom",
        )

    def test_decisive_assertion_deleted_rejected(self):
        rows = _load_rows()
        del _find(rows, TARGET_ID)["expected"]["members.verifiedCount"]
        self.assert_vector_failure(
            rows,
            f"VEC_DECISIVE_ASSERTION_MISSING:{TARGET_ID}:members.verifiedCount",
        )

    def test_decisive_assertion_relaxed_rejected(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["expected"]["members.verifiedCount"] = 1
        self.assert_vector_failure(
            rows,
            f"VEC_DECISIVE_ASSERTION_RELAXED:{TARGET_ID}:members.verifiedCount",
        )

    def test_mixed_variant_assertion_relaxation_rejected(self):
        rows = _load_rows()
        vector_id = "V-B1-AC04-MIXED-A-V-R-E"
        _find(rows, vector_id)["expected"]["evidence.count.rejected"] = 0
        self.assert_vector_failure(
            rows,
            f"VEC_DECISIVE_ASSERTION_RELAXED:{vector_id}:evidence.count.rejected",
        )

    def test_time_variant_source_tamper_rejected(self):
        rows = _load_rows()
        vector_id = "V-B1-AC06-TIME-AUDIT-40"
        _find(rows, vector_id)["source"] = "R9:3.6"
        self.assert_vector_failure(rows, f"VEC_FROZEN_SOURCE_MISMATCH:{vector_id}")

    def test_failure_is_stable_and_non_mutating(self):
        rows = _load_rows()
        _find(rows, TARGET_ID)["expected"]["members.verifiedCount"] = 1
        before = copy.deepcopy(rows)
        messages = []
        for _ in range(2):
            with self.assertRaises(ValueError) as caught:
                bv.check_vectors(rows)
            messages.append(str(caught.exception))
        self.assertEqual(messages[0], messages[1])
        self.assertEqual(rows, before)

    def test_valid_copy_after_negative_control_still_passes(self):
        original = _load_rows()
        mutated = copy.deepcopy(original)
        del _find(mutated, TARGET_ID)["expected"]["members.verifiedCount"]
        with self.assertRaises(ValueError):
            bv.check_vectors(mutated)
        self.assertIsNone(bv.check_vectors(original))

    def test_j9_pagination_uses_evidence_collection_and_rejects_partial_members(self):
        rows = _load_rows()
        row = _find(rows, J9_PAGE_ID)
        inp, expected = row["input"], row["expected"]
        self.assertEqual(inp.get("paginationCollection"), "evidence")
        self.assertEqual(
            (inp.get("evidenceCount"), inp.get("visibleEvidence")),
            (5, 2),
        )
        self.assertIs(inp.get("evidenceTruncated"), True)
        self.assertEqual(
            (
                inp.get("memberCount"),
                inp.get("verifiedMemberCount"),
                inp.get("visibleMembers"),
            ),
            (2, 2, 2),
        )
        self.assertIs(inp.get("membersTruncated"), False)
        self.assertEqual(expected.get("pagination.collection"), "evidence")
        self.assertEqual(expected.get("pagination.logicalCount"), 5)
        self.assertEqual(expected.get("pagination.visibleCount"), 2)
        self.assertIs(expected.get("pagination.truncated"), True)
        self.assertEqual(expected.get("members.memberCount"), 2)
        self.assertEqual(expected.get("members.visibleCount"), 2)
        self.assertEqual(expected.get("members.verifiedCount"), 2)
        self.assertIs(expected.get("members.truncated"), False)
        self.assertEqual(expected.get("members.returnMode"), "bounded_single_response")
        mutations = (
            (
                ["input", "visibleMembers"],
                1,
                f"VEC_MEMBERS_PARTIAL:{J9_PAGE_ID}",
            ),
            (
                ["input", "membersTruncated"],
                True,
                f"VEC_MEMBERS_TRUNCATED:{J9_PAGE_ID}",
            ),
            (
                ["expected", "members.visibleCount"],
                1,
                f"VEC_MEMBERS_PARTIAL:{J9_PAGE_ID}",
            ),
            (
                ["expected", "members.truncated"],
                True,
                f"VEC_MEMBERS_TRUNCATED:{J9_PAGE_ID}",
            ),
            (
                ["expected", "pagination.logicalCount"],
                2,
                f"VEC_PAGINATION_TRUNCATION_COLLAPSED:{J9_PAGE_ID}",
            ),
            (
                ["expected", "pagination.truncated"],
                False,
                f"VEC_PAGINATION_TRUNCATION_INCONSISTENT:{J9_PAGE_ID}",
            ),
            (
                ["expected", "pagination.collection"],
                "members",
                f"VEC_PAGINATION_COLLECTION_INVALID:{J9_PAGE_ID}",
            ),
            (
                ["expected", "pagination.logicalCount"],
                6,
                f"VEC_DECISIVE_ASSERTION_RELAXED:{J9_PAGE_ID}:pagination.logicalCount",
            ),
        )
        for path, value, message in mutations:
            with self.subTest(message=message):
                bad = copy.deepcopy(rows)
                target = _find(bad, J9_PAGE_ID)
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = value
                self.assert_vector_failure(bad, message)
        self.assertIsNone(bv.check_vectors(rows))

    def test_j9_boundary_rejection_vectors_and_negative_controls(self):
        rows = _load_rows()
        for vector_id, reason in J9_BOUNDARY_REASONS.items():
            with self.subTest(vector_id=vector_id):
                row = _find(rows, vector_id)
                self.assertEqual(row["expected"].get("cursor.rejectionReason"), reason)
                self.assertIs(row["expected"].get("cursor.accepted"), False)
                self.assertIs(row["expected"].get("partialAssessment.present"), False)
                self.assertEqual(
                    row["expected"].get("error.codeCategory"), "invalid_cursor"
                )
                tampered = copy.deepcopy(rows)
                _find(tampered, vector_id)["expected"]["cursor.accepted"] = True
                self.assert_vector_failure(
                    tampered,
                    f"VEC_DECISIVE_ASSERTION_RELAXED:{vector_id}:cursor.accepted",
                )
                removed = copy.deepcopy(rows)
                removed[:] = [item for item in removed if item["id"] != vector_id]
                self.assert_vector_failure(
                    removed, f"VEC_REQUIRED_VARIANT_MISSING:{vector_id}"
                )
        for vector_id in (
            "V-B1-J9-BOUNDARY-TAMPERED-CURSOR-REJECTED",
            "V-B1-J9-BOUNDARY-CONTEXT-MISMATCH-REJECTED",
            "V-B1-J9-BOUNDARY-COLLECTION-MISMATCH-REJECTED",
            "V-B1-J9-BOUNDARY-EXPIRED-CURSOR-REJECTED",
            "V-B1-J9-BOUNDARY-OUT-OF-RANGE-CURSOR-REJECTED",
        ):
            with self.subTest(input_tamper=vector_id):
                bad = copy.deepcopy(rows)
                row = _find(bad, vector_id)
                key = next(
                    key
                    for key in (
                        "tampered",
                        "contextMismatch",
                        "collectionMismatch",
                        "expired",
                        "outOfRange",
                    )
                    if key in row["input"]
                )
                row["input"][key] = False
                self.assert_vector_failure(
                    bad, f"VEC_FROZEN_INPUT_MISMATCH:{vector_id}:{key}"
                )
        self.assertIsNone(bv.check_vectors(rows))


if __name__ == "__main__":
    unittest.main()
