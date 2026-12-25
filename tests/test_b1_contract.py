"""Tests for the B1 artifact-assessment contract checker."""

from __future__ import annotations

import copy
import unittest

from tests import b1_contract as bc


def _schema_nodes(value):
    if isinstance(value, dict):
        yield value
        for key, child in value.items():
            if key in ("enum", "const"):
                continue
            yield from _schema_nodes(child)
    elif isinstance(value, list):
        for item in value:
            yield from _schema_nodes(item)


def _subset_schema():
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.invalid/b1-subset.json",
        "title": "Subset",
        "description": "Exercise every allowed validation keyword.",
        "$defs": {
            "slug": {"type": "string", "pattern": "^[a-z]+$"},
            "item": {
                "type": "object",
                "properties": {
                    "label": {"type": "string", "minLength": 1, "maxLength": 3},
                    "kind": {"enum": ["a", "b"]},
                },
                "required": ["label", "kind"],
                "additionalProperties": False,
            },
        },
        "type": "object",
        "properties": {
            "slug": {"$ref": "#/$defs/slug"},
            "maybe": {"type": ["string", "null"], "minLength": 2, "maxLength": 4},
            "constValue": {"const": 5},
            "ratio": {"type": "number", "minimum": 1, "maximum": 2.5},
            "count": {"type": "integer", "minimum": 0, "maximum": 10},
            "items": {
                "type": "array",
                "items": {"$ref": "#/$defs/item"},
                "minItems": 1,
                "maxItems": 2,
            },
            "flag": {"type": "boolean"},
            "closed": {
                "type": "object",
                "properties": {"x": {"type": "string"}},
                "required": ["x"],
                "additionalProperties": False,
            },
        },
        "required": [
            "slug",
            "maybe",
            "constValue",
            "ratio",
            "count",
            "items",
            "flag",
            "closed",
        ],
        "additionalProperties": False,
    }


def _subset_valid_instance():
    return {
        "slug": "abc",
        "maybe": None,
        "constValue": 5,
        "ratio": 2.0,
        "count": 3,
        "items": [{"label": "ab", "kind": "a"}],
        "flag": True,
        "closed": {"x": "y"},
    }


class SchemaSubsetValidatorTest(unittest.TestCase):
    def setUp(self):
        self.schema = _subset_schema()
        self.instance = _subset_valid_instance()

    def assert_instance_code(self, mutator, code):
        candidate = copy.deepcopy(self.instance)
        mutator(candidate)
        failures = bc.validate_instance(self.schema, candidate)
        codes = {item["code"] for item in failures}
        self.assertIn(code, codes, f"missing {code}; got {sorted(codes)}")

    def test_schema_subset_is_structurally_valid(self):
        self.assertEqual(bc.check_schema_subset(self.schema), [])

    def test_valid_instance_passes_for_all_supported_keywords(self):
        self.assertEqual(bc.validate_instance(self.schema, self.instance), [])

    def test_nullable_type_accepts_null(self):
        self.assertIsNone(self.instance["maybe"])
        self.assertEqual(bc.validate_instance(self.schema, self.instance), [])

    def test_integer_accepts_integral_number(self):
        candidate = copy.deepcopy(self.instance)
        candidate["count"] = 3.0
        self.assertEqual(bc.validate_instance(self.schema, candidate), [])

    def test_pattern_reference(self):
        self.assert_instance_code(
            lambda value: value.__setitem__("slug", "ABC"), "INSTANCE_PATTERN"
        )

    def test_nullable_string_length_bounds(self):
        self.assert_instance_code(
            lambda value: value.__setitem__("maybe", "a"), "INSTANCE_MIN_LENGTH"
        )
        self.assert_instance_code(
            lambda value: value.__setitem__("maybe", "abcde"), "INSTANCE_MAX_LENGTH"
        )
        self.assert_instance_code(
            lambda value: value.__setitem__("maybe", 5), "INSTANCE_TYPE"
        )

    def test_const(self):
        self.assert_instance_code(
            lambda value: value.__setitem__("constValue", 6), "INSTANCE_CONST"
        )

    def test_numeric_bounds(self):
        self.assert_instance_code(
            lambda value: value.__setitem__("ratio", 3), "INSTANCE_MAXIMUM"
        )
        self.assert_instance_code(
            lambda value: value.__setitem__("ratio", 0.5), "INSTANCE_MINIMUM"
        )
        self.assert_instance_code(
            lambda value: value.__setitem__("count", 11), "INSTANCE_MAXIMUM"
        )
        self.assert_instance_code(
            lambda value: value.__setitem__("count", -1), "INSTANCE_MINIMUM"
        )

    def test_booleans_are_not_numbers(self):
        self.assert_instance_code(
            lambda value: value.__setitem__("ratio", True), "INSTANCE_TYPE"
        )
        self.assert_instance_code(
            lambda value: value.__setitem__("count", True), "INSTANCE_TYPE"
        )

    def test_non_integral_number_is_not_integer(self):
        self.assert_instance_code(
            lambda value: value.__setitem__("count", 1.5), "INSTANCE_TYPE"
        )

    def test_array_bounds(self):
        self.assert_instance_code(
            lambda value: value.__setitem__("items", []), "INSTANCE_MIN_ITEMS"
        )
        self.assert_instance_code(
            lambda value: value.__setitem__(
                "items",
                [
                    {"label": "a", "kind": "a"},
                    {"label": "b", "kind": "b"},
                    {"label": "c", "kind": "a"},
                ],
            ),
            "INSTANCE_MAX_ITEMS",
        )

    def test_array_item_object_required_and_closed(self):
        self.assert_instance_code(
            lambda value: value["items"][0].pop("label"),
            "INSTANCE_REQUIRED",
        )
        self.assert_instance_code(
            lambda value: value["items"][0].__setitem__("extra", 1),
            "INSTANCE_ADDITIONAL_PROPERTY",
        )

    def test_array_item_enum(self):
        self.assert_instance_code(
            lambda value: value["items"][0].__setitem__("kind", "c"),
            "INSTANCE_ENUM",
        )

    def test_object_required_and_closed(self):
        self.assert_instance_code(
            lambda value: value["closed"].pop("x"), "INSTANCE_REQUIRED"
        )
        self.assert_instance_code(
            lambda value: value["closed"].__setitem__("y", 1),
            "INSTANCE_ADDITIONAL_PROPERTY",
        )
        self.assert_instance_code(
            lambda value: value.__setitem__("extra", 1), "INSTANCE_ADDITIONAL_PROPERTY"
        )

    def test_root_required(self):
        self.assert_instance_code(lambda value: value.pop("slug"), "INSTANCE_REQUIRED")

    def test_boolean_type(self):
        self.assert_instance_code(
            lambda value: value.__setitem__("flag", "true"), "INSTANCE_TYPE"
        )

    def test_unsupported_keyword_rejected(self):
        schema = copy.deepcopy(self.schema)
        schema["oneOf"] = []
        codes = {item["code"] for item in bc.check_schema_subset(schema)}
        self.assertIn("SCHEMA_KEYWORD_UNKNOWN", codes)

    def test_external_ref_rejected(self):
        schema = copy.deepcopy(self.schema)
        schema["properties"]["slug"]["$ref"] = "https://example.invalid/slug.json"
        codes = {item["code"] for item in bc.check_schema_subset(schema)}
        self.assertIn("SCHEMA_REF_INVALID", codes)

    def test_empty_enum_rejected(self):
        schema = copy.deepcopy(self.schema)
        node = next(
            node for node in _schema_nodes(schema) if isinstance(node.get("enum"), list)
        )
        node["enum"] = []
        codes = {item["code"] for item in bc.check_schema_subset(schema)}
        self.assertIn("SCHEMA_ENUM_EMPTY", codes)

    def test_additional_properties_true_rejected(self):
        schema = copy.deepcopy(self.schema)
        node = next(
            node
            for node in _schema_nodes(schema)
            if node.get("additionalProperties") is False
        )
        node["additionalProperties"] = True
        codes = {item["code"] for item in bc.check_schema_subset(schema)}
        self.assertIn("SCHEMA_ADDITIONAL_PROPERTIES_NOT_FALSE", codes)


class B1ContractAssetsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs, errors = bc.load_asset_documents()
        if errors:
            raise AssertionError(f"contract assets could not be loaded: {errors!r}")
        cls.schema = cls.docs["schema"]
        cls.example = cls.docs["example"]
        cls.error_doc = cls.docs["error"]
        cls.contract = cls.docs["contract"]

    def contents(self, schema=None, example=None, error_doc=None, contract=None):
        return bc.check_contract_contents(
            self.schema if schema is None else schema,
            self.example if example is None else example,
            self.error_doc if error_doc is None else error_doc,
            self.contract if contract is None else contract,
        )

    def assert_codes(self, failures, *expected):
        codes = {item["code"] for item in failures}
        for code in expected:
            self.assertIn(code, codes, f"missing {code}; got {sorted(codes)}")

    def error_message_node(self, schema):
        envelope = bc.resolve_schema_node(schema["$defs"]["error"], schema)
        self.assertIsInstance(envelope, dict)
        body = bc.resolve_schema_node(envelope["properties"]["error"], schema)
        self.assertIsInstance(body, dict)
        message = bc.resolve_schema_node(body["properties"]["message"], schema)
        self.assertIsInstance(message, dict)
        return message

    def test_public_assets_pass_full_check(self):
        self.assertEqual(bc.check_contract_assets(), [])

    def test_public_schema_example_and_error_pass_direct_checks(self):
        self.assertEqual(bc.check_schema_structure(self.schema), [])
        self.assertEqual(bc.check_schema_subset(self.schema), [])
        self.assertEqual(bc.validate_instance(self.schema, self.example), [])
        self.assertEqual(
            bc.check_contract_contents(
                self.schema,
                self.example,
                self.error_doc,
                self.contract,
            ),
            [],
        )

    def test_asset_integrity_pins_are_exact(self):
        self.assertEqual(bc.canonical_sha256(self.schema), bc.SCHEMA_SHA256)
        self.assertEqual(bc.canonical_sha256(self.example), bc.EXAMPLE_SHA256)
        self.assertEqual(bc.canonical_sha256(self.contract), bc.CONTRACT_SHA256)
        self.assertEqual(bc.canonical_sha256(self.error_doc), bc.ERROR_SHA256)
        self.assertEqual(bc.check_asset_pins(self.docs), [])

    def test_pin_check_detects_schema_mutation(self):
        mutated = copy.deepcopy(self.docs)
        mutated["schema"]["description"] = "mutated"
        codes = {item["code"] for item in bc.check_asset_pins(mutated)}
        self.assertEqual(codes, {"SCHEMA_PIN_MISMATCH"})

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(bc.AssetError) as raised:
            bc.parse_json_text('{"a":1,"a":2}', "unit.json")
        self.assertEqual(raised.exception.failure["code"], "ASSET_DUPLICATE_KEY")

    def test_root_required_removal_rejected(self):
        schema = copy.deepcopy(self.schema)
        schema["required"].remove("artifactId")
        failures = bc.check_schema_structure(schema)
        self.assert_codes(failures, "SCHEMA_ROOT_REQUIRED_MISMATCH")

    def test_empty_enum_rejected_in_public_schema(self):
        schema = copy.deepcopy(self.schema)
        node = next(
            node
            for node in _schema_nodes(schema)
            if isinstance(node.get("enum"), list) and node["enum"]
        )
        node["enum"] = []
        failures = bc.check_schema_structure(schema)
        self.assert_codes(failures, "SCHEMA_ENUM_EMPTY")

    def test_additional_properties_relaxation_rejected(self):
        schema = copy.deepcopy(self.schema)
        node = next(
            node
            for node in _schema_nodes(schema)
            if node.get("additionalProperties") is False
        )
        node["additionalProperties"] = True
        failures = bc.check_schema_structure(schema)
        self.assert_codes(failures, "SCHEMA_ADDITIONAL_PROPERTIES_NOT_FALSE")

    def test_unknown_schema_keyword_rejected(self):
        schema = copy.deepcopy(self.schema)
        schema["oneOf"] = []
        failures = bc.check_schema_structure(schema)
        self.assert_codes(failures, "SCHEMA_KEYWORD_UNKNOWN")

    def test_external_ref_rejected(self):
        schema = copy.deepcopy(self.schema)
        node = next(node for node in _schema_nodes(schema) if "$ref" in node)
        node["$ref"] = "https://example.invalid/schema.json"
        failures = bc.check_schema_structure(schema)
        self.assert_codes(failures, "SCHEMA_REF_INVALID")

    def test_ref_constraint_sibling_rejected(self):
        schema = copy.deepcopy(self.schema)
        node = next(node for node in _schema_nodes(schema) if "$ref" in node)
        node["type"] = "object"
        failures = bc.check_schema_structure(schema)
        self.assert_codes(failures, "SCHEMA_REF_SIBLING_CONSTRAINT")

    def test_required_undefined_property_rejected(self):
        schema = copy.deepcopy(self.schema)
        schema["required"].append("__unknownRequiredProperty__")
        failures = bc.check_schema_structure(schema)
        self.assert_codes(failures, "SCHEMA_REQUIRED_UNDEFINED")

    def test_missing_error_definition_rejected(self):
        schema = copy.deepcopy(self.schema)
        schema["$defs"].pop("error", None)
        failures = bc.check_schema_structure(schema)
        self.assert_codes(failures, "SCHEMA_ERROR_DEF_MISSING")

    def test_object_must_be_closed(self):
        schema = copy.deepcopy(self.schema)
        node = next(
            node
            for node in _schema_nodes(schema)
            if node.get("type") == "object"
            and node.get("additionalProperties") is False
        )
        node.pop("additionalProperties", None)
        failures = bc.check_schema_structure(schema)
        self.assert_codes(failures, "SCHEMA_OBJECT_NOT_CLOSED")

    def test_string_must_be_closed(self):
        schema = copy.deepcopy(self.schema)
        node = next(
            node
            for node in _schema_nodes(schema)
            if (
                node.get("type") == "string"
                and any(key in node for key in ("enum", "const", "pattern"))
            )
        )
        for key in ("enum", "const", "pattern"):
            node.pop(key, None)
        failures = bc.check_schema_structure(schema)
        self.assert_codes(failures, "SCHEMA_STRING_UNCONSTRAINED")

    def test_non_empty_actions_rejected(self):
        example = copy.deepcopy(self.example)
        example["actions"] = {"enqueue": True}
        failures = self.contents(example=example)
        self.assert_codes(failures, "EXAMPLE_ACTIONS_NOT_EMPTY")

    def test_top_level_digest_hex_rejected(self):
        example = copy.deepcopy(self.example)
        example["digestHex"] = "0" * 64
        failures = self.contents(example=example)
        self.assert_codes(
            failures, "EXAMPLE_TOP_LEVEL_DIGEST_HEX", "INSTANCE_ADDITIONAL_PROPERTY"
        )

    def test_forbidden_nested_field_rejected(self):
        forbidden = self.contract["forbidden"]
        self.assertTrue(forbidden)
        name = next(
            (item for item in forbidden if item not in self.example["evidence"]),
            None,
        )
        self.assertIsNotNone(name)
        example = copy.deepcopy(self.example)
        example["evidence"][name] = "unexpected"
        failures = self.contents(example=example)
        self.assert_codes(failures, "EXAMPLE_FORBIDDEN_FIELD")

    def test_unknown_top_level_extension_rejected(self):
        example = copy.deepcopy(self.example)
        example["extensions"] = {}
        failures = self.contents(example=example)
        self.assert_codes(failures, "INSTANCE_ADDITIONAL_PROPERTY")

    def test_invalid_artifact_id_rejected(self):
        example = copy.deepcopy(self.example)
        example["artifactId"] = "art-XYZ"
        failures = self.contents(example=example)
        self.assert_codes(failures, "EXAMPLE_ARTIFACT_ID_INVALID")

    def test_invalid_digest_rejected(self):
        example = copy.deepcopy(self.example)
        example["digest"] = "sha256:abc"
        failures = self.contents(example=example)
        self.assert_codes(failures, "EXAMPLE_DIGEST_INVALID")

    def test_invalid_utc_time_rejected(self):
        example = copy.deepcopy(self.example)
        example["evaluatedAt"] = "2026-13-40T25:61:61Z"
        failures = self.contents(example=example)
        self.assert_codes(failures, "EXAMPLE_TIME_INVALID")

    def test_repository_userinfo_rejected(self):
        example = copy.deepcopy(self.example)
        example["repositoryUri"] = "oci://user:pass@registry.example.test/team/app"
        failures = self.contents(example=example)
        self.assert_codes(
            failures, "EXAMPLE_REPOSITORY_URI_INVALID", "SECURITY_USERINFO"
        )

    def test_evidence_count_inconsistency_rejected(self):
        example = copy.deepcopy(self.example)
        candidate_count = example["evidence"]["candidateCount"]
        self.assertIsInstance(candidate_count, int)
        example["evidence"]["verifiedCount"] = candidate_count + 1
        failures = self.contents(example=example)
        self.assert_codes(failures, "EXAMPLE_COUNT_INCONSISTENT")

    def test_evidence_time_order_rejected(self):
        example = copy.deepcopy(self.example)
        example["evidence"]["latestObservedAt"] = "2026-01-01T00:00:00Z"
        example["evidence"]["latestVerifiedObservedAt"] = "2026-01-02T00:00:00Z"
        failures = self.contents(example=example)
        self.assert_codes(failures, "EXAMPLE_TIME_ORDER_INVALID")

    def test_example_member_count_is_frozen(self):
        example = copy.deepcopy(self.example)
        example["members"]["items"].pop()
        failures = self.contents(example=example)
        self.assert_codes(failures, "EXAMPLE_MEMBER_COUNT_INVALID")

    def test_example_members_are_fully_verified(self):
        example = copy.deepcopy(self.example)
        example["members"]["verifiedCount"] = 1
        failures = self.contents(example=example)
        self.assert_codes(failures, "EXAMPLE_MEMBERS_NOT_FULLY_VERIFIED")

    def test_contract_golden_mismatch_rejected(self):
        contract = copy.deepcopy(self.contract)
        contract["goldenSha256"] = "0" * 64
        failures = self.contents(contract=contract)
        self.assert_codes(failures, "CONTRACT_GOLDEN_SHA_MISMATCH")

    def test_contract_legacy_http_declaration_rejected(self):
        contract = copy.deepcopy(self.contract)
        contract["legacyHttp"] = {"path": "legacy.json"}
        failures = self.contents(contract=contract)
        self.assert_codes(failures, "CONTRACT_LEGACY_HTTP_DECLARED")

    def test_contract_summary_synonym_alias_rejected(self):
        contract = copy.deepcopy(self.contract)
        contract["summary"].append("action")
        failures = self.contents(contract=contract)
        self.assert_codes(failures, "CONTRACT_SUMMARY_MISMATCH")

    def test_contract_summary_unknown_field_rejected(self):
        contract = copy.deepcopy(self.contract)
        contract["summary"].append("unknownRootField")
        failures = self.contents(contract=contract)
        self.assert_codes(failures, "CONTRACT_SUMMARY_MISMATCH")

    def test_contract_summary_full_set_rejected(self):
        contract = copy.deepcopy(self.contract)
        contract["summary"] = list(self.schema["properties"])
        failures = self.contents(contract=contract)
        self.assert_codes(failures, "CONTRACT_SUMMARY_MISMATCH")

    def test_contract_summary_duplicate_rejected(self):
        contract = copy.deepcopy(self.contract)
        contract["summary"].append(contract["summary"][0])
        failures = self.contents(contract=contract)
        self.assert_codes(failures, "CONTRACT_SUMMARY_MISMATCH")

    def test_contract_summary_empty_rejected(self):
        contract = copy.deepcopy(self.contract)
        contract["summary"] = []
        failures = self.contents(contract=contract)
        self.assert_codes(failures, "CONTRACT_SUMMARY_MISMATCH")

    def test_contract_empty_forbidden_rejected(self):
        contract = copy.deepcopy(self.contract)
        contract["forbidden"] = []
        failures = self.contents(contract=contract)
        self.assert_codes(failures, "CONTRACT_FORBIDDEN_EMPTY")

    def test_contract_actions_key_mismatch_rejected(self):
        contract = copy.deepcopy(self.contract)
        contract["actionsKey"] = "action"
        failures = self.contents(contract=contract)
        self.assert_codes(failures, "CONTRACT_ACTIONS_KEY_MISMATCH")

    def test_contract_missing_field_rejected(self):
        contract = copy.deepcopy(self.contract)
        contract.pop("goldenSha256", None)
        failures = self.contents(contract=contract)
        self.assert_codes(failures, "CONTRACT_FIELD_MISSING")

    def test_error_missing_request_id_rejected(self):
        error_doc = copy.deepcopy(self.error_doc)
        error_doc["error"].pop("requestId")
        failures = self.contents(error_doc=error_doc)
        self.assert_codes(failures, "INSTANCE_REQUIRED", "ERROR_ENVELOPE_INVALID")

    def test_error_partial_assessment_member_rejected(self):
        error_doc = copy.deepcopy(self.error_doc)
        error_doc["artifactId"] = "art-" + "0" * 64
        failures = self.contents(error_doc=error_doc)
        self.assert_codes(
            failures, "INSTANCE_ADDITIONAL_PROPERTY", "ERROR_ENVELOPE_INVALID"
        )

    def test_error_inner_partial_member_rejected(self):
        error_doc = copy.deepcopy(self.error_doc)
        error_doc["error"]["assessment"] = {}
        failures = self.contents(error_doc=error_doc)
        self.assert_codes(
            failures, "INSTANCE_ADDITIONAL_PROPERTY", "ERROR_ENVELOPE_INVALID"
        )

    def test_error_message_outside_vocabulary_rejected(self):
        error_doc = copy.deepcopy(self.error_doc)
        error_doc["error"]["message"] = "__not_in_vocabulary__"
        failures = self.contents(error_doc=error_doc)
        self.assert_codes(failures, "ERROR_MESSAGE_NOT_ALLOWED", "INSTANCE_ENUM")

    def test_error_code_must_be_snake_case(self):
        error_doc = copy.deepcopy(self.error_doc)
        error_doc["error"]["code"] = "Invalid-Code"
        failures = self.contents(error_doc=error_doc)
        self.assert_codes(failures, "ERROR_CODE_INVALID")

    def test_error_canary_is_rejected(self):
        error_doc = copy.deepcopy(self.error_doc)
        error_doc["error"]["message"] = "CANARY_B1_UNIT_TEST_7f3a"
        failures = self.contents(error_doc=error_doc)
        self.assert_codes(failures, "SECURITY_CANARY", "ERROR_MESSAGE_NOT_ALLOWED")

    def test_error_message_enum_removal_rejected(self):
        schema = copy.deepcopy(self.schema)
        message = self.error_message_node(schema)
        message.pop("enum", None)
        failures = self.contents(schema=schema)
        self.assert_codes(failures, "ERROR_MESSAGE_ENUM_MISSING")

    def test_pagination_boundary_declaration_is_frozen_without_w3_parameters(self):
        decl = self.contract.get("paginationBoundary")
        self.assertEqual(
            decl,
            {
                "version": 1,
                "issuedBy": "server",
                "clientConstructsTokens": False,
                "bindings": ["artifactId", "collection", "context"],
                "stableErrors": [
                    "invalid_cursor",
                    "tampered",
                    "cross_artifact",
                    "context_mismatch",
                    "collection_mismatch",
                    "expired",
                    "out_of_range",
                ],
                "ordering": {"deterministic": True, "tieBreaker": "id"},
                "members": {
                    "boundedSingleResponse": True,
                    "allMembersReturned": True,
                    "partialMembersRejected": True,
                    "truncatedMembersRejected": True,
                },
                "independentFrom": ["evidencePagination"],
                "freezesW3Parameters": False,
            },
        )
        keys = []

        def collect(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    keys.append(key)
                    collect(child)
            elif isinstance(value, list):
                for item in value:
                    collect(item)

        collect(decl)
        self.assertFalse(
            any(
                str(key).lower() in ("limit", "offset", "cursor", "cursortoken")
                for key in keys
            )
        )

    def test_pagination_boundary_negative_controls_are_independently_attributed(self):
        def remove_stable(name):
            def mutate(contract):
                values = contract["paginationBoundary"]["stableErrors"]
                if name in values:
                    values.remove(name)

            return mutate

        cases = (
            (
                lambda contract: contract.pop("paginationBoundary", None),
                "CONTRACT_PAGINATION_BOUNDARY_MISSING",
            ),
            (
                lambda contract: contract["paginationBoundary"].__setitem__(
                    "clientConstructsTokens", True
                ),
                "CONTRACT_PAGINATION_CLIENT_CONSTRUCT",
            ),
            (
                lambda contract: contract["paginationBoundary"]["bindings"].remove(
                    "context"
                ),
                "CONTRACT_PAGINATION_BINDING_INVALID",
            ),
            (
                lambda contract: contract["paginationBoundary"]["bindings"].remove(
                    "collection"
                ),
                "CONTRACT_PAGINATION_BINDING_INVALID",
            ),
            (remove_stable("tampered"), "CONTRACT_PAGINATION_STABLE_ERRORS_INVALID"),
            (remove_stable("expired"), "CONTRACT_PAGINATION_STABLE_ERRORS_INVALID"),
            (remove_stable("cross_artifact"), "CONTRACT_PAGINATION_STABLE_ERRORS_INVALID"),
            (remove_stable("context_mismatch"), "CONTRACT_PAGINATION_STABLE_ERRORS_INVALID"),
            (remove_stable("collection_mismatch"), "CONTRACT_PAGINATION_STABLE_ERRORS_INVALID"),
            (
                lambda contract: contract["paginationBoundary"]["ordering"].__setitem__(
                    "tieBreaker", "arrival"
                ),
                "CONTRACT_PAGINATION_ORDERING_INVALID",
            ),
            (
                lambda contract: contract["paginationBoundary"]["members"].__setitem__(
                    "boundedSingleResponse", False
                ),
                "CONTRACT_PAGINATION_MEMBERS_INVALID",
            ),
            (
                lambda contract: contract["paginationBoundary"]["members"].__setitem__(
                    "partialMembersRejected", False
                ),
                "CONTRACT_PAGINATION_MEMBERS_INVALID",
            ),
            (
                lambda contract: contract["paginationBoundary"]["members"].__setitem__(
                    "truncatedMembersRejected", False
                ),
                "CONTRACT_PAGINATION_MEMBERS_INVALID",
            ),
            (
                lambda contract: contract["paginationBoundary"].__setitem__(
                    "independentFrom", ["evidencePagination", "memberPagination"]
                ),
                "CONTRACT_PAGINATION_INDEPENDENCE_INVALID",
            ),
            (
                lambda contract: contract["paginationBoundary"].__setitem__(
                    "freezesW3Parameters", True
                ),
                "CONTRACT_PAGINATION_W3_PARAMETERS_FROZEN",
            ),
            (
                lambda contract: contract["paginationBoundary"].__setitem__(
                    "limit", 10
                ),
                "CONTRACT_PAGINATION_W3_PARAMETER_PRESENT",
            ),
            (
                lambda contract: contract["paginationBoundary"].__setitem__(
                    "offset", 0
                ),
                "CONTRACT_PAGINATION_W3_PARAMETER_PRESENT",
            ),
            (
                lambda contract: contract["paginationBoundary"].__setitem__(
                    "cursorTokenFormat", "opaque"
                ),
                "CONTRACT_PAGINATION_W3_PARAMETER_PRESENT",
            ),
            (
                lambda contract: contract["paginationBoundary"].__setitem__(
                    "extraUnfrozen", True
                ),
                "CONTRACT_PAGINATION_FIELD_UNKNOWN",
            ),
        )
        for mutate, code in cases:
            with self.subTest(code=code):
                contract = copy.deepcopy(self.contract)
                mutate(contract)
                failures = self.contents(contract=contract)
                codes = {item["code"] for item in failures}
                self.assertIn(code, codes, f"{code} missing; got {sorted(codes)}")

    def test_error_envelope_opening_rejected(self):
        schema = copy.deepcopy(self.schema)
        envelope = bc.resolve_schema_node(schema["$defs"]["error"], schema)
        self.assertIs(envelope.get("additionalProperties"), False)
        envelope.pop("additionalProperties", None)
        failures = self.contents(schema=schema)
        self.assert_codes(failures, "ERROR_SCHEMA_OPEN")

    def test_error_inner_required_removal_rejected(self):
        schema = copy.deepcopy(self.schema)
        envelope = bc.resolve_schema_node(schema["$defs"]["error"], schema)
        body = bc.resolve_schema_node(envelope["properties"]["error"], schema)
        self.assertIn("message", body["required"])
        body["required"].remove("message")
        failures = self.contents(schema=schema)
        self.assert_codes(failures, "ERROR_SCHEMA_REQUIRED_WEAK")

    def test_schema_description_stack_trace_is_rejected(self):
        schema = copy.deepcopy(self.schema)
        schema["description"] = "Traceback (most recent call last): internal failure"
        failures = self.contents(schema=schema)
        self.assert_codes(failures, "SECURITY_STACK_TRACE")

    def test_security_detectors_cover_injected_classes(self):
        cases = (
            ({"value": "CANARY_B1_DO_NOT_LEAK_7f3a"}, "SECURITY_CANARY"),
            ({"value": "this is a canary word"}, "SECURITY_CANARY"),
            (
                {"uri": "oci://user:pass@registry.example.test/team/app"},
                "SECURITY_USERINFO",
            ),
            ({"Authorization": "Bearer abcdefghijk"}, "SECURITY_FORBIDDEN_KEY"),
            ({"value": "Authorization: Bearer abcdefghijk"}, "SECURITY_AUTHORIZATION"),
            (
                {"value": "Traceback (most recent call last): failed"},
                "SECURITY_STACK_TRACE",
            ),
            ({"value": "objects://bucket/internal/object"}, "SECURITY_INTERNAL_PATH"),
            ({"value": "/var/lib/assessment/private.db"}, "SECURITY_INTERNAL_PATH"),
            ({"rawResponse": {"items": []}}, "SECURITY_FORBIDDEN_KEY"),
            ({"value": "SELECT id FROM artifact_assessments"}, "SECURITY_SQL"),
        )
        for payload, code in cases:
            with self.subTest(code=code, payload=payload):
                failures = bc.check_public_security(payload, "unit")
                self.assert_codes(failures, code)


if __name__ == "__main__":
    unittest.main()
