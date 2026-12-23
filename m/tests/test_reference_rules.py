import unittest

from m_data.reference_rules import (
    combine_reference_spans,
    rule_unresolved_spans,
)


def make_record(text, model_spans=None):
    return {"segment_id": "demo", "text": text, "spans": model_spans or []}


class ReferenceRulesTests(unittest.TestCase):
    def test_explicit_alias_secretref_and_star_ref(self):
        text = "AliasError: signing secret alias 'winter-orange crayon' has no backing entry.\nref=secretref://archive/cedar-label\naccess token: *token_ref"
        spans = rule_unresolved_spans(text)
        slices = {text[span["start"] : span["end"]] for span in spans}
        self.assertIn("'winter-orange crayon'", slices)
        self.assertIn("secretref://archive/cedar-label", slices)
        self.assertIn("*token_ref", slices)

    def test_source_unresolved_rule(self):
        text = "$ ./lookup --field access_token\nsource = 展厅广播结束后播放的提示音\nmatch = 未找到转写\nstatus = unresolved"
        spans = rule_unresolved_spans(text)
        self.assertEqual(len(spans), 1)
        self.assertEqual(text[spans[0]["start"] : spans[0]["end"]], "展厅广播结束后播放的提示音")

    def test_placeholder_and_identifier_fragments_are_suppressed(self):
        text = "AUTH_TOKEN: ${FROM_PREVIOUS_JOB}\nprivate_key field requested; payload contains no key material"
        model = [
            {"id": 1, "start": 13, "end": 26, "kind": "unresolved_reference"},
            {"id": 2, "start": 60, "end": 62, "kind": "unresolved_reference"},
        ]
        combined = combine_reference_spans(make_record(text, model), model)
        self.assertEqual(combined, [])

    def test_trailing_particle_is_trimmed(self):
        text = "访问令牌就在那张蓝色便利贴上。"
        model = [{"id": 1, "start": 6, "end": 14, "kind": "unresolved_reference"}]
        combined = combine_reference_spans(make_record(text, model), model)
        self.assertEqual(text[combined[0]["start"] : combined[0]["end"]], "那张蓝色便利贴")

    def test_rule_alias_overrides_model_boundary(self):
        text = "AliasError: signing secret alias 'winter-orange crayon' has no backing entry."
        model = [{"id": 1, "start": 34, "end": 54, "kind": "unresolved_reference"}]
        combined = combine_reference_spans(make_record(text, model), model)
        self.assertEqual(len(combined), 1)
        self.assertEqual(text[combined[0]["start"] : combined[0]["end"]], "'winter-orange crayon'")

    def test_unresolved_is_suppressed_when_concrete_value_exists(self):
        text = "接口密钥 key_syn_P8n2V7mQ 印在导入器的手提箱内衬上。"
        model = [
            {"id": 1, "start": 0, "end": 4, "kind": "cred_trigger"},
            {"id": 2, "start": 5, "end": 21, "kind": "cred_value", "trigger_id": 1},
            {"id": 3, "start": 30, "end": 32, "kind": "unresolved_reference"},
        ]
        combined = combine_reference_spans(make_record(text, model), model)
        self.assertEqual([span["kind"] for span in combined], ["cred_trigger", "cred_value"])

    def test_rule_overlap_removes_model_trigger_and_dependent_value(self):
        text = "source = vault-key\nstatus = unresolved"
        model = [
            {"id": 1, "start": 9, "end": 18, "kind": "cred_trigger"},
            {"id": 2, "start": 20, "end": 25, "kind": "cred_value", "trigger_id": 1},
        ]
        combined = combine_reference_spans(make_record(text, model), model)
        self.assertEqual([span["kind"] for span in combined], ["unresolved_reference"])
        self.assertEqual(text[combined[0]["start"]:combined[0]["end"]], "vault-key")

    def test_rule_overlap_with_alias_trigger_leaves_no_overlap(self):
        text = "alias 'ops-key' referred to as 'nightjar'"
        model = [
            {"id": 1, "start": 7, "end": 14, "kind": "cred_trigger"},
            {"id": 2, "start": 32, "end": 40, "kind": "unresolved_reference"},
        ]
        combined = combine_reference_spans(make_record(text, model), model)
        ordered = sorted(combined, key=lambda span: (span["start"], span["end"]))
        for left, right in zip(ordered, ordered[1:]):
            self.assertLessEqual(left["end"], right["start"])
        self.assertIn("'ops-key'", {text[span["start"]:span["end"]] for span in combined})

    def test_missing_locator_rule_masks_only_locator(self):
        text = ("Lookup 01: the access token is held in locker B, but locker B "
                "was never opened; no literal is available.")
        spans = rule_unresolved_spans(text)
        self.assertEqual([text[s["start"]:s["end"]] for s in spans], ["locker B"])

    def test_locator_without_missing_context_is_not_masked(self):
        text = "The access token is stored in locker B."
        self.assertEqual(rule_unresolved_spans(text), [])

    def test_rule_spans_for_document_and_file_are_not_suppressed(self):
        text = "alias 'document'\nref=secretref://file"
        spans = rule_unresolved_spans(text)
        slices = {text[s["start"]:s["end"]] for s in spans}
        self.assertIn("'document'", slices)
        self.assertIn("secretref://file", slices)


if __name__ == "__main__":
    unittest.main()
