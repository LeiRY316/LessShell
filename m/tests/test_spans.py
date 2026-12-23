import unittest

from m_data.spans import (
    _refine_boundaries,
    char_spans_to_labels,
    decode_labels_to_spans,
    validate_record,
)


class SpanTests(unittest.TestCase):
    def record(self):
        return {
            "segment_id": "test-0001",
            "text": "密码是abc",
            "spans": [
                {"id": 1, "start": 0, "end": 2, "kind": "cred_trigger"},
                {"id": 2, "start": 3, "end": 6, "kind": "cred_value", "trigger_id": 1},
            ],
            "meta": {"language": "zh", "has_secret": True},
        }

    def test_validate_record_accepts_valid_spans(self):
        validate_record(self.record())

    def test_validate_record_rejects_bad_reference(self):
        record = self.record()
        record["spans"][1]["trigger_id"] = 99
        with self.assertRaises(ValueError):
            validate_record(record)

    def test_bio_encode_decode_round_trip(self):
        text = "密码是abc"
        offsets = [(0, 2), (2, 3), (3, 4), (4, 5), (5, 6)]
        gold = [
            {"id": 1, "start": 0, "end": 2, "kind": "cred_trigger"},
            {"id": 2, "start": 3, "end": 6, "kind": "cred_value", "trigger_id": 1},
        ]
        labels = char_spans_to_labels(gold, offsets, scheme="BIO")
        self.assertEqual(
            labels,
            ["B-cred_trigger", "O", "B-cred_value", "I-cred_value", "I-cred_value"],
        )
        decoded = decode_labels_to_spans(text, offsets, labels, scheme="BIO")
        self.assertEqual(decoded, gold)

    def test_bio_adjacent_kinds_do_not_overlap(self):
        text = "ab"
        offsets = [(0, 1), (1, 2)]
        gold = [
            {"id": 1, "start": 0, "end": 1, "kind": "cred_trigger"},
            {"id": 2, "start": 1, "end": 2, "kind": "cred_value", "trigger_id": 1},
        ]
        decoded = decode_labels_to_spans(
            text,
            offsets,
            ["B-cred_trigger", "B-cred_value"],
            scheme="BIO",
        )
        self.assertEqual(decoded, gold)

    def test_bies_adjacent_singletons_do_not_overlap(self):
        text = "ab"
        offsets = [(0, 1), (1, 2)]
        gold = [
            {"id": 1, "start": 0, "end": 1, "kind": "cred_trigger"},
            {"id": 2, "start": 1, "end": 2, "kind": "cred_value", "trigger_id": 1},
        ]
        decoded = decode_labels_to_spans(
            text,
            offsets,
            ["S-cred_trigger", "S-cred_value"],
            scheme="BIES",
        )
        self.assertEqual(decoded, gold)

    def test_sentencepiece_meta_space_and_period_refinement(self):
        text = "QA sandbox password: Quartz_syn_27. Delete"
        offsets = [
            (0, 2),
            (2, 7),
            (7, 10),
            (10, 19),
            (19, 20),
            (20, 26),
            (26, 27),
            (27, 28),
            (28, 31),
            (31, 32),
            (32, 35),
            (35, 36),
        ]
        labels = [
            "O",
            "O",
            "O",
            "B-cred_trigger",
            "O",
            "B-cred_value",
            "I-cred_value",
            "I-cred_value",
            "I-cred_value",
            "I-cred_value",
            "I-cred_value",
            "O",
        ]
        decoded = decode_labels_to_spans(text, offsets, labels, scheme="BIO")
        self.assertEqual(decoded[0]["start"], 11)
        self.assertEqual(decoded[0]["end"], 19)
        self.assertEqual(decoded[1]["start"], 21)
        self.assertEqual(decoded[1]["end"], 34)

    def test_bies_single_and_multi_token(self):
        text = "密码是V"
        offsets = [(0, 2), (2, 3), (3, 4)]
        gold = [
            {"id": 1, "start": 0, "end": 2, "kind": "cred_trigger"},
            {"id": 2, "start": 3, "end": 4, "kind": "cred_value", "trigger_id": 1},
        ]
        labels = char_spans_to_labels(gold, offsets, scheme="BIES")
        self.assertEqual(labels, ["S-cred_trigger", "O", "S-cred_value"])
        decoded = decode_labels_to_spans(text, offsets, labels, scheme="BIES")
        self.assertEqual(decoded, gold)

    def test_cred_value_preserves_trailing_exclamation(self):
        text = "password hunter2! next"
        offsets = [(0, 8), (9, 16), (16, 17), (17, 21)]
        labels = ["B-cred_trigger", "B-cred_value", "I-cred_value", "O"]
        decoded = decode_labels_to_spans(text, offsets, labels, scheme="BIO")
        self.assertEqual(decoded[1]["start"], 9)
        self.assertEqual(decoded[1]["end"], 17)
        self.assertEqual(text[decoded[1]["start"]:decoded[1]["end"]], "hunter2!")

    def test_refine_preserves_password_suffix_characters(self):
        for value in ("hunter2|", "hunter2\"", "hunter2'", "hunter2`"):
            with self.subTest(value=value):
                start, end = _refine_boundaries(value, 0, len(value), "cred_value")
                self.assertEqual(value[start:end], value)

    def test_refine_preserves_fullwidth_exclamation(self):
        text = "Ｐｗ＿ｓｙｎ＿Ａ！"
        start, end = _refine_boundaries(text, 0, len(text), "cred_value")
        self.assertEqual(text[start:end], text)


if __name__ == "__main__":
    unittest.main()
