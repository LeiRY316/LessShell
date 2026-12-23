import importlib.util
from pathlib import Path
import unittest

import torch

WORKER = Path(__file__).resolve().parents[1] / "scripts" / "local_m_worker.py"
SPEC = importlib.util.spec_from_file_location("local_m_worker", WORKER)
worker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(worker)

from m_data.spans import decode_labels_to_spans  # noqa: E402


class FakeTokenizer:
    pad_token_id = 0

    def __init__(self):
        self.last_overflow = None

    def __call__(self, texts, return_offsets_mapping=False, truncation=False,
                 padding=False, return_overflowing_tokens=False,
                 max_length=None, stride=None):
        single = isinstance(texts, str)
        items = [texts] if single else texts
        encoded = []
        for text in items:
            char_ids = [index + 3 for index in range(len(text))]
            char_offsets = [(index, index + 1) for index in range(len(text))]
            encoded.append({
                "input_ids": [1] + char_ids + [2],
                "attention_mask": [1] * (len(char_ids) + 2),
                "offset_mapping": [(0, 0)] + char_offsets + [(0, 0)],
            })

        if return_overflowing_tokens:
            windows, offsets = [], []
            capacity = max(1, int(max_length) - 2)
            step = max(1, capacity - int(stride or 0))
            for item in encoded:
                char_ids = item["input_ids"][1:-1]
                char_offsets = item["offset_mapping"][1:-1]
                for start in range(0, len(char_ids), step):
                    end = min(start + capacity, len(char_ids))
                    windows.append([1] + char_ids[start:end] + [2])
                    offsets.append([(0, 0)] + char_offsets[start:end] + [(0, 0)])
                    if end == len(char_ids):
                        break
            self.last_overflow = windows
            return {
                "input_ids": windows,
                "attention_mask": [[1] * len(window) for window in windows],
                "offset_mapping": offsets,
                "overflow_to_sample_mapping": [0] * len(windows),
            }

        if single:
            return encoded[0]
        if padding and encoded:
            width = max(len(item["input_ids"]) for item in encoded)
            for item in encoded:
                pad = width - len(item["input_ids"])
                item["input_ids"] += [0] * pad
                item["attention_mask"] += [0] * pad
                item["offset_mapping"] += [(0, 0)] * pad
        return {
            key: [item[key] for item in encoded]
            for key in ("input_ids", "attention_mask", "offset_mapping")
        }


class FakeModel:
    def __init__(self, trigger=(0, 8), value=(9, 20)):
        self.trigger = trigger
        self.value = value

    def __call__(self, input_ids, attention_mask):
        rows = input_ids.cpu().tolist()
        logits = torch.zeros((len(rows), len(rows[0]), 7))
        for row_index, row in enumerate(rows):
            for index, token_id in enumerate(row):
                position = token_id - 3 if token_id >= 3 else None
                label = 0
                if position is not None and self.trigger[0] <= position < self.trigger[1]:
                    label = 1 if position == self.trigger[0] else 2
                elif position is not None and self.value[0] <= position < self.value[1]:
                    label = 3 if position == self.value[0] else 4
                logits[row_index, index, label] = 10.0
        return type("Output", (), {"logits": logits})()


class LocalMWorkerTests(unittest.TestCase):
    def test_window_spans_merge_and_pair_globally(self):
        text = "password " + "x" * 24
        spans = [
            {"start": 0, "end": 8, "kind": "cred_trigger"},
            {"start": 4, "end": 8, "kind": "cred_trigger"},
            {"start": 9, "end": 14, "kind": "cred_value"},
            {"start": 12, "end": 20, "kind": "cred_value"},
        ]
        merged = worker._merge_window_spans(text, spans)
        self.assertEqual([(s["start"], s["end"], s["kind"]) for s in merged], [
            (0, 8, "cred_trigger"), (9, 20, "cred_value"),
        ])
        self.assertEqual(merged[1]["trigger_id"], merged[0]["id"])

    def test_long_text_uses_global_unicode_coordinates(self):
        text = "密码 " + "x" * 24
        tokenizer = FakeTokenizer()
        model = FakeModel(trigger=(0, 2), value=(3, 18))
        result = worker.infer_texts(
            [text], tokenizer, model, torch.device("cpu"),
            worker.labels_for_scheme("BIO"), max_length=8, scheme="BIO", overlap=4,
        )[0]
        self.assertEqual(result["status"], "ok")
        spans = result["spans"]
        self.assertTrue(any(s["kind"] == "cred_value" and s["start"] == 3 and s["end"] == 18
                            for s in spans))
        self.assertTrue(all(0 <= s["start"] < s["end"] <= len(text) for s in spans))

    def test_long_text_windows_keep_special_tokens(self):
        text = "x" * 20
        tokenizer = FakeTokenizer()
        worker._infer_long_text(
            text, tokenizer, FakeModel(), torch.device("cpu"),
            worker.labels_for_scheme("BIO"), max_length=8, scheme="BIO", overlap=2,
        )
        self.assertTrue(tokenizer.last_overflow)
        self.assertTrue(all(window[0] == 1 and window[-1] == 2
                            for window in tokenizer.last_overflow))

    def test_short_decode_matches_original_punctuation_and_whitespace(self):
        text = "  password hunter2! \n"
        tokenizer = FakeTokenizer()
        model = FakeModel(trigger=(2, 10), value=(11, 19))
        encoded = tokenizer(text, return_offsets_mapping=True, truncation=False, padding=False)
        with torch.no_grad():
            output = model(
                input_ids=torch.tensor([encoded["input_ids"]]),
                attention_mask=torch.tensor([encoded["attention_mask"]]),
            )
        label_names = worker.labels_for_scheme("BIO")
        pred_ids = output.logits.argmax(dim=-1)[0].tolist()
        labels = [label_names[index] for index in pred_ids]
        expected = decode_labels_to_spans(
            text, [tuple(pair) for pair in encoded["offset_mapping"]],
            labels, scheme="BIO", strict_pairing=False,
        )
        actual = worker._run_model(
            tokenizer, model, torch.device("cpu"), label_names,
            [text], max_length=64, scheme="BIO", overlap=0,
        )[0]
        self.assertEqual(actual, expected)
        self.assertEqual(actual[1]["end"], 19)  # cred_value 保守保留末尾 !

    def test_window_end_refinement_matches_original_slice(self):
        text = "password hunter2!\nrest"
        limit = text.index("!") + 1
        offsets = [(index, index + 1) for index in range(limit)]
        labels = (["B-cred_trigger"] + ["I-cred_trigger"] * 7
                  + ["O"] + ["B-cred_value"] + ["I-cred_value"] * 6
                  + ["I-cred_value"])
        bare = worker._decode_labels(text, offsets, labels, "BIO", end_limit=limit)
        actual = worker._merge_window_spans(text, bare)
        expected = decode_labels_to_spans(
            text[:limit], offsets, labels, scheme="BIO", strict_pairing=False,
        )
        self.assertEqual(actual, expected)
        self.assertLessEqual(actual[-1]["end"], limit)

    def test_bio_adjacent_spans_match_original(self):
        text = "passwordhunter2"
        offsets = [(index, index + 1) for index in range(len(text))]
        labels = (["B-cred_trigger"] + ["I-cred_trigger"] * 7
                  + ["B-cred_value"] + ["I-cred_value"] * 6)
        bare = worker._decode_labels(text, offsets, labels, "BIO")
        actual = worker._merge_window_spans(text, bare)
        expected = decode_labels_to_spans(
            text, offsets, labels, scheme="BIO", strict_pairing=False,
        )
        self.assertEqual(actual, expected)

    def test_batch_matches_single(self):
        texts = ["password hunter2", "service version 1.2.3"]
        tokenizer = FakeTokenizer()
        model = FakeModel(trigger=(0, 8), value=(9, 16))
        batch = worker.infer_texts(texts, tokenizer, model, torch.device("cpu"),
                                   worker.labels_for_scheme("BIO"), max_length=32, scheme="BIO")
        single = [worker.infer(text, tokenizer, model, torch.device("cpu"),
                               worker.labels_for_scheme("BIO"), max_length=32, scheme="BIO")
                  for text in texts]
        self.assertEqual(
            [(item["status"], item["spans"]) for item in batch],
            [(item["status"], item["spans"]) for item in single],
        )

    def test_product_limit_is_explicit(self):
        result = worker.infer_texts(
            ["x" * 20], FakeTokenizer(), FakeModel(), torch.device("cpu"),
            worker.labels_for_scheme("BIO"), max_length=32, scheme="BIO", max_input_bytes=8,
        )[0]
        self.assertEqual(result["status"], "input_too_long")


if __name__ == "__main__":
    unittest.main()
