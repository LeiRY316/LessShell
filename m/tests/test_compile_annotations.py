import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "compile_annotations", ROOT / "scripts" / "compile_annotations.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def make_record(text, annotations, language="zh", has_secret=True):
    return {
        "segment_id": "test-0001",
        "text": text,
        "annotations": annotations,
        "meta": {
            "language": language,
            "source": "synthetic",
            "template_family": "test",
            "scenario": "chat",
            "difficulty": "easy",
            "style": "colloquial",
            "adversarial": [],
            "has_secret": has_secret,
            "value_class": "password" if has_secret else "none",
            "batch_id": "test",
            "generator": "test",
        },
    }


class CompileAnnotationsTests(unittest.TestCase):
    def test_basic_chinese_coordinates(self):
        record = make_record(
            "我的密码原文是123asd，服务端口是22",
            [
                {"kind": "cred_trigger", "text": "密码", "occurrence": 1},
                {
                    "kind": "cred_value",
                    "text": "123asd",
                    "occurrence": 1,
                    "trigger_index": 0,
                },
            ],
        )
        result = MODULE.compile_record(record)
        self.assertEqual(result["spans"][0]["start"], 2)
        self.assertEqual(result["spans"][0]["end"], 4)
        self.assertEqual(result["spans"][1]["start"], 7)
        self.assertEqual(result["spans"][1]["end"], 13)
        self.assertEqual(result["spans"][1]["trigger_id"], 1)

    def test_fullwidth_value(self):
        record = make_record(
            "配置回显：ＡＰＩｋｅｙ＝ｔｏｋ＿ｓｙｎ＿７２Ｑ；轮换次数＝３",
            [
                {"kind": "cred_trigger", "text": "ＡＰＩｋｅｙ", "occurrence": 1},
                {
                    "kind": "cred_value",
                    "text": "ｔｏｋ＿ｓｙｎ＿７２Ｑ",
                    "occurrence": 1,
                    "trigger_index": 0,
                },
            ],
        )
        result = MODULE.compile_record(record)
        self.assertEqual(result["text"][5:11], "ＡＰＩｋｅｙ")
        self.assertEqual(result["text"][12:23], "ｔｏｋ＿ｓｙｎ＿７２Ｑ")

    def test_repeated_value_uses_first_occurrence(self):
        record = make_record(
            "旧密码是V；审计记录再次写入密码=V",
            [
                {"kind": "cred_trigger", "text": "密码", "occurrence": 1},
                {
                    "kind": "cred_value",
                    "text": "V",
                    "occurrence": 1,
                    "trigger_index": 0,
                },
            ],
        )
        result = MODULE.compile_record(record)
        value = result["spans"][1]
        self.assertEqual(result["text"][value["start"]:value["end"]], "V")
        self.assertLess(value["start"], result["text"].rfind("V"))

    def test_missing_occurrence_is_rejected(self):
        record = make_record(
            "密码是V",
            [
                {"kind": "cred_trigger", "text": "密码", "occurrence": 1},
                {
                    "kind": "cred_value",
                    "text": "V",
                    "occurrence": 2,
                    "trigger_index": 0,
                },
            ],
        )
        with self.assertRaises(MODULE.CompileError):
            MODULE.compile_record(record)

    def test_overlap_is_rejected(self):
        record = make_record(
            "密码密码",
            [
                {"kind": "cred_trigger", "text": "密码", "occurrence": 1},
                {"kind": "unresolved_reference", "text": "密码密码", "occurrence": 1},
            ],
            has_secret=False,
        )
        with self.assertRaises(MODULE.CompileError):
            MODULE.compile_record(record)

    def test_zh_requires_chinese_text(self):
        record = make_record(
            "password=V",
            [
                {"kind": "cred_trigger", "text": "password", "occurrence": 1},
                {
                    "kind": "cred_value",
                    "text": "V",
                    "occurrence": 1,
                    "trigger_index": 0,
                },
            ],
            language="zh",
        )
        with self.assertRaises(MODULE.CompileError):
            MODULE.compile_record(record)

    def test_seed_batch_round_trip(self):
        source = ROOT / "tests/fixtures/seed.jsonl"
        for line in source.read_text(encoding="utf-8").splitlines():
            final = json.loads(line)
            annotations = []
            for index, span in enumerate(final["spans"]):
                needle = final["text"][span["start"]:span["end"]]
                annotation = {
                    "kind": span["kind"],
                    "text": needle,
                    "occurrence": final["text"][:span["start"]].count(needle) + 1,
                }
                if span["kind"] == "cred_value":
                    annotation["trigger_index"] = next(
                        i
                        for i, candidate in enumerate(final["spans"])
                        if candidate["id"] == span["trigger_id"]
                    )
                annotations.append(annotation)

            raw = {
                "segment_id": final["segment_id"],
                "text": final["text"],
                "annotations": annotations,
                "meta": {
                    key: value
                    for key, value in final["meta"].items()
                    if key != "compiler_version"
                },
            }
            compiled = MODULE.compile_record(raw)
            self.assertEqual(compiled["spans"], final["spans"])
            self.assertEqual(compiled["text"], final["text"])


if __name__ == "__main__":
    unittest.main()
