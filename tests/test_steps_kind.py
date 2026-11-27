"""Tests for the "step" kind of Finding and the check title (added for Step 33's progress report)."""
import io
import unittest

from toolkit.checks import Check, check, default_title, step, REGISTRY
from toolkit.model import Finding, Kind, Target
from toolkit.report import TerminalReporter


class StepKind(unittest.TestCase):
    def test_the_reporter_does_not_list_steps_among_the_findings(self):
        # since the report itself (Step 33) a step is a progress line: no symbol, above the findings
        stream = io.StringIO()
        TerminalReporter(stream).file(Target("f.txt", b""), [Finding(Kind.STEP, "Base64 Decode: not base64"),
                                                              Finding(Kind.NOTE, "a note")])
        self.assertEqual(stream.getvalue().splitlines()[2:], ["  Base64 Decode: not base64", "", "  [*] a note"])

    def test_quiet_leaves_the_steps_out(self):
        stream = io.StringIO()
        TerminalReporter(stream, show_steps=False).file(Target("f.txt", b""), [
            Finding(Kind.STEP, "Base64 Decode: not base64"), Finding(Kind.NOTE, "a note")])
        self.assertNotIn("Base64 Decode", stream.getvalue())
        self.assertIn("[*] a note", stream.getvalue())


class Titles(unittest.TestCase):
    def test_a_title_is_made_from_the_name_when_none_is_given(self):
        self.assertEqual(default_title("hidden_files"), "Hidden files")
        self.assertEqual(Check("x", "about", (), "fast", (), print).title, "", "old-style construction still works")

    def test_a_check_can_give_its_own_title(self):
        @check("title_test_check", about="only for this test", title="Title test")
        def title_test_check(target, context):
            return []
        try:
            self.assertEqual(REGISTRY["title_test_check"].title, "Title test")
            self.assertEqual(step("title_test_check", "nothing spotted").message, "Title test: nothing spotted")
            self.assertEqual(step("title_test_check", "x").kind, Kind.STEP)
        finally:
            REGISTRY.pop("title_test_check")


if __name__ == "__main__":
    unittest.main()
