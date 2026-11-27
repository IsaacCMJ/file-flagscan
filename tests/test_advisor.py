"""Tests for Step 8: the advisor's rules. Each rule has a case where it fires and one where it doesn't."""
import unittest

from tests.helpers import blocks, run, sample
from toolkit import advisor
from toolkit.model import Context, Finding, Kind, Target

CONTEXT = Context(prefix="sample", config={})


def fallback(text):
    return Finding(Kind.NEXT, text, check="file_type")


def specific(text):
    return Finding(Kind.NEXT, text, check="png_chunks")


def actions(findings):
    return [finding.message for finding in findings if finding.kind is Kind.NEXT]


class EmptyFile(unittest.TestCase):
    def test_empty_file_gets_one_fitting_action(self):
        result = advisor.empty_file(Target("f", b""), [Finding(Kind.NOTE, "empty file"), fallback("strings f")], CONTEXT)
        self.assertEqual(len(actions(result)), 1)
        self.assertIn("The file is empty", actions(result)[0])
        self.assertEqual(result[0].message, "empty file", "notes are left alone")

    def test_a_file_with_content_is_left_alone(self):
        findings = [fallback("strings f")]
        self.assertEqual(advisor.empty_file(Target("f", b"x"), findings, CONTEXT), findings)

    def test_in_the_real_tool(self):
        _, out, _ = run("sample", sample("empty.dat"))
        block = blocks(out)["empty.dat"]
        self.assertIn("The file is empty", block)
        self.assertNotIn("strings", block.split("Suggested next actions:")[1], "no advice that needs content")


class FlagFound(unittest.TestCase):
    def test_checking_the_flag_comes_first(self):
        findings = [Finding(Kind.FLAG, "sample{x}"), fallback("strings f")]
        result = actions(advisor.flag_found(Target("f", b"x"), findings, CONTEXT))
        self.assertIn("Submit sample{x}", result[0])
        self.assertEqual(result[1], "strings f")

    def test_several_flags_are_mentioned_together(self):
        findings = [Finding(Kind.FLAG, "sample{a}"), Finding(Kind.FLAG, "sample{b}")]
        self.assertIn("the 2 flags", actions(advisor.flag_found(Target("f", b"x"), findings, CONTEXT))[0])

    def test_no_flag_no_change(self):
        findings = [fallback("strings f")]
        self.assertEqual(advisor.flag_found(Target("f", b"x"), findings, CONTEXT), findings)

    def test_in_the_real_tool(self):
        _, out, _ = run("sample", sample("plain_flag.txt"), sample("noise.dat"))
        report = blocks(out)
        self.assertIn("1. Submit sample{plain_sight}", report["plain_flag.txt"])
        self.assertNotIn("Submit", report["noise.dat"])


class SpecificFirst(unittest.TestCase):
    def test_advice_from_what_a_check_saw_goes_above_the_type_list(self):
        findings = [fallback("general 1"), specific("the height was edited"), fallback("general 2")]
        result = actions(advisor.specific_first(Target("f", b"x"), findings, CONTEXT))
        self.assertEqual(result, ["the height was edited", "general 1", "general 2"])


class NoRepeats(unittest.TestCase):
    def test_same_advice_shown_once(self):
        findings = [fallback("binwalk f"), Finding(Kind.NOTE, "binwalk f"), specific("binwalk f"), fallback("other")]
        result = advisor.no_repeats(Target("f", b"x"), findings, CONTEXT)
        self.assertEqual(actions(result), ["binwalk f", "other"])
        self.assertEqual(len(result), 3, "a note with the same words is not advice and stays")


class NotTooMany(unittest.TestCase):
    def test_default_limit_is_five(self):
        findings = [fallback(f"action {i}") for i in range(8)]
        result = advisor.not_too_many(Target("f", b"x"), findings, CONTEXT)
        self.assertEqual(actions(result), [f"action {i}" for i in range(5)])
        self.assertIn("3 more next actions not shown", [f.message for f in result if f.kind is Kind.NOTE][0])

    def test_limit_comes_from_the_config(self):
        context = Context(prefix="sample", config={"limits": {"actions": 2}})
        result = advisor.not_too_many(Target("f", b"x"), [fallback(f"action {i}") for i in range(3)], context)
        self.assertEqual(len(actions(result)), 2)
        self.assertIn("1 more next action not shown", result[0].message)

    def test_under_the_limit_nothing_changes(self):
        findings = [fallback("one")]
        self.assertEqual(advisor.not_too_many(Target("f", b"x"), findings, CONTEXT), findings)


class AllRulesTogether(unittest.TestCase):
    def test_order_of_the_final_list(self):
        findings = [Finding(Kind.FLAG, "sample{x}"), fallback("general"), specific("specific"), fallback("general")]
        result = actions(advisor.advise(Target("f", b"x"), findings, CONTEXT))
        self.assertIn("Submit sample{x}", result[0])
        self.assertEqual(result[1:], ["specific", "general"])

    def test_list_shows_the_rules(self):
        _, out, _ = run("--list")
        for name in ("empty_file", "flag_found", "specific_first", "no_repeats", "not_too_many"):
            self.assertIn(name, out)


if __name__ == "__main__":
    unittest.main()
