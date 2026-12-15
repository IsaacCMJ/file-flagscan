"""Tests for Step 7: the sequence in the config decides what runs, and the engine follows new data.

These tests use tiny made-up checks, so they prove the engine's rules without depending on any
real check.
"""
import unittest

from tests.helpers import run, sample
from toolkit import engine
from toolkit.checks import Check
from toolkit.model import Context, Finding, Kind, Target


def make_check(name, function):
    return Check(name, about="made up for a test", types=(), speed="fast", needs=(), run=function)


def note(text):
    return lambda target, context: [Finding(Kind.NOTE, text)]


def config(quick, **limits):
    return {"sequence": {"default": {"quick": quick}}, "limits": limits}


def scan(first, checks, settings):
    return list(engine.scan(first, Context(prefix="sample", config=settings), checks))


class Sequence(unittest.TestCase):
    CHECKS = {"a": make_check("a", note("a ran")), "b": make_check("b", note("b ran"))}

    def messages(self, settings, data=b"anything"):
        (_, findings), = scan(Target("f", data), self.CHECKS, settings)
        return [finding.message for finding in findings if finding.kind is not Kind.STEP]   # steps: test_progress

    def test_config_order_is_run_order(self):
        self.assertEqual(self.messages(config(["a", "b"])), ["a ran", "b ran"])
        self.assertEqual(self.messages(config(["b", "a"])), ["b ran", "a ran"])

    def test_a_check_left_out_of_the_sequence_does_not_run(self):
        self.assertEqual(self.messages(config(["b"])), ["b ran"])

    def test_a_file_type_can_have_its_own_sequence(self):
        settings = config(["a"])
        settings["sequence"]["png"] = {"quick": ["b"]}
        self.assertEqual(self.messages(settings, b"\x89PNG\r\n\x1a\n...."), ["b ran"])
        self.assertEqual(self.messages(settings, b"plain text"), ["a ran"])

    def test_unknown_check_name_is_a_warning_not_a_crash(self):
        messages = self.messages(config(["a", "typo"]))
        self.assertEqual(messages[0], "a ran")
        self.assertIn("doesn't exist: typo", messages[1])

    def test_unknown_profile_is_an_error(self):
        code, out, err = run("sample", sample("noise.dat"), "--profile", "nope")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("no profile called nope", err)

    def test_the_real_config_has_both_profiles(self):
        for profile in ("quick", "full"):
            code, out, _ = run("sample", sample("plain_flag.txt"), "--profile", profile)
            self.assertEqual(code, 0)
            self.assertIn("[+] sample{plain_sight}", out)


class FollowingNewData(unittest.TestCase):
    @staticmethod
    def unpack(target, context):
        """A made-up check: anything named 'box...' contains one more thing."""
        if target.name.startswith("box"):
            inner_name = "box" + str(len(target.name)) if target.data == b"deep" else "inner.txt"
            inner = Target(inner_name, b"deep" if target.data == b"deep" else b"sample{inside}", origin=target.name)
            return [Finding(Kind.DATA, "something inside", data=inner)]
        return [Finding(Kind.NOTE, f"looked at {target.name}")]

    def test_new_data_gets_scanned_too(self):
        checks = {"unpack": make_check("unpack", self.unpack)}
        results = scan(Target("box", b"outer"), checks, config(["unpack"]))
        self.assertEqual([target.name for target, _ in results], ["box", "inner.txt"])
        self.assertEqual(results[1][0].depth, 1)
        self.assertEqual(results[1][1][0].message, "looked at inner.txt")

    def test_same_bytes_are_not_scanned_twice(self):
        def twins(target, context):
            if target.depth:
                return []
            return [Finding(Kind.DATA, "copy", data=Target(f"copy{i}", b"same bytes")) for i in range(3)]

        results = scan(Target("f", b"outer"), {"twins": make_check("twins", twins)}, config(["twins"]))
        self.assertEqual([target.name for target, _ in results], ["f", "copy0"])

    def test_depth_limit_stops_endless_nesting(self):
        def always_more(target, context):
            return [Finding(Kind.DATA, "more", data=Target(target.name + "+", target.data + b"."))]

        results = scan(Target("f", b"x"), {"more": make_check("more", always_more)}, config(["more"], depth=2))
        self.assertEqual([target.depth for target, _ in results], [0, 1, 2])
        self.assertIn("nested deeper than the limit of 2", results[-1][1][-1].message)

    def test_target_limit_caps_one_scan(self):
        def many(target, context):
            if target.depth:
                return []
            return [Finding(Kind.DATA, "item", data=Target(f"item{i}", bytes([i]))) for i in range(50)]

        results = scan(Target("f", b"outer"), {"many": make_check("many", many)}, config(["many"], targets=10))
        self.assertEqual(len(results), 10)
        self.assertTrue(any("over the limit of 10" in finding.message for finding in results[0][1]))


class WhatCameBefore(unittest.TestCase):
    """Since Step 26b: each check is told what the scan found before it, in its context's `found`."""

    def setUp(self):
        self.told = []   # (the target a check ran on, what it was told: (target name, message) pairs)

    def remember(self, target, context):
        seen = [(earlier.name, finding.message) for earlier, finding in context.found if finding.kind is not Kind.STEP]
        self.told.append((target.name, seen))
        return []

    def test_a_check_is_told_what_the_checks_before_it_found_here(self):
        checks = {"a": make_check("a", note("a ran")), "listen": make_check("listen", self.remember)}
        scan(Target("f", b"x"), checks, config(["a", "listen"]))
        self.assertEqual(self.told, [("f", [("f", "a ran")])])

    def test_and_what_was_found_in_the_things_examined_before(self):
        checks = {"unpack": make_check("unpack", FollowingNewData.unpack), "listen": make_check("listen", self.remember)}
        scan(Target("box", b"outer"), checks, config(["unpack", "listen"]))
        self.assertEqual(self.told, [("box", [("box", "something inside")]),
                                     ("inner.txt", [("box", "something inside"), ("inner.txt", "looked at inner.txt")])])

    def test_each_finding_comes_with_the_target_it_was_found_in(self):
        checks = {"unpack": make_check("unpack", FollowingNewData.unpack)}
        pairs = []
        checks["listen"] = make_check("listen", lambda target, context: pairs.append(context.found) or [])
        (box, _), (inner, _) = scan(Target("box", b"outer"), checks, config(["unpack", "listen"]))
        self.assertIs(pairs[1][0][0], box)
        self.assertIs(pairs[1][-1][0], inner, "the latest finds come last")

    def test_a_new_scan_starts_with_nothing_found(self):
        checks = {"a": make_check("a", note("a ran")), "listen": make_check("listen", self.remember)}
        context = Context(prefix="sample", config=config(["listen", "a"]))
        list(engine.scan(Target("first", b"1"), context, checks))
        list(engine.scan(Target("second", b"2"), context, checks))
        self.assertEqual(self.told, [("first", []), ("second", [])])
        self.assertEqual(context.found, (), "the context the scan was given stays as it was")


class Crashes(unittest.TestCase):
    def test_a_crashing_check_becomes_a_warning_and_the_rest_still_run(self):
        def broken(target, context):
            raise ValueError("boom")

        checks = {"broken": make_check("broken", broken), "after": make_check("after", note("after ran"))}
        (_, findings), = scan(Target("f", b"x"), checks, config(["broken", "after"]))
        findings = [finding for finding in findings if finding.kind is not Kind.STEP]
        self.assertEqual(findings[0].kind, Kind.WARNING)
        self.assertIn("the check broken crashed: ValueError: boom", findings[0].message)
        self.assertEqual(findings[1].message, "after ran")


if __name__ == "__main__":
    unittest.main()
