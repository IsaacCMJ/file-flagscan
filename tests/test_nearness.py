"""Tests for Step 51: nearness, the signs that one file of a run helps to open another, and their points.

A run is made up of a few files put into its footprints the way the command line and the engine do it (Run
below), and each test looks at one sign. How the clue round uses the points is in test_links.py.
"""
import os
import unittest
from unittest import mock

import make_samples
from tests.helpers import run, sample
from toolkit.config import ConfigError, load_config
from toolkit.footprint import Footprints
from toolkit.model import Finding, Kind, Target, Time
from toolkit.nearness import SIGNS, Nearness, Traces, points_from

NOON = 1_800_000_000   # a moment to count from, in seconds since 1970


def points_of(**changed):
    return points_from({"nearness": changed})


class Run:
    """A made-up run: its files' footprints. A file is known by its name here."""

    def __init__(self, points=None):
        self.footprints, self.targets, self.points = Footprints(), {}, points or points_of()

    def put(self, name, text="", inside=None, how="zip", when=None, clock="UTC", locked=(), comment=None, read=None):
        """Put a file in the run: given to it, or found `inside` another one. `when`: when it was last changed, and
        `read`: when it was last read, in minutes after noon."""
        times = tuple(Time(what, NOON + 60 * minutes, "zip", clock)
                      for what, minutes in (("modified", when), ("accessed", read)) if minutes is not None)
        target = Target(name, text.encode() or b"\xff\xd8\xff\xe0", own_name=os.path.basename(name) if inside is None else name,
                        times=times, locked=locked)
        if inside is None:
            self.footprints.given(target)
        else:
            target.origin = f"{inside}, inside the {how}"
            self.footprints.found(target, self.targets[inside], "steghide" if how == "steghide" else "archives")
        self.targets[name] = target
        self.footprints.read(target, [Finding(Kind.NOTE, f"comment: {comment}")] if comment else [])
        return self

    def number(self, name):
        return self.targets[name].footprint.number

    def near(self, closed, clues=()):
        """(the Traces, the Nearness to this file); `clues`: {a file: how many clues it offers}."""
        self.footprints.close()
        traces = Traces(self.footprints.all, self.points)
        traces.take_in()
        traces.clues = {self.number(name): count for name, count in dict(clues).items()}
        return Nearness(traces, self.number(closed))

    def signs(self, helper, closed, named=(), clues=()):
        return self.near(closed, clues).signs(self.number(helper),
                                              tuple(frozenset(map(self.number, files)) for files in named))

    def nearest(self, closed, texts):
        """{a file: its signs} of the nearest ones out of these texts."""
        names = {target.footprint.number: name for name, target in self.targets.items()}
        return {names[file]: signs for file, signs in self.near(closed).nearest({self.number(text) for text in texts})}


class WhatATextSays(unittest.TestCase):
    """The names in a text, or on a clue's own line."""

    def setUp(self):
        self.run = Run().put("a.zip").put("b.zip")
        self.run.put("far/x/cat.jpg", inside="a.zip").put("far/x/dog.jpg", inside="a.zip")

    def says(self, text, closed="far/x/cat.jpg", **clue):
        self.run.put("list.txt", text, inside="b.zip")
        return self.run.signs("list.txt", closed, **clue)

    def test_it_names_the_picture(self):
        self.assertEqual(self.says("this one is for cat.jpg"), ["names_it"])

    def test_it_says_the_name_without_the_ending(self):
        self.assertEqual(self.says("the cat one"), ["says_its_name"])

    def test_it_names_another_file(self):
        self.assertEqual(self.says("this one is for dog.jpg, not for the cat"), ["says_its_name"])
        self.assertEqual(self.says("this one is for dog.jpg"), ["names_another"])

    def test_it_names_nothing(self):
        self.assertEqual(self.says("remember the milk"), [])

    def test_the_clues_own_line_decides_over_the_whole_text(self):
        both = "cat.jpg password: milk\ndog.jpg password: bone\n"
        self.assertEqual(self.says(both), ["names_it"], "the text names both")
        self.assertEqual(self.says(both, named=[["far/x/cat.jpg"]]), ["names_it"], "milk's line")
        self.assertEqual(self.says(both, named=[["far/x/dog.jpg"]]), ["names_another"], "bone's line")

    def test_the_zip_it_is_in_isnt_another_file(self):
        self.assertEqual(self.says("it is somewhere in a.zip"), [])
        self.assertEqual(self.says("it is somewhere in b.zip"), ["names_another"], "it isn't in that one")
        both = "a.zip password: milk\nand look at cat.jpg\n"
        self.assertEqual(self.says(both, named=[["a.zip"]]), ["names_it"], "so that line doesn't decide")

    def test_every_challenge_speaks_of_the_flag(self):
        self.run.put("far/y/flag.jpg", inside="a.zip")
        self.assertEqual(self.says("find the flag", "far/y/flag.jpg"), [])
        self.assertEqual(self.says("look at flag.jpg", "far/y/flag.jpg"), ["names_it"])

    def test_a_file_locked_in_a_zip_stands_for_the_zip(self):
        self.run.put("c/d/vault.zip", inside="a.zip", locked=("secret/diary.txt",))
        self.assertEqual(self.says("the word opens diary.txt", "c/d/vault.zip"), ["names_it"])
        self.assertEqual(self.says("dear diary", "c/d/vault.zip"), [], "without its ending it's a word any text can say")


class OneNameSeveralFiles(unittest.TestCase):
    """door.jpg in every room: the name means the nearest of them."""

    def setUp(self):
        self.run = Run().put("chall.zip")
        for room in ("room1", "room2"):
            self.run.put(f"{room}/door.jpg", inside="chall.zip").put(f"{room}/note.txt", "For door.jpg.", inside="chall.zip")

    def test_the_one_beside_the_text(self):
        self.assertEqual(self.run.signs("room1/note.txt", "room1/door.jpg"), ["names_it", "same_folder"])
        self.assertEqual(self.run.signs("room1/note.txt", "room2/door.jpg"), ["names_another"])

    def test_on_the_clues_line_too(self):
        named = [["room1/door.jpg", "room2/door.jpg"]]
        self.assertEqual(self.run.signs("room2/note.txt", "room2/door.jpg", named), ["names_it", "same_folder"])
        self.assertEqual(self.run.signs("room2/note.txt", "room1/door.jpg", named), ["names_another"])

    def test_a_text_as_near_to_both_means_both(self):
        self.run.put("readme.txt", "For door.jpg.", inside="chall.zip")
        for room in ("room1", "room2"):
            self.assertEqual(self.run.signs("readme.txt", f"{room}/door.jpg"), ["names_it", "next_folder"])


class NamesThatMatch(unittest.TestCase):
    def match(self, one, other, *more):
        made = Run()
        for number, name in enumerate((one, other, *more)):
            made.put(f"{number}.zip").put(name, inside=f"{number}.zip")
        return "names_match" in made.signs(other, one)

    def test_a_word_or_a_number_in_both(self):
        for one, other in (("cat.jpg", "cat_note.txt"), ("photo3.jpg", "hint3.txt"), ("Cat.JPG", "catNote.txt"),
                           ("my-cat (2).jpg", "2.txt"), ("château.jpg", "le château.txt")):
            with self.subTest(names=(one, other)):
                self.assertTrue(self.match(one, other))

    def test_nothing_in_both(self):
        for one, other in (("cat.jpg", "catalogue.txt"), ("photo3.jpg", "hint13.txt"), ("a.txt.jpg", "b.txt")):
            with self.subTest(names=(one, other)):
                self.assertFalse(self.match(one, other))

    def test_a_word_many_files_have_says_nothing(self):
        self.assertTrue(self.match("IMG_1.jpg", "IMG_2.txt", "IMG_3.jpg"))
        self.assertFalse(self.match("IMG_1.jpg", "IMG_2.txt", "IMG_3.jpg", "IMG_4.jpg"))

    def test_in_a_bigger_run_a_quarter_of_the_files_are_few(self):
        cats, others = ("cat.jpg", "cat.txt", "cat.bmp", "cat.png"), ("a.txt", "b.txt", "c.txt", "d.txt")
        self.assertTrue(self.match(*cats, *others), "4 of 16, as each is in a zip of its own")
        self.assertFalse(self.match(*cats, *others[:3]), "4 of 14")

    def test_a_name_flagscan_made_up_isnt_compared(self):
        made = Run().put("photo.jpg").put("other.zip")
        text = Target("photo_after_end.txt", b"milk", origin="other.zip, after the end")   # no name of its own
        made.footprints.found(text, made.targets["other.zip"], "hidden_files")
        made.targets["photo_after_end.txt"] = text
        self.assertNotIn("names_match", made.signs("photo_after_end.txt", "photo.jpg"))


class WhereTheyLie(unittest.TestCase):
    def test_inside_a_zip(self):
        made = Run().put("chall.zip")
        for name in ("top.jpg", "beside.txt", "pics/in.jpg", "pics/in.txt", "pics/old/deep.jpg", "docs/other.txt"):
            made.put(name, inside="chall.zip")
        for helper, closed, signs in (("beside.txt", "top.jpg", ["same_folder"]),
                                      ("pics/in.txt", "pics/in.jpg", ["names_match", "same_folder"]),
                                      ("beside.txt", "pics/in.jpg", ["next_folder"]),
                                      ("pics/in.txt", "top.jpg", ["next_folder"]),
                                      ("beside.txt", "pics/old/deep.jpg", []), ("docs/other.txt", "pics/in.jpg", [])):
            with self.subTest(helper=helper, closed=closed):
                self.assertEqual(made.signs(helper, closed), signs)

    def test_a_zip_counts_as_a_folder(self):
        made = Run().put("hint.txt", "read this").put("chall.zip").put("top.jpg", inside="chall.zip")
        self.assertEqual(made.signs("hint.txt", "top.jpg"), ["next_folder"], "beside the zip it is in")
        self.assertEqual(made.signs("chall.zip", "top.jpg"), ["same_folder"], "the zip itself, which may have a comment")

    def test_files_given_by_their_folders(self):
        made = Run()
        for name in ("a/hint.txt", "a/photo.jpg", "a/b/deep.jpg", "c/other.jpg"):
            made.put(os.path.join(*name.split("/")), "x" if name.endswith(".txt") else "")
        hint = os.path.join("a", "hint.txt")
        self.assertEqual(made.signs(hint, os.path.join("a", "photo.jpg")), ["same_folder"])
        self.assertEqual(made.signs(hint, os.path.join("a", "b", "deep.jpg")), ["next_folder"])
        self.assertEqual(made.signs(hint, os.path.join("c", "other.jpg")), [])

    def test_the_same_file_in_two_places_counts_by_the_nearer(self):
        near, side, deep = "two/word.txt", "one/word.txt", "two/old/word.txt"   # near: beside the picture
        for first, second in ((side, near), (near, side), (deep, near), (near, deep)):
            made = Run().put("chall.zip").put(first, "milk", inside="chall.zip").put("two/photo.jpg", inside="chall.zip")
            with self.subTest(first=first, second=second):
                self.assertEqual(made.signs(first, "two/photo.jpg") == ["same_folder"], first == near)
                copy = Target(second, b"milk", origin="chall.zip, inside the zip", own_name=second)
                made.footprints.again(made.targets[first].footprint, copy, made.targets["chall.zip"], "archives")
                self.assertEqual(made.signs(first, "two/photo.jpg"), ["same_folder"])

    def test_text_typed_lies_nowhere(self):
        made = Run().put("photo.jpg")
        typed = Target("text you typed", b"milk")
        made.footprints.given(typed, "typed")
        made.targets["typed"] = typed
        self.assertEqual(made.signs("typed", "photo.jpg"), [])


class ChangedTogether(unittest.TestCase):
    """Within 5 minutes, by the same clock, in the same zip; when few files were, and not all of them."""

    def run_with(self, *files):
        made = Run().put("chall.zip")
        for name, when, *clock in files:
            made.put(name, "" if name.endswith("jpg") else "x", inside="chall.zip", when=when, clock=(clock or ["UTC"])[0])
        return made

    def test_few_minutes_apart(self):
        made = self.run_with(("a/photo.jpg", 0), ("b/note.txt", 4), ("c/late.txt", 60), ("d/never.txt", None))
        self.assertEqual(made.signs("b/note.txt", "a/photo.jpg"), ["changed_together"])
        self.assertEqual(made.signs("c/late.txt", "a/photo.jpg"), [])
        self.assertEqual(made.signs("d/never.txt", "a/photo.jpg"), [])

    def test_two_clocks_arent_compared(self):
        made = self.run_with(("a/photo.jpg", 0), ("b/note.txt", 4, "local"), ("c/late.txt", 60))
        self.assertEqual(made.signs("b/note.txt", "a/photo.jpg"), [])

    def test_read_together_isnt_changed_together(self):
        made = Run().put("disk.img")
        for name, when, read in (("a/photo.jpg", 0, 500), ("b/note.txt", 60, 500), ("c/late.txt", 120, 900)):
            made.put(name, "x", inside="disk.img", how="disk", when=when, read=read)
        self.assertEqual(made.signs("b/note.txt", "a/photo.jpg"), [])

    def test_an_unzip_gives_every_file_the_same_time(self):
        for count in (1, 5):   # the picture and one note, or five: all of them, or too many of them
            files = [("a/photo.jpg", 0)] + [(f"b/note{number}.txt", 1) for number in range(count)]
            with self.subTest(notes=count):
                self.assertEqual(self.run_with(*files).signs("b/note0.txt", "a/photo.jpg"), [])
                if count > 1:
                    self.assertEqual(self.run_with(*files, ("c/late.txt", 90)).signs("b/note0.txt", "a/photo.jpg"), [])

    def test_two_zips_arent_compared(self):
        made = Run().put("a.zip").put("b.zip")
        made.put("x/photo.jpg", inside="a.zip", when=0).put("x/other.txt", "x", inside="a.zip", when=90)
        made.put("y/note.txt", "x", inside="b.zip", when=1).put("y/other2.txt", "x", inside="b.zip", when=90)
        self.assertEqual(made.signs("y/note.txt", "x/photo.jpg"), [])


class OutOfAPicture(unittest.TestCase):
    def test_a_hidden_file_and_what_is_inside_it(self):
        made = Run().put("one.zip").put("two.zip").put("photo.jpg", inside="one.zip").put("second.jpg", inside="two.zip")
        made.put("inner.zip", "zip", inside="photo.jpg", how="steghide").put("deep/next.txt", "x", inside="inner.zip")
        self.assertEqual(made.signs("inner.zip", "second.jpg"), ["came_out"])
        self.assertEqual(made.signs("deep/next.txt", "second.jpg"), ["came_out"])
        self.assertEqual(made.signs("photo.jpg", "second.jpg"), [], "the picture itself didn't")


class ManyClues(unittest.TestCase):
    def test_more_than_five(self):
        made = Run().put("a.zip").put("b.zip").put("x/photo.jpg", inside="a.zip").put("y/app.conf", "x", inside="b.zip")
        self.assertEqual(made.signs("y/app.conf", "x/photo.jpg", clues={"y/app.conf": 5}), [])
        self.assertEqual(made.signs("y/app.conf", "x/photo.jpg", clues={"y/app.conf": 6}), ["many_clues"])


class Points(unittest.TestCase):
    """The numbers: added up, whole, and in flagscan.toml."""

    def test_the_config_has_every_sign_with_the_usual_points(self):
        usual = {sign: points for sign, (points, _) in SIGNS.items()}
        self.assertEqual(load_config()["nearness"], usual, "flagscan.toml and nearness.py say the same")
        self.assertEqual(points_from({}), usual, "and a config without them still works")

    def test_a_pairs_points_are_added_up(self):
        made = Run().put("a.zip").put("cat.jpg", inside="a.zip").put("cat_note.txt", "for cat.jpg", inside="a.zip")
        near = made.near("cat.jpg")
        signs = near.signs(made.number("cat_note.txt"))
        self.assertEqual((signs, near.total(signs)), (["names_it", "names_match", "same_folder"], 6 + 3 + 3))

    def test_the_report_gives_what_speaks_for_a_file(self):
        made = Run().put("a.zip").put("cat.jpg", inside="a.zip").put("dog.jpg", inside="a.zip")
        made.put("cat_note.txt", "for dog.jpg", inside="a.zip")
        near, note = made.near("cat.jpg", clues={"cat_note.txt": 9}), made.number("cat_note.txt")
        self.assertEqual(near.signs(note), ["names_another", "names_match", "same_folder", "many_clues"])
        self.assertEqual(near.reasons(note, ["after_a_label", *near.signs(note)]), "names match, same folder")
        self.assertEqual(near.reasons(made.number("a.zip"), ["same_folder"]), "holds it")
        self.assertEqual(made.near("a.zip").reasons(note, ["same_folder"]), "found inside it")
        self.assertEqual(near.reasons(note, ["names_another"]), "")

    def test_a_sign_worth_nothing_isnt_a_reason(self):
        made = Run(points_of(same_folder=0)).put("a.zip").put("cat.jpg", inside="a.zip").put("cat.txt", "x", inside="a.zip")
        self.assertEqual(made.near("cat.jpg").reasons(made.number("cat.txt"), ["names_match", "same_folder"]), "names match")

    def test_a_mistake_in_the_config_is_told(self):
        for given, said in (({"names_id": 9}, "a sign flagscan doesn't know: names_id"),
                            ({"names_it": 2.5}, "must be a whole number, not 2.5"),
                            ({"names_it": "6"}, "must be a whole number, not '6'"),
                            ({"names_it": True}, "must be a whole number")):
            with self.subTest(given=given), self.assertRaisesRegex(ConfigError, said):
                points_from({"nearness": given})

    def test_and_before_anything_is_scanned(self):
        with mock.patch("toolkit.cli.load_config", lambda: {**load_config(), "nearness": {"names_id": 9}}):
            code, out, err = run(make_samples.PREFIX, sample("plain_flag.txt"))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("error: [nearness] in the config has a sign flagscan doesn't know: names_id", err)


class NearestFiles(unittest.TestCase):
    """Which files the report calls nearest to one that stayed closed."""

    def zip_of(self, *texts):
        made = Run().put("chall.zip").put("photo.jpg", inside="chall.zip")
        for name in texts:
            made.put(name, "read me", inside="chall.zip")
        return made

    def test_the_most_points(self):
        made = self.zip_of("photo_hint.txt", "other.txt")
        self.assertEqual(made.nearest("photo.jpg", ["photo_hint.txt", "other.txt"]),
                         {"photo_hint.txt": ["names_match", "same_folder"]})

    def test_up_to_three_that_share_them(self):
        texts = ["a.txt", "b.txt", "c.txt", "d.txt"]
        self.assertEqual(list(self.zip_of(*texts[:3]).nearest("photo.jpg", texts[:3])), texts[:3])
        self.assertEqual(self.zip_of(*texts).nearest("photo.jpg", texts), {}, "none of four stands out")

    def test_nothing_that_speaks_for_a_file(self):
        made = self.zip_of("deep/down/note.txt")
        self.assertEqual(made.nearest("photo.jpg", ["deep/down/note.txt"]), {})
        made.put("dog.jpg", inside="chall.zip").put("list.txt", "for dog.jpg", inside="chall.zip")
        self.assertEqual(made.nearest("photo.jpg", ["list.txt"]), {}, "+3 for the same folder, -3 for another file's name")
        self.assertEqual(list(made.nearest("dog.jpg", ["list.txt"])), ["list.txt"])

    def test_a_file_with_many_clues_goes_behind_the_others(self):
        made = self.zip_of("app.conf", "letter.txt")
        many = {"app.conf": 30}
        for texts, nearest in ((["app.conf", "letter.txt"], "letter.txt"), (["app.conf"], "app.conf")):
            with self.subTest(texts=texts):
                near = made.near("photo.jpg", many).nearest(set(map(made.number, texts)))
                self.assertEqual([file for file, _ in near], [made.number(nearest)])

    def test_other_files_only_when_they_name_it(self):
        made = self.zip_of("note.txt").put("photo_2.jpg", inside="chall.zip")
        self.assertEqual(list(made.nearest("photo.jpg", ["note.txt"])), ["note.txt"], "not the picture with the matching name")
        made.put("cover.png", inside="chall.zip", comment="the way into photo.jpg")
        self.assertEqual(made.nearest("photo.jpg", ["note.txt"]), {"cover.png": ["names_it", "same_folder"]})


if __name__ == "__main__":
    unittest.main()
