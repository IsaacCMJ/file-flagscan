"""Nearness (Step 51): how near a file is to another one that is still closed. Near means useful together: the one
helps to open the other.

How the points work
-------------------
Trying a clue on a picture is a bet that it opens it, and a run has only so many tries (under [limits]). So for a
pair of files, this looks for signs that the one helps with the other. Each sign is worth a few points, and a pair's
points are added up. The clue round (toolkit/links.py) always tries the pair with the most points next, and the
report says which signs spoke for it.

A sign is something a person would notice too: the hint names the picture, the two names match (cat.jpg and
cat_note.txt), the two files lie in the same folder. SIGNS lists them all. They are read from the two footprints
(toolkit/footprint.py), and from what is known about the clue itself: its kind, the names on its own line, and how
many clues its file offers.

The points are set by hand, in flagscan.toml under [nearness]. They are points, not a chance in percent, as nothing
has been measured on real challenges. They only decide what goes first: nothing is left out for having few.

Steps apart
-----------
How far apart two files lie is counted in steps: up from the one to the nearest folder both are in, and down to the
other. A zip, a disk or a picture with a file hidden in it counts as a folder. So two files in the same folder are 2
steps apart; a hint beside the folder or the zip the picture is in, 3; and a zip's own comment is 1 step from a
picture at the top of that zip.

Signs that say nothing
----------------------
- A name several files have (door.jpg in every room) means only the nearest of them to the text that says it.
- When a clue's own line names a file, that line decides which file the clue is for, and not the rest of the text,
  which may hold every picture's password.
- The zip or the disk a file is in isn't another file: a readme inside chall.zip may well say "chall.zip".
- A text read before the clue round doesn't count as naming a file that came out during it, as footprints don't
  change once the round has started (Step 50). A clue's own line does: it is looked through again.
- A word or a number in two names counts only when few files have it (IMG in sixty photos says nothing), and a time
  only when few files share it and not all of them do (an unzip gives every file the same one).
- A name without its ending counts for a file itself, but not for one locked in a zip: those are mostly called flag,
  secret or password, words any text can say. And every challenge speaks of the flag, so flag.jpg isn't meant by it.
"""
import os
import re
from datetime import datetime, timedelta
from pathlib import Path

from .config import ConfigError
from .footprint import ENDING, written

# Every sign: its name in flagscan.toml and the --json report, its points when flagscan.toml doesn't say, and how
# the report puts it ("" for a sign it doesn't show: it says a clue's kind already, and gives only what speaks for
# a file)
SIGNS = {
    "after_a_label": (4, ""),       # the clue stands after a label ("password", "key"...)
    "by_a_person": (2, ""),         # it is in a place a person writes, or is a short file's whole text
    "names_it": (6, "names it"),    # its line names the closed file, or its file's text does when its line names none
    "came_out": (5, "came out of a picture"),   # its file was hidden in a picture that opened, or in what came out
    "says_its_name": (3, "says its name"),      # its file's text says the closed file's name without the ending
    "names_match": (3, "names match"),          # the two files' names share a word or a number few others have
    "same_folder": (3, "same folder"),          # at most 2 steps apart
    "next_folder": (1, "one folder further"),   # 3 steps apart
    "changed_together": (1, "changed within 5 minutes"),   # of each other, when few other files were
    "names_another": (-3, ""),      # it names another file of the run instead
    "many_clues": (-4, ""),         # its file offers more than MANY clues, as a settings file does
}
KINDS = {0: ["after_a_label"], 1: ["by_a_person"], 2: []}   # the sign for each kind of clue (passphrase_clues' rank)

NEAR = 3            # the most steps apart that count
MANY = 5
TOGETHER = timedelta(minutes=5)
FEW, SHARE = 3, 4   # few files: at most 3 of them, or a quarter of all
MOST_NEAREST = 3    # the most files the report calls nearest: when more share the most points, none stands out
SAID_ANYWAY = "flag"   # the name without its ending that says nothing

WORDS = re.compile(r"[^\W\d_]+|\d+")          # the words and numbers of a name: cat_note2 -> cat, note, 2
CAPITAL = re.compile(r"(?<=[a-z])(?=[A-Z])")   # where a word starts with no space before it: catNote -> cat, Note


def points_from(config):
    """{a sign: its points}: what flagscan.toml says under [nearness], and SIGNS for what it leaves out."""
    given = config.get("nearness", {})
    for sign, points in given.items():
        if sign not in SIGNS:
            raise ConfigError(f"[nearness] in the config has a sign flagscan doesn't know: {sign} "
                              f"(it knows {', '.join(SIGNS)})")
        if type(points) is not int:
            raise ConfigError(f"[nearness] in the config: {sign} must be a whole number, not {points!r}")
    return {sign: given.get(sign, usual) for sign, (usual, _) in SIGNS.items()}


def _parts(name):
    """The folders and the name of a path inside a zip or a disk: ["room1", "door.jpg"]. Nothing for a file with no
    name of its own."""
    return [part for part in re.split(r"[\\/]", name or "") if part not in ("", ".")]


def _words(name):
    """The words and numbers of a file's name without its ending."""
    return WORDS.findall(CAPITAL.sub(" ", ENDING.sub("", name)).casefold())


def _changed(place):
    """(clock, when) for each time the place keeps for when the file there was last changed."""
    said = [(time.clock, written(time.when)) for time in place.times if time.what == "modified"]
    return [(clock, datetime.fromisoformat(when)) for clock, when in said if when is not None]


def _few(files, every):
    return len(files) <= max(FEW, every // SHARE)


class Traces:
    """What the footprints of a run say, laid out so that two files can be compared quickly. A file is known here by
    its footprint's number. `files` is the run's own list of footprints: it grows when a picture opens, and take_in
    then reads the new ones."""

    def __init__(self, files, points):
        self.files, self.points = files, points
        self.clues = {}         # {a file: how many different clues it offers}, for the clue round to fill in
        self.names = {}         # {a file: the words and numbers of its names}
        self.having = {}        # {a word or a number: the files with it in their names}
        self.mentions = {}      # {a file: its mentions by whole name, and its others; each as the files it may mean}
        self.mentioned_in = {}  # {a file: the files that mention it}
        self.beside = {}        # {a zip, a disk... (None: the files given): the files found right inside it}
        self.times = {}         # {(the same, a clock): [(when it was changed, the file)] of those files}
        self.came_out = set()   # the files steghide got out, and everything found in them
        self.below = {}         # {a folder, a zip...: {a file in it at most NEAR steps down: how many}}
        self._above = {}        # the answers of above, once worked out
        self._read = 0          # how many of the files take_in has read

    def take_in(self):
        """Read the footprints made since the last time."""
        new, hidden = self.files[self._read:], set()
        for footprint in new:
            number, words = footprint.number, set()
            for place in footprint.places:
                words.update(*map(_words, _parts(place.name)[-1:]))
                self.beside.setdefault(place.inside, set()).add(number)
                for clock, when in _changed(place):
                    self.times.setdefault((place.inside, clock), []).append((when, number))
                if place.how == "steghide":
                    hidden.add(number)
            self.names[number] = words
            for word in words:
                self.having.setdefault(word, set()).add(number)
            self.mentions[number] = ([frozenset(mention["files"] + mention["locked_in"])
                                      for mention in footprint.mentions if mention["whole"]],
                                     [frozenset(mention["files"]) for mention in footprint.mentions
                                      if not mention["whole"] and mention["name"].casefold() != SAID_ANYWAY])
            for meant in self.mentions[number][0] + self.mentions[number][1]:
                for file in meant:
                    self.mentioned_in.setdefault(file, set()).add(number)
        self.came_out |= hidden
        for footprint in new:
            above = self.above(footprint.number)
            if not self.came_out.isdisjoint(above):
                self.came_out.add(footprint.number)
            for thing, up in above.items():
                if up <= NEAR:
                    self.below.setdefault(thing, {})[footprint.number] = up
        self._read = len(self.files)

    def above(self, number):
        """Everything a file is in, at any depth, with the least steps up to it: {a folder, or the number of a zip, a
        disk...: steps}. The file itself counts, at 0."""
        if number not in self._above:
            footprint, steps = self.files[number - 1], {number: 0}

            def add(thing, up):
                steps[thing] = min(up, steps.get(thing, up))

            for place in footprint.places:
                if place.how == "given":   # a real file: the folders of its path on this computer
                    for up, folder in enumerate(Path(os.path.normcase(os.path.abspath(footprint.name))).parents, 1):
                        add(str(folder), up)
                if place.inside is not None:
                    folders = _parts(place.name)[:-1]
                    for up in range(1, len(folders) + 1):
                        add((place.inside, *folders[:len(folders) - up + 1]), up)
                    for thing, up in self.above(place.inside).items():
                        add(thing, len(folders) + 1 + up)
            self._above[number] = steps
        return self._above[number]

    def steps(self, one, other):
        """How many steps apart two files lie; two that share no folder at all (on two drives) count as furthest."""
        ups, downs = self.above(one), self.above(other)
        return min((ups[thing] + downs[thing] for thing in ups.keys() & downs.keys()), default=float("inf"))


class Nearness:
    """How near the files of a run are to one of them that is still closed."""

    def __init__(self, traces, closed):
        self.traces, self.closed = traces, closed
        self.holding = traces.above(closed).keys() - {closed}   # the zips, disks and folders it is in
        self.steps = {}   # {a file at most NEAR steps away: how many}
        for thing, up in traces.above(closed).items():
            for file, down in traces.below.get(thing, {}).items():
                if up + down <= min(NEAR, self.steps.get(file, NEAR)):
                    self.steps[file] = up + down
        self.matching = set()   # the files whose names share a word or a number with this one's, when few have it
        for word in traces.names[closed]:
            if _few(traces.having[word], len(traces.files)):
                self.matching |= traces.having[word]
        self.together = set()   # the files changed at about the same time, by the same clock and in the same zip,
        for place in traces.files[closed - 1].places:   # disk or folder, when few of the files there were
            every = len(traces.beside[place.inside])
            for clock, when in _changed(place):
                close = {file for other, file in traces.times[place.inside, clock] if abs(other - when) <= TOGETHER}
                if len(close) < every and _few(close, every):
                    self.together |= close

    def _pointing(self, names):
        """The names that say more than what the closed file is in."""
        return [files for files in names if not files <= self.holding]

    def _means(self, helper, names):
        """Whether one of the names that the helper says, each as the files that have it, means the closed file."""
        for files in names:
            if self.closed in files and (len(files) == 1 or self.traces.steps(helper, self.closed)
                                         == min(self.traces.steps(helper, file) for file in files)):
                return True
        return False

    def signs(self, helper, named=()):
        """The signs that the file `helper` helps to open the closed one. `named` is for one of its clues: the names
        on the lines the clue stands on, each as the files that have it."""
        named = named and self._pointing(named)
        whole, others = (named, ()) if named else self.traces.mentions[helper]
        whole, found = whole and self._pointing(whole), []
        if whole and self._means(helper, whole):
            found.append("names_it")
        elif others and self._means(helper, others):
            found.append("says_its_name")
        elif whole:
            found.append("names_another")
        if helper in self.traces.came_out:
            found.append("came_out")
        if helper in self.matching:
            found.append("names_match")
        if helper in self.steps:
            found.append("same_folder" if self.steps[helper] <= 2 else "next_folder")
        if helper in self.together:
            found.append("changed_together")
        if self.traces.clues.get(helper, 0) > MANY:
            found.append("many_clues")
        return found

    def total(self, signs):
        return sum([self.traces.points[sign] for sign in signs])

    def reasons(self, helper, signs):
        """What speaks for the helper, the way the report says it: "names it, same folder". Empty when nothing does."""
        said = {sign: words for sign, (_, words) in SIGNS.items()
                if words and sign in signs and self.traces.points[sign] > 0}
        for place in {"same_folder", "next_folder"} & said.keys():
            if helper in self.traces.above(self.closed):
                said[place] = "holds it"
            elif self.closed in self.traces.above(helper):
                said[place] = "found inside it"
        return ", ".join(said.values())

    def nearest(self, texts):
        """The files with the most points, as (file, signs) pairs: out of `texts`, where a person would look for a
        password, and the other files that name the closed one (in a comment, a field). An empty list when nothing
        speaks for any file, or when more than MOST_NEAREST share the most. Offering many clues puts a file behind
        the others, but doesn't leave it out: one of them may be the password."""
        best, most = [], None
        # any other file has nothing that speaks for it
        helping = self.steps.keys() | self.matching | self.together | self.traces.came_out | (
            self.traces.mentioned_in.get(self.closed, set()))
        for file in sorted(helping - {self.closed}):
            signs = self.signs(file)
            if (file in texts or "names_it" in signs) and self.total(sign for sign in signs if sign != "many_clues") > 0:
                points = self.total(signs)
                if most is None or points >= most:
                    best = (best if points == most else []) + [(file, signs)]
                    most = points
        return best if len(best) <= MOST_NEAREST else []
