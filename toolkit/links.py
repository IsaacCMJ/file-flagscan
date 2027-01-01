"""Linking files: the clue round (Step 49), in the order nearness gives it (Step 51).

Each file given is scanned on its own, and the steghide check tries only the clues found in the
picture itself, before steghide runs on it (Step 26b). So "the password is sunset" in hint.txt was
never tried on photo.jpg beside it, nor was a clue found after the picture (a hint in the same zip,
read later). The clue round tries them once the last file has been read, so the order of the files
doesn't matter:

- The board. As each target of the run is shown, the clues it offers go on the board
  (passphrase_clues.clues_in). So does each picture steghide read but couldn't open, with the
  passphrases it already had (steghide.gave_nothing, steghide.tried_on), and each zip with files
  locked inside it.
- The round: one list of every clue and every picture, and always the pair with the most points next
  (Isaac's choice, in place of Step 49's depth-first search). The points say how likely the clue's
  file is to help with the picture, and what kind of clue it is (toolkit/nearness.py). When points are
  equal, the clue's kind decides, then which clue was found first, then which picture was. When a
  picture opens, its hidden file is scanned like any file found inside, and what that scan found joins
  the list, with points for having come out of a picture: so a chain (a hint, a picture, a password
  inside it, a second picture) is followed at once, unless something better is waiting. At most
  `clues` more tries a picture and `clue_tries` in all (under [limits]).
- What stays closed. flagscan can't try passwords on a zip, and a long hint isn't tried whole. So each
  picture and each zip that is still closed at the end gets a line with its nearest files: where to look
  by hand.

A picture's own clues are never offered to it again (it had them, or its own limit left them out),
and no passphrase is tried twice on one picture. Nothing is guessed: only texts found in the files
given are tried, exactly as written. A try that crashes becomes a warning in its picture's block, as a
check that crashes does in a scan, and the round goes on with the next.

The report shows the round in a Links section after the last file (Isaac's choice): a line saying
what it will try, a short block for each picture it tried, and each hidden file's own block after
its picture. The blocks printed during the scan stay as they are.
"""
import hashlib
from dataclasses import dataclass, field
from typing import NamedTuple

from .checks import passphrase_clues, steghide
from .engine import DEFAULT_LIMITS
from .filetype import identify
from .footprint import OWN_TEXT, Names
from .model import Finding, Kind
from .nearness import KINDS, Nearness, Traces, points_from
from .tools import seconds_from, stopped

TITLE = "Steghide, with clues from the other files"   # how the step line of a picture's block starts
DEFAULT_TRIES = 100   # the most tries in one run, when [limits] has no 'clue_tries'


def _plural(count, word):
    return f"{count:,} {word}" if count == 1 else f"{count:,} {word}s"


def steghide_runs(config, profile):
    """True when a scan with this profile runs the steghide check on some type of file: else no picture
    can join the round, and the board keeps no clues."""
    return any("steghide" in lists.get(profile, ()) for lists in config.get("sequence", {}).values())


@dataclass(eq=False)
class Closed:
    """A file the scan couldn't open: a zip with files locked inside it, or a picture (below)."""
    target: object           # its Target
    folder: str              # the folder of the file given it came from: what comes out of it is saved there
    named: str               # the file given it came from (--save's folder is named after it)

    @property
    def number(self):
        return self.target.footprint.number


@dataclass(eq=False)
class Picture(Closed):
    """A picture steghide read but couldn't open, waiting for the round."""
    tried: set               # every passphrase tried on it so far
    best: list = None        # its best clues left to try, best first, each a Pair; None until they're worked out
    tries: int = 0           # its tries in the round
    opened: bool = False
    ended: list = None       # the findings for its block, when steghide stopped trying it (too slow, say)
    crashed: list = field(default_factory=list)   # (the passphrase, what went wrong) of each try that crashed


@dataclass(eq=False)
class Source:
    """A file of the run that offers clues: what the round needs of it. Its bytes aren't kept, or a run over many
    big files would fill the memory."""
    number: int              # its footprint's number
    name: str
    depth: int
    clues: list              # its clues in the order found (passphrase_clues.Clue)
    names: dict = None       # {a clue: the names on the lines it stands on, each as the files that have it}


class Pair(NamedTuple):
    """One clue and one picture. The first three decide its place in the round, smallest first."""
    minus: int               # its points, with a minus: the most go first
    rank: int                # the clue's kind
    order: int               # when the clue was first found in the run
    text: str                # the clue
    source: Source           # the file it came from, for this picture
    where: str               # where it stands in that file
    signs: list              # what the points are for (nearness.SIGNS)


class Board:
    """What a run leaves for the round: its clues, by the file that offers them, the pictures steghide read
    but couldn't open, and the zips with files locked inside them. Without `clues` (a scan that never runs
    steghide) nothing is tried and no clue is looked for: it only lists the text files and the zips, for the zips'
    nearest files."""

    def __init__(self, context, clues=True):
        self.context, self.keeps_clues = context, clues
        self.sources, self.pictures, self.zips = [], [], []
        self.clues = {}               # {a clue: (when it was first found, the one file that offers it or None for several)}
        self.texts = set()            # the numbers of the text files, where a person would look for a password; not of
                                      # those a flag was found in, as the report has shown what they hold
        self._pictures_seen = set()   # SHA-1 of each picture listed: the same bytes are tried once

    def add(self, target, findings, folder, named):
        """One target, as the run shows it: the clues it offers, and itself if it stayed closed."""
        number = target.footprint.number
        if identify(target.data)[0] == "text" and all(finding.kind is not Kind.FLAG for finding in findings):
            self.texts.add(number)
        if target.locked:
            self.zips.append(Closed(target, folder, named))
        if not self.keeps_clues:
            return
        clues = passphrase_clues.clues_in(target, findings)
        if clues:
            self.sources.append(Source(number, target.name, target.depth, clues))
        for clue in clues:
            order, only = self.clues.get(clue.text, (len(self.clues), number))
            self.clues[clue.text] = (order, number if only == number else None)
        if steghide.gave_nothing(findings):
            fingerprint = hashlib.sha1(target.data).digest()
            if fingerprint not in self._pictures_seen:
                self._pictures_seen.add(fingerprint)
                self.pictures.append(Picture(target, folder, named,
                                             set(steghide.tried_on(target, findings, self.context))))


class Round:
    """The clue round: made and run once the last file of the run has been shown (Step 49).

    heading() gives the line that opens the Links section, or None when there is nothing to show in one.
    Iterating yields (a Closed, the findings for its block, the hidden file to scan or None): a picture as
    soon as it opens, which the caller scans and hands to the board before the round goes on, so the clues
    in it join the list; then, after the last try, each file that is still closed. closing() gives the lines
    that end the section."""

    def __init__(self, board, context, footprints):
        self.board, self.context, self.files = board, context, footprints.all
        limits = context.config.get("limits", {})
        self.each = limits.get("clues", passphrase_clues.DEFAULT_CLUES)   # the most more clues for one picture
        self.most = limits.get("clue_tries", DEFAULT_TRIES)                # the most tries in the round
        self.depth = limits.get("depth", DEFAULT_LIMITS["depth"])
        self.seconds = seconds_from(context)
        self.traces = Traces(self.files, points_from(context.config))
        self.tries = 0
        self.links = []          # what opened what, for --json
        self.closed = []         # and the nearest files of what stayed closed
        self.trouble = None      # a line saying steghide couldn't be run any more, which ends the round
        self._tried = []         # the pictures the round tried, in the order first tried
        self._counted = 0        # how many of the board's sources had their clues counted
        self._scored = 0         # and how many have their points
        self._score()

    def _waiting(self, picture):
        return not picture.opened and picture.ended is None

    def _take_in(self):
        """Read what was found since the last time: the footprints, and how many different clues each file offers."""
        self.traces.take_in()
        for source in self.board.sources[self._counted:]:
            self.traces.clues[source.number] = len({clue.text for clue in source.clues})
        self._counted = len(self.board.sources)

    def _score(self):
        """Give points to what was found since the last time: the new files' clues, on every picture that waits,
        and every clue of the run on a picture that has just been found."""
        sources, new = self.board.sources, self.board.sources[self._scored:]
        waiting = [picture for picture in self.board.pictures if self._waiting(picture)]
        found = any(picture.best is None for picture in waiting)
        if not waiting or not new and not found:
            return
        self._take_in()
        names = Names(self.files)
        for source in sources if found else new:   # an old clue's line may name a picture that has just been found
            lines = {}   # a comment of several lines is there twice: whole, and line by line as strings of the file
            for clue in source.clues:
                lines.setdefault(clue.text, set()).update(
                    frozenset(mention["files"] + mention["locked_in"]) for mention in names.mentions(
                        source.number, [(OWN_TEXT if clue.own else clue.where, clue.line, False)]))
            source.names = {text: frozenset(named) for text, named in lines.items()}
        for picture in waiting:
            picture.best = self._best(picture, sources if picture.best is None else new)
        self._scored = len(sources)

    def _best(self, picture, sources):
        """The picture's best clues out of those it has and the ones these files offer, best first: as many as
        may still be tried on it. A clue several files offer comes from the one it has the most points from, and
        when they are equal, from the one furthest in: a hint in a tar can be a string of the tar itself too."""
        best, nearness = {pair.text: pair for pair in picture.best or ()}, Nearness(self.traces, picture.number)
        for source in sources:
            if source.number == picture.number:
                continue   # it had its own clues when it was scanned
            worked_out = {}   # {(a kind, the names on its lines): (points, signs)}: the same for most of a file's clues
            for clue in source.clues:
                if clue.text in picture.tried:
                    continue
                names = source.names[clue.text]
                if (clue.rank, names) not in worked_out:
                    signs = KINDS[clue.rank] + nearness.signs(source.number, names)
                    worked_out[clue.rank, names] = nearness.total(signs), signs
                points, signs = worked_out[clue.rank, names]
                other = best.get(clue.text)
                if other is None or ((-points, clue.rank, -source.depth)
                                     < (other.minus, other.rank, -other.source.depth)):
                    best[clue.text] = Pair(-points, clue.rank, self.board.clues[clue.text][0], clue.text, source,
                                           clue.where, signs)
        return sorted(best.values())[:self.each - picture.tries]

    def _next(self):
        """The picture and the clue that make the best pair of all, or None when nothing is left to try."""
        ready = [(picture.best[0][:3], place) for place, picture in enumerate(self.board.pictures)
                 if self._waiting(picture) and picture.best]
        if not ready:
            return None
        picture = self.board.pictures[min(ready)[1]]
        return picture, picture.best.pop(0)

    def _left(self, picture):
        """How many clues found outside the picture, anywhere in the run, it hasn't had."""
        return sum(1 for text, (_, only) in self.board.clues.items()
                   if only != picture.number and text not in picture.tried)

    def heading(self):
        ready = [picture for picture in self.board.pictures if picture.best]
        if ready:
            clues = {pair.text for picture in ready for pair in picture.best}
            return f"Links: {_plural(len(clues), 'clue')} from the other files to try on {_plural(len(ready), 'picture')}"
        near = [_plural(count, word) for count, word in
                ((sum(1 for closed in group if self._nearest(closed)), word)
                 for group, word in ((self.board.pictures, "picture"), (self.board.zips, "locked zip"))) if count]
        return f"Links: the files nearest to {' and '.join(near)}" if near else None

    def __iter__(self):
        while self.tries < self.most and self.trouble is None:
            self._score()   # what came out of the last picture, if it opened
            chosen = self._next()
            if chosen is None:
                break
            picture, pair = chosen
            if picture not in self._tried:
                self._tried.append(picture)
            self.tries += 1
            picture.tries += 1
            picture.tried.add(pair.text)
            try:
                came_to, result = steghide.attempt(picture.target, pair.text, self.seconds)
                if came_to == steghide.OPENED:
                    findings, hidden, followed = self._opened(picture, pair, result.files[steghide.OUT])
            except Exception as problem:  # one broken try must not end the run, as one broken check doesn't
                picture.crashed.append((pair.text, f"{type(problem).__name__}: {problem}"))
                continue
            if came_to == steghide.OPENED:
                picture.opened = True
                yield picture, findings + self._crashes(picture), hidden if followed else None
                self.links[-1]["hidden_file"] = hidden.name   # saving it may have given it a number (Step 52)
            elif came_to == steghide.STOPPED:
                picture.ended = [self._step(f"stopped after {self.seconds} seconds (see below)"),
                                 stopped("steghide", "steghide", self.seconds)]
            elif came_to == steghide.UNREADABLE:
                picture.ended = [self._step("skipped: steghide couldn't read the file this time (see below)"),
                                 Finding(Kind.NOTE, "steghide couldn't read the file: " + steghide.complaint(
                                     result.output, picture.target), check="steghide")]
            elif came_to in (steghide.MISSING, steghide.BROKEN):   # it ran for the scan, so hardly ever
                picture.ended = [self._step("skipped: steghide couldn't be started (see below)"),
                                 Finding(Kind.WARNING, f"steghide couldn't be started: {result.output.strip()}",
                                         check="steghide")]
                self.trouble = "Links: stopped, as steghide couldn't be started any more"
        for picture in self._tried:
            if not picture.opened:
                yield picture, self._closing(picture) + self._crashes(picture) + self._nearest_note(picture), None
        for closed in [picture for picture in self.board.pictures if not picture.tries] + self.board.zips:
            note = self._nearest_note(closed)
            if note:
                yield closed, note, None

    def _step(self, outcome):
        return Finding(Kind.STEP, f"{TITLE}: {outcome}", check="steghide")

    def _said(self, signs):
        """A pair's points and what each sign gave, for --json."""
        signs = {sign: self.traces.points[sign] for sign in signs}
        return {"points": sum(signs.values()), "signs": signs}

    def _opened(self, picture, pair, data):
        """The findings for a picture that opened, its hidden file, and whether to scan that: not when it lies
        deeper than the depth limit, as the engine would leave it."""
        clue_from = f"{pair.source.name}, {pair.where}"
        reasons = Nearness(self.traces, picture.number).reasons(pair.source.number, pair.signs)
        findings = [self._step(f'a hidden file came out with "{pair.text}" (see below)'),
                    *steghide.opened(picture.target, pair.text, f"{clue_from} ({reasons})" if reasons else clue_from,
                                     data, self.seconds)]
        hidden = findings[-1].data
        hidden.depth = picture.target.depth + 1
        self.links.append({"picture": picture.target.name, "picture_number": picture.number, "passphrase": pair.text,
                           "clue_from": clue_from, "clue_file_number": pair.source.number,
                           "hidden_file": hidden.name, **self._said(pair.signs)})
        if hidden.depth > self.depth:
            findings.append(Finding(Kind.WARNING, f"not followed: {hidden.name} is nested deeper than the limit of "
                                    f"{self.depth}", check="engine"))
            return findings, hidden, False
        return findings, hidden, True

    def _closing(self, picture):
        """The findings for a picture that didn't open."""
        if picture.ended is not None:
            return picture.ended
        ran = picture.tries - len(picture.crashed)
        findings = [self._step(f"{steghide.NOTHING_OUT} {_plural(ran, 'clue')}" if ran else "crashed (see below)")]
        left = self._left(picture)
        if left and picture.tries >= self.each:
            findings.append(Finding(Kind.NOTE, f"{_plural(left, 'more clue')} not tried on it (the limit is {self.each} "
                                    f"a picture, from 'clues' under [limits])", check="steghide"))
        return findings

    def _crashes(self, picture):
        """The warning for the tries that crashed on this picture, as the engine gives for a check; none if
        none did."""
        if not picture.crashed:
            return []
        count, (passphrase, problem) = len(picture.crashed), picture.crashed[0]
        which = "a try crashed, with" if count == 1 else f"{count} tries crashed, the first with"
        return [Finding(Kind.WARNING, f'{which} "{passphrase}": {problem}', check="engine")]

    def _nearest(self, closed):
        """The files nearest to one that is still closed: (the footprint, its signs, what the report says speaks for
        it) for each. Empty when none stands out."""
        self._take_in()
        nearness = Nearness(self.traces, closed.number)
        return [(self.files[file - 1], signs, nearness.reasons(file, signs))
                for file, signs in nearness.nearest(self.board.texts)]

    def _nearest_note(self, closed):
        """The line that says so, as a list; empty when no file stands out."""
        nearest = self._nearest(closed)
        if not nearest:
            return []
        self.closed.append({"file": closed.target.name, "number": closed.number, "nearest": [
            {"file": file.name, "number": file.number, **self._said(signs)} for file, signs, _ in nearest]})
        return [Finding(Kind.NOTE, "Nearest files: " + ", ".join(f"{file.name} ({reasons})" for file, _, reasons in nearest),
                        check="nearness")]

    def closing(self):
        """The lines that end the Links section: why the round stopped early, if it did."""
        if self.trouble is not None:
            return [self.trouble]
        if self.tries < self.most:
            return []
        left = sum(min(self._left(picture), self.each - picture.tries)
                   for picture in self.board.pictures if self._waiting(picture))
        if not left:
            return []
        return [f"Links: stopped at the limit of {self.most} tries ('clue_tries' under [limits]); {left:,} more "
                f"{'was' if left == 1 else 'were'} left untried"]
