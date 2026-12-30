"""Linking files (Step 49): the clue round.

Each file given is scanned on its own, and the steghide check tries only the clues found in the
picture itself, before steghide runs on it (Step 26b). So "the password is sunset" in hint.txt was
never tried on photo.jpg beside it, nor was a clue found after the picture (a hint in the same zip,
read later). The clue round tries them once the last file has been read, so the order of the files
doesn't matter:

- The board. As each target of the run is shown, every clue it offers goes on the board with where it
  came from (passphrase_clues.clues_in), and each picture steghide read but couldn't open goes on a
  list, with the passphrases it already had (steghide.gave_nothing, steghide.tried_on).
- The round: a depth-first search over the files of the run (Isaac's choice, over a weighted search,
  which would need a weighting system). Its root is the run itself: everything the files given held
  is its first level, together (so the order they were typed in doesn't change what is tried first).
  A level's clues are tried best first: labelled values, then places a person writes, then the rest,
  ties in the order found; the best on every picture before the second-best. When a picture opens,
  its hidden file is scanned like any file found inside, and what that scan found becomes a level of
  its own, gone into at once: its clues are tried on the pictures still closed before the round goes
  back to the level it was on. So a chain (a hint, a picture, a password inside it, a second picture)
  is followed to its end first. A picture can also come out after a level was finished, too late for
  that level's clues: so once the root is finished there is a last level, every clue of the run, where
  such a picture gets those it missed. At most `clues` more tries a picture and `clue_tries` in all
  (under [limits]).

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

from .checks import passphrase_clues, steghide
from .engine import DEFAULT_LIMITS
from .model import Finding, Kind
from .tools import seconds_from, stopped

TITLE = "Steghide, with clues from the other files"   # how the step line of a picture's block starts
DEFAULT_TRIES = 100   # the most tries in one run, when [limits] has no 'clue_tries'


def _plural(count, word):
    return f"{count:,} {word}" if count == 1 else f"{count:,} {word}s"


def steghide_runs(config, profile):
    """True when a scan with this profile runs the steghide check on some type of file: else no picture
    can join the round, and the board isn't kept."""
    return any("steghide" in lists.get(profile, ()) for lists in config.get("sequence", {}).values())


@dataclass
class _Clue:
    text: str
    order: int               # when it was first seen, for ties
    sightings: list = field(default_factory=list)   # (the serial of the target it was in, its rank there:
                                                    # 0 a labelled value, 1 a place a person writes, 2 the
                                                    # rest; where: "hint.txt, after ..."), in the order found


@dataclass(eq=False)
class Picture:
    """A picture steghide read but couldn't open, waiting for the round."""
    target: object           # its Target
    serial: int              # which target of the run it is: the clues with its serial are its own
    folder: str              # the folder of the file given it came from: steghide's file is saved there
    named: str               # the file given it came from (--save's folder is named after it)
    tried: set               # every passphrase tried on it so far
    tries: int = 0           # its tries in the round
    opened: bool = False
    ended: list = None       # the findings for its block, when steghide stopped trying it (too slow, say)
    crashed: list = field(default_factory=list)   # (the passphrase, what went wrong) of each try that crashed


class Board:
    """Every clue found in a run, and every picture steghide read but couldn't open (Step 49)."""

    def __init__(self, context):
        self.context = context
        self.clues = {}          # clue text -> _Clue
        self.pictures = []
        self.targets = 0         # how many targets were added: each gets the next serial
        self._pictures_seen = set()   # SHA-1 of each picture listed: the same bytes are tried once

    def add(self, target, findings, folder, named):
        """One target, as the run shows it: the clues it offers, and itself if steghide gave nothing."""
        serial = self.targets
        self.targets += 1
        for text, where, rank in passphrase_clues.clues_in(target, findings):
            clue = self.clues.get(text)
            if clue is None:
                clue = self.clues[text] = _Clue(text, len(self.clues))
            clue.sightings.append((serial, rank, f"{target.name}, {where}"))
        if steghide.gave_nothing(findings):
            fingerprint = hashlib.sha1(target.data).digest()
            if fingerprint not in self._pictures_seen:
                self._pictures_seen.add(fingerprint)
                self.pictures.append(Picture(target, serial, folder, named,
                                             set(steghide.tried_on(target, findings, self.context))))


def _where(sightings, picture):
    """Where to say a clue came from, for this picture: of these sightings, the best one outside the
    picture (after a label before anywhere else), the first found of those. None when the clue was seen
    only in the picture itself."""
    elsewhere = [(rank, where) for serial, rank, where in sightings if serial != picture.serial]
    return min(elsewhere, key=lambda sighting: sighting[0])[1] if elsewhere else None


class _Level:
    """One level of the search: the clues the targets with serials from `start` up to `end` offer, best
    first (each by its best rank among those targets, ties in the order found), and where each picture's
    search of them goes on. The root is everything the files given held; each picture that opens adds
    the level of what its hidden file held; the last level is everything found in the run."""

    def __init__(self, board, start, end):
        self.end = end
        offered = []
        for clue in board.clues.values():
            inside = [sighting for sighting in clue.sightings if start <= sighting[0] < end]
            if inside:
                offered.append((min(rank for _, rank, _ in inside), clue.order, clue, inside))
        offered.sort(key=lambda item: item[:2])
        self.clues = [(clue, inside) for _, _, clue, inside in offered]
        self.resume = {}   # picture -> where in self.clues its next clue may be

    def offered_to(self, picture):
        """Every clue of this level the picture hasn't had, best first, each with where it came from."""
        for clue, inside in self.clues:
            if clue.text not in picture.tried:
                where = _where(inside, picture)
                if where is not None:
                    yield clue, where

    def next_for(self, picture):
        """(position, the clue, where it came from) of the best clue this level has left for the picture, or
        None. The search goes on from where the picture's last one stopped: a clue passed over is tried on
        it already, or isn't one for it."""
        for position in range(self.resume.get(picture, 0), len(self.clues)):
            clue, inside = self.clues[position]
            if clue.text not in picture.tried:
                where = _where(inside, picture)
                if where is not None:
                    self.resume[picture] = position
                    return position, clue, where
        self.resume[picture] = len(self.clues)
        return None


class Round:
    """The clue round: made and run once the last file of the run has been shown (Step 49).

    heading() gives the line that opens the Links section, or None when no picture has a clue to try
    (then there is no section). Iterating yields (picture, the findings for its block, the hidden file
    to scan or None): a picture as soon as it opens, which the caller scans and hands to the board
    before the round goes on, so the round can go into what it found; then each picture that didn't
    open, after the last try. closing() gives the lines that end the section."""

    def __init__(self, board, context):
        self.board, self.context = board, context
        limits = context.config.get("limits", {})
        self.each = limits.get("clues", passphrase_clues.DEFAULT_CLUES)   # the most more clues for one picture
        self.most = limits.get("clue_tries", DEFAULT_TRIES)                # the most tries in the round
        self.depth = limits.get("depth", DEFAULT_LIMITS["depth"])
        self.seconds = seconds_from(context)
        self.tries = 0
        self.links = []          # what opened what, for --json
        self.trouble = None      # a line saying steghide couldn't be run any more, which ends the round
        self._tried = []         # the pictures the round tried, in the order first tried
        self._root = _Level(board, 0, board.targets)   # the run as one root: everything the files given held

    def _waiting(self, picture):
        return not picture.opened and picture.ended is None

    def _left(self, picture):
        """How many clues found outside the picture, anywhere in the run, it hasn't had."""
        return sum(1 for clue in self.board.clues.values()
                   if clue.text not in picture.tried and _where(clue.sightings, picture) is not None)

    def heading(self):
        planned, clues = 0, set()
        for picture in self.board.pictures:
            chosen = [clue.text for clue, _ in self._root.offered_to(picture)][:self.each]
            if chosen:
                planned += 1
                clues.update(chosen)
        if not planned:
            return None
        return f"Links: {_plural(len(clues), 'clue')} from the other files to try on {_plural(planned, 'picture')}"

    def __iter__(self):
        levels = [self._root]   # the search's stack: the level on top is tried first
        while levels and self.tries < self.most and self.trouble is None:
            best = None
            for number, picture in enumerate(self.board.pictures):
                if not self._waiting(picture) or picture.tries >= self.each:
                    continue
                found = levels[-1].next_for(picture)
                if found is not None:
                    position, clue, where = found
                    if best is None or (position, number) < best[0]:   # the best clue first, then the first picture
                        best = ((position, number), picture, clue, where)
            if best is None:   # nothing left to try at this level: back to the level it came from
                finished = levels.pop()
                if not levels and self.board.targets > finished.end:
                    # files came out since this level was made, and a picture among them may have come too late for
                    # the clues of another level: so a last level of every clue in the run, where it gets those
                    levels.append(_Level(self.board, 0, self.board.targets))
                continue
            _, picture, clue, where = best
            if picture not in self._tried:
                self._tried.append(picture)
            self.tries += 1
            picture.tries += 1
            picture.tried.add(clue.text)
            try:
                came_to, result = steghide.attempt(picture.target, clue.text, self.seconds)
                if came_to == steghide.OPENED:
                    findings, hidden = self._opened(picture, clue.text, where, result.files[steghide.OUT])
            except Exception as problem:  # one broken try must not end the run, as one broken check doesn't
                picture.crashed.append((clue.text, f"{type(problem).__name__}: {problem}"))
                continue
            if came_to == steghide.OPENED:
                picture.opened = True
                start = self.board.targets
                yield picture, findings + self._crashes(picture), hidden
                if self.board.targets > start:   # its hidden file was scanned: go into what it held first
                    levels.append(_Level(self.board, start, self.board.targets))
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
                yield picture, self._closing(picture) + self._crashes(picture), None

    def _step(self, outcome):
        return Finding(Kind.STEP, f"{TITLE}: {outcome}", check="steghide")

    def _opened(self, picture, passphrase, where, data):
        """The findings for a picture that opened, and its hidden file to scan (None when it lies deeper than
        the depth limit, as the engine would leave it)."""
        findings = [self._step(f'a hidden file came out with "{passphrase}" (see below)'),
                    *steghide.opened(picture.target, passphrase, where, data, self.seconds)]
        hidden = findings[-1].data
        hidden.depth = picture.target.depth + 1
        self.links.append({"picture": picture.target.name, "passphrase": passphrase, "clue_from": where,
                           "hidden_file": hidden.name})
        if hidden.depth > self.depth:
            findings.append(Finding(Kind.WARNING, f"not followed: {hidden.name} is nested deeper than the limit of "
                                    f"{self.depth}", check="engine"))
            return findings, None
        return findings, hidden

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
