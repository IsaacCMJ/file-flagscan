"""Footprints (Step 50): for every file of a run, a small record of the traces it carries, written the same
way each time.

Nearness asks how useful two files are together: does one help to open or solve the other? The answer has
to come from traces the two files carry, so those are written down first. The rules that will score
nearness, and later a model trained to, read footprints and nothing else. Nothing is scored here, the
clue round (Step 49) goes on as it is, and footprints are shown only in the --json report.

What a footprint holds
----------------------
- Its number. Names repeat (every zip seems to have a hint.txt), so each file of a run gets a number, in the
  order the files are examined, and a link from one file to another is always a number.
- Its places: which file it was found in, how, the name it has there, and the times kept for it there. The
  same bytes found in several places of one file given are examined once: one footprint, with every place.
- The times written inside the file itself (when a photo was taken), and what made it: the camera, the
  author, the program.
- Its mentions: the other files of the run that its text names.
- The names of the files locked inside it, so that a hint naming secret.txt leads to the zip it is locked in.

Clocks
------
The same moment is written in different ways: a zip keeps the local time and doesn't say where that was, a
tar keeps UTC, a camera its own clock. So a time is kept as it was written, with what kept it and which
clock that is, and is never converted by guessing. A zip that also has the exact UTC time keeps both.
exiftool gives some times (a program's, a gzip's) in this computer's own time zone; those are left out, as
the same file would leave another trace on another computer.

Mentions
--------
A file is mentioned by its whole name (photo.jpg), or by its name without the ending (photo): the weaker
sign, as many such names are ordinary words, so it is kept apart and looked for only in texts of SHORT_TEXT
characters or fewer. A name that has no ending is an ordinary word too, so it counts as the weaker sign.
Looked through are the first MOST_TEXT bytes of a text file, and the comments, fields and decoded texts the
report shows for any file (as much of each as it shows: 100 characters). The weaker sign isn't looked for in
a field that programs fill in: "image/jpeg" is in every photo's, and would mention image.png. The report shows
a line break in a comment or a decoded text as a dot, so there a whole name may stand right beside one.

The names are looked up from the text's side: only where a name could end (after a known ending such as
.jpg), the text just before is looked up in a table of the run's names. So the time goes by the length of
the texts, not by how many files there are.

Nothing that gives the answer away
----------------------------------
A footprint holds only what is known before a clue is tried. If it said what opened a picture, a model would
learn to read the answer instead of the traces. So the passphrase that opened a picture is in no footprint,
and a footprint is finished before the next clue is tried and never changes after that: those of the files
given when the last one has been read, before the clue round starts; those of a file the round gets out (they
are marked `late`) once it has been scanned. So a hint that names a file which was still hidden in a picture
at that moment doesn't mention it.
"""
import json
import re
import struct
import unicodedata
import zlib
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from email.utils import parsedate_tz

from .checks.passphrase_clues import source_of
from .checks.png_chunks import read_chunks
from .filetype import identify, to_utf8
from .model import Kind, Time
from .timeline import EPOCH

MOST_TEXT = 1024 * 1024   # how much of a text file is looked through for names, in bytes
SHORT_TEXT = 1000         # the longest text, in characters, that a name without its ending is looked for in
MOST_MENTIONS = 100       # the most names kept for one file
SHOWN_TEXT = 100          # how much of a comment, a field or a decoded text the report shows ("..." after it if cut)


@dataclass(frozen=True)
class Place:
    """One place a file was found in."""
    inside: int | None   # the number of the file it was found in; None for a file given
    how: str             # "given", "typed", or how it was found there: "zip", "disk, deleted", "steghide"...
    name: str | None     # its name there; None when it has none, and flagscan made one up for the report
    times: tuple         # the Times kept for it there


@dataclass(eq=False)
class Footprint:
    number: int
    name: str            # what the report calls the file
    late: bool           # whether it came out in the clue round, so after the first clues were tried
    places: list
    known: set           # the same Places, to look one up in quickly: a disk can hold one file in thousands of them
    made_by: dict = field(default_factory=lambda: {"camera": [], "author": [], "program": []})
    times: list = field(default_factory=list)      # the Times written inside the file itself
    locked: tuple = ()                             # the names of the files locked inside it
    mentions: list = field(default_factory=list)   # {"name", "whole", "files", "locked_in", "where"}, whole names first
    more_mentions: bool = False                    # whether there may be more: a text was cut short, or over MOST_MENTIONS
    problem: str | None = None                     # what went wrong, if reading its traces crashed


class Footprints:
    """The footprints of one run, in the order of their numbers. The command line makes one for each file given,
    the engine for each file it finds inside another; `read` takes the traces of a file once its checks have
    run, and `close` works out who mentions whom."""

    def __init__(self):
        self.all = []
        self.late = False    # set when the clue round starts
        self._unread = []    # (footprint, its texts) for each file not yet looked through for names; the texts are
                             # packed, as they all wait for the run's last file: 1,000 logs would fill a gigabyte

    def given(self, target, how="given"):
        """A footprint for a file given to the run, or for the text typed."""
        return self._new(target, Place(None, how, target.own_name or None, target.times))

    def found(self, target, parent, check):
        """A footprint for a file the check called `check` found inside `parent`."""
        return self._new(target, self._place(target, parent, check))

    def again(self, footprint, target, parent, check):
        """The same bytes found again in the file given: one more place for their footprint. Two checks can reach
        the same place, so a file with no name there doesn't get a second one in the same parent; and a zip that
        holds itself isn't inside itself, or whoever follows the links up would never reach the top."""
        place = self._place(target, parent, check)
        if place.name is None and any(known.inside == place.inside for known in footprint.places):
            return
        if place not in footprint.known and not self._came_out_of(footprint, place.inside):
            footprint.known.add(place)
            footprint.places.append(place)

    def _new(self, target, place):
        target.footprint = Footprint(len(self.all) + 1, target.name, self.late, [place], {place})
        self.all.append(target.footprint)
        return target.footprint

    def _place(self, target, parent, check):
        inside = parent.footprint.number if parent.footprint is not None else None
        return Place(inside, _how(target, parent, check), target.own_name or None, target.times)

    def _came_out_of(self, footprint, number):
        """Whether the file with this number is the footprint's own, or was found inside it at any depth."""
        above, seen = [number], set()
        while above:
            number = above.pop()
            if number == footprint.number:
                return True
            if number is not None and number not in seen:
                seen.add(number)
                above += [place.inside for place in self.all[number - 1].places]
        return False

    def read(self, target, findings):
        """The traces a file carries, once its checks have run: what made it and the times inside it, from the
        fields the checks listed, and its texts, kept until `close` looks them through."""
        footprint = target.footprint
        try:
            type_key = identify(target.data)[0]
            said = [found for found in map(source_of, (finding for finding in findings if finding.kind is Kind.NOTE))
                    if found is not None]
            fields = [(*_field(where), value.strip()) for value, where, _ in said]
            footprint.made_by = _made_by(fields)
            footprint.times = _times_inside(fields) + (_png_time(target.data) if type_key == "png" else [])
            footprint.locked = target.locked
            texts, footprint.more_mentions = _texts(target.data, type_key, said)
            self._unread.append((footprint, zlib.compress(json.dumps(texts).encode("ascii"), 1)))
        except Exception as problem:   # one odd file must not end the run, as one broken check doesn't
            footprint.problem = f"{type(problem).__name__}: {problem}"

    def close(self):
        """Work out what the files read since the last time mention, among every file of the run so far. Their
        texts are let go, and their footprints don't change any more."""
        names = None
        for footprint, packed in self._unread:
            try:
                names = names or _Names(self.all)
                mentions = names.mentions(footprint.number, json.loads(zlib.decompress(packed)))
                footprint.mentions = mentions[:MOST_MENTIONS]
                footprint.more_mentions |= len(mentions) > MOST_MENTIONS
            except Exception as problem:
                footprint.problem = f"{type(problem).__name__}: {problem}"
        self._unread = []

    def data(self):
        """Every footprint as plain data, for the --json report."""
        return [{"number": footprint.number, "name": footprint.name,
                 "places": [{"inside": place.inside, "how": place.how, "name": place.name, "times": _shown(place.times)}
                            for place in footprint.places],
                 "made_by": footprint.made_by, "times": _shown(footprint.times), "mentions": footprint.mentions,
                 "more_mentions": footprint.more_mentions, "locked": list(footprint.locked), "late": footprint.late,
                 "problem": footprint.problem}
                for footprint in self.all]


def _how(target, parent, check):
    """How a file was found in its parent, in a few words: what its origin says after the parent's name, without
    the passphrase steghide's says."""
    if check == "steghide":
        return "steghide"
    words = target.origin.removeprefix(parent.name).lstrip(", ").removeprefix("inside the ")
    return ", ".join(part for part in ("disk" if check == "disk_image" else "", words) if part)


# ------------------------------------------------------------------ times, and what made the file

NO_TIME = (0, (1980, 1, 1, 0, 0, 0))   # how a tar or a gzip, and a zip, say they have no time for a file
# A time as EXIF, XMP and exiftool write it: "2026:12:01 13:58:00", "2026-12-01T13:58:00.25+08:00", "2026:12:01"
WRITTEN = re.compile(r"([0-9]{4})[:-]([0-9]{2})[:-]([0-9]{2})(?:[T ]([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]+)?)?"
                     r" ?(Z|[+-][0-9]{2}:?[0-9]{2})?)?")

# What a field says, by its name in small letters: EXIF, XMP, PNG text chunks and exiftool mostly use the same ones
AUTHOR = {"artist", "xpauthor", "cameraownername", "ownername", "author", "creator", "initial-creator", "by-line",
          "lastmodifiedby"}
PROGRAM = {"software", "processingsoftware", "creatortool", "producer", "application", "generator", "encoder",
           "encodersettings"}
PROGRAM_GROUPS = {"PDF", "PostScript"}   # here the "creator" is the program a document was written in, not a person
TIMES = {"datetimeoriginal": "taken", "datetimedigitized": "digitized", "datetime": "modified", "createdate": "created",
         "creationdate": "created", "creation-date": "created", "creation time": "created", "datecreated": "created",
         "date:create": "created", "modifydate": "modified", "date:modify": "modified"}
ZONES = {"datetimeoriginal": "offsettimeoriginal", "datetimedigitized": "offsettimedigitized",   # the field that says
         "datetime": "offsettime", "modifydate": "offsettime"}                    # which time zone, if the camera did
# The groups of fields whose times stand in the file as they are listed, and what to call each as a time's source
TIMED = {"EXIF": "EXIF", "IFD0": "EXIF", "ExifIFD": "EXIF", "XMP": "XMP", "PDF": "PDF", "XML": "XML", "PNG": "PNG",
         "RIFF": "RIFF", "QuickTime": "QuickTime"}


def _field(where):
    """(the group, the name in small letters) of the field a text came from: ("EXIF", "make") for "EXIF Make",
    ("XMP", "creator") for "XMP dc:creator" and for exiftool's "XMP-dc Creator", ("PNG", "author") for "the text
    chunk Author". Any other text gives a name no field has; so does a value inside another (XMP's history)."""
    if where.startswith("the text chunk "):
        return "PNG", where.removeprefix("the text chunk ").casefold()
    group, _, name = where.partition(" ")
    return group.split("-")[0], (name if " " in name else name.rpartition(":")[2]).casefold()


def _made_by(fields):
    """The cameras, authors and programs that a file's fields name, each once."""
    made, cameras = {"camera": [], "author": [], "program": []}, {}
    for group, name, value in fields:
        if name in ("make", "model"):
            cameras.setdefault(group, {}).setdefault(name, value)
        elif name in PROGRAM or name == "creator" and group in PROGRAM_GROUPS:
            made["program"].append(value)
        elif name in AUTHOR:
            made["author"] += [part.strip() for part in value.split(";")]   # several people in one field
    for camera in cameras.values():
        make, model = camera.get("make", ""), camera.get("model", "")
        brand = make.split(" ")[0].casefold()   # "NIKON" of "NIKON CORPORATION": most models start with it
        made["camera"].append(model if model.casefold().startswith(brand) else f"{make} {model}".strip())
    return {what: [value for value in dict.fromkeys(values) if value] for what, values in made.items()}


def _clock(offset):
    """The clock a time zone stands for, from how many seconds it is ahead of UTC; None when it wasn't said."""
    if offset is None:
        return "local"
    minutes = abs(offset) // 60
    return f"{'-' if offset < 0 else '+'}{minutes // 60:02}:{minutes % 60:02}" if minutes else "UTC"


def _zone(text):
    """How many seconds ahead of UTC a zone written as Z, +08:00 or +0800 is; None for anything else."""
    match = re.fullmatch(r"([+-])([0-9]{2}):?([0-9]{2})", text or "")
    if match:
        return (int(match[2]) * 3600 + int(match[3]) * 60) * (-1 if match[1] == "-" else 1)
    return 0 if text == "Z" else None


def _read_time(text):
    """(the parts of a time a field gives, its zone in seconds ahead of UTC or None), or None when it isn't one.
    The second way of writing one, "Tue, 1 Dec 2026 13:58:00 +0800", is the PNG standard's for a creation time."""
    match = WRITTEN.fullmatch(text)
    if match:
        return tuple(int(part) for part in match.groups()[:6] if part is not None), _zone(match[7])
    parts = parsedate_tz(text) if "," in text else None
    return (tuple(parts[:6]), parts[9]) if parts else None


def _times_inside(fields):
    """The times written inside a file, from its fields: when a photo was taken, a document made or changed."""
    zones = {(group, name): value for group, name, value in fields}
    times = []
    for group, name, value in fields:
        read = _read_time(value) if name in TIMES and group in TIMED else None
        if read is None:
            continue
        when, zone = read
        if zone is None and name in ZONES:
            zone = _zone(zones.get((group, ZONES[name])))
        if zone is None and group == "QuickTime":
            zone = 0   # a video's times are in UTC, says its format
        source = "camera" if TIMED[group] == "EXIF" and TIMES[name] in ("taken", "digitized") else TIMED[group]
        times.append(Time(TIMES[name], when, source, _clock(zone)))
    return times


def _png_time(data):
    """When a PNG was last changed, if it says so (its tIME chunk, always UTC)."""
    return [Time("modified", struct.unpack(">HBBBBB", body), "PNG", "UTC")
            for _, name, body, _ in read_chunks(data)[0] if name == b"tIME" and len(body) == 7]


def _written(when):
    """A time the way the report writes it: "2026-12-01 14:02:00", or "2026-12-01" for a day alone. None for no
    time, and for one no calendar has (the 31st of February, the year 20,000)."""
    if when in NO_TIME:
        return None
    try:
        if isinstance(when, tuple):
            return datetime(*when).isoformat(" ") if len(when) > 3 else date(*when).isoformat()
        return (EPOCH + timedelta(seconds=int(when))).replace(tzinfo=None).isoformat(" ")
    except (ValueError, OverflowError):
        return None


def _shown(times):
    """Times as plain data, each once."""
    return [{"what": time.what, "when": _written(time.when), "source": time.source, "clock": time.clock}
            for time in dict.fromkeys(times) if _written(time.when) is not None]


# ------------------------------------------------------------------ who mentions whom

# What a word or a name goes on with: a letter, a digit, _ or -. Chinese, Japanese and Korean letters don't count
# (they start at U+2E80): they're written without spaces, so a name can stand right beside them.
MORE = r"(?![^\0-\u2e7f])[-\w]"   # written as "not above U+2E7F", which compiles four times faster than the range above
STARTS = re.compile(rf"(?<!{MORE})(?<!{MORE}\.)")            # where a name can start: not in the middle of a longer one
ENDS = re.compile(rf"(?<=\S)(?!{MORE})(?!\.{MORE})")          # and where it can end: photo.jpg doesn't in photo.jpg.enc
NOTE_STARTS = re.compile(rf"(?<!{MORE})")   # the same in a note, where a dot may stand for a line break
ENDING = re.compile(r"(\.tar)?\.[^\W_]{1,10}\Z", re.IGNORECASE)   # a file name's ending: .jpg, .tar.gz
WIDE = re.compile(r"[\u2e80-\U0010ffff]+")           # a name all in those letters says in 2 what others say in 3
CUT = "_"   # put after a text that was cut short, so the piece of a word it stops in isn't taken for a name
OWN_TEXT = "its text"   # where a text file's own text came from; every other text is one of its notes


def _plain(text):
    """A text or a name ready to compare: small letters, one form for a letter with an accent (a Mac writes é as
    two characters), and each run of spaces and line breaks as one space."""
    return " ".join(unicodedata.normalize("NFC", text).casefold().split())


def _texts(data, type_key, said):
    """([(where, the text, whether to look for names without their ending too)], whether any was cut short): what
    a file is looked through for: its own text, and what its comments, fields and decoded texts say. The strings
    picked out of a program or an archive are left out: an archive's are the texts of the files inside it."""
    texts, cut = [], False
    if type_key == "text":
        text = to_utf8(data[:MOST_TEXT]).decode("utf-8", "replace")
        cut = len(data) > MOST_TEXT
        short = len(text) <= SHORT_TEXT and not cut
        if short or "." in text:   # a long text is looked through for whole names only, and each has a dot
            texts.append((OWN_TEXT, text + CUT if cut else text, short))
    for text, where, rank in said:
        if where == "a string in the file":
            continue
        if len(text) == SHOWN_TEXT + 3 and text.endswith("..."):
            text, cut = text[:-3] + CUT, True
        by_hand = rank <= 1 and _field(where)[1] != "format"   # a format ("image/jpeg") is filled in by a program
        texts.append((where, text, by_hand or where.startswith(("decoded text", "the pixel bits"))))
    return texts, cut


class _Names:
    """The names of every file of a run, to look for in its texts. What has a name is written (a file's number,
    None), or (the number of the zip it is locked in, the locked file's name)."""

    def __init__(self, footprints):
        self.whole, self.stems = {}, {}   # {the name, ready to compare: [the name as written, what has it]}
        for footprint in footprints:
            for place in footprint.places:
                self._add(place.name, (footprint.number, None))
            for name in footprint.locked:
                self._add(name, (footprint.number, name))
        self.lengths = {}   # {a known ending without its dot: the lengths of the whole names with it, longest first}
        for name in self.whole:
            self.lengths.setdefault(name.rpartition(".")[2], set()).add(len(name))
        self.lengths = {ending: sorted(lengths, reverse=True) for ending, lengths in self.lengths.items()}
        self.stem_lengths = sorted({len(name) for name in self.stems}, reverse=True)
        self.endings = re.compile(rf"\.({'|'.join(map(re.escape, self.lengths))})(?!{MORE})") if self.lengths else None

    def _add(self, name, owner):
        """A name, by its last part: photos/cat.jpg is mentioned as cat.jpg."""
        base = " ".join(re.split(r"[\\/]", name or "")[-1].split())
        ending = ENDING.search(base)
        stem = base[:ending.start()] if ending else base
        if ending:
            self._put(self.whole, base, owner)
        if len(_plain(stem)) >= 3 or len(stem) == 2 and WIDE.fullmatch(stem):
            self._put(self.stems, stem, owner)

    @staticmethod
    def _put(names, name, owner):
        names.setdefault(_plain(name), [name, set()])[1].add(owner)

    @staticmethod
    def _found(text, ends, names, starts=STARTS, taken=()):
        """[(where it starts, where it ends)] for the names in a text. `ends` has the places where one may end, in
        order, each with the lengths to try there, longest first. A name that is only part of a longer one (photo
        in "photo album"), or of what is `taken`, isn't one."""
        found = []
        for end, lengths in ends:
            for length in lengths:
                start = end - length
                if start >= 0 and text[start:end] in names and starts.match(text, start):
                    while found and found[-1][0] >= start:
                        found.pop()
                    found.append((start, end))
                    break
        return [(start, end) for start, end in found if not any(first <= start and end <= last for first, last in taken)]

    def mentions(self, number, texts):
        """What the file with this number mentions, in the order found, whole names first. A file doesn't mention
        itself, and one mentioned by its whole name isn't listed again for its name without the ending."""
        whole, stems = {}, {}   # {a name found: where it was first}
        for where, text, short in texts:
            text, note = _plain(text), where != OWN_TEXT
            ends = [(match.end(), self.lengths[match[1]]) for match in self.endings.finditer(text)
                    if note or ENDS.match(text, match.end())] if self.endings else []
            taken = self._found(text, ends, self.whole, NOTE_STARTS if note else STARTS)
            whole.update({text[start:end]: where for start, end in taken if text[start:end] not in whole})
            if short:
                ends = [(match.end(), self.stem_lengths) for match in ENDS.finditer(text)]
                for start, end in self._found(text, ends, self.stems, taken=taken):
                    stems.setdefault(text[start:end], where)
        mentions, told = [], set()
        for found, names, is_whole in ((whole, self.whole, True), (stems, self.stems, False)):
            for name, where in found.items():
                written, owners = names[name]
                owners = {owner for owner in owners if owner[0] != number} - (set() if is_whole else told)
                if owners:
                    mentions.append({"name": written, "whole": is_whole,
                                     "files": sorted(owner for owner, locked in owners if locked is None),
                                     "locked_in": sorted({owner for owner, locked in owners if locked is not None}),
                                     "where": where})
                    told |= owners if is_whole else set()
        return mentions
