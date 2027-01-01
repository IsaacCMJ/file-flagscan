"""Save and export (Step 34): --save keeps the files a scan found inside, and --json writes the
report as data.

    python flagscan.py academy chall.zip --save --json report.json

--save puts every file found inside a file given, at any depth, into one folder beside it named
after it (chall_extracted for chall.zip), side by side. A zip's or a disk's own folders are kept
(photos\\secret.txt), a name used twice gets a number (flag (1).txt), and a name that would climb out
of the folder (..\\..\\x) is refused with a warning. Nothing is written over: a folder that is already
there gets a number (chall_extracted (1)). What some checks save in every scan (a repaired copy, a
JPEG thumbnail, steghide's file, a disk's deleted files) stays where they put it and isn't saved
twice. Without --save, the last line says how many files stayed in memory.

--json writes everything the screen shows, as data: for each file its name, size, SHA-256, type,
what it was found inside, each step with its outcome, each finding, the next actions and where it
was saved; then every flag, what the clue round opened (Step 49), and each file's footprint, a line
each (Step 50: the traces it carries, which the screen doesn't show; see toolkit/footprint.py). It never
writes over a file either (report (1).json).
"""
import hashlib
import json
import os

from .checks.disk_image import DEVICE, UNSAFE   # the names Windows refuses, as the disk check's copies avoid them
from .convert import free_name
from .filetype import identify
from .model import Finding, Kind
from .report import listed, said_by

FOLDER_ENDING = "_extracted"
PART_LENGTH = 100   # at most this many characters in each folder or file name, as for a disk's copies


def _plural(count, word):
    return f"{count:,} {word}" if count == 1 else f"{count:,} {word}s"


def folder_for(path):
    """Where --save puts what was found inside the file at `path`: chall_extracted beside chall.zip."""
    name = os.path.basename(path)
    stem = name.rsplit(".", 1)[0] or name
    return os.path.join(os.path.dirname(path), stem + FOLDER_ENDING)


def free_folder(path):
    """`path`, or when that is taken, the first of `path (1)`, `path (2)`... that isn't. (free_name
    would number chall.tar_extracted as chall (1).tar_extracted.)"""
    if not os.path.exists(path):
        return path
    number = 1
    while os.path.exists(f"{path} ({number})"):
        number += 1
    return f"{path} ({number})"


def safe_parts(name):
    """The folders and the file name to save a found file called `name` under, each one safe on
    Windows; None when the name climbs out of its folder (a part that is ..). Both / and \\ split
    folders, and a part left empty (a leading /, or a "." of its own) is dropped."""
    raw = name.replace("\\", "/").split("/")
    if any(part.strip() == ".." for part in raw):
        return None
    parts = []
    for part in raw:
        part = UNSAFE.sub("_", part).rstrip(" .")[:PART_LENGTH].rstrip(" .")   # Windows drops a name's last dots
        if part:
            parts.append("_" + part if DEVICE.fullmatch(part) else part)
    return parts or ["_"]


def numbered(path, number):
    """`path` with a number before its ending: flag (1).txt."""
    stem, extension = os.path.splitext(path)
    return f"{stem} ({number}){extension}"


class Saver:
    """Saves the files found inside each file given (with --save), or only counts them (without).

    The command line tells it which file is being scanned (start), what the checks themselves saved
    beside it (remember), and hands it each target the scan yields (save). Files the scan found more
    than once arrive once: the engine examines the same bytes only once."""

    def __init__(self, write):
        self.write = write
        self.beside = {}      # SHA-1 of each file the checks already saved beside a file given -> its path
        self.made = []        # [folder, how many files went in], in the order the folders were made
        self.inside = 0       # every file found inside, over the whole run
        self.to_save = 0      # those not saved beside a file already: what --save keeps
        self.last = {}        # each file given -> where its folder stood when its scan ended (Step 49)
        self.path = self.wanted = self.folder = self.entry = None
        self.used = set()

    def start(self, path, again=False):
        """A new file given: what is found inside it goes in a folder of its own, made when needed. `again`:
        the clue round going back to a file given (Step 49), whose files go on in the folder its scan made."""
        self._keep()
        self.path = path
        if again and path in self.last:
            self.wanted, self.folder, self.used, self.entry = self.last[path]
        else:
            self.wanted, self.folder, self.used, self.entry = folder_for(path), None, set(), None

    def remember(self, written):
        """Files the checks' own saving just wrote ({SHA-1: path}): not saved a second time."""
        self.beside.update(written)

    def save(self, target):
        """Keep a file found inside. Returns (the path it is saved at, or None; findings for its block)."""
        if target.depth == 0:
            return None, []
        self.inside += 1
        already = self.beside.get(hashlib.sha1(target.data).digest())
        if already:
            return already, []
        self.to_save += 1
        if not self.write:
            return None, []
        parts = safe_parts(target.name)
        if parts is None:
            return None, [Finding(Kind.WARNING, f"not saved: {target.name} would land outside the folder",
                                  check="save")]
        try:
            if self.folder is None:
                self.folder = free_folder(self.wanted)
                os.makedirs(self.folder)
                self.entry = [self.folder, 0]
                self.made.append(self.entry)
            path = self._free(os.path.join(self.folder, *parts))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "xb") as handle:   # x: never over a file, even one made a moment ago
                handle.write(target.data)
        except OSError as problem:
            return None, [Finding(Kind.WARNING, f"could not save {target.name}: {problem.strerror}", check="save")]
        self.entry[1] += 1
        return path, []

    def _free(self, path):
        """The path, numbered when this folder already holds that name (Windows doesn't tell Flag.txt
        from flag.txt, so neither does this)."""
        number, wanted = 0, path
        while os.path.normcase(path).lower() in self.used or os.path.exists(path):
            number += 1
            path = numbered(wanted, number)
        self.used.add(os.path.normcase(path).lower())
        return path

    def _keep(self):
        if self.path is not None:
            self.last[self.path] = (self.wanted, self.folder, self.used, self.entry)

    def lines(self):
        """The lines for the end of the report."""
        made = [(folder, count) for folder, count in self.made if count]
        if not self.write:
            return [f"{_plural(self.to_save, 'file')} found inside: add --save to keep them"] if self.to_save else []
        if made:
            return [f"saved {_plural(count, 'file')} in {folder}{os.sep}" for folder, count in made]
        if self.to_save:   # every one failed: each block says why
            return ["nothing saved: see the warnings above"]
        if self.inside:
            return ["nothing more saved: the files found inside are saved beside the files scanned already"]
        return ["nothing saved: no file was found inside"]


def report_name(name):
    """The file --json writes: the name typed, with .json added when it doesn't end with it."""
    return name if name.lower().endswith(".json") else name + ".json"


class JsonReport:
    """Everything the screen shows, as data, written once the scan is done (--json)."""

    def __init__(self, prefix, profile, tools_line, warning=""):
        self.head = {"prefix": prefix, "profile": profile, "tools": tools_line,
                     "warnings": [warning] if warning else []}
        self.files, self.flags = [], []
        self.links = []   # what the clue round opened (Step 49): for each, the picture, the passphrase, where
                          # the clue came from, the hidden file, and the points it had and why (Step 51)
        self.closed = []  # what stayed closed and has files that stand out as near: those, with their points (Step 51)

    def add(self, target, findings, saved_as=None, in_links=False):
        """One block: the file's facts, its steps, what it lists and its next actions. `in_links` for a block of
        the Links section (Step 49): a picture shown again with what the clue round did to it, or a block of
        the hidden file it gave."""
        steps = [finding for finding in findings if finding.kind is Kind.STEP]
        shown = listed(findings, said_by(steps))
        _, kind = identify(target.data)
        self.files.append({
            "number": target.footprint.number if target.footprint is not None else None,   # its footprint's (Step 50)
            "name": target.name,
            "size": len(target.data),
            "sha256": hashlib.sha256(target.data).hexdigest(),
            "type": kind,
            "found_inside": target.origin or None,
            "depth": target.depth,
            "saved_as": saved_as,
            "steps": [{"step": step.message.partition(": ")[0], "outcome": step.message.partition(": ")[2],
                       "check": step.check} for step in steps],
            "findings": [{"kind": finding.kind.value, "text": finding.message, "check": finding.check,
                          "where": finding.where, "how": finding.how} for finding in shown],
            "next_actions": [finding.message for finding in findings if finding.kind is Kind.NEXT],
            "in_links": in_links,
        })
        for finding in shown:
            entry = {"flag": finding.message, "file": target.name}
            if finding.kind is Kind.FLAG and entry not in self.flags:
                self.flags.append(entry)

    def write(self, wanted, files_scanned, summary, footprints=()):
        """Write the report to `wanted`, or a numbered name beside it when that is taken. Returns the path."""
        path = free_name(wanted)
        document = {**self.head, "files_scanned": files_scanned, "summary": summary,
                    "flags": self.flags, "files": self.files, "links": self.links, "closed": self.closed,
                    "footprints": []}
        text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
        if footprints:   # a line each, so they can be read down the page, or taken out one by one
            lines = ",\n".join("    " + json.dumps(footprint, ensure_ascii=False) for footprint in footprints)
            text = text.removesuffix("[]\n}\n") + f"[\n{lines}\n  ]\n}}\n"
        with open(path, "xb") as handle:
            # a name read from a Linux disk can hold a byte that isn't UTF-8 (a lone surrogate here):
            # written as \udcxx, which is how JSON spells it
            handle.write(text.encode("utf-8", "backslashreplace"))
        return path
