"""Shared by the tests: builds the samples once and runs the tool the way the command line does."""
import contextlib
import hashlib
import io
import sys
import tempfile
from pathlib import Path
from unittest import mock

import make_samples
from toolkit import asking, cli, tools
from toolkit.config import load_config

_folder = tempfile.TemporaryDirectory(prefix="flagscan-samples-")
SAMPLES = make_samples.build(_folder.name)  # a fresh copy for every test run, removed afterwards

try:
    import PIL  # noqa: F401  (only checking that it is installed)
    HAS_PILLOW = True
except ImportError:
    HAS_PILLOW = False

INSTALLED = {"Pillow": HAS_PILLOW, **{name: tools.locate_all().get(name) is not None
                                    for name in ("steghide", "exiftool", "binwalk", "pngcheck", "zsteg")},
             "sleuthkit": all(tools.locate_all().get(name) for name in ("mmls", "fls", "icat")),
             "tshark": tools.locate_all().get("tshark") is not None}
# the tools whose answers the tests remember: each gives the same answer for the same file every time
REMEMBERED = ("steghide", "exiftool", "binwalk", "mmls", "fls", "icat", "pngcheck", "zsteg", "tshark")


def _remembering(run):
    """tools.run, except that a run of steghide, exiftool, binwalk, Sleuth Kit, pngcheck, zsteg or tshark made
    before with the same arguments and the same file contents gives its answer again without starting the program. The
    suite scans the same samples many times (295 steghide runs, only 43 of them different), and
    from Windows each start costs a third of a second (exiftool) to a second and a half (binwalk).
    Every different run still reaches the real program once. A run in a shared place (Step 36) is
    known by the place's files; a remembered answer never makes the place's folder."""
    answers = {}

    def remembered(name, args, files=None, seconds=tools.DEFAULT_SECONDS, place=None):
        if name not in REMEMBERED:
            return run(name, args, files, seconds, place=place)
        given = place.fingerprint if place is not None else \
            tuple(sorted((file_name, hashlib.sha1(data).digest()) for file_name, data in (files or {}).items()))
        key = (tools.locate_all().get(name), tuple(args), given)   # where it is: a test may make it look missing
        if key in answers:
            return answers[key]
        result = run(name, args, files, seconds, place=place)
        if result.ran and not result.timed_out and result.code is not None:   # never remember a hiccup
            answers[key] = result
        return result

    return remembered


def _remembering_each(run_each):
    """The same for tools.run_each (icat on a disk image's files, Step 36)."""
    answers = {}

    def remembered(name, args, items, place, seconds=tools.DEFAULT_SECONDS):
        if name not in REMEMBERED:
            return run_each(name, args, items, place, seconds)
        key = (tools.locate_all().get(name), tuple(args), tuple(items), place.fingerprint)
        if key in answers:
            return answers[key]
        result = run_each(name, args, items, place, seconds)
        if result.ran and not result.timed_out and result.code is not None:
            answers[key] = result
        return result

    return remembered


tools.run = _remembering(tools.run)   # for every test; a test that stands in a fake replaces it for a while
tools.run_each = _remembering_each(tools.run_each)


def usable(samples):
    """The samples whose answer this machine can produce: a sample that needs Pillow (or steghide)
    is left out when it isn't installed, so the suite still passes there (its own tests are skipped)."""
    return [s for s in samples if not s.needs or INSTALLED.get(s.needs, False)]


def sample(name):
    return str(Path(SAMPLES) / name)


class Keyboard(io.StringIO):
    """Lines a person types: input() reads them one at a time, and flagscan sees a terminal (Step 35)."""

    def __init__(self, lines):
        super().__init__("".join(f"{line}\n" for line in lines))

    def isatty(self):
        return True


# The clue round's tries in a test that scans many samples together but isn't about the round (Step 49b): each new
# try starts steghide, which takes about half a second from Windows, and there would be 100 (500 in a full scan)
FEW_TRIES = 5


def _config_with(clue_tries):
    """load_config, except that the clue round makes at most this many tries in a run, whatever the profile."""
    def load():
        config = load_config()
        for limits in (config["limits"], config["limits"]["full"]):
            limits["clue_tries"] = clue_tries
        return config
    return load


def run(*args, keyboard=None, clue_tries=None):
    """Run flagscan with these arguments. Returns (exit code, what it printed, its error text).

    No one is at the keyboard, so flagscan typed alone never waits for an answer (Step 35), whatever runs
    the suite; the input itself is left alone, for the tests that put in their own. With `keyboard` (the
    lines a person types), a terminal holding those lines is the input, for Step 35's questions.
    `clue_tries`, if given, is that limit in place of the one in flagscan.toml (see FEW_TRIES)."""
    out, err = io.StringIO(), io.StringIO()
    if keyboard is None:
        stand_in = mock.patch.object(asking, "at_keyboard", lambda stream=None: False)
    else:
        stand_in = mock.patch.object(sys, "stdin", Keyboard(keyboard))
    config = contextlib.nullcontext()
    if clue_tries is not None:
        config = mock.patch.object(cli, "load_config", _config_with(clue_tries))
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), stand_in, config:
        code = cli.main([str(arg) for arg in args])
    return code, out.getvalue(), err.getvalue()


LINKS = "Links: "   # how the lines of the Links section start (Step 49)


def blocks(output, links=False):
    """Split a report into {file name: that file's block of text}.

    A block starts at a line that begins with "[" (the file's name) and takes in every indented
    line and blank line after it. The next unindented line (another block, or the summary) ends it.
    The Links section (Step 49: the clue round, after the last file) is left out, as it shows a picture
    a second time; with `links`, only its blocks are given.
    """
    every = output.splitlines()
    start = next((number for number, line in enumerate(every) if line.startswith(LINKS)), len(every))
    result, name, lines = {}, None, []
    for line in (every[start:] if links else every[:start]) + ["end"]:
        if name is not None and (not line or line.startswith(" ")):
            lines.append(line)
            continue
        if name is not None:
            result[name] = "\n".join(lines).rstrip("\n")
            name = None
        if line.startswith("[") and "]" in line:
            name, lines = Path(line[1:line.index("]")]).name, [line]
    return result
