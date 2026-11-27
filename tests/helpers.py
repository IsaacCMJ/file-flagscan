"""Shared by the tests: builds the samples once and runs the tool the way the command line does."""
import contextlib
import io
import tempfile
from pathlib import Path

import make_samples
from toolkit import cli

_folder = tempfile.TemporaryDirectory(prefix="flagscan-samples-")
SAMPLES = make_samples.build(_folder.name)  # a fresh copy for every test run, removed afterwards

try:
    import PIL  # noqa: F401  (only checking that it is installed)
    HAS_PILLOW = True
except ImportError:
    HAS_PILLOW = False

INSTALLED = {"Pillow": HAS_PILLOW}


def usable(samples):
    """The samples whose answer this machine can produce: a sample that needs Pillow is left
    out when Pillow isn't installed, so the suite still passes there (its own tests are skipped)."""
    return [s for s in samples if not s.needs or INSTALLED.get(s.needs, False)]


def sample(name):
    return str(Path(SAMPLES) / name)


def run(*args):
    """Run flagscan with these arguments. Returns (exit code, what it printed, its error text)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(arg) for arg in args])
    return code, out.getvalue(), err.getvalue()


def blocks(output):
    """Split a report into {file name: that file's block of text}.

    A block starts at a line that begins with "[" (the file's name) and takes in every indented
    line and blank line after it. The next unindented line (another block, or the summary) ends it.
    """
    result, name, lines = {}, None, []
    for line in output.splitlines() + ["end"]:
        if name is not None and (not line or line.startswith(" ")):
            lines.append(line)
            continue
        if name is not None:
            result[name] = "\n".join(lines).rstrip("\n")
            name = None
        if line.startswith("[") and "]" in line:
            name, lines = Path(line[1:line.index("]")]).name, [line]
    return result
