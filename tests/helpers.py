"""Shared by the tests: builds the samples once and runs the tool the way the command line does."""
import contextlib
import io
import tempfile
from pathlib import Path

import make_samples
from toolkit import cli

_folder = tempfile.TemporaryDirectory(prefix="flagscan-samples-")
SAMPLES = make_samples.build(_folder.name)  # a fresh copy for every test run, removed afterwards


def sample(name):
    return str(Path(SAMPLES) / name)


def run(*args):
    """Run flagscan with these arguments. Returns (exit code, what it printed, its error text)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(arg) for arg in args])
    return code, out.getvalue(), err.getvalue()


def blocks(output):
    """Split a report into {file name: that file's block of text}."""
    result = {}
    for block in output.split("\n\n"):
        if block.startswith("["):
            header = block.splitlines()[0]
            result[Path(header[1:header.index("]")]).name] = block
    return result
