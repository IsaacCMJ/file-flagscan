"""The no-argument mode (Step 35): typed alone, flagscan asks for what it needs.

First the flag prefix, then a file (dragging a file into the window types its path) or text (pasted).
Each answer becomes the command a person would have typed, run by the command line's own main(), so a
scan here is exactly a scan there. Then it asks for the next file or text, with the same prefix, until an
empty line. Options typed with flagscan apply to every scan (`flagscan --save`). Only a person at a
keyboard is asked: piped input gets the usual error, as no one is there to answer.
"""
import os
import shlex
import sys

ASK_PREFIX = "Flag prefix (the part before the braces: hkcert26 for hkcert26{...}): "
ASK_FIRST = "Drag a file into this window, or paste text, then press Enter (an empty line stops):\n> "
ASK_NEXT = "\nNext file or text (an empty line stops):\n> "
NOT_A_FILE = "not a file: scanning it as text"
QUOTES = "\"'"   # dragging puts a path with spaces in "..." (Windows) or '...' (WSL)


def at_keyboard(stream=None):
    """True when a person can answer: the input is a terminal, not a pipe or a file."""
    stream = sys.stdin if stream is None else stream
    try:
        return stream is not None and stream.isatty()
    except (AttributeError, ValueError):   # no stream, or a closed one
        return False


def unquoted(text):
    """A path without the quotes dragging put round it."""
    if len(text) >= 2 and text[0] == text[-1] and text[0] in QUOTES:
        return text[1:-1]
    return text


def understood(line):
    """What an answer to the second question names: ("files", [paths]) when it is only files, dragged in
    one or several at a time; ("folder", path) when it names a folder; else ("text", the line without the
    spaces at its ends). A path typed without quotes is taken whole, spaces and all."""
    whole = unquoted(line.strip())
    try:
        parts = [unquoted(part) for part in shlex.split(line, posix=False)]   # posix=False keeps C:\ as typed
    except ValueError:   # a quote without its pair: text, not paths
        parts = []
    for paths in ([whole], parts):
        if paths and all(os.path.isfile(path) or os.path.isdir(path) for path in paths):
            folders = [path for path in paths if os.path.isdir(path)]
            return ("folder", folders[0]) if folders else ("files", paths)
    return "text", line.strip()


def ask(options, scan, prefix_problem):
    """Ask, scan, ask again, until an empty line. Returns the exit code.

    `options` are the options typed with flagscan (it was given no prefix and no files); `scan(argv)` runs
    one scan the way the command line does; `prefix_problem(prefix)` says what is wrong with a prefix, or
    gives None when it can be used.
    """
    try:
        prefix = _prefix(prefix_problem)
        question = ASK_FIRST
        while prefix:
            line = input(question)
            if not line.strip():
                break
            kind, found = understood(line)
            if kind == "folder":
                print(f"{found} is a folder: drag in the files inside it")
                continue
            if kind == "files":   # a name starting with - would be read as an option
                scan([prefix, *(os.path.join(".", path) if path.startswith("-") else path for path in found), *options])
            else:
                print(NOT_A_FILE)
                scan([prefix, f"--text={found}", *options])
            question = ASK_NEXT
    except EOFError:   # the input ended: Ctrl+Z then Enter on Windows, Ctrl+D in WSL
        print()
    except KeyboardInterrupt:   # Ctrl+C
        print()
        return 130
    return 0


def _prefix(problem):
    """The flag prefix typed, asked again until it can be used; "" when the answer is empty (stop)."""
    while True:
        prefix = input(ASK_PREFIX).strip()
        said = problem(prefix) if prefix else None
        if said is None:
            return prefix
        print(said)
