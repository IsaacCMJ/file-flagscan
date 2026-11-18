"""The command line: turns what was typed into a flag prefix and a list of files."""
import argparse
import os
import re
import sys

from .advisor import RULES
from .checks import load_checks
from .config import ConfigError, load_config
from .demo import demo_findings
from .engine import SequenceError, profiles, scan
from .model import Context, Finding, Kind, Target
from .report import TerminalReporter

USAGE = """\
usage:   python flagscan.py <flag prefix> <file> [more files]
example: python flagscan.py hkcert26 chall.png notes.txt
         python flagscan.py hkcert26 chall.png --profile full
         python flagscan.py hkcert26 --text 'aGtjZXJ0MjZ7...'     scans text you paste, no file needed
         python flagscan.py --list        shows every check and next-move rule

The flag prefix is the part of a flag before the braces: for hkcert26{...} type hkcert26."""

# Letters, digits, _ and -. No braces: PowerShell reads {...} as its own syntax and stops
# with an error before Python even starts, so the prefix alone is what gets typed.
PREFIX = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")


class InputError(Exception):
    """What was typed can't be used. The message says what is wrong."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse's own complaints, such as an unknown option
        raise InputError(message)


def check_input(prefix, files, text=None):
    """Raise InputError unless there is a usable flag prefix and every file exists."""
    if prefix is None:
        raise InputError("nothing was given")
    if "{" in prefix or "}" in prefix:
        bare = prefix.split("{")[0]
        hint = f": {bare}" if PREFIX.fullmatch(bare) else ""
        raise InputError(f"type the flag prefix without the braces{hint}")
    if os.path.isfile(prefix):
        raise InputError(f"the flag prefix is missing ({prefix} is a file, and the prefix comes first)")
    if not PREFIX.fullmatch(prefix):
        raise InputError(f"{prefix} can't be a flag prefix (use letters, digits, _ and - only)")
    if not files and text is None:
        raise InputError("no files were given")
    if text is not None and not text.strip():
        raise InputError("--text was given nothing to look at")
    folders = [path for path in files if os.path.isdir(path)]
    if folders:
        raise InputError("these are folders, not files: " + ", ".join(folders))
    missing = [path for path in files if not os.path.isfile(path)]
    if missing:
        raise InputError("no such file: " + ", ".join(missing))


def list_checks():
    checks = load_checks()
    width = max(len(name) for name in checks)
    print(f"{len(checks)} checks:")
    for name in sorted(checks):
        item = checks[name]
        types = ", ".join(item.types) or "any file"
        needs = f"  (needs {', '.join(item.needs)})" if item.needs else ""
        print(f"  {name.ljust(width)}  {item.speed}  {types}  {item.about}{needs}")
    width = max(len(item.name) for item in RULES)
    print()
    print(f"{len(RULES)} next-move rules, applied in this order:")
    for item in RULES:
        print(f"  {item.name.ljust(width)}  {item.about}")


def save_found_files(findings, folder):
    """Write to disk whatever the checks marked as worth saving, beside the file being scanned.

    Checks never write files themselves. A check hands back the data with a file name (save_as),
    and this is the one place that does the writing. Each save is added to the findings as a note.
    """
    for finding in list(findings):
        if not finding.save_as or finding.data is None:
            continue
        destination = os.path.join(folder, os.path.basename(finding.save_as))
        try:
            with open(destination, "wb") as handle:
                handle.write(finding.data.data)
            findings.append(Finding(Kind.NOTE, f"saved: {destination}", check="save"))
        except OSError as problem:
            findings.append(Finding(Kind.WARNING, f"could not save {destination}: {problem.strerror}", check="save"))
    return findings


def main(argv=None):
    parser = _Parser(prog="flagscan.py", add_help=False)
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("--demo", action="store_true")  # show one hand-made finding of each kind
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--profile", default="quick")
    parser.add_argument("--text")
    parser.add_argument("prefix", nargs="?")
    parser.add_argument("files", nargs="*")
    try:
        args = parser.parse_args(argv)
        if args.help:
            print(USAGE)
            return 0
        if args.list:
            list_checks()
            return 0
        check_input(args.prefix, args.files, args.text)
    except InputError as problem:
        print(f"error: {problem}\n\n{USAGE}", file=sys.stderr)
        return 2
    try:
        context = Context(prefix=args.prefix, config=load_config())
        if args.profile not in profiles(context.config):
            known = ", ".join(profiles(context.config)) or "none"
            raise SequenceError(f"the config has no profile called {args.profile} (it has: {known})")
    except (ConfigError, SequenceError) as problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2

    checks = load_checks()
    reporter = TerminalReporter()
    reporter.start(args.prefix)
    for path in args.files:
        try:
            with open(path, "rb") as handle:
                target = Target(name=path, data=handle.read())
        except OSError as problem:
            unread = Finding(Kind.WARNING, f"could not read the file: {problem.strerror}")
            reporter.file(Target(name=path, data=b""), [unread])
            continue
        if args.demo:
            reporter.file(target, demo_findings(target, args.prefix))
            continue
        for examined, findings in scan(target, context, checks, args.profile):
            reporter.file(examined, save_found_files(findings, os.path.dirname(path)))
    if args.text is not None:
        typed = Target(name="text you typed", data=args.text.encode("utf-8"))
        for examined, findings in scan(typed, context, checks, args.profile):
            reporter.file(examined, save_found_files(findings, ""))
    reporter.summary()
    return 0
