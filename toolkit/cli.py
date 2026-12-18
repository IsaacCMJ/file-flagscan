"""The command line: turns what was typed into a flag prefix and a list of files."""
import argparse
import os
import re
import sys

from . import convert, encode, tools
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
         python flagscan.py hkcert26 chall.png --quiet     shows only the findings, not each step as it runs
         python flagscan.py hkcert26 photo.jpg --passphrase sunset     also tries this steghide passphrase
                                                         (give --passphrase again for more)
         python flagscan.py --list        shows every check and next-move rule
         python flagscan.py --tools       shows which outside tools (steghide, zsteg...) are installed

The flag prefix is the part of a flag before the braces: for hkcert26{...} type hkcert26.

converters (no flag prefix):
         python flagscan.py --pdf notes.pdf page1.png page2.png page10.png
                          puts pictures into one PDF, a page each, in name order (page2 before page10);
                          a folder (scans\\) or a wildcard ("scans\\*.jpg") works as well
         python flagscan.py --convert png photo.webp      saves a copy of the picture as photo.png
                          (png, jpg, bmp, gif, webp or tif)
         python flagscan.py --rebuild dump.txt     writes the file a hex dump or base64 text was made from
                          (dump.zip if it is a zip); - reads piped text, as in
                          Get-Clipboard | python flagscan.py --rebuild -
         python flagscan.py --encode "academy{"     shows the text in each encoding the decoders read"""

# Picture extensions: a --pdf name ending in one of these is a picture typed where the PDF's name goes
PICTURE_NAMES = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff")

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


def tools_line():
    """One line for the top of every scan: which outside tools were found, and where."""
    found = tools.locate_all()
    here = [name for name, location in found.items() if location and location.where == "this system"]
    in_wsl = [name for name, location in found.items() if location and location.where == "WSL"]
    missing = [name for name, location in found.items() if location is None]
    parts = ([", ".join(here) + " (this system)"] if here else []) + ([", ".join(in_wsl) + " (WSL)"] if in_wsl else [])
    line = "tools: " + ("; ".join(parts) or "none found")
    if missing:
        line += "; missing: " + ", ".join(missing)
    return line + "  (see --tools)"


def list_tools():
    found = tools.locate_all()
    width = max(len(tool.name) for tool in tools.TOOLS)
    places = "this system first, then inside WSL (Ubuntu)" if os.name == "nt" else "this system"
    print(f"{len(tools.TOOLS)} outside tools, looked for on {places}:")
    for tool in tools.TOOLS:
        location = found[tool.name]
        status = f"found ({location.where})" if location else "missing"
        print(f"  {tool.name.ljust(width)}  {status.ljust(19)}  {tool.about}")
        if location is None:
            print(f"  {' ' * width}  {' ' * 19}  to install it in Ubuntu: {tool.install}")
    count = sum(1 for location in found.values() if location)
    print(f"\n{count} found, {len(found) - count} missing")


PICTURE_ENDINGS = (".png", ".jpg", ".jpeg", ".gif", ".bmp")


def _inside(folder, name):
    """The path to save `name` at, inside `folder`. None if the name would lead outside it
    (a name such as ../../x.png), whatever a file inside a challenge happened to be called."""
    base = os.path.abspath(folder or ".")
    if os.path.commonpath([base, os.path.abspath(os.path.join(base, name))]) != base:
        return None
    return os.path.join(folder, os.path.normpath(name))


def save_found_files(findings, folder):
    """Write to disk whatever the checks handed back to save, beside the file being scanned.

    Checks never write files themselves; this is the one place that does. Two kinds of finding
    carry a file. Any other finding marked worth saving (a repaired copy, which is also scanned; a
    disk image's timeline, which is not) gets a "saved:" note of its own. A saved file (Kind.SAVED, such as a bit-plane picture) is written
    but not listed one by one: each folder they went into gets a single line instead.
    """
    kept, saved_in = [], {}
    for finding in findings:
        if finding.kind is Kind.SAVED:
            destination = _inside(folder, finding.save_as)
            if destination is None:
                kept.append(Finding(Kind.WARNING, f"not saved: {finding.save_as} would land outside the folder",
                                    check="save"))
                continue
            try:
                os.makedirs(os.path.dirname(destination) or ".", exist_ok=True)
                with open(destination, "wb") as handle:
                    handle.write(finding.data.data)
                saved_in.setdefault(os.path.dirname(destination), []).append(destination)
            except OSError as problem:
                kept.append(Finding(Kind.WARNING, f"could not save {destination}: {problem.strerror}", check="save"))
            continue
        kept.append(finding)
        if finding.save_as and finding.data is not None:
            destination = os.path.join(folder, os.path.basename(finding.save_as))
            try:
                with open(destination, "wb") as handle:
                    handle.write(finding.data.data)
                kept.append(Finding(Kind.NOTE, f"saved: {destination}", check="save"))
            except OSError as problem:
                kept.append(Finding(Kind.WARNING, f"could not save {destination}: {problem.strerror}", check="save"))
    for where, files in saved_in.items():
        noun = "picture" if all(name.lower().endswith(PICTURE_ENDINGS) for name in files) else "file"
        noun += "" if len(files) == 1 else "s"
        kept.append(Finding(Kind.NOTE, f"saved {len(files)} {noun} in {where or '.'}", check="save"))
    return kept


def run_converter(args):
    """--pdf or --convert (Step 31), --rebuild or --encode (Step 32). A converter takes no flag prefix,
    so the first word is a file like the rest."""
    chosen = [name for name, value in (("--pdf", args.pdf), ("--convert", args.convert),
                                       ("--rebuild", args.rebuild or None), ("--encode", args.encode))
              if value is not None]
    if len(chosen) > 1:
        raise InputError(f"use one converter at a time, not {' and '.join(chosen)}")
    if args.text is not None:
        raise InputError("--text is for scanning: the converters take files"
                         + (" (--rebuild - reads piped text)" if args.rebuild else ""))
    if args.pdf is not None and (not args.pdf.strip() or args.pdf.lower().endswith(PICTURE_NAMES)):
        raise InputError("--pdf takes the PDF's name first: --pdf notes.pdf page1.png page2.png")
    items = ([args.prefix] if args.prefix else []) + args.files
    if args.encode is not None:
        if items:
            raise InputError(f'--encode takes one text: put it in quotes, as in --encode "{args.encode} {items[0]}"')
        if not args.encode:
            raise InputError("--encode was given nothing to encode")
        return encode.show(args.encode)
    if not items:
        raise InputError("no dumps were given: --rebuild dump.txt, or - for piped text" if args.rebuild
                         else "no pictures were given")
    try:
        if args.rebuild:
            return convert.rebuild(items)
        if args.pdf is not None:
            return convert.make_pdf(items, args.pdf)
        return convert.change_format(args.convert, items)
    except convert.ConvertError as problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2


def main(argv=None):
    parser = _Parser(prog="flagscan.py", add_help=False)
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("--demo", action="store_true")  # show one hand-made finding of each kind
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--tools", action="store_true")
    parser.add_argument("--profile", default="quick")
    parser.add_argument("--text")
    parser.add_argument("-q", "--quiet", action="store_true")  # no step-by-step progress lines
    parser.add_argument("--passphrase", action="append", default=[])  # may be given again for more
    parser.add_argument("--pdf")       # converters (Step 31): the PDF to make from the pictures given
    parser.add_argument("--convert")   # or the format to save each picture again in
    parser.add_argument("--rebuild", action="store_true")   # Step 32: dumps back into files
    parser.add_argument("--encode")    # or a text in each encoding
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
        if args.tools:
            list_tools()
            return 0
        if args.pdf is not None or args.convert is not None or args.rebuild or args.encode is not None:
            return run_converter(args)
        check_input(args.prefix, args.files, args.text)
    except InputError as problem:
        print(f"error: {problem}\n\n{USAGE}", file=sys.stderr)
        return 2
    try:
        context = Context(prefix=args.prefix, config=load_config(), passphrases=tuple(args.passphrase))
        if args.profile not in profiles(context.config):
            known = ", ".join(profiles(context.config)) or "none"
            raise SequenceError(f"the config has no profile called {args.profile} (it has: {known})")
    except (ConfigError, SequenceError) as problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2

    checks = load_checks()
    reporter = TerminalReporter(show_steps=not args.quiet)
    reporter.start(args.prefix, tools_line())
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
        for examined, findings in scan(target, context, checks, args.profile, progress=reporter):
            reporter.file(examined, save_found_files(findings, os.path.dirname(path)))
    if args.text is not None:
        typed = Target(name="text you typed", data=args.text.encode("utf-8"))
        for examined, findings in scan(typed, context, checks, args.profile, progress=reporter):
            reporter.file(examined, save_found_files(findings, ""))
    reporter.summary()
    return 0
