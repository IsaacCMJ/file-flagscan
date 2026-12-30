"""The command line: turns what was typed into a flag prefix and a list of files."""
import argparse
import hashlib
import os
import re
import sys
from dataclasses import replace

from . import asking, convert, encode, export, links, tools
from .advisor import RULES
from .checks import load_checks
from .config import ConfigError, load_config
from .demo import demo_findings
from .engine import SequenceError, choose_tools, profile_limits, profiles, scan
from .footprint import Footprints
from .model import Context, Finding, Kind, Target, Time
from .nearness import points_from
from .report import TerminalReporter

USAGE = """\
usage:   python flagscan.py <flag prefix> <file> [more files]
example: python flagscan.py hkcert26 chall.png notes.txt
         python flagscan.py hkcert26 chall.png --brief     a first look in seconds: flagscan's own quick checks,
                          no outside tool, smaller limits
         python flagscan.py hkcert26 chall.png --detailed     every check and bigger limits: every file inside
                          is followed (the same as --profile full); slow
         python flagscan.py hkcert26 --text 'aGtjZXJ0MjZ7...'     scans text you paste, no file needed
         python flagscan.py     with nothing after it, asks for the flag prefix, then for a file (drag it
                          into the window) or text, one after another until an empty line
         python flagscan.py hkcert26 chall.png --quiet     shows only the findings, not each step as it runs
         python flagscan.py hkcert26 photo.jpg --passphrase sunset     also tries this steghide passphrase
                                                         (give --passphrase again for more)
         python flagscan.py hkcert26 chall.zip --save     also saves every file found inside, in chall_extracted\\
         python flagscan.py hkcert26 chall.zip --json report.json     also writes the report as data (JSON)
         python flagscan.py hkcert26 chall.png --no-tools     uses no outside tool: only flagscan's own checks
         python flagscan.py hkcert26 chall.png --binwalk --zsteg     uses only the outside tools named
                          (--steghide --zsteg --pngcheck --exiftool --binwalk --sleuthkit --tshark)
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


def prefix_problem(prefix):
    """What is wrong with a flag prefix, or None when it can be used (Step 35's questions ask again)."""
    if "{" in prefix or "}" in prefix:
        bare = prefix.split("{")[0]
        hint = f": {bare}" if PREFIX.fullmatch(bare) else ""
        return f"type the flag prefix without the braces{hint}"
    if os.path.isfile(prefix):
        return f"the flag prefix is missing ({prefix} is a file, and the prefix comes first)"
    if not PREFIX.fullmatch(prefix):
        return f"{prefix} can't be a flag prefix (use letters, digits, _ and - only)"
    return None


def check_input(prefix, files, text=None):
    """Raise InputError unless there is a usable flag prefix and every file exists."""
    if prefix is None:
        raise InputError("nothing was given")
    problem = prefix_problem(prefix)
    if problem:
        raise InputError(problem)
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


TYPED = "text you typed"   # the name --text's block gets


def check_report_name(name):
    """The file --json should write, or InputError: checked before the scan, not after a long one."""
    if not name.strip():
        raise InputError("--json takes the report's name: --json report.json")
    if os.path.isfile(name) and not name.lower().endswith(".json"):
        raise InputError(f"--json takes the report's name first, and {name} is a file: --json report.json {name}")
    wanted = export.report_name(name)
    if os.path.isdir(wanted):
        raise InputError(f"--json takes a file name, and {wanted} is a folder")
    folder = os.path.dirname(wanted)
    if folder and not os.path.isdir(folder):
        raise InputError(f"--json: no such folder: {folder}")
    return wanted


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


def tools_line(picked=None, why="--no-tools"):
    """One line for the top of every scan: which outside tools were found, and where. With tools picked
    (Step 34b), only theirs, then the others as off for this scan; --no-tools (or --brief, Step 38)
    doesn't look for any."""
    if picked is not None and not picked:
        return f"tools: off for this scan ({why})"
    found = tools.locate_all()
    if picked is not None:
        used = {program for choice in picked for program in tools.CHOICES[choice]}
        found = {name: location for name, location in found.items() if name in used}
    here = [name for name, location in found.items() if location and location.where == "this system"]
    in_wsl = [name for name, location in found.items() if location and location.where == "WSL"]
    missing = [name for name, location in found.items() if location is None]
    parts = ([", ".join(here) + " (this system)"] if here else []) + ([", ".join(in_wsl) + " (WSL)"] if in_wsl else [])
    line = "tools: " + ("; ".join(parts) or "none found")
    if missing:
        line += "; missing: " + ", ".join(missing)
    off = [choice for choice in tools.CHOICES if picked is not None and choice not in picked]
    if off:
        line += "; off for this scan: " + ", ".join(off)
    return line + "  (see --tools)"


def tool_options(args):
    """The tool options typed (Step 34b), the way they are typed: --no-tools, then the tools named."""
    return (["--no-tools"] if args.no_tools else []) + [f"--{choice}" for choice in tools.CHOICES
                                                         if getattr(args, choice)]


def picked_tools(args):
    """The outside tools a scan may use (Step 34b): None when no tool option was typed (each tool its profile
    lists), else the names picked: the tools named, or none for --no-tools alone. A brief scan (Step 38,
    --brief or --profile brief) uses none unless some are named, as with --no-tools."""
    if not tool_options(args):
        return set() if args.profile == "brief" else None
    return {choice for choice in tools.CHOICES if getattr(args, choice)}


# What a scan of each kind says at the top, and a brief one at the end too (Step 38). The usual scan says nothing.
SCAN_LINES = {
    "brief": "brief scan: flagscan's own quick checks, no outside tool, smaller limits",
    "full": "detailed scan: every check, bigger limits, every file inside followed: this can take a while",
}
BRIEF_END = "that was a brief scan: leave out --brief for the usual one, or use --detailed to look at everything"


def chosen_profile(args):
    """The profile a scan uses (Step 38): brief for --brief, full for --detailed, the one named by
    --profile, else quick. More than one of them is an error."""
    typed = [option for option, given in (("--brief", args.brief), ("--detailed", args.detailed),
                                          ("--profile", args.profile is not None)) if given]
    if len(typed) > 1:
        raise InputError(f"use one of --brief, --detailed and --profile, not {' and '.join(typed)}")
    return "brief" if args.brief else "full" if args.detailed else args.profile or "quick"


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


def save_found_files(findings, folder, written=None):
    """Write to disk whatever the checks handed back to save, beside the file being scanned.

    Checks never write files themselves; this is the one place that does. Two kinds of finding
    carry a file. Any other finding marked worth saving (a repaired copy, which is also scanned; a
    disk image's timeline, which is not) gets a "saved:" note of its own. A saved file (Kind.SAVED, such as a bit-plane picture) is written
    but not listed one by one: each folder they went into gets a single line instead.
    `written`, if given, hears {SHA-1 of the bytes: path} for each file written (Step 34's --save
    doesn't save those again).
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
                if written is not None:
                    written[hashlib.sha1(finding.data.data).digest()] = destination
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
                if written is not None:
                    written[hashlib.sha1(finding.data.data).digest()] = destination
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
    if args.save or args.json is not None:
        raise InputError(f"{'--save' if args.save else '--json'} is for scanning: the converters write files of their own")
    if tool_options(args):
        raise InputError(f"{tool_options(args)[0]} is for scanning: the converters use no outside tools")
    for option in ("--brief", "--detailed", "--profile"):
        if getattr(args, option[2:]):
            raise InputError(f"{option} is for scanning: the converters don't scan")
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
    argv = sys.argv[1:] if argv is None else list(argv)
    parser = _Parser(prog="flagscan.py", add_help=False)
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("--demo", action="store_true")  # show one hand-made finding of each kind
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--tools", action="store_true")
    parser.add_argument("--profile")
    parser.add_argument("--brief", action="store_true")      # Step 38: a first look, in seconds
    parser.add_argument("--detailed", action="store_true")   # or everything, deeper (the full profile)
    parser.add_argument("--text")
    parser.add_argument("-q", "--quiet", action="store_true")  # no step-by-step progress lines
    parser.add_argument("--passphrase", action="append", default=[])  # may be given again for more
    parser.add_argument("--pdf")       # converters (Step 31): the PDF to make from the pictures given
    parser.add_argument("--convert")   # or the format to save each picture again in
    parser.add_argument("--rebuild", action="store_true")   # Step 32: dumps back into files
    parser.add_argument("--encode")    # or a text in each encoding
    parser.add_argument("--save", action="store_true")   # Step 34: keep the files found inside
    parser.add_argument("--json")      # and write the report as data
    parser.add_argument("--no-tools", action="store_true")   # Step 34b: no outside tool in this scan,
    for choice in tools.CHOICES:                              # or only the ones named (--binwalk --zsteg)
        parser.add_argument(f"--{choice}", action="store_true")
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
        args.profile = chosen_profile(args)
        alone = args.prefix is None and args.text is None   # Step 35: no prefix and no files, perhaps options
        if not alone:
            check_input(args.prefix, args.files, args.text)
        if args.json is not None:
            args.json = check_report_name(args.json)
        picked = picked_tools(args)
        if args.passphrase and picked is not None and "steghide" not in picked:
            raise InputError("--passphrase is for steghide, which is off for this scan: add --steghide to use it")
        if alone:   # the options are checked above, before anything is asked
            if not asking.at_keyboard():
                raise InputError("nothing was given")
            return asking.ask(argv, main, prefix_problem)
    except InputError as problem:
        print(f"error: {problem}\n\n{USAGE}", file=sys.stderr)
        return 2
    try:
        context = Context(prefix=args.prefix, config=load_config(), passphrases=tuple(args.passphrase))
        if args.profile not in profiles(context.config):
            known = ", ".join(profiles(context.config)) or "none"
            raise SequenceError(f"the config has no profile called {args.profile} (it has: {known})")
        context = replace(context, config=profile_limits(context.config, args.profile))   # [limits.brief]...
        points_from(context.config)   # a mistake under [nearness] is told before the scan, not after it (Step 51)
    except (ConfigError, SequenceError) as problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2

    checks = load_checks()
    if picked is not None:   # --no-tools, or tools named: the profile's lists change for this scan
        context = replace(context, config=choose_tools(context.config, args.profile, checks, picked))
    reporter = TerminalReporter(show_steps=not args.quiet)
    tools_found = tools_line(picked, "--brief" if args.profile == "brief" and not tool_options(args) else "--no-tools")
    reporter.start(args.prefix, tools_found, SCAN_LINES.get(args.profile, ""))
    saver = export.Saver(write=args.save)   # without --save it only counts, for the last line
    report = export.JsonReport(args.prefix, args.profile, tools_found) if args.json is not None else None
    # Step 49: every clue of the run, and every picture steghide couldn't open, for the clue round at the end;
    # and since Step 51 every locked zip, also in a scan without steghide
    board = links.Board(context, clues=links.steghide_runs(context.config, args.profile))
    footprints = Footprints()   # Step 50: the traces each file of the run carries, for nearness and --json

    def show(target, findings, saved_as=None, again=False, in_links=False):
        reporter.file(target, findings, again)
        if report is not None:
            report.add(target, findings, saved_as, in_links)

    def scan_and_show(target, folder, named, in_links=False):
        """Scan a file given (or the text typed), saving what the checks save beside it in `folder`;
        --save's folder is named after `named` (chall.zip: chall_extracted; the text typed: text_extracted).
        `in_links`: a hidden file the clue round got out, whose blocks are in the Links section (Step 49)."""
        saver.start(named, again=in_links)
        for examined, findings in scan(target, context, checks, args.profile, reporter, footprints):
            written = {}
            kept = save_found_files(findings, folder, written)
            saver.remember(written)
            saved_as, problems = saver.save(examined)
            show(examined, kept + problems, saved_as, in_links=in_links)
            footprints.read(examined, findings)
            board.add(examined, findings, folder, named)

    def clue_round():
        """Step 49: try the clues found anywhere in the run on the pictures steghide couldn't open, in a Links
        section after the last file. A picture that opens is shown again, and its hidden file is scanned and
        saved as if the picture's own scan had found it; what that holds joins the round. Then what is still
        closed is shown again, with the files nearest to it (Step 51)."""
        trying = links.Round(board, context, footprints)
        heading = trying.heading()
        if heading is None:
            return   # nothing to try, and nothing closed that a file stands out for: the report looks as before
        reporter.section(heading)
        footprints.late = True
        for closed, findings, hidden in trying:
            written = {}
            kept = save_found_files(findings, closed.folder, written)
            saver.remember(written)
            show(closed.target, kept, again=True, in_links=True)
            if hidden is not None:
                footprints.found(hidden, closed.target, "steghide")
                scan_and_show(hidden, closed.folder, closed.named, in_links=True)
                footprints.close()   # before the round goes on to the next clue
        if report is not None:
            report.links, report.closed = trying.links, trying.closed
        if trying.closing():
            reporter.section(*trying.closing())

    for path in args.files:
        try:
            with open(path, "rb") as handle:
                target = Target(name=path, data=handle.read(), own_name=os.path.basename(path),
                                times=(Time("modified", os.fstat(handle.fileno()).st_mtime, "your disk", "UTC"),))
        except OSError as problem:
            target = Target(name=path, data=b"", own_name=os.path.basename(path))
            footprints.given(target)
            show(target, [Finding(Kind.WARNING, f"could not read the file: {problem.strerror}")])
            continue
        footprints.given(target)
        if args.demo:
            show(target, demo_findings(target, args.prefix))
            continue
        scan_and_show(target, os.path.dirname(path), path)
    if args.text is not None:
        target = Target(name=TYPED, data=args.text.encode("utf-8"))
        footprints.given(target, "typed")
        scan_and_show(target, "", "text")
    footprints.close()   # before any clue is tried, so none can say what opened a picture
    clue_round()
    more = saver.lines() + ([BRIEF_END] if args.profile == "brief" else [])
    if report is not None:
        try:
            written_to = report.write(args.json, reporter.files, [reporter.summary_line()] + more, footprints.data())
        except OSError as problem:
            reporter.summary(more)
            print(f"error: couldn't write the report to {args.json}: {problem.strerror}", file=sys.stderr)
            return 2
        more.append(f"report written to {written_to}")
    reporter.summary(more)
    return 0
