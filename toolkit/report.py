"""The terminal reporter: turns Findings into what you see. Nothing else prints results.

Every file gets a block. The block opens the moment its scan starts (the file's name and size),
then shows a line for each step as soon as that step finishes ("Base64 Decode: not base64"), so
a long scan shows how far it has got. When the file is done, the findings follow in the order
they were found, and last the next actions as a numbered to-do list.
"""
import os
import sys

from .model import Kind

SYMBOLS = {Kind.FLAG: "[+]", Kind.WARNING: "[!]", Kind.NOTE: "[*]", Kind.DATA: "[~]", Kind.NEXT: "[>]"}
COLOURS = {Kind.FLAG: "92", Kind.WARNING: "93"}  # ANSI colour codes: bright green, bright yellow
NOT_LISTED = (Kind.NEXT, Kind.SAVED, Kind.STEP)  # next actions come last; saved files are summed up by the
                                                 # command line; steps were shown as the scan went


def _plural(count, word):
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _source(finding):
    """The "found in ..., via ..." line under a finding, or "" when there is nothing to say."""
    if finding.where and finding.how:
        return f"found in: {finding.where}, via {finding.how}"
    if finding.where:
        return f"found in: {finding.where}"
    if finding.how:
        return f"found via: {finding.how}"
    return ""


def _outcome(step):
    """What a step line says happened: "not base64" in "Base64 Decode: not base64"."""
    return step.message.split(": ", 1)[-1]


def said_by(steps):
    """(check, outcome) for each step line, to know which notes only repeat one."""
    return {(line.check, _outcome(line)) for line in steps}


def listed(findings, said=frozenset()):
    """The findings a block lists, in the order found: not the next actions (they come last), files
    saved (the command line sums them up) or steps (shown as the scan went), and not a note that only
    repeats what its check's step line said (the file type). `said` comes from said_by."""
    return [finding for finding in findings if finding.kind not in NOT_LISTED
            and not (finding.kind is Kind.NOTE and (finding.check, finding.message) in said
                     and not _source(finding))]


def _step_colour(step):
    """A step line that found a flag is painted like a flag, one that hit trouble like a warning."""
    result = _outcome(step)
    if result == "flag found" or result.endswith(" flags found"):
        return Kind.FLAG
    if result.startswith(("something looks wrong", "crashed")):
        return Kind.WARNING
    return Kind.STEP


class TerminalReporter:
    def __init__(self, stream=None, show_steps=True):
        self.out = stream or sys.stdout
        # Colour only when a person is watching: piped or saved output stays plain text.
        self.colour = self.out.isatty()
        if self.colour and os.name == "nt":
            os.system("")  # switches an old-style Windows console into ANSI mode so colour codes work
        if hasattr(self.out, "reconfigure"):
            self.out.reconfigure(errors="replace")  # a character the console can't show becomes "?", not a crash
        self.show_steps = show_steps   # False with --quiet: the findings only
        self.files = 0
        self.flags = set()   # each different flag counts once, however many blocks show it
        self.current = None  # the target whose block is open
        self.shown = []      # the step lines of that block so far

    def _say(self, text=""):
        print(text, file=self.out, flush=True)   # flush: each line appears the moment it is ready

    def _paint(self, kind, text):
        code = COLOURS.get(kind)
        return f"\033[{code}m{text}\033[0m" if self.colour and code else text

    def start(self, prefix, tools_line="", scan_line="", warning=""):
        self._say(f"flag prefix: {prefix}  (flags look like {prefix}{{...}})")
        if tools_line:
            self._say(tools_line)
        if scan_line:   # a brief or a detailed scan says so (Step 38)
            self._say(scan_line)
        if warning:   # programs in the current folder that weren't run (Step 53)
            self._say(self._paint(Kind.WARNING, f"{SYMBOLS[Kind.WARNING]} {warning}"))

    def begin(self, target, again=False):
        """Open a target's block: its name and size, and where it was found. Shown as its scan starts.
        `again` for a file shown a second time (in the Links section, Step 49), which isn't counted again."""
        if target.depth == 0 and not again:
            self.files += 1  # things found inside a file get a block too, but aren't counted as files
        self.current, self.shown = target, []
        self._say()
        self._say(f"[{target.name}] {len(target.data):,} bytes")
        if target.origin:
            self._say(f"  found inside: {target.origin}")

    def step(self, target, finding):
        """One step of the scan finished: show what it did straight away."""
        if target is not self.current:
            self.begin(target)
        self.shown.append(finding)
        if self.show_steps:
            self._say("  " + self._paint(_step_colour(finding), finding.message))

    def file(self, target, findings, again=False):
        """Finish a target's block: its findings in the order found, then the next actions as a to-do list.
        `again`: the file was shown before, and this block is more about it (see begin)."""
        if target is not self.current:
            self.begin(target, again)
        if not self.shown:   # nobody passed the steps on as they happened, so show them now
            for finding in findings:
                if finding.kind is Kind.STEP:
                    self.step(target, finding)
        # a note that only repeats what its check's step line already said is left out (the file type)
        shown = listed(findings, said_by(self.shown) if self.show_steps else frozenset())
        actions = [finding for finding in findings if finding.kind is Kind.NEXT]
        progress_shown = self.show_steps and self.shown
        if progress_shown and (shown or actions):
            self._say()   # a blank line between the progress and the results
        if not progress_shown and not shown and not actions:
            self._say("  nothing found")
        for finding in shown:
            if finding.kind is Kind.FLAG:
                self.flags.add(finding.message)
            first, *more = finding.message.split("\n")
            self._say("  " + self._paint(finding.kind, f"{SYMBOLS[finding.kind]} {first}"))
            for line in more:   # a message of several lines (a disk's timeline, a shell history): the rest
                self._say("      " + line)   # sit under the first line's text, inside the block
            source = _source(finding)
            if source:
                self._say("      " + source)
        if actions:
            self._say(f"  {SYMBOLS[Kind.NEXT]} Suggested next actions:")
            for number, action in enumerate(actions, 1):
                self._say(f"      {number}. {action.message}")
        self.current = None

    def section(self, *lines):
        """Lines of their own between the blocks, after a blank line: the Links section's (Step 49)."""
        self._say()
        for line in lines:
            self._say(line)

    def summary_line(self):
        flags = _plural(len(self.flags), "flag") if self.flags else "no flags"
        return f"{_plural(self.files, 'file')} scanned, {flags}"

    def summary(self, more=()):
        """The last lines: how many files and flags, then `more` (what --save kept, where --json wrote)."""
        self._say()
        self._say(self.summary_line())
        for line in more:
            self._say(line)
