"""The terminal reporter: turns Findings into what you see. Nothing else prints results."""
import os
import sys

from .model import Kind

SYMBOLS = {Kind.FLAG: "[+]", Kind.WARNING: "[!]", Kind.NOTE: "[*]", Kind.DATA: "[~]", Kind.NEXT: "[>]"}
COLOURS = {Kind.FLAG: "92", Kind.WARNING: "93"}  # ANSI colour codes: bright green, bright yellow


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


class TerminalReporter:
    def __init__(self, stream=None):
        self.out = stream or sys.stdout
        # Colour only when a person is watching: piped or saved output stays plain text.
        self.colour = self.out.isatty()
        if self.colour and os.name == "nt":
            os.system("")  # switches an old-style Windows console into ANSI mode so colour codes work
        if hasattr(self.out, "reconfigure"):
            self.out.reconfigure(errors="replace")  # a character the console can't show becomes "?", not a crash
        self.files = 0
        self.flags = set()   # each different flag counts once, however many blocks show it

    def _say(self, text=""):
        print(text, file=self.out)

    def _paint(self, kind, text):
        code = COLOURS.get(kind)
        return f"\033[{code}m{text}\033[0m" if self.colour and code else text

    def start(self, prefix, tools_line=""):
        self._say(f"flag prefix: {prefix}  (flags look like {prefix}{{...}})")
        if tools_line:
            self._say(tools_line)

    def file(self, target, findings):
        """One block: the file, its findings in the order found, then the next actions as a to-do list."""
        if target.depth == 0:
            self.files += 1  # things found inside a file get a block too, but aren't counted as files
        self._say()
        self._say(f"[{target.name}] {len(target.data):,} bytes")
        if target.origin:
            self._say(f"  found inside: {target.origin}")
        if not findings:
            self._say("  nothing found")
        for finding in findings:
            if finding.kind in (Kind.NEXT, Kind.SAVED, Kind.STEP):
                continue   # next actions come last; saved files are summed up by the command line;
                           # steps are shown as progress, not among the findings
            if finding.kind is Kind.FLAG:
                self.flags.add(finding.message)
            self._say("  " + self._paint(finding.kind, f"{SYMBOLS[finding.kind]} {finding.message}"))
            source = _source(finding)
            if source:
                self._say("      " + source)
        actions = [finding for finding in findings if finding.kind is Kind.NEXT]
        if actions:
            self._say(f"  {SYMBOLS[Kind.NEXT]} Suggested next actions:")
            for number, action in enumerate(actions, 1):
                self._say(f"      {number}. {action.message}")

    def summary(self):
        flags = _plural(len(self.flags), "flag") if self.flags else "no flags"
        self._say()
        self._say(f"{_plural(self.files, 'file')} scanned, {flags}")
