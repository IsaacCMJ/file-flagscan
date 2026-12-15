"""The next-move advisor: logic that decides which next actions to show, and in what order.

It runs after all the checks have looked at a file. Each rule is one small function that takes
what was found and returns it, changed or not. Rules run in the order they are written here.

To add a rule: write a function below, put @rule("name", "what it does") on it, and add a test.
Two kinds of advice reach the advisor: specific advice a check gave because of what it saw, and
the fallback list for the file's type from flagscan.toml (those come from the file_type check).
"""
import re
from dataclasses import dataclass
from typing import Callable

from .model import Finding, Kind

FALLBACK_CHECK = "file_type"   # advice from this check is the per-type fallback list
DEFAULT_MAX_ACTIONS = 5


@dataclass
class Rule:
    name: str
    about: str
    apply: Callable   # apply(target, findings, context) -> findings


RULES: list[Rule] = []


def rule(name, about):
    def register(function):
        RULES.append(Rule(name, about, function))
        return function
    return register


def _split(findings):
    """(the next actions, everything else), each in its original order."""
    actions = [finding for finding in findings if finding.kind is Kind.NEXT]
    others = [finding for finding in findings if finding.kind is not Kind.NEXT]
    return actions, others


@rule("empty_file", "An empty file gets one piece of advice, not advice that needs content")
def empty_file(target, findings, context):
    if target.data:
        return findings
    _, others = _split(findings)
    advice = "The file is empty: download it again, or look on the challenge page for the real file"
    return others + [Finding(Kind.NEXT, advice, check="advisor")]


@rule("flag_found", "When a flag was found, checking it comes first")
def flag_found(target, findings, context):
    flags = [finding.message for finding in findings if finding.kind is Kind.FLAG]
    if not flags:
        return findings
    actions, others = _split(findings)
    what = flags[0] if len(flags) == 1 else f"the {len(flags)} flags, one at a time"
    advice = f"Submit {what}. If it is rejected it may be a decoy, so carry on with the steps below"
    return others + [Finding(Kind.NEXT, advice, check="advisor")] + actions


# Advice the tool has made pointless by doing the work itself: the check that did it, and how
# to recognise the advice (usually the command it tells you to run). Add a line when a new check
# carries out something that other advice (the per-type lists in flagscan.toml, or another
# check) still suggests.
ALREADY_DONE_BY = {
    "strings": re.compile(r":\s*strings\b"),
    "pngcheck": re.compile(r":\s*pngcheck\b"),   # the chunk check's entry until pngcheck got a check of its own (Step 27b)
    "zsteg": re.compile(r":\s*zsteg\b"),   # zsteg -a, in --profile full (Step 27b)
    "archives": re.compile(r":\s*(unzip -l|tar -tf|tar -xf|gzip -dk|bzip2 -dk|xz -dk)\b"),
    "png_size": re.compile(r"size was probably edited"),
    "steghide": re.compile(r":\s*steghide extract\b"),
    "exiftool": re.compile(r":\s*exiftool\b"),
    "binwalk": re.compile(r":\s*binwalk\s+(?!-e\b)"),   # not "binwalk -e", which saves the finds to disk
    # it lists, copies out and shows the timeline (Step 28b); its own timeline advice, given for a file
    # system whose times it couldn't read, has the offsets
    "disk_image": re.compile(r":\s*(fls|icat)\b"),
    # it follows the conversations and exports the files sent (Step 29); its own advice names those it didn't follow
    "network_capture": re.compile(r"Follow > TCP Stream|Export Objects"),
}


@rule("already_done", "Advice is dropped once the tool has carried it out itself (such as running strings)")
def already_done(target, findings, context):
    done = [(name, pattern) for name, pattern in ALREADY_DONE_BY.items() if name in target.checks_run]
    if not done:
        return findings
    # a check's own advice is never dropped by its own entry: it knows what it did
    return [finding for finding in findings
            if not (finding.kind is Kind.NEXT
                    and any(finding.check != name and pattern.search(finding.message) for name, pattern in done))]


@rule("specific_first", "Advice a check gave because of what it saw goes above the general list for the file type")
def specific_first(target, findings, context):
    actions, others = _split(findings)
    specific = [action for action in actions if action.check != FALLBACK_CHECK]
    fallback = [action for action in actions if action.check == FALLBACK_CHECK]
    return others + specific + fallback


@rule("no_repeats", "The same advice is shown once")
def no_repeats(target, findings, context):
    seen, kept = set(), []
    for finding in findings:
        if finding.kind is Kind.NEXT:
            if finding.message in seen:
                continue
            seen.add(finding.message)
        kept.append(finding)
    return kept


@rule("not_too_many", "Only the first few actions are shown (the number is 'actions' under [limits] in flagscan.toml)")
def not_too_many(target, findings, context):
    most = context.config.get("limits", {}).get("actions", DEFAULT_MAX_ACTIONS)
    actions, others = _split(findings)
    if len(actions) <= most:
        return findings
    hidden = len(actions) - most
    note = Finding(Kind.NOTE, f"{hidden} more next action{'s' if hidden != 1 else ''} not shown "
                   f"(the limit is {most}: see [limits] in flagscan.toml)", check="advisor")
    return others + [note] + actions[:most]


def advise(target, findings, context):
    """Run every rule over one target's findings and return the result."""
    for item in RULES:
        findings = item.apply(target, findings, context)
    return findings
