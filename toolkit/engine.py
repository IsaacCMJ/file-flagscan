"""The engine: the only loop in the tool.

It takes Targets from a queue. For each one it looks up the sequence of checks for that file
type in the config, runs them in that order, and puts any new data they find back on the queue.
Three things stop it running forever: data already seen is skipped, data nested too deep is not
followed, and there is a cap on how many things one scan may examine.
Last, the advisor decides which next actions to show for each target.

Progress: every check that runs leaves a step line saying what it did ("Flag search: nothing
spotted"). A check may write its own (the decode check writes one per decoder); for the others
the engine works one out from what they found. Each line is handed to `progress` the moment
its check finishes, so the report can show it live.

What came before: each check is told, in its context's `found`, what the scan has found so far:
in the things examined before this one, and in this one by the checks that ran before it. So a
check can build on earlier finds (steghide tries passphrases spotted in a comment) without
calling another check. A new scan starts with nothing found.

What comes next (Step 45): each check's context also offers `waiting`, a function giving the targets
waiting in the queue that the same check will run on too (by their file type's list, the check's file
types and their skip_checks), so a check that runs an outside program can read them in the same run
(binwalk takes longer to start than to read a small file). Each target's type is worked out once.

Footprints (Step 50): given the run's footprints, a scan makes one for each file it finds inside another, and
when the same bytes turn up again, adds that place to the footprint they have (toolkit/footprint.py).
"""
import hashlib
from collections import deque
from dataclasses import replace
from functools import partial

from .advisor import advise
from .checks import default_title
from .filetype import identify
from .model import Finding, Kind
from .tools import CHOICES, TOOLS_BY_NAME

READABLE = "readable: "   # how the decoders' readable results start, whichever check ran them

DEFAULT_LIMITS = {"depth": 10, "targets": 200}


class SequenceError(Exception):
    """The [sequence] part of the config can't be used. The message says what is wrong."""


def profiles(config):
    """The profile names the config offers, e.g. ["quick", "full"]."""
    return list(config.get("sequence", {}).get("default", {}))


def sequence_for(type_key, profile, config):
    """The check names to run for this file type: its own list if it has one, else the default list."""
    sequences = config.get("sequence", {})
    default = sequences.get("default", {})
    if profile not in default:
        known = ", ".join(default) or "none"
        raise SequenceError(f"the config has no profile called {profile} (it has: {known})")
    return sequences.get(type_key, {}).get(profile, default[profile])


def profile_limits(config, profile):
    """The config for a scan with `profile` (Step 38): the [limits] table with the profile's own one on top
    ([limits.brief] for --brief, [limits.full] for --detailed), and no profile's table left in it, so a
    check reads its limits as before. A copy: `config` isn't changed."""
    limits = config.get("limits", {})
    own = limits.get(profile)
    plain = {key: value for key, value in limits.items() if not isinstance(value, dict)}
    return {**config, "limits": {**plain, **(own if isinstance(own, dict) else {})}}


def choose_tools(config, profile, checks, picked):
    """The config for a scan told which outside tools to use (Step 34b). `picked` holds names from
    tools.CHOICES: the tools named (--binwalk --zsteg), or none for --no-tools. Each list of `profile`
    leaves out every check that needs a program not picked, and takes in each check of a tool picked that
    it doesn't list (zsteg in a quick scan), where the full profile has it, with the checks it `uses`
    (Step 38b: --brief --steghide brings passphrase_clues, whose clues steghide tries). A copy: `config`
    isn't changed."""
    allowed = {program for choice in picked for program in CHOICES[choice]}

    def programs(name):
        return [need for need in checks[name].needs if need in TOOLS_BY_NAME] if name in checks else []

    def runs(name):
        return all(program in allowed for program in programs(name))

    wanted = [name for name in checks if programs(name) and runs(name)]
    # each with the checks it builds on just before it, each once (Step 38b)
    wanted = list(dict.fromkeys(used for name in wanted for used in (*checks[name].uses, name) if runs(used)))
    sequences = {key: dict(lists) for key, lists in config.get("sequence", {}).items()}
    default = sequences.get("default", {})
    for lists in sequences.values():
        if profile not in lists:
            continue
        names = [name for name in lists[profile] if runs(name)]
        references = [lists.get("full", []), default.get("full", []), *lists.values(), *default.values()]
        for name in wanted:
            if name not in names:
                names = _put_in(names, name, references)
        lists[profile] = names
    return {**config, "sequence": sequences}


def _put_in(names, name, references):
    """`names` with `name` added just after the check before it in the first reference list that has it
    (the nearest one `names` has; first of all if none), or at the end when no reference list has it."""
    for reference in references:
        if name in reference:
            for earlier in reversed(reference[:reference.index(name)]):
                if earlier in names:
                    at = names.index(earlier) + 1
                    return names[:at] + [name] + names[at:]
            return [name] + names
    return names + [name]


def _each_once(findings):
    """Two checks can reach the same flag or note (a PNG comment is also a string in the file).
    Keep the first, which comes from the check listed earlier in the sequence."""
    seen, kept = set(), []
    for finding in findings:
        if finding.kind in (Kind.FLAG, Kind.NOTE):
            if (finding.kind, finding.message) in seen:
                continue
            seen.add((finding.kind, finding.message))
        kept.append(finding)
    return kept


def outcome(found):
    """What a check did, in a few words, for a check that doesn't say itself: worked out from what it
    found, the most important thing first."""
    kinds = [finding.kind for finding in found]
    flags = kinds.count(Kind.FLAG)
    if flags:
        return "flag found" if flags == 1 else f"{flags} flags found"
    if Kind.WARNING in kinds:
        return "something looks wrong (see below)"
    if Kind.DATA in kinds:
        return "found something inside (see below)"
    if any(finding.kind is Kind.NOTE and finding.message.startswith(READABLE) for finding in found):
        return "readable text found (see below)"
    if Kind.NOTE in kinds or Kind.SAVED in kinds:
        return "nothing spotted (details below)"
    return "nothing spotted"


def run_checks(target, names, checks, context, type_key=None, progress=None, earlier=(), waiting=None):
    """Run the named checks on one target, in order. A check that crashes becomes a warning.

    A check that declares file types is skipped for any other type, so one list can serve every file.
    Each check that runs leaves step lines; they are passed to `progress.step` as soon as it finishes.
    Each check's context says what was found before it: `earlier` ((target, finding) pairs from the
    things examined before this one), then what the checks before it found here. `waiting`, if given, is
    the scan's waiting(name): each check's context has it as `waiting`, for that check (Step 45).
    """
    findings, ran = [], []
    earlier = tuple(earlier)
    for name in names:
        if name not in checks:
            findings.append(Finding(Kind.WARNING, f"the config names a check that doesn't exist: {name}", check="engine"))
            continue
        if checks[name].types and type_key not in checks[name].types:
            continue   # not shown as a step: a PNG check has nothing to do with a text file
        title = checks[name].title or default_title(name)
        if name in target.skip_checks:
            steps = [Finding(Kind.STEP, f"{title}: skipped: already done on the file this came from", check=name)]
            findings += steps
            if progress is not None:
                progress.step(target, steps[0])
            continue
        try:
            told = replace(context, found=earlier + tuple((target, finding) for finding in findings),
                           waiting=None if waiting is None else partial(waiting, name))
            found = list(checks[name].run(target, told))
            ran.append(name)
            steps = [finding for finding in found if finding.kind is Kind.STEP]
            if not steps:
                steps = [Finding(Kind.STEP, f"{title}: {outcome(found)}", check=name)]
                found += steps
        except Exception as problem:  # one broken check must not end the scan
            found = [Finding(Kind.WARNING, f"the check {name} crashed: {type(problem).__name__}: {problem}",
                             check="engine")]
            steps = [Finding(Kind.STEP, f"{title}: crashed (see below)", check=name)]
            found += steps
        findings += found
        if progress is not None:
            for line in steps:
                progress.step(target, line)
    target.checks_run = tuple(ran)   # the advisor uses this to drop advice the tool already carried out
    return _each_once(findings)


def scan(first, context, checks, profile="quick", progress=None, footprints=None):
    """Scan one target and everything found inside it. Yields (target, findings) one at a time.

    `progress`, if given, hears about each target as it starts (progress.begin) and each step as
    it finishes (progress.step), so a report can follow along live. `footprints`, if given, is the
    run's Footprints, where `first` has its own already (Step 50).
    """
    limits = {**DEFAULT_LIMITS, **context.config.get("limits", {})}
    queue = deque([first])
    seen = {hashlib.sha1(first.data).digest(): first.footprint}   # what was examined: its bytes' SHA-1, its footprint
    examined = 0
    found_so_far = []   # (target, finding) for everything found in this scan so far, told to later checks
    kinds = {}   # the type of a target waiting in the queue, by its id, once a check has asked (Step 45)

    def kind_of(target):
        if id(target) not in kinds:
            kinds[id(target)] = identify(target.data)[0]
        return kinds[id(target)]

    def waiting(name):
        """The targets waiting in the queue that the check `name` will run on too, oldest first (Step 45)."""
        types = checks[name].types
        return tuple(other for other in queue if name not in other.skip_checks
                     and (not types or kind_of(other) in types)
                     and name in sequence_for(kind_of(other), profile, context.config))

    while queue:
        target = queue.popleft()
        examined += 1
        if progress is not None:
            progress.begin(target)
        type_key = kinds.pop(id(target)) if id(target) in kinds else identify(target.data)[0]
        findings = run_checks(target, sequence_for(type_key, profile, context.config), checks, context, type_key,
                              progress, found_so_far, waiting)
        found_so_far += [(target, finding) for finding in findings]
        for finding in list(findings):
            child = finding.data if finding.kind is Kind.DATA else None
            if child is None:
                continue
            fingerprint = hashlib.sha1(child.data).digest()
            if fingerprint in seen:   # the same bytes were already examined in this scan
                if footprints is not None:
                    footprints.again(seen[fingerprint], child, target, finding.check)
                continue
            child.depth = target.depth + 1
            if child.depth > limits["depth"]:
                findings.append(Finding(Kind.WARNING, f"not followed: {child.name} is nested deeper than "
                                        f"the limit of {limits['depth']}", check="engine"))
            elif examined + len(queue) >= limits["targets"]:
                findings.append(Finding(Kind.WARNING, f"not followed: {child.name} is over the limit of "
                                        f"{limits['targets']} items per scan", check="engine"))
            else:
                seen[fingerprint] = footprints.found(child, target, finding.check) if footprints is not None else None
                queue.append(child)
        yield target, advise(target, findings, context)
