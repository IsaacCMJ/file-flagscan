"""The engine: the only loop in the tool.

It takes Targets from a queue. For each one it looks up the sequence of checks for that file
type in the config, runs them in that order, and puts any new data they find back on the queue.
Three things stop it running forever: data already seen is skipped, data nested too deep is not
followed, and there is a cap on how many things one scan may examine.
Last, the advisor decides which next actions to show for each target.
"""
import hashlib
from collections import deque

from .advisor import advise
from .filetype import identify
from .model import Finding, Kind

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


def run_checks(target, names, checks, context, type_key=None):
    """Run the named checks on one target, in order. A check that crashes becomes a warning.

    A check that declares file types is skipped for any other type, so one list can serve every file.
    """
    findings, ran = [], []
    for name in names:
        if name not in checks:
            findings.append(Finding(Kind.WARNING, f"the config names a check that doesn't exist: {name}", check="engine"))
            continue
        if checks[name].types and type_key not in checks[name].types:
            continue
        if name in target.skip_checks:
            continue
        try:
            findings.extend(checks[name].run(target, context))
            ran.append(name)
        except Exception as problem:  # one broken check must not end the scan
            findings.append(Finding(Kind.WARNING, f"the check {name} crashed: {type(problem).__name__}: {problem}",
                                    check="engine"))
    target.checks_run = tuple(ran)   # the advisor uses this to drop advice the tool already carried out
    return _each_once(findings)


def scan(first, context, checks, profile="quick"):
    """Scan one target and everything found inside it. Yields (target, findings) one at a time."""
    limits = {**DEFAULT_LIMITS, **context.config.get("limits", {})}
    queue = deque([first])
    seen = {hashlib.sha1(first.data).digest()}
    examined = 0
    while queue:
        target = queue.popleft()
        examined += 1
        type_key, _ = identify(target.data)
        findings = run_checks(target, sequence_for(type_key, profile, context.config), checks, context, type_key)
        for finding in list(findings):
            child = finding.data if finding.kind is Kind.DATA else None
            if child is None:
                continue
            fingerprint = hashlib.sha1(child.data).digest()
            if fingerprint in seen:
                continue  # the same bytes were already examined in this scan
            child.depth = target.depth + 1
            if child.depth > limits["depth"]:
                findings.append(Finding(Kind.WARNING, f"not followed: {child.name} is nested deeper than "
                                        f"the limit of {limits['depth']}", check="engine"))
            elif examined + len(queue) >= limits["targets"]:
                findings.append(Finding(Kind.WARNING, f"not followed: {child.name} is over the limit of "
                                        f"{limits['targets']} items per scan", check="engine"))
            else:
                seen.add(fingerprint)
                queue.append(child)
        yield target, advise(target, findings, context)
