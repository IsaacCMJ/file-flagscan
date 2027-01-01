"""Check: pulls the readable text out of a binary file, like the `strings` command, and decodes it.

A binary file is mostly bytes that mean nothing as text, but readable pieces are scattered
through it. This check finds them, lists the ones that mention CTF words, and runs every one
through the decoder search, so a base64 or rot13 flag inside a program is found.
"""
import itertools
import re

from ..decoding import DEFAULT_CHAIN, known_starts, pieces, search
from ..filetype import identify
from ..model import Finding, Kind
from . import check, step
from .decode import CHAIN_PENALTY, DEFAULT_READABLE, _preview
from .flag_search import flag_pattern

SHORTEST = 6               # a run of readable characters shorter than this is not a string
DEFAULT_MAX_DECODED = 500  # how many strings one file may send through the decoders
MAX_INTERESTING = 8        # how many interesting strings to list
INTERESTING = re.compile(rb"flag|passw|passphrase|secret|hidden|hint|clue|(?<![a-z])key(?![a-z])", re.IGNORECASE)

_PLAIN = re.compile(rb"[\x20-\x7e]{%d,}" % SHORTEST)
# Windows stores text as UTF-16: every character is followed by a zero byte, so "flag" is
# f.l.a.g. on disk and an ordinary search walks straight past it. Such text is found by each
# byte's class (Step 48): 1 a readable character, 0 a zero byte, 2 anything else.
_CLASSES = bytes(1 if 0x20 <= value <= 0x7E else 0 if value == 0 else 2 for value in range(256))
_UTF16_RUN = b"\x01\x00" * SHORTEST
_MORE_PAIRS = re.compile(rb"(?:\x01\x00)*")


def _utf16_strings(data):
    """[(offset, text)] for every run of SHORTEST or more readable characters, each followed by a zero byte,
    each run as long as it goes, from the leftmost place, as a regular-expression search for such runs finds
    them. The bytes are turned into their classes in one pass, and the runs found with a plain search for
    SHORTEST pairs (Step 48): the regular expression was tried at every readable byte, 3.8 s on a 210 MB disk
    image."""
    classes = data.translate(_CLASSES)
    found, place = [], classes.find(_UTF16_RUN)
    while place != -1:
        end = _MORE_PAIRS.match(classes, place + len(_UTF16_RUN)).end()
        found.append((place, data[place:end:2]))
        place = classes.find(_UTF16_RUN, end)
    return found


def extract_strings(data):
    """Return [(offset, text, is_utf16)] for every run of readable characters, in file order."""
    found = [(match.start(), match.group(), False) for match in _PLAIN.finditer(data)]
    found += [(offset, text, True) for offset, text in _utf16_strings(data)]
    return sorted(found)


@check("strings", about="Pulls readable text out of a binary file (plain and UTF-16) and runs it through the decoders")
def strings(target, context):
    if identify(target.data)[0] == "text":
        # a text file is all one string; the decode check handles it
        return [step("strings", "skipped: the file is text, which Decode reads whole")]
    found = extract_strings(target.data)
    if not found:
        return [step("strings", f"no readable strings ({SHORTEST} or more readable characters in a row)")]
    wide = sum(1 for _, _, is_utf16 in found if is_utf16)
    count = f"{len(found):,} readable string{'s' if len(found) != 1 else ''}"
    findings = [Finding(Kind.NOTE, count + (f", {wide:,} of them UTF-16" if wide else ""), check="strings")]

    # only the first few are listed, so the strings are read until they are found (Step 48), not all of them
    interesting = (item for item in found if INTERESTING.search(item[1]))
    for offset, text, _ in itertools.islice(interesting, MAX_INTERESTING):
        findings.append(Finding(Kind.NOTE, "string: " + _preview(text), check="strings", where=f"offset 0x{offset:x}"))

    pattern = flag_pattern(context.prefix)
    starts = known_starts(context.prefix)
    limits = context.config.get("limits", {})
    max_chain = limits.get("chain", DEFAULT_CHAIN)
    max_decoded = limits.get("strings", DEFAULT_MAX_DECODED)
    flags_seen, readable, decoded_texts = set(), [], set()

    for offset, text, is_utf16 in found:
        if is_utf16:
            # the plain flag search can't see UTF-16 text, so look for a flag in it here
            for match in pattern.finditer(text):
                flag = match.group().decode("ascii")
                if flag not in flags_seen:
                    flags_seen.add(flag)
                    findings.append(Finding(Kind.FLAG, flag, check="strings", where=f"string at offset 0x{offset:x}",
                                            how="utf-16"))
        if len(decoded_texts) >= max_decoded or text in decoded_texts:
            continue   # (the place is written out only for a string that is decoded, since Step 48)
        where = f"string at offset 0x{offset:x}"
        decoded_texts.add(text)
        for _, piece in pieces(text):
            found_here = []
            for flag, steps in search(piece, pattern, max_chain, starts, found_here):
                if flag not in flags_seen:
                    flags_seen.add(flag)
                    how = " -> ".join((["utf-16"] if is_utf16 else []) + steps)
                    findings.append(Finding(Kind.FLAG, flag, check="strings", where=where, how=how))
            readable.extend((score - CHAIN_PENALTY * len(steps), message, steps, where)
                            for score, message, steps in found_here)

    different = len({text for _, text, _ in found})
    if different > max_decoded:
        findings.append(Finding(Kind.WARNING, f"only the first {max_decoded:,} of {different:,} different strings "
                                "were run through the decoders (raise 'strings' under [limits] in flagscan.toml)",
                                check="strings"))

    messages_seen = set()
    for _, message, steps, where in sorted(readable, key=lambda item: -item[0]):
        shown = _preview(message)
        if shown in messages_seen or any(shown in flag for flag in flags_seen):
            continue   # shown already, or just a piece of a flag that was found
        messages_seen.add(shown)
        findings.append(Finding(Kind.NOTE, "readable: " + shown, check="strings", where=where, how=" -> ".join(steps)))
        if len(messages_seen) >= limits.get("readable", DEFAULT_READABLE):
            break
    return findings
