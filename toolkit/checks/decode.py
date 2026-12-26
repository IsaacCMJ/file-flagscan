"""Check: decodes encoded text (base64, hex, binary...) and looks for flags in the result."""
from ..decoding import (DECODERS, DEFAULT_CHAIN, DEFAULT_PIECES, decoder_outcome, first_pieces, known_starts,
                        search, utf16_outcome, xor_outcome)
from ..filetype import to_utf8
from ..model import Finding, Kind
from . import check, step
from .flag_search import flag_pattern

DEFAULT_READABLE = 5     # how many readable results to show for one file
CHAIN_PENALTY = 0.15     # a long chain of decodings is more likely a coincidence, so it costs a little score
_DOTS = bytes(byte if 32 <= byte < 127 else ord(".") for byte in range(256))


def _preview(data, limit=100):
    """The data on one printable line, cut short if it's long."""
    line = " ".join(data.translate(_DOTS).decode("ascii").split())
    return line if len(line) <= limit else line[:limit] + "..."


def decode_findings(data, context, check_name, where_is=None, steps=False, limit=None):
    """Run the decoder search over a piece of text and return what it found as Findings:
    a flag for every flag reached, then the decoded results that read most like language.

    Other checks call this for text they have dug out (a PNG comment, for example).
    `where_is` turns the search's own "line 2" into something more useful to the reader.
    With `steps`, it also returns a progress line for every decoder, saying what it did.
    `limit` is the most pieces to try, when a caller shares one budget over many texts; by
    default it's 'pieces' under [limits].
    """
    pattern = flag_pattern(context.prefix)
    starts = known_starts(context.prefix)
    limits = context.config.get("limits", {})
    max_chain = limits.get("chain", DEFAULT_CHAIN)
    where_is = where_is or (lambda where: where)
    tally = {} if steps else None
    findings, flags_seen, readable = [], set(), []
    to_try, total, exact = first_pieces(data, limits.get("pieces", DEFAULT_PIECES) if limit is None else limit)
    for where, piece in to_try:
        found_here = []
        for flag, path in search(piece, pattern, max_chain, starts, found_here, tally):
            if flag not in flags_seen:
                flags_seen.add(flag)
                findings.append(Finding(Kind.FLAG, flag, check=check_name, where=where_is(where), how=" -> ".join(path)))
        readable.extend((score - CHAIN_PENALTY * len(path), text, path, where) for score, text, path in found_here)

    # the decoded results that read most like language, best first, each message once
    messages_seen = set()
    for _, text, path, where in sorted(readable, key=lambda item: -item[0]):
        message = _preview(text)
        if message in messages_seen or any(message in flag for flag in flags_seen):
            continue   # shown already, or just a piece of a flag that was found
        messages_seen.add(message)
        findings.append(Finding(Kind.NOTE, "readable: " + message, check=check_name, where=where_is(where),
                                how=" -> ".join(path)))
        if len(messages_seen) >= limits.get("readable", DEFAULT_READABLE):
            break

    if steps:
        if not to_try:
            return [step(check_name, "skipped: the text is too short to decode")] + findings
        lines = [Finding(Kind.STEP, f"{item.title}: {decoder_outcome(item, tally.get(item.name, {}))}",
                         check=check_name) for item in DECODERS]
        lines.append(Finding(Kind.STEP, f"XOR (on decoded bytes): {xor_outcome(tally.get('xor', {}))}",
                             check=check_name))
        lines.append(Finding(Kind.STEP, f"UTF-16 (on decoded bytes): {utf16_outcome(tally.get('utf16', {}))}",
                             check=check_name))
        if exact and total > len(to_try):
            lines.append(Finding(Kind.STEP, f"Decode: tried {len(to_try):,} of {total:,} lines and words, "
                                 "the encoded-looking ones first ('pieces' under [limits] in flagscan.toml)",
                                 check=check_name))
        elif not exact:   # a big text: its pieces weren't all counted, its lines were
            lines.append(Finding(Kind.STEP, f"Decode: tried {len(to_try):,} pieces of a text with {total:,} lines, "
                                 "the encoded-looking ones first ('pieces' under [limits] in flagscan.toml)",
                                 check=check_name))
        findings = lines + findings
    return findings


@check("decode", about="Decodes encoded text (base64, hex, caesar, xor...): finds flags and readable messages",
       types=("text",))
def decode(target, context):
    # a UTF-16 text file (Windows "Unicode") is turned into UTF-8 first, so the decoders can read it
    return decode_findings(to_utf8(target.data), context, "decode", steps=True)
