"""Check: decodes encoded text (base64, hex, binary...) and looks for flags in the result."""
from ..decoding import DEFAULT_CHAIN, known_starts, pieces, search
from ..model import Finding, Kind
from . import check
from .flag_search import flag_pattern

DEFAULT_READABLE = 5     # how many readable results to show for one file
CHAIN_PENALTY = 0.15     # a long chain of decodings is more likely a coincidence, so it costs a little score
_DOTS = bytes(byte if 32 <= byte < 127 else ord(".") for byte in range(256))


def _preview(data, limit=100):
    """The data on one printable line, cut short if it's long."""
    line = " ".join(data.translate(_DOTS).decode("ascii").split())
    return line if len(line) <= limit else line[:limit] + "..."


def decode_findings(data, context, check_name, where_is=None):
    """Run the decoder search over a piece of text and return what it found as Findings:
    a flag for every flag reached, then the decoded results that read most like language.

    Other checks call this for text they have dug out (a PNG comment, for example).
    `where_is` turns the search's own "line 2" into something more useful to the reader.
    """
    pattern = flag_pattern(context.prefix)
    starts = known_starts(context.prefix)
    limits = context.config.get("limits", {})
    max_chain = limits.get("chain", DEFAULT_CHAIN)
    where_is = where_is or (lambda where: where)
    findings, flags_seen, readable = [], set(), []
    for where, piece in pieces(data):
        found_here = []
        for flag, steps in search(piece, pattern, max_chain, starts, found_here):
            if flag not in flags_seen:
                flags_seen.add(flag)
                findings.append(Finding(Kind.FLAG, flag, check=check_name, where=where_is(where), how=" -> ".join(steps)))
        readable.extend((score - CHAIN_PENALTY * len(steps), text, steps, where) for score, text, steps in found_here)

    # the decoded results that read most like language, best first, each message once
    messages_seen = set()
    for _, text, steps, where in sorted(readable, key=lambda item: -item[0]):
        message = _preview(text)
        if message in messages_seen or any(message in flag for flag in flags_seen):
            continue   # shown already, or just a piece of a flag that was found
        messages_seen.add(message)
        findings.append(Finding(Kind.NOTE, "readable: " + message, check=check_name, where=where_is(where),
                                how=" -> ".join(steps)))
        if len(messages_seen) >= limits.get("readable", DEFAULT_READABLE):
            break
    return findings


@check("decode", about="Decodes encoded text (base64, hex, caesar, xor...): finds flags and readable messages",
       types=("text",))
def decode(target, context):
    return decode_findings(target.data, context, "decode")
