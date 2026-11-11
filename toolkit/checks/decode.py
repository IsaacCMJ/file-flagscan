"""Check: decodes encoded text (base64, hex, binary...) and looks for flags in the result."""
from ..decoding import DEFAULT_CHAIN, known_starts, pieces, search
from ..model import Finding, Kind
from . import check
from .flag_search import flag_pattern


@check("decode", about="Decodes encoded text (base64, hex, caesar, xor...) and looks for flags in the result",
       types=("text",))
def decode(target, context):
    pattern = flag_pattern(context.prefix)
    starts = known_starts(context.prefix)
    max_chain = context.config.get("limits", {}).get("chain", DEFAULT_CHAIN)
    findings, seen = [], set()
    for where, piece in pieces(target.data):
        for flag, steps in search(piece, pattern, max_chain, starts):
            if flag not in seen:
                seen.add(flag)
                findings.append(Finding(Kind.FLAG, flag, check="decode", where=where, how=" -> ".join(steps)))
    return findings
