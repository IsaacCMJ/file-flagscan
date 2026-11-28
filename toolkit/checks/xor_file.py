"""Check: tries a small binary file as XORed data, in case the challenge handed over the raw bytes."""
from ..decoding import XOR_MAX_LENGTH, XOR_TRIED, known_starts, xor_attacks
from ..model import Finding, Kind
from . import check, step
from .flag_search import flag_pattern


@check("xor_file", about=f"Tries a whole file of up to {XOR_MAX_LENGTH // 1024} KB as XORed data",
       types=("unknown", "text"), title="XOR (whole file)")
def xor_file(target, context):
    if not target.data:
        return [step("xor_file", "skipped: the file is empty")]
    if len(target.data) > XOR_MAX_LENGTH:
        return [step("xor_file", f"skipped: the file is over {XOR_MAX_LENGTH // 1024} KB")]
    attacks = list(xor_attacks(target.data, flag_pattern(context.prefix), known_starts(context.prefix)))
    if not attacks:
        return [step("xor_file", XOR_TRIED)]
    return [Finding(Kind.FLAG, flag, check="xor_file", where="the whole file", how=label) for label, flag in attacks]
