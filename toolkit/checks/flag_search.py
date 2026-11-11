"""Check: looks through a file's raw bytes for flags that start with the given prefix."""
import re

from ..model import Finding, Kind
from . import check

# What may sit between the braces: 1 to 200 printable characters, with no spaces and no braces.
# Keeping it to printable characters is what stops random binary data from "matching" as a flag.
_BODY = rb"\{[!-z|~]{1,200}\}"


def flag_pattern(prefix):
    """The search pattern for one prefix. Upper and lower case in the prefix both match."""
    return re.compile(re.escape(prefix.encode()) + _BODY, re.IGNORECASE)


@check("flag_search", about="Flags in plain sight in the file's raw bytes")
def flag_search(target, context):
    """One finding per different flag in the file, with the offset where it first appears."""
    findings, seen = [], set()
    for match in flag_pattern(context.prefix).finditer(target.data):
        flag = match.group()
        if flag in seen:
            continue
        seen.add(flag)
        findings.append(Finding(Kind.FLAG, flag.decode("ascii"), check="flag_search",
                                where=f"offset 0x{match.start():x}", how="plain sight"))
    return findings
