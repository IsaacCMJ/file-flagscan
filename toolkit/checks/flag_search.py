"""Check: looks through a file's raw bytes for flags that start with the given prefix."""
import re

from ..filetype import UTF16_MARKS, identify, to_utf8
from ..model import Finding, Kind
from . import check

# What may sit between the braces: 1 to 200 printable characters, with no spaces and no braces.
# Keeping it to printable characters is what stops random binary data from "matching" as a flag.
_BODY = rb"\{[!-z|~]{1,200}\}"


def flag_pattern(prefix):
    """The search pattern for one prefix. Upper and lower case in the prefix both match."""
    return re.compile(re.escape(prefix.encode()) + _BODY, re.IGNORECASE)


@check("flag_search", about="Flags in plain sight in the file's raw bytes, and in a UTF-16 text file read as text")
def flag_search(target, context):
    """One finding per different flag in the file, with the offset where it first appears."""
    findings, seen = [], set()
    pattern = flag_pattern(context.prefix)
    for match in pattern.finditer(target.data):
        flag = match.group()
        if flag in seen:
            continue
        seen.add(flag)
        findings.append(Finding(Kind.FLAG, flag.decode("ascii"), check="flag_search",
                                where=f"offset 0x{match.start():x}", how="plain sight"))
    if identify(target.data)[1] == "text (UTF-16)":
        # A UTF-16 text file (Windows "Unicode", as Windows PowerShell 5.1's > writes) has a zero byte between its
        # letters, so its flags are looked for in it read as text (Step 44), at the offset they start at in the file
        text = to_utf8(target.data)
        mark = 2 if target.data[:2] in UTF16_MARKS else 0
        for match in pattern.finditer(text):
            flag = match.group()
            if flag in seen:
                continue
            seen.add(flag)
            # two bytes in the file for each character before it (four for one outside the BMP), after the mark
            offset = mark + len(text[:match.start()].decode("utf-8", "ignore").encode("utf-16-le"))
            findings.append(Finding(Kind.FLAG, flag.decode("ascii"), check="flag_search",
                                    where=f"offset 0x{offset:x}", how="utf-16"))
    return findings
