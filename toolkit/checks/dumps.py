"""Check: rebuilds a file written out as text, and hands it on to be scanned (Step 32).

A dump is a file written out as text: a hex listing (xxd, hexdump -C, Format-Hex...), plain hex,
base64, binary digits or decimal numbers. toolkit/dumps.py finds and reads them. A listing is
always rebuilt, since nothing else can read it. A plain dump is rebuilt only when it gives a file
flagscan knows (a zip, a picture): what else it gives, the decode check reads already. The rebuilt
file stays in memory and gets its own block, like a file from a zip; --rebuild writes it out.
"""
from .. import dumps
from ..convert import size_text
from ..model import Finding, Kind, Target
from . import check, step


@check("dumps", about="Rebuilds a file written out as text (a hex listing such as xxd's, plain hex, base64, "
       "binary digits or decimal numbers) and scans it", types=("text",), title="Dumps")
def dumps_check(target, context):
    reading = dumps.read(target.data)
    several = len(reading.dumps) > 1
    findings, rebuilt, left = [], [], []
    for dump in reading.dumps:
        key, what, extension = dumps.file_kind(dump.data)
        place = dumps.lines_text(dump.first, dump.last)
        if not dump.listing and key in ("text", "unknown"):
            left.append(f"{place} ({dump.kind}) gives {what}")
            continue
        name = dumps.file_name(target.name, dump, several, extension)
        size = size_text(len(dump.data))
        findings.append(Finding(Kind.DATA, f"rebuilt: {name}, {what} ({size}) from {dump.kind}", check="dumps",
                                where=place, data=Target(name=name, data=dump.data,
                                                         origin=f"{target.name}, rebuilt from {dump.kind} on {place}")))
        findings += [Finding(Kind.NOTE, f"{dump.kind}: {note}", check="dumps", where=place) for note in dump.notes]
        rebuilt.append(f"{what} ({size}) from {dump.kind}")
    unread = [item for item in reading.unread if item.listing]   # a plain block that fails is most likely not a dump
    findings += [Finding(Kind.WARNING, f"{item.what}, not read: {item.reason}", check="dumps",
                         where=dumps.lines_text(item.first, item.last)) for item in unread]
    if len(rebuilt) == 1:
        outcome = f"rebuilt {rebuilt[0]}"
    elif rebuilt:
        outcome = f"rebuilt {len(rebuilt)} files from dumps (see below)"
    elif len(left) == 1:
        outcome = f"nothing rebuilt: {left[0]}, which Decode reads"
    elif left:
        outcome = f"nothing rebuilt: its {len(left)} dumps give text or unknown data, which Decode reads"
    else:
        outcome = "no dump found" if not unread else ""
    if unread:
        couldnt = f"found {'a dump' if len(unread) == 1 else f'{len(unread)} dumps'} it couldn't read (see below)"
        outcome = f"{outcome}; {couldnt}" if outcome else couldnt
    return [step("dumps", outcome)] + findings
