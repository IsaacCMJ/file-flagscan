"""Check: the metadata the other checks don't read, read by exiftool (Step 27).

What exiftool is
----------------
exiftool (by Phil Harvey) reads the metadata of hundreds of file types: pictures, PDFs, sound,
video, Office documents and programs. flagscan has its own small reader for EXIF and XMP in
JPEG and PNG pictures (the metadata check, Step 24), which needs nothing installed. exiftool
reaches the rest: IPTC captions and Photoshop data in a JPEG, a camera maker's own notes, a PDF's
author and title, the tags of a sound file, the header fields of a program.

"Both run; the tool fills the gaps" (Isaac's choice)
----------------------------------------------------
exiftool's answer is sorted into three piles:
  * Left out. The System group describes the temporary copy exiftool was handed, not your file:
    its name is in.bin and its dates are today's, so showing them would plant false clues. The
    File group says what kind of file it is (its type, size, byte order), except its Comment
    field, where exiftool keeps a GIF's comment. Composite fields are worked out from the others,
    and the ExifTool group names exiftool's own version. Also left out: what another flagscan
    check already shows for this file type (EXIF and XMP in a JPEG or PNG, a PNG's chunks, a
    JPEG's comment, JFIF and MPF segments, a zip's member headers and comment), which would only
    appear twice. Numbers (an exposure time, a page count) and raw bytes hold no text, and a date
    of all zeros is no date.
  * Searched, not listed. The colour profile (the ICC groups), which every camera and editor
    copies in, the same in thousands of pictures, and version fields ("GIFVersion: 89a"), which
    only say which edition of the format the file follows.
  * Listed. Every other field that holds text, by group and name ("IPTC Caption-Abstract: ..."),
    run through the flag search and the decoders (dates are listed but not decoded: decoding the
    digits only invents nonsense). The same text again under a language ending ("Copyright" and
    "Copyright-en-US" in a font) is listed once. At most 50 fields are listed (a binary plist can
    hold hundreds); the rest are still searched and decoded.
In a text file every field is a piece of the text (a JSON key, an HTML title, an SVG attribute),
which the flag search and the decoders already read whole, so nothing is listed or decoded. The
fields are still searched for flags, because exiftool has undone the text's own escaping:
"&#115;ample{...}" in HTML and "\\u0073ample{...}" in JSON come out as "sample{...}".
A flag in exiftool's text that an earlier check already reported (a caption stored as plain text,
which the flag search saw) is not reported again: the step line counts only what exiftool added.
exiftool's warnings and errors ("Invalid xref table") are listed too, as they say a file is
damaged or was edited by hand, except in JPEG, PNG and zip files and disk images, whose structure
flagscan's own checks walk and report on (a disk image's through Sleuth Kit, since Step 28: there
exiftool only says "First 1025 bytes of file is binary zeros"), and in text files, where they only
say the text isn't tidy HTML or XML.

exiftool runs through the tool adapter (toolkit/tools.py), here or inside WSL, on every file in
every scan (Isaac's choice): about a third of a second each from Windows. The copy is always
called in.bin, so exiftool goes by the bytes alone: named in.pcap, a good network capture got
"File format error", because the name made exiftool expect a format it then couldn't find.
Since Step 46 the files waiting in one scan share a run of exiftool, as binwalk's do (Step 45: the
tool adapter's shared()). Given several files, exiftool answers with one JSON object for each, the same
as a run on that file alone gives but for the copy's name (SourceFile, System:FileName), which is put
back to in.bin; every copy's name ends in .bin. A shared run is used only when it wrote nothing as an
error and gave one object for each file.
"""
import json
import re

from .. import tools
from ..decoding import DEFAULT_PIECES, first_pieces
from ..filetype import identify
from ..model import Finding, Kind
from . import check, step
from .decode import decode_findings
from .flag_search import flag_pattern

COPY = "in.bin"
# -j: the answer as JSON. -G1: each field named with its group ("IPTC:Caption-Abstract").
# -n: values as stored, not prettied up (an exposure stays 0.008, not "1/125"). -a: keep a field
# that appears twice. -u: include fields exiftool has no name for. -q: no "1 image files read".
OPTIONS = ["-j", "-G1", "-n", "-a", "-u", "-q"]
ARGUMENTS = OPTIONS + [COPY]

NEVER = {"System", "Composite", "ExifTool"}   # groups never shown (and File, all but its Comment)
EXIF = r"(IFD\d|ExifIFD|GPS|InteropIFD|SubIFD\d*|GlobParamIFD):"   # what the metadata check reads
XMP = r"XMP(-[^:]*)?:"
# What another flagscan check already shows, by file type, as "Group:Name" patterns.
SHOWN_ELSEWHERE = {
    "jpg": re.compile(rf"{EXIF}|{XMP}|(JFIF|JFXX|MPF\d*|MPImage\d*):|File:Comment$"),   # metadata, jpeg_segments, hidden_files
    "png": re.compile(rf"{EXIF}|{XMP}|PNG(-[^:]*)?:"),                                  # metadata, png_chunks
    "zip": re.compile(r"ZIP:|File:Comment$"),                                           # archives
}
WALKED = {"jpg", "png", "zip", "disk"}   # file types whose structure flagscan's checks walk, reporting any problem
TEXT = "text"                     # identify()'s name for a text file, which the other checks read whole
COLOUR_PROFILE = re.compile(r"ICC(_Profile|-.*)?$")
VERSION = re.compile(r".*Version$")
LANGUAGE = re.compile(r"-[a-z]{2,3}(-[A-Z]{2})?$")   # exiftool's language ending on a field's name ("-en-US")
MOST_LISTED = 50   # the most fields listed for one file; the rest are still searched and decoded
DATE = re.compile(r"\d{4}:\d\d:\d\d( \d\d:\d\d(:\d\d(\.\d+)?)?([+-]\d\d:\d\d|Z)?)?")   # exiftool's way of writing a date
BINARY = re.compile(r"\(Binary data \d+ bytes")   # what exiftool shows for raw bytes (searched elsewhere: they are in the file)
# exiftool's ways of saying there is nothing for it to read (the file-type check already says a file is empty)
NOT_READ = {"Unknown file type", "Unsupported file type", "File is empty"}
WARNING_PREFIX = "exiftool's warning: "
# The advice in flagscan.toml that this check carries out (see ALREADY_DONE_BY in advisor.py).
RUN_IT = re.compile(r":\s*exiftool\b")

# How a listed field reads: its group, a space, its name, then the value ("IPTC Caption-Abstract: ...").
# Neither part ever holds a space or an apostrophe, which tells a field apart from this check's
# other notes ("exiftool's warning: ...", "readable: ...").
FIELD_NOTE = re.compile(r"([A-Za-z][\w-]*) ([\w-]+): (.*)", re.DOTALL)


def _line(text, limit=100):
    """A value on one line: no line breaks, odd characters as dots, cut short if long."""
    text = "".join(char if char.isprintable() else "." for char in " ".join(text.split()))
    return text if len(text) <= limit else text[:limit] + "..."


def _text(value):
    """The text of a value, or None for one that holds no text: a number, a yes/no, raw bytes."""
    if isinstance(value, list):
        parts = [part for part in (_text(item) for item in value) if part is not None]
        return ", ".join(parts) if parts else None
    if isinstance(value, str) and value.strip() and not BINARY.match(value):
        return value
    return None


def _answer(output):
    """The fields from exiftool's JSON, as {"Group:Name": value}. exiftool prints a list holding one
    object per file; anything printed after it (an error line) is ignored. None if there is no JSON."""
    start = output.find("[")
    if start == -1:
        return None
    try:
        answer, _ = json.JSONDecoder().raw_decode(output, start)
    except ValueError:
        return None
    return answer[0] if isinstance(answer, list) and answer and isinstance(answer[0], dict) else None


def _run(target, context, seconds):
    """exiftool's answer for this file, read along with the files waiting in the scan where they can share a run
    (Step 46)."""
    def together(targets):
        files = tools.copies(targets, COPY)
        parts = _parts(tools.run("exiftool", OPTIONS + list(files), files, seconds), files)
        return None if parts is None else [parts[name] for name in files]

    return tools.shared("exiftool", target, context,
                        lambda one: tools.run("exiftool", ARGUMENTS, {COPY: one.data}, seconds), together)


def _parts(result, names):
    """{name: Result} from one run of exiftool on the files `names`: each one's object of the answer, as a run on
    that file alone gives it: its SourceFile and FileName are in.bin, and its exit code is 1 only when exiftool
    couldn't read it. None when the run can't stand for a run on each: it was stopped or couldn't start, wrote
    anything as an error, or its answer isn't one object for each file."""
    if (not result.ran or result.timed_out or result.code not in (0, 1)
            or result.output != result.stdout.decode("utf-8", "replace")):   # anything in its error output
        return None
    text = result.output
    start = text.find("[")
    if start == -1 or text[:start].strip():
        return None
    try:
        answer, end = json.JSONDecoder().raw_decode(text, start)
    except ValueError:
        return None
    if not isinstance(answer, list) or len(answer) != len(names) or text[end:].strip():
        return None
    parts = {}
    for item in answer:
        name = item.get("SourceFile") if isinstance(item, dict) else None
        if not isinstance(name, str) or name not in names or name in parts:
            return None
        item = {**item, "SourceFile": COPY}
        if "System:FileName" in item:
            item["System:FileName"] = COPY
        output = json.dumps([item], ensure_ascii=False, indent=2) + "\n"
        parts[name] = tools.Result("exiftool", ran=True, code=1 if "ExifTool:Error" in item else 0, output=output,
                                   where=result.where, stdout=output.encode("utf-8"))
    return parts


def field_from_note(finding):
    """(the field's label, its value) for a note this check listed, or None for any other finding.
    The passphrase_clues check uses it to take short values as clues."""
    if finding.check != "exiftool" or finding.kind is not Kind.NOTE:
        return None
    match = FIELD_NOTE.fullmatch(finding.message)
    return (f"{match.group(1)} {match.group(2)}", match.group(3)) if match else None


class _Budget:
    """One decoding budget for every value: values are decoded in order until the pieces run out
    ('pieces' under [limits], the same budget the metadata check gives one picture)."""

    def __init__(self, context):
        self.left = context.config.get("limits", {}).get("pieces", DEFAULT_PIECES)
        self.values = self.decoded = 0

    def decode(self, text, context, label):
        self.values += 1
        if self.left <= 0:
            return []
        self.decoded += 1
        left = self.left
        self.left -= len(first_pieces(text, left)[0])
        return decode_findings(text, context, "exiftool", lambda _: label, limit=left)


def sort_fields(fields, type_key):
    """Sort exiftool's fields into piles: (listed, searched only, shown elsewhere). The first two
    hold (label, text) pairs, such as ("IPTC Caption-Abstract", "..."); the last holds keys. Fields
    with no text (numbers, raw bytes), the groups never shown, and the same text again for another
    language are in none of them. In a text file, every field is searched only."""
    elsewhere = SHOWN_ELSEWHERE.get(type_key)
    listed, searched, shown, seen = [], [], [], set()
    for key, value in fields.items():
        group, _, name = key.rpartition(":")
        if not group or group in NEVER or (group == "File" and name != "Comment"):
            continue
        if elsewhere and elsewhere.match(key):
            shown.append(key)
            continue
        text = _text(value)
        if text is None or (DATE.fullmatch(text) and not text.strip("0: ")):
            continue   # no text, or a date of all zeros (no date was ever set)
        plain = LANGUAGE.sub("", name)   # "Copyright-en-US" is the Copyright, in one language
        if (group, plain, text) in seen:
            continue
        seen.add((group, plain, text))
        only_searched = type_key == TEXT or COLOUR_PROFILE.match(group) or VERSION.match(plain)
        (searched if only_searched else listed).append((f"{group} {name}", text))
    return listed, searched, shown


def _problems(fields, type_key):
    """exiftool's errors and warnings as notes, for the file types flagscan doesn't walk itself."""
    said = fields.get("ExifTool:Warning", [])
    said = [str(item) for item in (said if isinstance(said, list) else [said])]
    error = fields.get("ExifTool:Error")
    unread = error in NOT_READ or any(warning in NOT_READ for warning in said)
    if type_key in WALKED or type_key == TEXT:
        return [], unread
    notes = []
    if error and error not in NOT_READ:
        notes.append(Finding(Kind.NOTE, f"exiftool couldn't read the file: {_line(str(error))}", check="exiftool"))
    notes += [Finding(Kind.NOTE, f"{WARNING_PREFIX}{_line(warning)}", check="exiftool")
              for warning in said if warning not in NOT_READ]
    return notes, unread


def _own_advice(target, context, type_key):
    """When exiftool can't run, the advice to run it by hand stays, given as this check's own: the
    advisor drops the general line once this check has run (see ALREADY_DONE_BY in advisor.py)."""
    lines = context.config.get("next_actions", {}).get(type_key, [])
    return [Finding(Kind.NEXT, line.replace("{file}", target.name), check="exiftool")
            for line in lines if RUN_IT.search(line)]


@check("exiftool", about="Metadata the other checks don't read (IPTC, maker notes, PDF, sound and program fields), "
       "read by exiftool", needs=("exiftool",), title="ExifTool")
def exiftool(target, context):
    type_key, _ = identify(target.data)
    seconds = tools.seconds_from(context)
    result = _run(target, context, seconds)
    if not result.ran:
        return ([step("exiftool", "skipped: exiftool isn't installed"), tools.skipped("exiftool", "exiftool")]
                + _own_advice(target, context, type_key))
    if result.timed_out:
        return [step("exiftool", f"stopped after {seconds} seconds (see below)"),
                tools.stopped("exiftool", "exiftool", seconds)]
    if result.code is None:   # it couldn't be started at all
        return [step("exiftool", "skipped: exiftool couldn't be started (see below)"),
                Finding(Kind.WARNING, f"exiftool couldn't be started: {result.output}", check="exiftool")]
    fields = _answer(result.output)
    if fields is None:   # it said something that isn't JSON
        said = result.output.strip().splitlines()[-1] if result.output.strip() else "no answer"
        return [step("exiftool", "couldn't read its answer (see below)"),
                Finding(Kind.WARNING, f"exiftool gave no answer flagscan can read: {_line(said)}", check="exiftool")]

    findings, unread = _problems(fields, type_key)
    listed, searched, shown = sort_fields(fields, type_key)
    pattern, budget = flag_pattern(context.prefix), _Budget(context)
    for label, text in listed[:MOST_LISTED]:
        findings.append(Finding(Kind.NOTE, f"{label}: {_line(text)}", check="exiftool"))
    if len(listed) > MOST_LISTED:
        extra = len(listed) - MOST_LISTED
        findings.append(Finding(Kind.NOTE, f"{extra} more field{'s' if extra != 1 else ''} not listed (at most "
                                f"{MOST_LISTED} are), but searched for flags all the same", check="exiftool"))
    for label, text in listed + searched:
        data = text.encode("utf-8")
        # exiftool has already undone the file's own encoding (UTF-16, a PDF's hex or compressed
        # objects, HTML's &#...; and JSON's \u...), so the flag search runs on its text too: the
        # raw-bytes search may not see it
        for match in pattern.finditer(data):
            findings.append(Finding(Kind.FLAG, match.group().decode("ascii"), check="exiftool", where=label,
                                    how="exiftool"))
        if type_key != TEXT and not DATE.fullmatch(text):   # the decode check reads a text file whole
            findings += budget.decode(data, context, label)
    # a flag an earlier check already found in this file (plain text the flag search saw) is not news
    already = {finding.message for owner, finding in context.found if owner is target and finding.kind is Kind.FLAG}
    findings = [finding for finding in findings if not (finding.kind is Kind.FLAG and finding.message in already)]

    flags = len({finding.message for finding in findings if finding.kind is Kind.FLAG})   # one flag in two fields is one
    if flags:
        outcome = "flag found" if flags == 1 else f"{flags} flags found"
    elif listed:
        outcome = f"{len(listed)} field{'s' if len(listed) != 1 else ''} the other checks don't read"
    elif unread:
        outcome = "nothing: exiftool doesn't read this kind of file"
    elif searched and type_key == TEXT:
        count = "its one field is" if len(searched) == 1 else f"its {len(searched)} fields are"
        outcome = f"nothing to list: {count} part of the text, which the other checks read (searched for flags)"
    elif searched:
        outcome = "nothing to list (only colour-profile and version fields, searched for flags)"
    elif shown:
        outcome = "nothing the other checks don't show"
    else:
        outcome = "no metadata"
    if findings:
        outcome += " (see below)"
    steps = [step("exiftool", outcome)]
    if budget.decoded < budget.values:
        steps.append(step("exiftool", f"decoded {budget.decoded:,} of {budget.values:,} values "
                                      "('pieces' under [limits] in flagscan.toml)"))
    return steps + findings
