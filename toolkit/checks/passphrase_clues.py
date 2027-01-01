"""Check: lists short texts the scan already found in this file, as passphrases steghide may try.

Why this exists
---------------
steghide (the check next in the sequence) needs a passphrase, and challenges often leave it in
plain sight: written in the picture's comment, an EXIF field, a string, or hidden one step away
in a line of base64 that the decode check has already turned into readable words. The empty
passphrase and any typed with --passphrase are tried by the steghide check itself; this check
adds the texts the scan has already dug out of the same file.

What it does, and does not do
-----------------------------
It reads what earlier checks on this same file reported (the scan hands each check that list in
`context.found`) and copies out every short text: a comment, a metadata value, a string, a
decoded message, the text at the start of the pixel bits. It also pulls the value out of a
labelled line like "the passphrase is sunset". Each surviving text is listed once, as a
"possible passphrase" note; the steghide check reads those notes back and tries each clue
exactly as written. It never invents, varies, or guesses a passphrase, and it never tries a
list of common words -- only text that is actually present in this file.

"This file, found first" (Isaac's choice): only texts found on this same target, by the checks
that ran before this one. A clue in another file of the same run, or one found after the picture
was tried, is tried at the end of the run instead, by the clue round (Step 49, toolkit/links.py),
which reads every target's clues with clues_in below.
"""
import re
from typing import NamedTuple

from ..filetype import identify, to_utf8
from ..model import Finding, Kind
from . import check, step
from .exiftool import field_from_note

NOTE_PREFIX = "possible passphrase: "   # how each clue is written; the steghide check reads it back
DEFAULT_CLUES = 20                       # the most clues listed (and tried) per picture; [limits] clues
MAX_LENGTH = 40                          # a whole text this long or shorter counts as a clue on its own

# A labelled line: "password is sunset", "key: sunset", "passphrase = sunset". The value is what
# follows the label, up to the end of the text or of the sentence/clause (a comma, full stop,
# semicolon, or ? or !), so trailing prose ("...is sunset. Keep it secret.") is left off. The joiner
# "is"/"are" must be a whole word, so "key island" is not read as key -> "land". Tried first, as the
# likeliest passphrase. Since Step 51 the label may say what it is for (Isaac's choice): "the password
# for cat.jpg is sunset", "key to the zip: sunset", "password (cat.jpg) = sunset", in 40 characters or
# fewer that start with for, of or to, or stand in brackets. A value is read for 200 characters at most:
# one over MAX_LENGTH is no clue anyway.
LABEL = re.compile(r'\b(?P<label>passphrase|password|pass|key|secret)\b'
                   r'(?P<what_for>\s+(?:for|of|to)\s+[^\n:=,;!?]{1,40}?|\s*\([^\n()]{1,40}\))?'
                   r'(?:\s+(?:is|are)\s+|\s*[:=]\s*)'
                   r'(?P<value>\S[^,.;!?\n]{0,199})', re.IGNORECASE)

# EXIF and XMP fields a person usually writes by hand, so a passphrase is likelier there than in a
# field the camera fills in. Clues from these are tried before the rest (rank 1, not rank 2).
PEOPLE_EXIF = {"ImageDescription", "Artist", "Copyright", "UserComment", "DocumentName",
               "CameraOwnerName", "XPTitle", "XPComment", "XPAuthor", "XPKeywords", "XPSubject"}
PEOPLE_XMP = ("dc:", "photoshop:Headline", "photoshop:LayerText")
# The same for the fields exiftool lists (Step 27), by the field's name after its group: an IPTC
# caption or keywords, a PDF's author, a sound file's comment, a maker note's owner name.
PEOPLE_FIELDS = {"Caption-Abstract", "By-line", "Headline", "Keywords", "ObjectName", "CopyrightNotice",
                 "Writer-Editor", "SpecialInstructions", "Credit", "Source", "Author", "Title", "Subject",
                 "Comment", "Description", "Artist", "Copyright", "OwnerName", "Creator"}
# The same for a PNG's text chunks (Step 49): the keywords the PNG standard names for text a person
# writes. "Software" and "Creation Time" are filled in by programs, so they rank with the rest.
PEOPLE_CHUNKS = {"Title", "Author", "Description", "Copyright", "Disclaimer", "Warning", "Source", "Comment"}
WHOLE_FILE = "the whole file"   # where a short text file's whole text came from (Step 49)
NEARBY = 200                    # how much of a clue's line is kept on each side of it: a file can be one long line


class Clue(NamedTuple):
    """A text steghide may try as a passphrase."""
    text: str    # exactly as it will be tried
    where: str   # where it stands: 'the comment, after "password"'
    rank: int    # its kind: 0 a labelled value, 1 a place a person writes, 2 everywhere else
    line: str    # the line it stands on, where the clue round looks for the names of files (Step 51)
    own: bool = False   # whether that's a line of a text file itself, and not a note


def _trim(text):
    """A clue as it will be tried: no surrounding spaces, one pair of wrapping quotes removed, and
    a full stop at the end removed. Nothing else is changed; the passphrase is tried as written.
    A full stop is taken off both before and after the quotes, so "sunset". and "sunset." both give
    sunset."""
    text = text.strip()
    for _ in range(2):   # once outside the quotes ("x".), once inside them ("x.")
        if text.endswith("."):
            text = text[:-1].rstrip()
        for quote in ('"', "'", "`"):
            if len(text) >= 2 and text[0] == quote and text[-1] == quote:
                text = text[1:-1].strip()
                break
    return text


def _labelled(text):
    """Each label in the text that has a value, in order, as a match of LABEL. After one that says what it is for,
    the text behind the label is read again, so it never hides a plain one: "key to the picture: the password is
    sunset" gives both values."""
    at = 0
    while labelled := LABEL.search(text, at):
        yield labelled
        at = labelled.end("label") if labelled["what_for"] else labelled.end()


def source_of(finding):
    """For a note that carries text from inside the file, return (the text, where it came from, rank).
    Rank 1 is a place a person usually writes (a comment, a title); rank 2 is everywhere else.
    None for a note that carries no such text (a field count, a GPS position, a "couldn't be read" line).
    Footprints (Step 50) read a file's fields and comments with it too."""
    # The notes an earlier check can leave on a JPEG, BMP or WAV (the files this check runs on): a JPEG
    # comment, a readable or keyword string, EXIF/XMP fields, the fields exiftool lists (since Step 27),
    # and the text at the start of a BMP's pixel bits. Since Step 49 the clue round reads every file's
    # notes, so two that never reach a picture of their own count too: a PNG's text chunk and a zip's
    # comment.
    field = field_from_note(finding)   # a field exiftool listed (Step 27): "IPTC Caption-Abstract: ..."
    if field:
        label, value = field
        return value, label, 1 if label.split(" ", 1)[1] in PEOPLE_FIELDS else 2
    message = finding.message
    if message.startswith("comment: "):
        return message[len("comment: "):], "the comment", 1
    if message.startswith("zip comment: "):
        return message[len("zip comment: "):], "the zip comment", 1
    if message.startswith("text chunk "):   # "text chunk Comment: ..." (png_chunks)
        key, sep, value = message[len("text chunk "):].partition(": ")
        if sep:
            return value, f"the text chunk {key}", 1 if key in PEOPLE_CHUNKS else 2
    if message.startswith("readable: "):
        how = f" ({finding.how})" if finding.how else ""
        return message[len("readable: "):], f"decoded text{how}", 2
    if message.startswith("string: "):
        return message[len("string: "):], "a string in the file", 2
    marker = " start with text: "
    if marker in message:
        return message.split(marker, 1)[1], "the pixel bits", 2
    # "EXIF Artist: ..." or "XMP dc:creator: ...". An XMP name has a colon of its own, so split on the
    # first ": " (colon and space); the field count and problem lines start "EXIF:"/"XMP:" and are skipped.
    for prefix, people in (("EXIF ", PEOPLE_EXIF), ("XMP ", PEOPLE_XMP)):
        if message.startswith(prefix):
            name, sep, value = message[len(prefix):].partition(": ")
            if not sep or value == "couldn't be shown":
                return None
            rank = 1 if (name in people if prefix == "EXIF " else name.startswith(people)) else 2
            return value, f"{prefix}{name}", rank
    return None


def _clues_from(finding):
    """The clues one note offers: the whole text if it is short, and the values after its labels up to the first
    plain one, which rank first (rank 0). The note's text counts as their line."""
    found = source_of(finding)
    if found is None:
        return []
    text, source, rank = found
    clues = []
    for labelled in _labelled(text):
        value = _trim(labelled["value"])
        if value and len(value) <= MAX_LENGTH:
            clues.append(Clue(value, f'{source}, after "{labelled["label"].lower()}"', 0, text))
        if not labelled["what_for"]:
            break
    whole = _trim(text)
    if whole and len(whole) <= MAX_LENGTH:
        clues.append(Clue(whole, source, rank, text))
    return clues


def clues_for(target, context):
    """Every clue this file offers, best first, each once. This check lists them as notes; the
    steghide check reads those notes back (it does not call this), so the order here is the order
    steghide tries them."""
    found = {}   # clue -> (rank, where it came from); the first, best-ranked sighting is kept
    order = []
    for owner, finding in context.found:
        if owner is not target or finding.kind is not Kind.NOTE:
            continue
        for clue, source, rank, *_ in _clues_from(finding):
            if clue not in found:
                found[clue] = (rank, source)
                order.append(clue)
            elif rank < found[clue][0]:
                found[clue] = (rank, found[clue][1])   # a better reason to try it first; keep first source
    order.sort(key=lambda clue: found[clue][0])   # stable: same rank keeps the order first seen
    return [(clue, found[clue][1]) for clue in order]


def _line(text, start, end):
    """The line of the text that this part of it stands on, as far as NEARBY characters on each side. A line cut
    short gets a _ there, so the end of a name it was cut in ("2.jpg" of "12.jpg") isn't taken for another file's."""
    before, after = text[max(0, start - NEARBY):start], text[end:end + NEARBY]
    first, last = before.rpartition("\n")[2], after.partition("\n")[0]
    cut_before = "_" if len(first) == NEARBY < start else ""
    cut_after = "_" if len(last) == NEARBY < len(text) - end else ""
    return cut_before + first + text[start:end] + last + cut_after


def text_clues(text):
    """The clues a text file's own text offers (Step 49, Isaac's choice): the value after every label in
    it ("password: sunset", "the key is sunset"), and the whole text when it is MAX_LENGTH characters or
    fewer (a file holding only "sunset"). A long text's ordinary lines are not clues. A label's value ranks
    first (0), the whole of a short file next (1), since a person wrote it."""
    clues = []
    for labelled in _labelled(text):
        value = _trim(labelled["value"])
        if value and len(value) <= MAX_LENGTH:
            clues.append(Clue(value, f'after "{labelled["label"].lower()}"', 0,
                              _line(text, labelled.start(), labelled.end()), own=True))
    stripped = text.strip()
    if len(stripped) <= 2 * MAX_LENGTH:   # a text twice a clue's length, the spaces round it aside, isn't a short file
        whole = _trim(stripped)
        if whole and len(whole) <= MAX_LENGTH:
            clues.append(Clue(whole, WHOLE_FILE, 1, stripped, own=True))
    return clues


def clues_in(target, findings):
    """Every clue one target offers, in the order found: the short texts its notes carry, as this check
    reads them on a picture, and, for a text file, what its own text offers (text_clues). For the clue
    round (Step 49), which reads every target of a run: a clue may come out more than once here, and the
    round keeps each once. A clue with a zero byte in it is left out: no program can be given one."""
    clues = [clue for finding in findings if finding.kind is Kind.NOTE for clue in _clues_from(finding)]
    if identify(target.data)[0] == "text":
        clues += text_clues(to_utf8(target.data).decode("utf-8", "replace").lstrip("\ufeff"))   # no byte-order mark
    return [clue for clue in clues if "\0" not in clue.text]


@check("passphrase_clues", about="Short texts already found in the file, listed as passphrases steghide can try",
       types=("jpg", "bmp", "wav"), title="Passphrase clues")
def passphrase_clues(target, context):
    limit = context.config.get("limits", {}).get("clues", DEFAULT_CLUES)
    clues = clues_for(target, context)
    if not clues:
        return [step("passphrase_clues", "none found")]
    findings = [step("passphrase_clues", f"{len(clues)} found (see below)")]
    for clue, source in clues[:limit]:
        findings.append(Finding(Kind.NOTE, f"{NOTE_PREFIX}{clue}", check="passphrase_clues", where=source))
    if len(clues) > limit:
        extra = len(clues) - limit
        findings.append(Finding(Kind.NOTE, f"{extra} more short text{'s' if extra != 1 else ''} found but not "
                                f"tried (the limit is {limit}, from 'clues' under [limits])", check="passphrase_clues"))
    return findings
