"""Reading a dump back into the file it was made from (Step 32).

A dump is a file written out as text, so that it can go where only text goes: a chat, a web page,
a challenge's description. This module finds the dumps in a text and gives back their bytes.
`--rebuild` writes them out as files (toolkit/convert.py), and the dumps check scans them.

Two families:

* Listings: the bytes in hex, with an offset at the start of each line (how many bytes came before
  it) and usually the same bytes as characters at the end. xxd, hexdump -C, od -A x -t x1z,
  PowerShell's Format-Hex, CyberChef's To Hexdump and tshark -x all write one. Only the middle part is
  the file. The offsets are a free check: each line must start where the one before it ended, so a
  missing or doubled line shows. A line holding only "*" stands for copies of the line before it
  (hexdump writes it instead of repeating identical lines), as many as the next offset says.
* Plain dumps, on lines of their own: hex (any spacing, with 0x or \\x before each byte, or a C
  array as xxd -i writes it), base64 (wrapped or not, standard or URL-safe, or between -----BEGIN and
  -----END lines), binary digits, or decimal numbers. Base64 in a data: URL is found anywhere in a line.

Dumps of 2-byte words (plain hexdump, od -x, od's octal words) and xxd -e's reversed groups show the
bytes of each group in reverse order on a PC. They are recognised and reported, never read.

A big text (a word list, a log) is first searched for lines that could belong to a dump, at the
speed of one regular expression; only those lines and a few around them are read line by line.
"""
import base64
import binascii
import os
import re
import zlib
from collections import Counter
from dataclasses import dataclass

from .filetype import EXTENSIONS, identify, to_utf8

PLAIN_FLOOR = 8          # a plain dump shorter than this (in bytes) is ignored, unless it is the whole text
STREAM_WIDTH = 20        # a stream (base64, or hex or binary with no spaces) on one line is at least this long,
BASE64_WIDTH = 40        # and base64 wrapped over lines has lines at least this long (60 to 76 in practice)
SPACED_GROUPS = 4        # a spaced dump (hex, binary or decimal) has at least this many groups on a line
WHOLE_TEXT_BELOW = 1_000_000   # a text shorter than this (in characters) is read line by line in full
_ABOVE, _BELOW = 6, 2    # the lines read around a likely part of a dump: Format-Hex's header above,
                         # a short last line, a final offset or an -----END line below


@dataclass
class Dump:
    """One dump found in a text, read back into bytes."""
    data: bytes
    kind: str             # how the report names it: "an xxd dump", "base64", "binary digits"...
    first: int            # its first line, counted from 1
    last: int             # its last line
    listing: bool         # a listing (with offsets), checked line by line
    notes: tuple = ()     # anything worth adding: "the * on line 3 stands for 11 more copies of line 2"
    whole: bool = False   # it is everything the text holds (nothing else but blank lines)


@dataclass
class Unread:
    """Something that looks like a dump but wasn't read: it doesn't add up, or its bytes would come out
    in the wrong order (2-byte words). Reported as "{what}, not read: {reason}"."""
    what: str             # what it is, as the report names it
    reason: str           # why it wasn't read
    first: int
    last: int
    listing: bool = True  # a listing (it had offsets); a plain block is only reported to --rebuild


@dataclass
class Reading:
    """Everything found in one text."""
    dumps: list           # Dump, in the order they appear
    unread: list          # Unread, in the order they appear
    left_out: int         # lines with something on them that belong to no dump
    lines: int            # lines in the text


def text_of(data):
    """A file's bytes as text, every line break as \\n: UTF-16 (PowerShell 5.1 writes it) and a UTF-8
    byte-order mark are handled; a byte that isn't UTF-8 becomes a replacement mark, which only a text
    column holds. (Breaking lines only at \\r and \\n matters: str.splitlines also breaks at U+0085,
    which Format-Hex writes in its text column for the byte 0x85.)"""
    data = to_utf8(data)
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def lines_text(first, last):
    """'line 4' or 'lines 4 to 20'."""
    return f"line {first}" if first == last else f"lines {first} to {last}"


def file_kind(data):
    """What rebuilt bytes are: (type key, how a sentence names them, the extension for a file of them),
    as ("zip", "a ZIP archive", "zip"), ("text", "text", "txt") or ("unknown", "unknown data", "bin")."""
    key, description = identify(data)
    extension = EXTENSIONS.get(key, ("bin",))[0]
    if key in ("text", "unknown") or description.endswith("audio"):
        return key, description, extension
    article = "an" if description[0] in "AEIOUaeiou" or description.startswith("xz") else "a"
    return key, f"{article} {description}", extension


def file_name(source, dump, several, extension):
    """The name for the file a dump in the text called `source` rebuilds: dump.zip, or dump_line19.zip
    when the text holds several; dump_rebuilt.txt when the plain name would be the dump's own."""
    stem = os.path.splitext(os.path.basename(source))[0] or "dump"
    name = f"{stem}_line{dump.first}.{extension}" if several else f"{stem}.{extension}"
    return f"{stem}_rebuilt.{extension}" if name == os.path.basename(source) else name


_BLANK = re.compile(r"^[ \t]*$", re.M)
# a line that could belong to a dump; a block's short last line, a final offset, Format-Hex's header,
# a C array's opening and closing lines and PEM's -----BEGIN and -----END lines are picked up around these
_LIKELY = re.compile(
    r"^(?:[ \t]*(?:[0-9A-Fa-f]{4,16}:?[ \t]+[0-9A-Fa-f]{2}"   # a listing line: an offset, then hex
    r"|\*[ \t]*$"                                             # hexdump's *
    r"|[A-Za-z0-9+/=_-]{20,}[ \t]*$)"                          # a stream (base64, hex, binary)
    r"|[ \t,;\[\]{}()]*(?:(?:0[xX]|\\x)?[0-9A-Fa-f]{1,64}"     # a line of nothing but 4 groups or more
    r"(?:[ \t,;:'\"{}\[\]()-]+|(?=\\x)|$)){4,}$)",
    re.M)


def read(data):
    """Every dump in a text (the file's bytes), as a Reading."""
    text = text_of(data)
    count = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    blank = len(_BLANK.findall(text)) - (1 if not text or text.endswith("\n") else 0)   # not the end itself
    nonblank = count - blank
    dumps, unread, used = [], [], 0
    whole_text = len(text) < WHOLE_TEXT_BELOW
    regions = [(0, text.split("\n")[:count])] if whole_text else _regions(text, count)
    for top, lines in regions:
        found, missing, taken = _read_lines(lines, whole_text)
        for item in found + missing:
            item.first += top
            item.last += top
        dumps += found
        unread += missing
        used += taken
    left_out = nonblank - used
    if not left_out and not unread and len(dumps) == 1:
        dumps[0].whole = True
    small = [dump for dump in dumps if not dump.listing and len(dump.data) < PLAIN_FLOOR and not dump.whole
             and not dump.kind.startswith("a C array")]   # 0x before every byte leaves no doubt
    for dump in small:   # a word that happens to read as hex or base64 is not a dump
        left_out += dump.last - dump.first + 1
    dumps = sorted((dump for dump in dumps if dump not in small), key=lambda dump: dump.first)
    return Reading(dumps, sorted(unread, key=lambda item: item.first), left_out, count)


def _likely(text):
    """Where the lines that could belong to a dump start in the text, in order."""
    starts = {match.start() for match in _LIKELY.finditer(text)}
    position = text.find(";base64,")
    while position >= 0:   # a data: URL can be anywhere in a line
        starts.add(text.rfind("\n", 0, position) + 1)
        position = text.find(";base64,", position + 1)
    return sorted(starts)


def _regions(text, count):
    """(the region's first line, counted from 0, and its lines) for each run of likely lines, with the
    lines around it."""
    ranges, line, position = [], 0, 0
    for start in _likely(text):
        line += text.count("\n", position, start)
        position = start
        if ranges and line <= ranges[-1][1] + 1:
            ranges[-1][1] = line
        else:
            ranges.append([line, line])
    merged = []
    for first, last in ranges:
        first, last = max(0, first - _ABOVE), min(count - 1, last + _BELOW)
        if merged and first <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], last)
        else:
            merged.append([first, last])
    regions, line, position = [], 0, 0
    for first, last in merged:
        while line < first:
            position = text.index("\n", position) + 1
            line += 1
        start = position
        while line <= last:
            following = text.find("\n", position)
            position = len(text) if following < 0 else following + 1
            line += 1
        regions.append((first, text[start:position].split("\n")[:last - first + 1]))
    return regions


def _read_lines(lines, whole_text):
    """The dumps in some lines: (dumps, unread, how many lines with something on them were used). Line
    numbers are counted from 1 within these lines."""
    used = [False] * len(lines)
    dumps, unread = [], []
    for first, last, result in _listings(lines):
        for index in range(first, last + 1):
            used[index] = True
        (dumps if isinstance(result, Dump) else unread).append(result)
    for first, last, result in _plain(lines, used, whole_text):
        for index in range(first, last + 1):
            used[index] = True
        (dumps if isinstance(result, Dump) else unread).append(result)
    for index, line in enumerate(lines):
        if "base64," in line:
            for result in _data_urls(line, index):
                used[index] = True
                dumps.append(result)
    return dumps, unread, sum(1 for index, line in enumerate(lines) if used[index] and line.strip())


# ---------------------------------------------------------------- listings

# an offset (4 to 16 hex digits), maybe a colon (xxd), then a space or the end of the line
_OFFSET = re.compile(r"[ \t]*([0-9A-Fa-f]{4,16})(:?)(?=[ \t]|$)")
_TOKEN = re.compile(r"\S+")
_HEX = re.compile(r"[0-9A-Fa-f]+")
_BITS = re.compile(r"[01]{8}")
# Format-Hex's lines above its listing: "Path: C:\..." (Windows PowerShell 5.1), "Label: ..." and
# "Offset Bytes ... Ascii" with a row of dashes (PowerShell 7), and the row of column numbers in both
_HEADER = re.compile(r"\s*(?:(?:Path|Label):\s|Offset\s+Bytes\b|-{4,}[\s-]*$|"
                     r"00 01 02 03 04 05 06 07 08 09 0[Aa] 0[Bb] 0[Cc] 0[Dd] 0[Ee] 0[Ff]\s*$)")
_WILDCARDS = ".?\ufffd"   # a text column's dot, and what a paste can turn a character into
_DOTS = bytes(byte if 0x20 <= byte <= 0x7e else 0x2e for byte in range(256))   # as xxd shows bytes


@dataclass
class _Line:
    index: int        # its place in the lines (0 = the first)
    kind: str         # "data", "star" (a * line) or "bare" (an offset alone: the length, at the end)
    offset: str = ""  # the offset as written
    colon: bool = False
    body: str = ""    # what follows the offset
    tokens: tuple = ()


def _entry(index, line):
    if line.strip() == "*":
        return _Line(index, "star")
    match = _OFFSET.match(line)
    if not match:
        return None
    body = line[match.end():]
    tokens = tuple((token.start(), token.end(), token.group()) for token in _TOKEN.finditer(body))
    return _Line(index, "data" if tokens else "bare", match.group(1), bool(match.group(2)), body, tokens)


def _runs(lines):
    """Runs of consecutive lines that could make a listing: offset lines and * lines. A run is cut where
    the offset goes back (a second listing starting again from 0: tshark -x prints one per packet), and
    ends with an offset alone (hexdump and od end with the length that way)."""
    run = []
    for index, line in enumerate(lines):
        entry = _entry(index, line)
        if entry is None or (entry.kind == "star" and not run):
            if run:
                yield run
            run = []
            continue
        previous = next((item for item in reversed(run) if item.kind != "star"), None)
        if previous is not None and entry.kind != "star" and int(entry.offset, 16) < int(previous.offset, 16):
            yield run
            run = []
        run.append(entry)
        if entry.kind == "bare":
            yield run
            run = []
    if run:
        yield run


# the line above Format-Hex's header that names the file, in the language PowerShell is set to:
# "           Path: C:\...", "           路徑:C:\..." (a colon, or a full-width one, and maybe no space)
_LABEL = re.compile(r"\s+[^\s:：][^:：]{0,30}[:：]\s*\S")


def _header_top(lines, first):
    """The first of Format-Hex's header lines just above a listing (blank lines between them are
    allowed), or None when there are none. Above its row of column numbers, the line naming the file
    is taken in too, whatever language its label is in, with the end of a long path that wrapped
    onto the next line."""
    top, index = None, first - 1
    while index >= 0 and (not lines[index].strip() or _HEADER.match(lines[index])):
        if lines[index].strip():
            top = index
        index -= 1
    if top is not None:
        for size in (1, 2):
            start = index - size + 1
            if start >= 0 and all(lines[line].strip() for line in range(start, index + 1)) \
                    and _LABEL.match(lines[start]) and (start == 0 or not lines[start - 1].strip()):
                return start
    return top


def _listings(lines):
    """Every listing in the lines: (first line, last line, Dump or Unread), counted from 0. A run of
    offset lines whose offsets never agree with what the lines hold isn't a listing: it is left to the
    plain dumps."""
    for run in _runs(lines):
        header = _header_top(lines, run[0].index)
        result = _listing(run, header is not None)
        if result is None:
            continue
        first = run[0].index if header is None else header
        result.first = first + 1   # its last line is its own: a word after it may have been left off
        yield first, result.last - 1, result


def _offsets(run, base):
    """The run's offsets as numbers (None for a * line), or None if one isn't a number in this base."""
    try:
        return [int(entry.offset, base) if entry.kind != "star" else None for entry in run]
    except ValueError:
        return None


def _pairs(run):
    """(position, the next position) for each data line followed straight away by another offset line."""
    return [(position, position + 1) for position, entry in enumerate(run[:-1])
            if entry.kind == "data" and run[position + 1].kind != "star"]


def _words(run):
    """What the run is when it is a dump of 2-byte words: groups of exactly 4 hex digits (hexdump,
    od -x) or 6 octal digits (od), no colon, no text column, and offsets that agree (hexdump and od
    end with the length, so even one line has an offset after it). Else None."""
    data = [entry for entry in run if entry.kind == "data"]
    if not data or any(entry.colon for entry in data):
        return None
    tokens = [token for entry in data for _, _, token in entry.tokens]
    if all(len(token) == 4 and _HEX.fullmatch(token) for token in tokens):
        what = "a dump of 2-byte words (plain hexdump, or od -x)"
    elif all(len(token) == 6 and re.fullmatch(r"[0-7]{6}", token) for token in tokens):
        what = "a dump of 2-byte words in octal (od)"
    else:
        return None
    for base in (16, 8):
        values = _offsets(run, base)
        pairs = _pairs(run)
        # each line holds 2 bytes a group; the last can hold one less (a file of an odd length)
        if values and pairs and all(values[after] - values[before] == 2 * len(run[before].tokens)
                                    or (after == len(run) - 1 and run[after].kind == "bare"
                                        and values[after] - values[before] == 2 * len(run[before].tokens) - 1)
                                    for before, after in pairs):
            return what
    return None


def _listing(run, header):
    """The run read as a listing: groups of hex or of binary digits (xxd -b), offsets in hex or in
    octal (od's own). Of the readings that work, the one whose text column shows the most lines wins;
    a listing that doesn't add up in any reading is an Unread; None when it isn't a listing at all."""
    words = _words(run)
    if words:
        return Unread(words, "on a PC it shows each pair of bytes swapped (4b50 for the bytes 50 4b)",
                      run[0].index + 1, run[-1].index + 1)
    result = _best_reading(run, header)
    if not isinstance(result, Dump) and len(run) > 1 and run[-1].kind == "bare":
        # a word that looks like a number (c0ffee) on the line after a listing that has no length line
        # of its own (xxd's) isn't its end
        shorter = _best_reading(run[:-1], header)
        if isinstance(shorter, Dump):
            return shorter
    return result


def _best_reading(run, header):
    readings = []
    for bits in (False, True):
        for base in (16, 8):
            values = _offsets(run, base)
            if values is not None:
                result = _read_listing(run, values, bits, header)
                if result is not None:
                    readings.append(result)
    if not readings:
        return None
    best = max(score for _, score in readings)
    return next(result for result, score in readings if score == best)


def _group(token, bits):
    """The bytes one group of a listing stands for, or None if it isn't a group."""
    if bits:
        return bytes([int(token, 2)]) if _BITS.fullmatch(token) else None
    if len(token) % 2 or not _HEX.fullmatch(token):
        return None
    return bytes.fromhex(token)


def _take(entry, count, bits):
    """The line's first groups that make exactly `count` bytes, and what follows them; None when its
    groups don't add up to exactly that."""
    groups, total = [], 0
    for _, end, token in entry.tokens:
        piece = _group(token, bits)
        if piece is None:
            return None
        groups.append(piece)
        total += len(piece)
        if total == count:
            return groups, entry.body[end:]
        if total > count:
            return None
    return None


def _texts(after, count):
    """What the text column after a line's groups could be: between | | (hexdump -C) or > < (od); the
    last `count` characters (a column can start or end with a space, the byte 0x20); or what is left
    with the spaces around it trimmed (an editor may trim the spaces at the end of a line)."""
    stripped = after.strip()
    texts = []
    if len(stripped) >= 2 and stripped[0] + stripped[-1] in ("||", "><"):
        texts.append(stripped[1:-1])
    for tail in (after, after.rstrip()):
        if len(tail) > count and tail[-count - 1] in " \t":
            texts.append(tail[-count:])
    texts.append(stripped)
    return texts


def _fits(text, data):
    """Whether a text column can be showing these bytes: no longer than they are (shorter only by spaces
    trimmed from the end), and each character it shows plainly is that byte."""
    if len(text) > len(data) or data[len(text):].strip(b" "):
        return False
    if text == data[:len(text)].translate(_DOTS).decode("ascii"):
        return True   # the usual case, checked at once
    return all(char in _WILDCARDS or not " " <= char <= "~" or ord(char) == byte for char, byte in zip(text, data))


def _column(after, data):
    """After a line's groups: "" when nothing follows, the text column when it can be showing `data`,
    None when it can't."""
    if not after.strip():
        return ""
    return next((text for text in _texts(after, len(data)) if _fits(text, data)), None)


def _at_column(text, data):
    """Whether the text from the listing's text-column position on can be showing `data`: as it is, or
    without the spaces after it (Format-Hex pads its last line's column to the full width)."""
    if len(text) >= 2 and text.strip()[:1] + text.strip()[-1:] in ("||", "><"):
        text = text.strip()[1:-1]
    return _fits(text, data) or _fits(text.rstrip(), data)


def _reversed(groups):
    return b"".join(group[::-1] for group in groups)


def _guess(entry, bits, has_text, column=None):
    """A line whose length nothing says (the last one, or a listing's only line): how many of its groups
    are bytes. With the text column's position (`column`, where it starts in the other lines), the groups
    are the ones before it. Otherwise: the most groups after which the rest is a text column showing
    them, or (when the listing has no text column) nothing at all. `has_text` is True, False or None (not
    known). Returns (groups, how): how is "text" (the text column shows them), "reversed" (it shows each
    group backwards, as xxd -e does) or "bare" (no text column); None when nothing fits."""
    options, groups = [], []
    for position, (_, end, token) in enumerate(entry.tokens):
        piece = _group(token, bits)
        if piece is None:
            break
        groups = groups + [piece]
        following = entry.tokens[position + 1][0] if position + 1 < len(entry.tokens) else len(entry.body)
        options.append((groups, end, following))
    if column is not None and has_text and len(entry.body) > column:
        for found, end, following in reversed(options):
            if end < column <= following:
                text = entry.body[column:]
                if _at_column(text, b"".join(found)):
                    return found, "text"
                if _at_column(text, _reversed(found)):
                    return found, "reversed"
    for how, shows in (("text", lambda found: b"".join(found)), ("reversed", _reversed)):
        if has_text is not False:
            for found, end, _ in reversed(options):
                after = entry.body[end:]
                if after.strip() and _column(after, shows(found)):
                    return found, how
    if has_text is not True:
        for found, end, _ in reversed(options):
            if not entry.body[end:].strip():
                return found, "bare"
    return None


def _shows(entry, after, column, data):
    """Whether the text column after a line's groups (`after`) can be showing `data`."""
    end = len(entry.body) - len(after)
    if column is not None and end < column < len(entry.body) and _at_column(entry.body[column:], data):
        return True
    return _column(after, data) is not None


def _text_start(entry, groups_end, count):
    """Where a full line's text column starts in its body: at its | or >, or `count` characters before
    the end. None when that can't be told (the column isn't there, or spaces were trimmed)."""
    after = entry.body[groups_end:]
    stripped = after.lstrip()
    if stripped[:1] in ("|", ">"):
        return len(entry.body) - len(stripped)
    if len(after) > count and after[-count - 1] in " \t" and after[-count:].strip():
        return len(entry.body) - count
    return None


def _listing_kind(run, bits, header, delimiters):
    if header:
        return "a Format-Hex listing"
    if bits:
        return "an xxd -b dump"
    if any(entry.colon for entry in run):
        return "an xxd dump"
    if "|" in delimiters:
        return "a hexdump -C listing"
    if ">" in delimiters:
        return "an od listing"
    if all(len(entry.offset) == 4 for entry in run if entry.kind != "star"):
        return "a Wireshark hex dump"
    return "a hex listing"


def _read_listing(run, values, bits, header):
    """The run read as a listing with these offsets: (Dump or Unread, a score: how well its text column
    agrees). An Unread when it is a listing that doesn't add up, or one whose text column shows every
    group backwards (xxd -e). None when it isn't a listing at all, or not in this reading: a reading
    whose text column never shows the bytes it read is the wrong one."""
    data_lines = [position for position, entry in enumerate(run) if entry.kind == "data"]
    if not data_lines or _group(run[data_lines[0]].tokens[0][2], bits) is None:
        return None   # no line of groups, or not groups of this kind
    steps = [(position, values[after] - values[position]) for position, after in _pairs(run)]
    good = [(position, step, taken) for position, step in steps
            for taken in [_take(run[position], step, bits) if step > 0 else None] if taken]
    has_text, column = None, None
    if good:
        has_text = any(taken[1].strip() for _, _, taken in good)
        starts = Counter(start for position, step, taken in good
                         for start in [_text_start(run[position], len(run[position].body) - len(taken[1]), step)]
                         if start is not None)
        column = starts.most_common(1)[0][0] if starts else None
    elif len(data_lines) > 1:
        return None   # offsets that never agree with the lines: not a listing at all
    else:
        entry = run[data_lines[0]]
        guess = _guess(entry, bits, None)
        if guess is None:
            return None
        size = len(b"".join(guess[0]))
        ends = [values[position] for position, item in enumerate(run) if item.kind == "bare"]
        length_given = bool(ends) and ends[-1] - values[data_lines[0]] == size
        if not (entry.colon or header or length_given or (values[data_lines[0]] == 0 and guess[1] != "bare")):
            return None   # one line of hex with a number in front: not enough to call it a listing
    width = Counter(step for _, step, _ in good).most_common(1)[0][0] if good else None
    known = {position: (step, taken) for position, step, taken in good}

    def unread(reason):
        return Unread("a hex listing", f"it doesn't add up: {reason}", run[0].index + 1, run[-1].index + 1), -10 ** 9

    data, notes, delimiters, misfits = bytearray(), [], set(), []
    fits = fits_backwards = telling = telling_backwards = 0
    if values[data_lines[0]]:
        notes.append(f"it starts at offset 0x{values[data_lines[0]]:x}: the bytes before that aren't in the dump")
    position = data_lines[0]
    while position < len(run):
        entry = run[position]
        if entry.kind != "data":
            position += 1
            continue
        number = entry.index + 1
        star = position + 1 < len(run) and run[position + 1].kind == "star"
        target = position + 2 if star else position + 1
        if target < len(run) and run[target].kind == "star":
            return unread(f"two * lines in a row after line {number}")
        if target < len(run):
            gap = values[target] - values[position]
            if star and width is None:
                guessed = _guess(entry, bits, has_text, column)
                width = len(b"".join(guessed[0])) if guessed else None
            count = width if star else gap
            step, taken = known.get(position, (None, None))
            if step != count:
                taken = _take(entry, count, bits) if count and count > 0 else None
            if taken is None:
                held = _guess(entry, bits, has_text, column)
                return unread(_mismatch(number, len(b"".join(held[0])) if held else None, gap, star, width))
            groups, after = taken
        else:
            if star:
                return unread(f"nothing after the * on line {number + 1} says how far it goes")
            guessed = _guess(entry, bits, has_text, column)
            if guessed is None:
                return unread(f"line {number} doesn't read as hex"
                              + (" followed by the text it shows" if has_text else ""))
            groups = guessed[0]
            after = entry.body[entry.tokens[len(groups) - 1][1]:]
            count = len(b"".join(groups))
            if width and count > width:
                return unread(f"line {number}, the last, holds {count} bytes, more than the {width} of the others")
        line_bytes = b"".join(groups)
        stripped = after.strip()
        if stripped[:1] in ("|", ">"):
            delimiters.add(stripped[0])
        if stripped:   # the text column: does it show these bytes, or each group backwards?
            in_order = _shows(entry, after, column, line_bytes)
            # once a line has told the two orders apart, it can't be xxd -e: no need to look again
            backwards = not telling and _shows(entry, after, column, _reversed(groups))
            fits += in_order
            fits_backwards += backwards
            telling += in_order and not backwards
            telling_backwards += backwards and not in_order
            if not in_order:
                misfits.append(number)
        data += line_bytes
        if star:
            span = values[target] - values[position]
            if span % count or span // count < 2:
                return unread(f"the * on line {number + 1} doesn't stand for whole lines: "
                              f"the next offset is 0x{values[target]:x}")
            repeat = span // count - 1
            data += line_bytes * repeat
            notes.append(f"the * on line {number + 1} stands for {repeat} more "
                         f"{'copy' if repeat == 1 else 'copies'} of line {number} ({repeat * count:,} bytes)")
        position = target

    kind = _listing_kind(run, bits, header, delimiters)
    if header and len(data) % 16 == 0:
        notes += _lost_zero(data)
    if telling_backwards and not telling:
        return Unread("an xxd -e dump" if kind == "an xxd dump" else kind,
                      "its text column shows each group's bytes in reverse order, as xxd -e writes them "
                      "on a PC", run[0].index + 1, run[-1].index + 1), fits_backwards
    if misfits and not fits:
        return None
    if misfits:
        listed = ", ".join(str(number) for number in misfits[:5]) + (" and more" if len(misfits) > 5 else "")
        notes.append(f"the text column doesn't match the hex on line{'s' if len(misfits) > 1 else ''} {listed}: "
                     "the hex was used")
    return Dump(bytes(data), kind, run[0].index + 1, run[-1].index + 1, True, tuple(notes)), fits - 2 * len(misfits)


LOST_ZERO = "Windows PowerShell's Format-Hex leaves out a last line that holds a single 00 byte"


def _lost_zero(data):
    """Windows PowerShell's Format-Hex -Path leaves out a last line holding a single 00 byte, and a zip or
    a gzip file usually ends in one. When the file is a zip or a gzip file that is whole only with a 00
    byte added, it is put back (`data` is changed); for a file whose end tells nothing, a note says it
    may be missing. Returns the notes."""
    fixed = bytes(data) + b"\x00"
    key = identify(bytes(data))[0]
    whole = False
    if key == "zip":   # a zip ends with a 22-byte record when it has no comment
        whole = fixed[-22:-18] == b"PK\x05\x06" and data[-22:-18] != b"PK\x05\x06"
    elif key == "gz":   # a gzip file ends with the length of what it holds, 4 bytes
        try:
            zlib.decompress(bytes(data), 31)
        except zlib.error:
            try:
                zlib.decompress(fixed, 31)
                whole = True
            except zlib.error:
                pass
    if whole:
        data.append(0)
        return [f"a 00 byte was put back at the end ({LOST_ZERO}), which makes the {key} file whole"]
    if key in ("png", "jpg", "gif", "pdf", "xz", "text"):
        return []   # these end in a mark of their own (a PNG's IEND, a PDF's %%EOF...), never a lone 00
    return [f"if the file seems a byte short: {LOST_ZERO}"]


def _mismatch(number, held, gap, star, width):
    if held is None:
        return f"line {number} doesn't read as hex"
    if star:
        return f"line {number}, before a * line, holds {held} bytes where the other lines hold {width}"
    if gap <= 0:
        return f"the offset after line {number} doesn't move on: a line is doubled or out of place"
    return (f"line {number} holds {held} bytes, but the next offset is {gap} bytes on: "
            f"a line is {'missing' if gap > held else 'doubled or out of place'}")


# ---------------------------------------------------------------- plain dumps, on lines of their own

_SEPARATORS = re.compile(r"[\s,;:\-'\"{}\[\]()]+")
_PREFIXED = re.compile(r"(?:0[xX]|\\x)([0-9A-Fa-f]+)")
_BASE64 = re.compile(r"[A-Za-z0-9+/]+=*|[A-Za-z0-9_-]+=*")
_BINARY = re.compile(r"[01]+(?:\s+[01]+)*")
_DECIMAL_SEPARATORS = re.compile(r"[\s,;\[\]{}()]+")
_PEM = re.compile(r"\s*-----(BEGIN|END) ([^-]+)-----\s*$")
ORDER = ("binary", "hex", "decimal", "base64")   # when a block reads as several kinds, the first that works


def _readings(line):
    """What one line could be part of: {"hex": (form, groups), ...} where form is "stream" (one run of
    characters, which a dump wraps anywhere), "spaced" (groups with something between them) or
    "prefixed" (0x or \\x before each byte). Empty for a line that is none of them."""
    text = line.strip()
    found = {}
    if not text:
        return found
    if _PREFIXED.search(text):
        tokens = _PREFIXED.findall(text)
        if not _SEPARATORS.sub("", _PREFIXED.sub("", text)) and \
                all(len(token) <= 2 or len(token) % 2 == 0 for token in tokens):
            found["hex"] = ("prefixed", tokens)
    else:
        tokens = [token for token in _SEPARATORS.split(text) if token]
        if tokens and all(_HEX.fullmatch(token) for token in tokens):
            if len(tokens) == 1:
                found["hex"] = ("stream", tokens)
            elif all(len(token) % 2 == 0 for token in tokens):
                found["hex"] = ("spaced", tokens)
    if _BINARY.fullmatch(text):
        groups = text.split()
        found["binary"] = ("stream" if len(groups) == 1 else "spaced", groups)
    numbers = [token for token in _DECIMAL_SEPARATORS.split(text) if token]
    if numbers and all(token.isdigit() and len(token) <= 3 and int(token) < 256 for token in numbers):
        found["decimal"] = ("spaced", numbers)
    if _BASE64.fullmatch(text):
        found["base64"] = ("stream", [text])
    return found


def _carries_on(block, kind, reading):
    """Whether a line can join the block as more of `kind`. A wrapped stream carries on only while
    every line before is as long as the first, and this one is no longer."""
    previous = [readings[kind] for _, readings in block]
    if reading[0] != "stream" or any(item[0] != "stream" for item in previous):
        return True
    width = len(previous[0][1][0])
    return all(len(item[1][0]) == width for item in previous) and len(reading[1][0]) <= width


def _plain(lines, used, whole_text):
    """Blocks of consecutive lines that read as one kind of plain dump: (first, last, Dump or Unread),
    counted from 0."""
    results, block, kinds = [], [], set()

    def close():
        if block:
            result = _plain_block(block, kinds, lines, whole_text)
            if result is not None:
                results.append(result)

    for index, line in enumerate(lines):
        readings = {} if used[index] else _readings(line)
        if block:
            shared = {kind for kind in kinds & set(readings) if _carries_on(block, kind, readings[kind])}
            if shared:
                block.append((index, readings))
                kinds = shared
                continue
            close()
        block, kinds = ([(index, readings)], set(readings)) if readings else ([], set())
    close()
    return results


_UPPER, _LOWER, _OTHER = re.compile("[A-Z]"), re.compile("[a-z]"), re.compile(r"[0-9+/_-]")


def _big_enough(kind, parts):
    """Whether a block looks like a dump rather than a few words or numbers: a stream's lines (all but
    the last) are at least STREAM_WIDTH long (BASE64_WIDTH for base64 over several lines), and a spaced
    dump's have SPACED_GROUPS groups. Base64 also has capitals, small letters and a digit or symbol, as
    any file's base64 does, so a long word isn't taken for it."""
    body = parts[:-1] or parts
    if not all(part[0] == "stream" for part in parts):
        return all(len(part[1]) >= SPACED_GROUPS for part in body)
    width = BASE64_WIDTH if kind == "base64" and len(parts) > 1 else STREAM_WIDTH
    if kind == "base64":
        text = "".join(part[1][0] for part in parts)
        if not (_UPPER.search(text) and _LOWER.search(text) and _OTHER.search(text)):
            return False
    return all(len(part[1][0]) >= width for part in body)


def _plain_block(block, kinds, lines, whole_text):
    first, last = block[0][0], block[-1][0]
    whole = whole_text and not any(line.strip() for index, line in enumerate(lines) if not first <= index <= last)
    # a stream of only 0s and 1s is binary, and one of only hex digits is hex: if it doesn't read as
    # that (a digit missing), it is reported, never read as base64 instead
    for only, others in (("binary", ("hex", "decimal", "base64")), ("hex", ("decimal", "base64"))):
        if only in kinds and all(readings[only][0] == "stream" for _, readings in block):
            kinds = kinds - set(others)
            break
    problem = None
    for kind in ORDER:
        if kind not in kinds:
            continue
        parts = [readings[kind] for _, readings in block]
        if not whole and not _big_enough(kind, parts):
            continue
        if kind == "base64" and not any(_LOWER.search(part[1][0]) for part in parts):
            continue   # capitals and 2 to 7 only: base32, or a word in capitals; a file's base64 has small letters
        try:
            data = _decode_plain(kind, parts)
        except ValueError as error:
            problem = problem or (kind, str(error))
            continue
        label = _plain_kind(kind, parts, lines, first, last)
        notes = ()
        if label.startswith("base64 between"):
            first, last = first - 1, last + 1
        elif label.startswith("a C array"):
            first, last, notes = _c_array(lines, first, last, len(data))
        return first, last, Dump(data, label, first + 1, last + 1, False, notes)
    if problem and (whole or len(block) > 1):
        kind, reason = problem
        return first, last, Unread({"hex": "hex", "base64": "base64", "binary": "binary digits",
                                    "decimal": "decimal numbers"}[kind], reason, first + 1, last + 1, listing=False)
    return None


def _decode_plain(kind, parts):
    if kind == "binary":
        groups = [group for part in parts for group in part[1]]
        if len(groups) > 1 and all(len(group) == 8 for group in groups):
            return bytes(int(group, 2) for group in groups)
        bits = "".join(groups)
        if any(part[0] == "spaced" for part in parts) or len(bits) % 8:
            raise ValueError("binary digits that don't come in groups of 8")
        return int(bits, 2).to_bytes(len(bits) // 8, "big")
    if kind == "decimal":
        return bytes(int(token) for part in parts for token in part[1])
    if kind == "hex":
        forms = {part[0] for part in parts}
        if forms == {"prefixed"}:
            return b"".join(bytes.fromhex(token.rjust(2, "0")) for part in parts for token in part[1])
        if "prefixed" in forms:
            raise ValueError("hex written two ways, with 0x and without")
        if forms == {"stream"}:
            digits = "".join(part[1][0] for part in parts)
            if len(digits) % 2:
                raise ValueError(f"an odd number of hex digits ({len(digits):,}): one is missing or extra")
            return bytes.fromhex(digits)
        tokens = [token for part in parts for token in part[1]]
        if any(len(token) % 2 for token in tokens):
            raise ValueError("a hex group with an odd number of digits")
        return bytes.fromhex("".join(tokens))
    return decode_base64("".join(part[1][0] for part in parts))


def decode_base64(text):
    """Base64, with the = padding put back where it was cut off. Pieces that each end in padding (two
    files' base64 stuck together) are read one after the other. ValueError when it isn't base64."""
    data = b""
    for piece in (piece for piece in re.split(r"(?<==)(?=[^=])", text) if piece):
        bare = piece.rstrip("=")
        if len(bare) % 4 == 1:
            raise ValueError("base64 with one character too many or too few")
        url_safe = "-" in bare or "_" in bare
        if url_safe and ("+" in bare or "/" in bare):
            raise ValueError("base64 that mixes both alphabets (+ / and - _)")
        try:
            data += base64.b64decode(bare + "=" * (-len(bare) % 4), altchars=b"-_" if url_safe else None,
                                     validate=True)
        except binascii.Error as problem:
            raise ValueError(f"base64 that doesn't decode ({problem})") from None
    return data


_C_OPENING = re.compile(r".*[=(]\s*[{\[]\s*$")                       # unsigned char x[] = {
_C_CLOSING = re.compile(r"\s*[}\]]\s*\)?\s*;?\s*$")                    # };
_C_LENGTH = re.compile(r"\s*(?:unsigned\s+)?\w+\s+\w*_len\s*=\s*(\d+)\s*;\s*$")   # unsigned int x_len = 264;


def _c_array(lines, first, last, size):
    """A C array's own lines around its bytes, as xxd -i writes them: the line that opens it, the line
    that closes it and the length line after. Returns (first, last, notes): the length line is checked."""
    notes = ()
    if first > 0 and _C_OPENING.match(lines[first - 1]):
        first -= 1
    if last + 1 < len(lines) and _C_CLOSING.match(lines[last + 1]):
        last += 1
        length = _C_LENGTH.match(lines[last + 1]) if last + 1 < len(lines) else None
        if length:
            last += 1
            said = int(length.group(1))
            notes = (f"its length line says {said:,} bytes" + ("" if said == size else f", but it holds {size:,}"),)
    return first, last, notes


def _plain_kind(kind, parts, lines, first, last):
    if kind == "binary":
        return "binary digits"
    if kind == "decimal":
        return "decimal numbers"
    if kind == "hex":
        return "a C array of hex bytes" if parts[0][0] == "prefixed" else "hex"
    above = _PEM.match(lines[first - 1]) if first > 0 else None
    below = _PEM.match(lines[last + 1]) if last + 1 < len(lines) else None
    if above and below and above.group(1) == "BEGIN" and below.group(1) == "END":
        return f"base64 between -----BEGIN {above.group(2)}----- lines"
    text = "".join(part[1][0] for part in parts)
    return "base64 (URL-safe)" if "-" in text or "_" in text else "base64"


# ---------------------------------------------------------------- base64 in a data: URL

_DATA_URL = re.compile(r"data:([\w.+-]+/[\w.+-]+)?(?:;[\w.+-]+=[^;,\s\"']*)*;base64,([A-Za-z0-9+/_-]+=*)")


def _data_urls(line, index):
    for match in _DATA_URL.finditer(line):
        try:
            data = decode_base64(match.group(2))
        except ValueError:
            continue
        if data:
            yield Dump(data, f"base64 in a data: URL ({match.group(1) or 'no type given'})", index + 1, index + 1, False)
