"""Check: zsteg, the pixel-bit reader by Andrey Zhilkin (Step 27b).

What a reading is
-----------------
Hiding tools tuck a message into the lowest bits of a picture's colour values, where a change of 1
in 256 can't be seen. Reading it back means knowing how it was written, and zsteg names each way
of reading with its parts in a row, like b1,rgb,lsb,xy:
  * b1 to b8: how many of each colour value's lowest bits are read (b2: bits 1 and 0, in that
    order). With a "p" (b3p), each byte starts at a fresh colour value: bits that don't fit in
    the byte being made are skipped.
  * r, g, b, a, rgb, bgr, rgba, abgr: which colour values of each pixel, in which order.
  * lsb or msb: how each byte is put together from the bits read. "lsb" puts the first bit at the
    top of the byte (what flagscan's pixel checks call MSB-first), "msb" at the bottom (flagscan's
    LSB-first). Neither says which bit of the colour value is read: that is always the lowest.
  * xy: the pixels row by row from the top-left; yx: column by column. A capital letter runs that
    way backwards (X: right to left, Y: bottom to top), so XY starts at the bottom-right. A BMP
    adds bY: its bytes as they lie in the file, the bottom row first.
  * prime: only the pixels whose number in that order is a prime (2, 3, 5, 7, 11, ...).
zsteg -a tries every combination, several thousand readings a picture, and a few that aren't
pixel bits: imagedata (a PNG's unpacked pixel bytes, row filters and all), extradata:0 (bytes
after the end of the compressed pixels) and chunk:N:NAME (a chunk's contents).

A worked example: a 32 x 32 RGB picture has 1,024 pixels of 3 values each. b1,rgb,lsb,xy takes
bit 0 of red, green and blue of pixel 0, then of pixel 1, and so on: 3,072 bits, 384 bytes. The
first byte is R, G, B of pixel 0, R, G, B of pixel 1 and R, G of pixel 2, the first bit at the
top: 0,1,1,1,0,0,1,1 is 0x73, "s". With prime, only 172 of the 1,024 pixel numbers are prime, so
the same reading holds 172 x 3 = 516 bits, 64 bytes; flagscan's own pixel checks never read those.

What zsteg says, and what flagscan keeps
----------------------------------------
For each reading, zsteg looks at its first 256 bytes and says what they are: text (8 or more
printable characters in a row), a file (named by libmagic, the Linux file command's library),
zlib data (which it unpacks), or the signature of a hiding program (OpenStego, wbStego,
Camouflage). With -v it also prints those 256 bytes as a hexdump under each find. Most of what it
says is chance. libmagic knows hundreds of formats by 2 to 4 bytes, and zsteg asks it about
thousands of readings: on 17 pictures it named 1,509 "files", about 90 a picture, 1,299 of them
"OpenPGP" keys, 33 "zlib compressed data", and dozens of old Unix programs and fonts. Random bytes
also give short texts ("~I$1PDj-"), and once a 10-byte zlib stream.

So of zsteg's finds flagscan keeps (Isaac's choice: flags, files, zlib and real text, and only
what the pixel checks missed):
  * every flag, in what zsteg said or in the bytes it showed, unless a check already reported it
    on this file (a flag in zlib data is reported in the unpacked block, not twice);
  * text that reads as language (the decoder's score) and is more than a flag, unless a check
    already showed it;
  * a file, when flagscan's own type check knows the first bytes libmagic named as a file. The
    whole reading is copied out (zsteg -E <reading>) and cut at the file's own end when its
    format says where, unless a pixel check already copied out the same file;
  * zlib data: zsteg's own zlib finds, and libmagic's "zlib compressed data" (zsteg doesn't
    unpack those), when the unpacked data holds a flag, is a file flagscan knows, or reads as
    language. flagscan unpacks the bytes zsteg showed, and copies out the whole reading only
    when the stream runs on past them.
Each file and unpacked piece kept is scanned as its own block. zsteg's notes ("[?] 24 bytes of
extra data after zlib stream") and the hiding programs' signatures aren't reported. Only the first
256 bytes of each reading are looked at (zsteg's own limit): a message that starts later is the
pixel checks' to find.

zsteg -a takes 2 to 21 seconds a picture from Windows (most under 8), so it runs only with
--profile full (Isaac's choice). Each copy (zsteg -E) costs another half second; at most 20 a
picture ('hidden' under [limits] in flagscan.toml).
"""
import os
import re
import zlib

from .. import tools
from ..decoding import READABLE_ENOUGH, english_score
from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check, step
from .archives import DEFAULT_UNPACK_MB
from .decode import _preview
from .flag_search import flag_pattern
from .hidden_files import DEFAULT_MAX_HIDDEN, END_FINDERS
from .pixel_bits import TEXT_AT_LEAST

# A find: "b1,rgb,lsb,xy       .. text: "sample{...}"". The name of a reading has no spaces; a long
# one runs straight into the dots ("b6p,bgr,msb,YX,prime.. file: zlib compressed data").
FIND = re.compile(r"^(?P<reading>[\w,:]+?)\s*\.\.\s*(?P<said>\S.*?)?\s*$")
READING = re.compile(r"(?:^|\r)[\w,:]+\s*\.\.", re.MULTILINE)   # every zsteg answer names its readings
DUMP = re.compile(r"^ {4}(\*|[0-9a-f]{8}:.*)$")   # a line of the hexdump under a find (-v)
COLOURS = re.compile(r"\x1b\[[0-9;]*m")   # terminal colours, in case zsteg thinks it prints to a screen
# The first line of a Ruby error: "/var/lib/.../reader.rb:167:in `_read_bmp': dib_hdr_size ... (RuntimeError)".
# It goes to the error output, so after a crash partway it follows the last reading's name on the same line.
RUBY_ERROR = re.compile(r"\S+\.rb:\d+:in [`'][^']*': (?P<message>.+) \([A-Z]\w*(?:::\w+)*\)$", re.MULTILINE)
ZLIB_FILE = re.compile(r"zlib compressed data")
ZLIB_FIND = re.compile(r"^, offset=(?P<offset>\d+), size=(?P<size>\d+)$")   # after zlib: data="..."
UNOPENED = ("unknown", "text")   # identify() names these when it doesn't know the bytes as a file
WINDOW = 65536    # enough of a file's first bytes for identify() to name its type by its signature
PIECE = 65536     # how much zlib data is fed in at a time
ADVICE = "Check the pixel bits for hidden data: zsteg -a {file}"

# Ruby's way of writing a string (String#inspect): "\x00B!\e\xB7" and so on
_ESCAPES = {"n": b"\n", "t": b"\t", "r": b"\r", "e": b"\x1b", "f": b"\f", "v": b"\v", "b": b"\b", "a": b"\a",
            "s": b" ", "0": b"\x00"}
_STRING_PIECE = re.compile(r'\\x([0-9A-Fa-f]{2})|\\u\{([0-9A-Fa-f ]+)\}|\\u([0-9A-Fa-f]{4})|\\(.)|(")|([^\\"]+)',
                           re.DOTALL)


def ruby_string(text):
    """Read the Ruby string written at the start of `text` ("sample{x}\\n" as zsteg prints it).
    Returns (its bytes, the rest of the text after it); (None, text) when it doesn't start with one."""
    if not text.startswith('"'):
        return None, text
    data, at = bytearray(), 1
    while at < len(text):
        match = _STRING_PIECE.match(text, at)
        if match is None:   # a lone backslash at the very end
            break
        at = match.end()
        byte, braces, code, escaped, end, plain = match.groups()
        if end:
            return bytes(data), text[at:]
        if byte:
            data.append(int(byte, 16))
        elif braces or code:
            data += "".join(chr(int(point, 16)) for point in (braces or code).split()).encode("utf-8")
        elif escaped:
            data += _ESCAPES.get(escaped, escaped.encode("utf-8"))   # \" \\ \# stand for themselves
        else:
            data += plain.encode("utf-8")
    return bytes(data), ""   # the line was cut short


def read_dump(lines):
    """The bytes a hexdump shows ("    00000000: 73 61 6d ...  |sam...|", 16 to a row). A row the
    same as the one before it is written once as "*", and such a dump ends with the offset where
    the data ends."""
    data, row, repeating = bytearray(), b"", False
    try:
        for line in lines:
            text = line[4:]
            if text == "*":
                repeating = True
                continue
            offset, _, rest = text.partition(":")
            offset = int(offset, 16)
            if repeating:   # the row before, again, up to here
                while row and len(data) < offset:
                    data += row
                del data[offset:]
                repeating = False
            row = bytes.fromhex(rest[1:50])   # 16 values of 3 characters, and a space after the 8th
            data += row
    except ValueError:
        pass   # not a row as zpng writes it: keep what was read
    return bytes(data)


def read_answer(output):
    """zsteg's finds as [(reading, what it said, the first bytes of the reading)], in the order printed.

    zsteg prints every reading's name, then a carriage return when it found nothing there, so a
    line of its answer is many names written over each other, and only the last one has a find.
    With -v the reading's first 256 bytes follow as a hexdump (none for a find that is all text).
    A reading such as extradata:imagedata can show a hexdump without a find: what it said is ""."""
    finds, dump = [], None
    for line in COLOURS.sub("", output).split("\n"):
        if DUMP.match(line):
            if dump is not None:
                dump.append(line)
            continue
        if dump:
            reading, said, _ = finds[-1]
            finds[-1] = (reading, said, read_dump(dump))
        pieces = [piece for piece in line.split("\r") if piece.strip()]
        match = FIND.match(pieces[-1]) if pieces else None
        if match:
            finds.append((match.group("reading"), match.group("said") or "", b""))
            dump = []
        else:
            dump = None
    if dump:
        reading, said, _ = finds[-1]
        finds[-1] = (reading, said, read_dump(dump))
    return [(reading, said, shown) for reading, said, shown in finds if said or shown]


def unpack_zlib(data, cap):
    """What the zlib stream at the start of `data` unpacks to, and how it stopped: "end" (the
    stream's own end), "broken" (bad data), or "cut" (the data or the `cap` ran out first)."""
    worker, unpacked = zlib.decompressobj(), bytearray()
    for start in range(0, len(data), PIECE):
        try:
            unpacked += worker.decompress(data[start:start + PIECE], cap - len(unpacked))
        except zlib.error:
            return bytes(unpacked), "broken"
        if worker.eof:
            return bytes(unpacked), "end"
        if len(unpacked) >= cap:
            break
    return bytes(unpacked), "cut"


def worth_a_look(data, pattern):
    """Whether unpacked data deserves a block of its own: it holds a flag, is a file flagscan
    knows, or reads as language."""
    return bool(pattern.search(data)) or identify(data[:WINDOW])[0] not in UNOPENED or \
        english_score(data) >= READABLE_ENOUGH


def _same_start(one, other):
    """Whether two copied-out files are the same file: they agree over the first 4,096 bytes, or
    over all of the shorter one (at least 16 bytes)."""
    length = min(len(one), len(other), 4096)
    return length >= 16 and one[:length] == other[:length]


def _extension(kind):
    return kind if kind not in UNOPENED else ("txt" if kind == "text" else "bin")


def _own_advice(target):
    return Finding(Kind.NEXT, ADVICE.replace("{file}", target.name), check="zsteg")


def _copy_out(reading, image, target, seconds):
    """The bytes of one reading, from zsteg -E; None when zsteg couldn't give them."""
    result = tools.run("zsteg", ["-E", reading, image], {image: target.data}, seconds)
    return result.stdout if result.ran and result.code == 0 and not result.timed_out else None


def _zlib_data(reading, offset, shown, image, target, seconds, cap, pattern):
    """The unpacked zlib data that starts at `offset` in a reading, when it is worth a look, else None.
    The bytes zsteg showed come first: the whole reading is copied out only when the stream runs on
    past them, and what they unpack to already looks worth it."""
    unpacked, how = unpack_zlib(shown[offset:], cap)
    if how == "cut" and len(unpacked) < cap and worth_a_look(unpacked, pattern):
        whole = _copy_out(reading, image, target, seconds)
        if whole is not None:
            unpacked, _ = unpack_zlib(whole[offset:], cap)
    return unpacked if unpacked and worth_a_look(unpacked, pattern) else None


@check("zsteg", about="Thousands of pixel-bit readings by zsteg (more bits, prime pixels, zlib data); keeps the flags, "
       "files and real text the pixel checks missed (used by --profile full)", types=("png", "bmp"), speed="slow",
       needs=("zsteg",), title="zsteg")
def zsteg(target, context):
    image = f"in.{identify(target.data)[0]}"   # "in.png" or "in.bmp": zsteg reads the type from the bytes
    seconds = tools.seconds_from(context)
    result = tools.run("zsteg", ["-a", "-v", image], {image: target.data}, seconds)
    if not result.ran:
        return [step("zsteg", "skipped: zsteg isn't installed"), tools.skipped("zsteg", "zsteg"), _own_advice(target)]
    if result.timed_out:
        return [step("zsteg", f"stopped after {seconds} seconds (see below)"), tools.stopped("zsteg", "zsteg", seconds)]
    if result.code is None:   # it couldn't be started at all
        return [step("zsteg", "skipped: zsteg couldn't be started (see below)"),
                Finding(Kind.WARNING, f"zsteg couldn't be started: {result.output}", check="zsteg")]
    finds = read_answer(result.output)
    error = RUBY_ERROR.search(result.output)
    lines = [line.strip() for line in result.output.splitlines() if line.strip()]
    said = error.group("message") if error else (lines[-1][:200] if lines else "no reason given")
    if result.code != 0 and not finds:   # zsteg's picture reader gave up on it (a Ruby error)
        return [step("zsteg", "couldn't read the picture (see below)"),
                Finding(Kind.NOTE, f"zsteg couldn't read the picture: {said}", check="zsteg")]
    if not READING.search(result.output):   # not the answer zsteg 0.2 gives
        return [step("zsteg", "couldn't read its answer (see below)"),
                Finding(Kind.WARNING, f"zsteg gave an answer flagscan can't read: {said}", check="zsteg")]

    pattern = flag_pattern(context.prefix)
    earlier = [finding for owner, finding in context.found if owner is target]
    flags_seen = {finding.message for finding in earlier if finding.kind is Kind.FLAG}
    shown_before = [finding.message for finding in earlier if finding.kind is not Kind.FLAG]
    copied = [finding.data.data for finding in earlier if finding.kind is Kind.DATA and finding.data is not None]
    # to_copy: (reading, "file" or "zlib", where the zlib stream starts, the bytes zsteg showed)
    flags, texts, to_copy = [], [], []
    for reading, what, shown in finds:
        kind, _, value = what.partition(": ")
        data, searched = b"", what   # a flag in zlib data is found in its unpacked block, not twice
        if kind == "text":
            data = ruby_string(value)[0] or b""   # None for '["A" repeated 20 times]'
        elif kind == "utf8":
            data = value.encode("utf-8")
        elif kind == "zlib" and value.startswith("data="):
            searched = ""
            preview, rest = ruby_string(value[len("data="):])
            place = ZLIB_FIND.match(rest)
            if preview is not None and place and worth_a_look(preview, pattern):
                to_copy.append((reading, "zlib", int(place.group("offset")), shown))
        elif kind == "file" and ZLIB_FILE.match(value):
            to_copy.append((reading, "zlib", 0, shown))
        elif kind == "file" and identify(shown)[0] not in UNOPENED:
            to_copy.append((reading, "file", 0, shown))
        for match in pattern.finditer(data + b"\n" + shown + b"\n" + searched.encode("utf-8")):
            flag = match.group().decode("ascii")
            if flag not in flags_seen:
                flags_seen.add(flag)
                flags.append(Finding(Kind.FLAG, flag, check="zsteg", where=f"zsteg's reading {reading}", how="zsteg"))
        if (kind in ("text", "utf8") and data and len(pattern.sub(b"", data).strip()) >= TEXT_AT_LEAST
                and english_score(data) >= READABLE_ENOUGH):
            preview = _preview(data)
            start = preview.removesuffix("...")[:40]
            if not any(start in message for message in shown_before):
                shown_before.append(preview)
                texts.append(Finding(Kind.NOTE, f"text in zsteg's reading {reading}: {preview}", check="zsteg"))

    most = context.config.get("limits", {}).get("hidden", DEFAULT_MAX_HIDDEN)
    cap = int(context.config.get("limits", {}).get("unpack_mb", DEFAULT_UNPACK_MB) * 1024 * 1024)
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    files = []
    for reading, kind, offset, shown in to_copy[:most]:
        name = re.sub(r"\W+", "_", reading)
        if kind == "zlib":
            unpacked = _zlib_data(reading, offset, shown, image, target, seconds, cap, pattern)
            if unpacked is None or any(_same_start(unpacked, other) for other in copied):
                continue
            copied.append(unpacked)
            new_name = f"{stem}.zsteg_{name}.{_extension(identify(unpacked[:WINDOW])[0])}"
            files.append(Finding(Kind.WARNING, f"zlib-packed data is hidden in zsteg's reading {reading}, from byte "
                                 f"{offset}: it unpacks to {len(unpacked):,} bytes", check="zsteg"))
            files.append(Finding(Kind.DATA, f"the unpacked data: {new_name}", check="zsteg",
                                 data=Target(name=new_name, data=unpacked,
                                             origin=f"{target.name}, zsteg's reading {reading}, unpacked")))
            continue
        whole = _copy_out(reading, image, target, seconds)
        type_key, description = identify(whole[:WINDOW]) if whole else ("unknown", "")
        if type_key in UNOPENED:
            continue
        finder = END_FINDERS.get(type_key)
        end = finder(whole) if finder else None
        piece = whole[:end] if end else whole
        if any(_same_start(piece, other) for other in copied):
            continue   # a pixel check copied out the same file
        copied.append(piece)
        new_name = f"{stem}.zsteg_{name}.{type_key}"
        files.append(Finding(Kind.WARNING, f"a {description} is hidden in zsteg's reading {reading}", check="zsteg"))
        files.append(Finding(Kind.DATA, f"the hidden file: {new_name}", check="zsteg",
                             data=Target(name=new_name, data=piece,
                                         origin=f"{target.name}, zsteg's reading {reading}")))

    kept = flags + files + texts
    count = len(flags) + len(texts) + sum(1 for finding in files if finding.kind is Kind.DATA)
    results = sum(1 for _, what, _ in finds if what)
    if not results and not count:
        findings = [step("zsteg", "nothing found")]
    elif not count:
        findings = [step("zsteg", f"nothing new in its {results} find{'s' if results != 1 else ''}")]
    else:
        findings = [step("zsteg", f"{count} find{'s' if count != 1 else ''} the other checks missed (see below)")]
    if len(to_copy) > most:
        kept.append(Finding(Kind.NOTE, f"{len(to_copy) - most} more of zsteg's finds were not looked into (the limit "
                            f"is {most}: 'hidden' under [limits] in flagscan.toml)", check="zsteg"))
    if result.code != 0:   # it gave up partway, after these finds
        kept.append(Finding(Kind.NOTE, f"zsteg stopped partway: {said}", check="zsteg"))
    return findings + kept
