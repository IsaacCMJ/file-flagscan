"""Check: a wider pixel scan, the way zsteg does it: more bits and every channel order (Step 22).

What it adds to Step 20
-----------------------
Step 20 (pixel_bits) reads the lowest bit of each colour value, with red, green and blue taken
together or one channel alone, row by row from the top-left. A hiding tool has more choices:

  * how many bits of each value carry the message: the lowest 1, 2, 3 or 4. Two bits hold twice
    as much and still change a value by at most 3, which no eye can see. The bits of one value
    are taken highest first: with 2 bits, bit 1 then bit 0 (what zsteg calls "b2").
  * which channels, in what order: each channel alone, every order of red, green and blue (RGB,
    RBG, GRB, GBR, BRG, BGR; BGR is how a BMP file stores a pixel), and with transparency every
    order of red, green, blue and alpha as well.
  * how the bits are packed into bytes: MSB-first or LSB-first, as in Step 20.

This check makes every one of those readings, row by row from the top-left, and leaves out the
ones Step 20 already made. The pixel_directions check makes them all again in the 7 other
directions (rows or columns, from each corner); that is 7 times the work, so it runs only with
--profile full. Each reading is treated the way Step 20 treats its own: a flag anywhere in it,
a file that starts at its start, or readable text at its start.

Speed
-----
An RGB picture gets 64 readings here and an RGBA picture 260, so building each one bit by bit as
text, the way Step 20 does, would take seconds. pack_bits moves each value's bits straight into
place with lookup tables instead, a whole column of values at a time.
"""
import io
import itertools
import math
import os
import struct
import zlib

from ..decoding import READABLE_ENOUGH, english_score
from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check, step
from .decode import _preview, decode_findings
from .flag_search import flag_pattern
from .hidden_files import END_FINDERS
from .pixel_bits import (DEFAULT_PIXEL_VALUES, TEXT_AT_LEAST, TEXT_SHOWN_AT_MOST, _READABLE_RUN,
                         _png_with_checksum_fixed, looks_like_a_message)
from .png_size import real_size

try:
    from PIL import Image, ImageFile
    ImageFile.LOAD_TRUNCATED_IMAGES = True   # read what is there of a picture that was cut short
except ImportError:
    Image = None

BIT_COUNTS = (1, 2, 3, 4)   # read the lowest 1, 2, 3 and 4 bits of each colour value
FIRST = "rows from the top-left"   # the direction Step 20 and this check use

# How to turn the picture so that reading it row by row from the top-left visits its pixels in
# each direction. A picture  a b c  read "columns from the top-right" gives  c f b e a d.
#                            d e f
if Image is not None:
    _T = Image.Transpose
    DIRECTIONS = {
        "rows from the top-left": (),
        "rows from the top-right": (_T.FLIP_LEFT_RIGHT,),
        "rows from the bottom-left": (_T.FLIP_TOP_BOTTOM,),
        "rows from the bottom-right": (_T.ROTATE_180,),
        "columns from the top-left": (_T.TRANSPOSE,),
        "columns from the top-right": (_T.FLIP_LEFT_RIGHT, _T.TRANSPOSE),
        "columns from the bottom-left": (_T.FLIP_TOP_BOTTOM, _T.TRANSPOSE),
        "columns from the bottom-right": (_T.ROTATE_180, _T.TRANSPOSE),
    }
else:
    DIRECTIONS = {}
# short forms for the names of hidden files (Windows can't tell "XY" from "xy" in a file name)
_FILE_CODES = {"rows from the top-left": "", "rows from the top-right": "_rows-tr", "rows from the bottom-left": "_rows-bl",
               "rows from the bottom-right": "_rows-br", "columns from the top-left": "_cols-tl",
               "columns from the top-right": "_cols-tr", "columns from the bottom-left": "_cols-bl",
               "columns from the bottom-right": "_cols-br"}

_REVERSE = bytes(int(f"{value:08b}"[::-1], 2) for value in range(256))   # each byte's bits end to end
_TABLES = {}


def _table(down, take, up):
    """A lookup table that keeps `take` bits of a value, starting `down` bits up, and moves them `up`."""
    key = (down, take, up)
    if key not in _TABLES:
        mask = (1 << take) - 1
        _TABLES[key] = bytes(((value >> down) & mask) << up for value in range(256))
    return _TABLES[key]


def pack_bits(columns, bits):
    """The bytes hidden in the lowest `bits` bits of each value, packed MSB-first.

    `columns` holds one channel's values per entry (all the same length), in reading order:
    for BGR, the blue values, then the green, then the red. For each pixel in turn, each channel
    in turn gives its `bits` lowest bits, highest first, and every 8 bits make a byte.

    Done bit by bit this is slow, so it is done a column at a time. A group is the fewest pixels
    whose bits fill whole bytes: RGB with 1 bit is 3 bits a pixel, so 8 pixels make 3 bytes. In
    every group, a given pixel's given channel always lands in the same place, so for each of
    those places one lookup table, run over every group's value at once, gives that place's bits
    for every group. OR-ing the places together (as big numbers) builds each byte of every group.
    The last few pixels that can't fill a whole group are left out.
    """
    width = len(columns) * bits                # bits per pixel
    group = 8 // math.gcd(width, 8)            # pixels per group
    group_bytes = group * width // 8
    pixels = len(columns[0]) // group * group
    count = pixels // group
    if not count:
        return b""
    parts = [0] * group_bytes                  # one big number per byte of the group
    position = 0                               # where the next bit goes, counted from the group's start
    for pixel in range(group):
        for column in columns:
            values = column[pixel:pixels:group]
            left = bits                        # bits of this value still to place, highest first
            while left:
                byte, offset = divmod(position, 8)
                take = min(left, 8 - offset)   # as many as fit in this byte
                parts[byte] |= int.from_bytes(values.translate(_table(left - take, take, 8 - offset - take)), "big")
                position += take
                left -= take
    out = bytearray(count * group_bytes)
    for byte in range(group_bytes):
        out[byte::group_bytes] = parts[byte].to_bytes(count, "big")
    return bytes(out)


def channel_orders(bands):
    """Every channel set the wider scan reads: each channel alone, then every order of the colours,
    then (with transparency) every order of the colours and alpha together."""
    orders = [(band,) for band in bands]
    colours = tuple(band for band in bands if band != "A")
    if len(colours) > 1:
        orders += list(itertools.permutations(colours))
    if "A" in bands:
        orders += list(itertools.permutations(bands))
    return orders


def describe_orders(bands):
    """The channel sets in words, for the summary note."""
    alone = ", ".join(bands)
    colours = "".join(band for band in bands if band != "A")
    if len(bands) == 1:
        return alone
    if "A" not in bands:
        return f"{alone} and every order of {colours}"
    if len(colours) == 1:
        return f"{alone} and both orders of {''.join(bands)}"
    return f"{alone} and every order of {colours} and {''.join(bands)}"


# Step 20's own readings: the lowest bit, row by row from the top-left, of these channel sets
STEP_20 = {("R",), ("G",), ("B",), ("A",), ("R", "G", "B"), ("R", "G", "B", "A"), ("L",), ("L", "A")}


def open_picture(target, name):
    """(the picture in L, LA, RGB or RGBA, []) or (None, [a step line saying why it isn't read here])."""
    if Image is None:
        return None, [step(name, "skipped: Pillow is not installed")]
    data = target.data
    if data[12:16] == b"IHDR" and len(data) >= 33 and zlib.crc32(data[12:29]) != struct.unpack(">I", data[29:33])[0]:
        if real_size(data[16:29], struct.unpack(">I", data[29:33])[0]):
            # the png_size check makes a copy with the real size, and that copy gets this check
            return None, [step(name, "skipped here: the repaired copy with the real size is read instead")]
        data = _png_with_checksum_fixed(data)   # Pillow refuses a wrong IHDR checksum
    try:
        picture = Image.open(io.BytesIO(data))
        picture.load()
    except Exception:   # damaged, cut short, or a layout Pillow doesn't know
        return None, [step(name, "skipped: Pillow couldn't read the pixels")]
    if picture.mode not in ("L", "LA", "RGB", "RGBA"):
        has_alpha = "A" in picture.getbands() or (picture.mode == "P" and "transparency" in picture.info)
        picture = picture.convert("RGBA" if has_alpha else "RGB")   # a palette picture is read by its colours
    return picture, []


def reading_name(order, bits, packing, direction):
    """How a reading is named in the report, in Step 20's style: pixel bits (lowest 2 bits, BGR, MSB-first)."""
    parts = ([f"lowest {bits} bits"] if bits > 1 else []) + ["".join(order), f"{packing.upper()}-first"]
    if direction != FIRST:
        parts.append(direction)
    return "pixel bits (" + ", ".join(parts) + ")"


def scan_readings(target, context, name, picture, directions, skip_step_20=False, backwards_copies=False):
    """Make every reading in the given directions and report what they hold.

    With `backwards_copies`, a decoded result whose first step is reversing is left out: in a
    direction that runs backwards, a message hidden the usual way comes out backwards, and the
    usual direction has already read it the right way round.

    Text at the start of a reading is judged more strictly than in Step 20. With hundreds of
    readings, a real hidden message also turns up shuffled (the same bits in another channel
    order) or backwards (another direction), and that junk is still mostly letters. So text is
    only shown when it reads as language, or when the decoders turn it into a flag not already
    found or into readable text (hidden base64, for example). That is judged after every reading
    has been made, so a flag found directly always beats the same flag found backwards.

    Returns (findings, how many readings were made, whether the colour-value limit cut them short).
    """
    pattern = flag_pattern(context.prefix)
    quick_test = context.prefix.lower().encode() + b"{"   # no flag can be there without this
    limit = context.config.get("limits", {}).get("pixel_values", DEFAULT_PIXEL_VALUES)
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    findings, flags_seen, made, cut = [], set(), 0, False
    texts = []   # (reading, its text): readings that start with text, judged at the end
    for direction in directions:
        turned = picture
        for turn in DIRECTIONS[direction]:
            turned = turned.transpose(turn)
        bands = turned.getbands()
        raw = turned.tobytes()
        pixels = min(len(raw) // len(bands), limit // len(bands))
        cut = cut or pixels * len(bands) < len(raw)
        columns = {band: raw[index:pixels * len(bands):len(bands)] for index, band in enumerate(bands)}
        for order in channel_orders(bands):
            for bits in BIT_COUNTS:
                if skip_step_20 and bits == 1 and direction == FIRST and order in STEP_20:
                    continue   # Step 20 made this reading already
                packed = pack_bits([columns[band] for band in order], bits)
                for packing, hidden in (("msb", packed), ("lsb", packed.translate(_REVERSE))):
                    made += 1
                    where = reading_name(order, bits, packing, direction)
                    if quick_test in hidden.lower():
                        for match in pattern.finditer(hidden):
                            flag = match.group().decode("ascii")
                            if flag not in flags_seen:
                                flags_seen.add(flag)
                                findings.append(Finding(Kind.FLAG, flag, check=name, where=where,
                                                        how="least significant bits"))
                    kind, description = identify(hidden)
                    if kind not in ("unknown", "text"):
                        # a whole file hidden in the pixels: cut it at its own end when its format says where
                        finder = END_FINDERS.get(kind)
                        end = finder(hidden) if finder else None
                        bits_part = f"lsb{bits}" if bits > 1 else "lsb"
                        new_name = f"{stem}.{bits_part}_{''.join(order)}_{packing}{_FILE_CODES[direction]}.{kind}"
                        findings.append(Finding(Kind.WARNING, f"a {description} is hidden in the {where}", check=name))
                        findings.append(Finding(Kind.DATA, f"the hidden file: {new_name}", check=name,
                                                data=Target(name=new_name, data=hidden[:end] if end else hidden,
                                                            origin=f"{target.name}, {where}")))
                        continue
                    text = _READABLE_RUN.match(hidden).group()
                    if looks_like_a_message(text) and len(pattern.sub(b"", text).strip()) >= TEXT_AT_LEAST:
                        # (the second test leaves out text that is nothing but the flag, already reported above)
                        texts.append((where, text))
    for where, text in texts:
        decoded = [found for found in decode_findings(text[:TEXT_SHOWN_AT_MOST], context, name,
                                                      lambda _, where=where: where)
                   if not (found.kind is Kind.FLAG and found.message in flags_seen)
                   and not (backwards_copies and found.how.startswith("reverse"))]
        worth_it = any(found.kind is Kind.FLAG or found.message.startswith("readable: ") for found in decoded)
        if not worth_it and english_score(text) < READABLE_ENOUGH:
            continue   # a shuffled or backwards copy of something, or chance
        findings.append(Finding(Kind.NOTE, f"the {where} start with text: {_preview(text)}", check=name))
        for found in decoded:
            if found.kind is Kind.FLAG:
                flags_seen.add(found.message)
            found.how = "least significant bits -> " + found.how if found.how else "least significant bits"
            findings.append(found)
    return findings, made, cut


def limit_note(cut, context):
    if not cut:
        return ""
    limit = context.config.get("limits", {}).get("pixel_values", DEFAULT_PIXEL_VALUES)
    return f" (only the first {limit:,} colour values: 'pixel_values' under [limits] in flagscan.toml)"


@check("pixel_bits_wide", about="Reads the lowest 1 to 4 bits of every colour value in every channel order "
       "(zsteg-style), row by row from the top-left", types=("png", "bmp"), needs=("Pillow",), title="Wider pixel scan")
def pixel_bits_wide(target, context):
    picture, problem = open_picture(target, "pixel_bits_wide")
    if problem:
        return problem
    findings, made, cut = scan_readings(target, context, "pixel_bits_wide", picture, [FIRST], skip_step_20=True)
    width, height = picture.size
    note = (f"wider pixel scan: {made} more readings (lowest 1 to 4 bits; {describe_orders(picture.getbands())}; "
            f"MSB- and LSB-first), {width} x {height} pixels" + limit_note(cut, context))
    return [Finding(Kind.NOTE, note, check="pixel_bits_wide")] + findings
