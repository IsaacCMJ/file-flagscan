"""Check: reads the last bit of every colour value in a picture, where LSB steganography hides data.

How the trick works
-------------------
Every pixel is three numbers (red, green, blue), sometimes four (plus alpha, the transparency),
each from 0 to 255 and stored as 8 bits. The last of those bits, the "least significant bit"
(LSB), is worth just 1: flipping it turns red 200 into red 201, which no eye can see. So each
colour value can secretly carry one bit, and every 8 colour values carry one hidden byte.

To get a message back, read the last bit of each colour value in order, group the bits 8 at a
time, and turn each group into a byte. The hider made choices this check has to guess, so it
tries several readings:
  * which channels: red, green and blue in turn, or one channel alone, or alpha too
  * bit order: the first bit read becomes the byte's leftmost bit (MSB-first, the usual) or
    its rightmost bit (LSB-first)
Only the right reading shows the message; every other one is noise.

This only works on lossless pictures (PNG, BMP). JPEG compression nudges almost every colour
value, which wipes the last bits out.

Reading the colour values needs Pillow (python -m pip install pillow), because PNG pixels are
compressed and stored as differences between neighbouring pixels. Without it, the check says
it was skipped.
"""
import io
import os
import re
import struct
import zlib

from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check, step
from .decode import _preview, decode_findings
from .flag_search import flag_pattern
from .hidden_files import END_FINDERS
from .png_size import real_size

try:
    from PIL import Image, ImageFile
    ImageFile.LOAD_TRUNCATED_IMAGES = True   # read what is there of a picture that was cut short
except ImportError:
    Image = None

DEFAULT_PIXEL_VALUES = 3_000_000   # colour values read at most (hidden data starts at the first pixel)
TEXT_AT_LEAST = 12                 # the hidden bytes must start with this much readable text to be shown
TEXT_SHOWN_AT_MOST = 4096          # the most hidden text handed to the decoders

# Turns every byte into the character "0" or "1" according to its last bit:
# 200 (11001000) becomes "0", 121 (01111001) becomes "1".
_LAST_BIT = bytes(ord("0") + (value & 1) for value in range(256))
_READABLE_RUN = re.compile(rb"[\x20-\x7e\t\r\n]*")


def last_bits_to_bytes(values, order):
    """Collect the last bit of each colour value and pack the bits into bytes.

    order "msb": the first bit read becomes the byte's leftmost (most significant) bit.
    order "lsb": the first bit read becomes the byte's rightmost bit.
    """
    bits = values.translate(_LAST_BIT)        # b"0110100001101001..."
    usable = len(bits) // 8 * 8               # whole bytes only
    if not usable:
        return b""
    bits = bits[:usable]
    if order == "msb":
        return int(bits, 2).to_bytes(usable // 8, "big")
    # LSB-first: reverse the whole bit string, convert, then reverse the bytes back. The two
    # reversals cancel out for the byte order but not inside each byte, so every byte ends up
    # with its bits flipped end to end, which is what LSB-first means.
    return int(bits[::-1], 2).to_bytes(usable // 8, "big")[::-1]


def channel_streams(picture, limit):
    """{reading name: the colour values that reading uses, in pixel order}.

    "RGB" is red, green, blue, red, green, blue... for each pixel in turn, row by row from the
    top. "R" is only the red values, and so on. Alpha readings only exist when the picture has
    transparency. A grey picture has one channel, named "L".
    """
    has_alpha = "A" in picture.getbands() or (picture.mode == "P" and "transparency" in picture.info)
    if picture.mode in ("L", "LA"):
        grey = picture.tobytes()[:limit]
        if picture.mode == "L":
            return {"L": grey}
        return {"L": grey[0::2], "A": grey[1::2], "LA": grey}
    rgb = picture.convert("RGB").tobytes()[:limit]          # converting drops alpha, keeps the colours
    streams = {"RGB": rgb, "R": rgb[0::3], "G": rgb[1::3], "B": rgb[2::3]}
    if has_alpha:
        rgba = picture.convert("RGBA").tobytes()[:limit]
        streams["A"] = rgba[3::4]
        streams["RGBA"] = rgba
    return streams


_LETTERS_DIGITS_SPACES = bytes(range(ord("a"), ord("z") + 1)) + bytes(range(ord("A"), ord("Z") + 1)) + b"0123456789 "


def looks_like_a_message(text):
    """Whether the readable start of a reading is worth showing.

    Random bits almost never give 12 readable characters in a row. But a wrong reading of a
    picture that does hold a message isn't random: reading only the red values picks every
    third bit of the real message, and that can come out readable by chance, as junk such as
    !U[sB9s;:5|f. A real message, an encoding or a flag is mostly letters, digits and spaces,
    and that junk is half punctuation, so at least 75% must be letters, digits or spaces.
    """
    text = text.strip()
    if len(text) < TEXT_AT_LEAST or len(set(text)) < 4:
        return False
    plain = len(text) - len(text.translate(None, _LETTERS_DIGITS_SPACES))
    return plain / len(text) >= 0.75


def _png_with_checksum_fixed(data):
    """Pillow refuses a PNG whose IHDR checksum is wrong. Put the right checksum back."""
    return data[:29] + struct.pack(">I", zlib.crc32(data[12:29])) + data[33:]


@check("pixel_bits", about="Reads the last bit of every colour value (LSB stego) in PNG and BMP pictures",
       types=("png", "bmp"), needs=("Pillow",))
def pixel_bits(target, context):
    if Image is None:
        return [step("pixel_bits", "skipped: Pillow is not installed"),
                Finding(Kind.NOTE, "pixel bits skipped: reading pixels needs Pillow. "
                        "Install it with: python -m pip install pillow", check="pixel_bits")]
    data = target.data
    if data[12:16] == b"IHDR" and len(data) >= 33 and zlib.crc32(data[12:29]) != struct.unpack(">I", data[29:33])[0]:
        if real_size(data[16:29], struct.unpack(">I", data[29:33])[0]):
            # the png_size check makes a copy with the real size, and that copy gets this check
            return [step("pixel_bits", "skipped here: the repaired copy with the real size is read instead"),
                    Finding(Kind.NOTE, "pixel bits are read on the repaired copy, which has the real size",
                            check="pixel_bits")]
        data = _png_with_checksum_fixed(data)

    try:
        picture = Image.open(io.BytesIO(data))
        picture.load()
    except Exception as problem:   # damaged, cut short, or a layout Pillow doesn't know
        reason = str(problem).split(" <")[0] or type(problem).__name__
        return [step("pixel_bits", "skipped: Pillow couldn't read the pixels (see below)"),
                Finding(Kind.NOTE, f"pixel bits not checked: Pillow couldn't read the pixels ({reason})",
                        check="pixel_bits")]

    limit = context.config.get("limits", {}).get("pixel_values", DEFAULT_PIXEL_VALUES)
    streams = channel_streams(picture, limit)
    pattern = flag_pattern(context.prefix)
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    width, height = picture.size
    total_values = width * height * max(len(name) for name in streams)   # "RGBA" is 4 values per pixel
    readings = len(streams) * 2
    note = (f"pixel bits: {readings} readings of the last bit ({', '.join(streams)}; MSB- and LSB-first), "
            f"{width} x {height} pixels")
    if total_values > limit:
        note += f" (only the first {limit:,} colour values: 'pixel_values' under [limits] in flagscan.toml)"
    findings = [Finding(Kind.NOTE, note, check="pixel_bits")]
    flags_seen = set()

    for name, values in streams.items():
        for order in ("msb", "lsb"):
            hidden = last_bits_to_bytes(values, order)
            where = f"pixel bits ({name}, {order.upper()}-first)"

            for match in pattern.finditer(hidden):
                flag = match.group().decode("ascii")
                if flag not in flags_seen:
                    flags_seen.add(flag)
                    findings.append(Finding(Kind.FLAG, flag, check="pixel_bits", where=where,
                                            how="least significant bits"))

            kind, description = identify(hidden)
            if kind not in ("unknown", "text"):
                # a whole file hidden in the pixels: cut it at its own end when its format says where
                finder = END_FINDERS.get(kind)
                end = finder(hidden) if finder else None
                new_name = f"{stem}.lsb_{name}_{order}.{kind}"
                findings.append(Finding(Kind.WARNING, f"a {description} is hidden in the {where}", check="pixel_bits"))
                findings.append(Finding(Kind.DATA, f"the hidden file: {new_name}", check="pixel_bits",
                                        data=Target(name=new_name, data=hidden[:end] if end else hidden,
                                                    origin=f"{target.name}, {where}")))
                continue

            text = _READABLE_RUN.match(hidden).group()
            if looks_like_a_message(text) and len(pattern.sub(b"", text).strip()) >= TEXT_AT_LEAST:
                # (the second test leaves out text that is nothing but the flag, already reported above)
                findings.append(Finding(Kind.NOTE, f"the {where} start with text: {_preview(text)}", check="pixel_bits"))
                for found in decode_findings(text[:TEXT_SHOWN_AT_MOST], context, "pixel_bits", lambda _: where):
                    if found.kind is Kind.FLAG:
                        if found.message in flags_seen:
                            continue   # the plain search above already reported it
                        flags_seen.add(found.message)
                    found.how = "least significant bits -> " + found.how if found.how else "least significant bits"
                    findings.append(found)
    return findings
