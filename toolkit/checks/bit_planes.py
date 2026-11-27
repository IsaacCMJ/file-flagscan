"""Check: saves every bit plane of a picture as its own black-and-white picture, and points out any
low plane that looks drawn on.

What a bit plane is
-------------------
Every colour value is 8 bits, from bit 7 (worth 128) down to bit 0 (worth 1). Take one bit position
of one channel, say bit 0 of red, and paint each pixel white where that bit is 1 and black where it
is 0: that black-and-white picture is the "red, bit 0" plane. Red, green and blue give 24 planes;
with transparency (alpha) there are 32. Stegsolve and StegOnline let you flip through the same set.

In an ordinary photo, bit 7 looks like a rough copy of the picture, and each lower plane is grainier,
until bits 2 to 0 look like TV static. Drawing something into a low plane changes each colour value
by at most 1, so the picture looks the same, but that plane shows the drawing clearly. A drawing is
not bytes, so reading the bits as a message (the pixel_bits check) can't find it: it has to be seen.

Spotting a drawing
------------------
The check compares each pixel's bit with its neighbours' (the pixel to the right and the one below).
In static about half of them agree; in a drawing, with its even areas and clean edges, 85% or more do.
Flat-colour pictures (logos, screenshots) have smooth low planes all the time, so smooth alone means
nothing. A low plane is pointed out only when it is also much smoother than the plane above it, which
is the opposite of how pictures normally behave, or when every plane above it is one solid colour,
so the whole channel is a single value apart from its lowest bits, which no ordinary picture does.
"""
import io
import math
import os
import struct
import zlib

from ..model import Finding, Kind, Target
from . import check, step
from .pixel_bits import _png_with_checksum_fixed
from .png_size import real_size

try:
    from PIL import Image, ImageChops, ImageFile
    ImageFile.LOAD_TRUNCATED_IMAGES = True   # draw what is there of a picture that was cut short
except ImportError:
    Image = None

CHANNEL_NAMES = {"R": "red", "G": "green", "B": "blue", "A": "alpha", "L": "grey"}
DEFAULT_PLANE_PIXELS = 16_000_000   # pictures bigger than this (4,000 x 4,000) are drawn from the top rows only
SMALLEST_SIDE = 256                 # planes of smaller pictures are scaled up to at least this, to be easy to see
LARGEST_SIDE = 4096                 # ...but never beyond this
LOW_PLANES = (0, 1, 2)              # the planes checked for drawings: higher bits visibly change the colour
SMOOTH = 0.85                       # at least this share of neighbours agree in a plane that looks drawn on
SMOOTHER_BY = 0.20                  # ...and it is at least this much smoother than the plane above it

# For each bit, a table that turns a colour value into white (255) when that bit is 1, else black (0)
_BIT_TABLES = {bit: [255 if (value >> bit) & 1 else 0 for value in range(256)] for bit in range(8)}


def neighbours_agree(plane):
    """The share of pixels whose bit matches the pixel to the right and the pixel below, 0.0 to 1.0."""
    total = plane.width * plane.height
    across = ImageChops.difference(plane, ImageChops.offset(plane, 1, 0)).histogram()[0]
    down = ImageChops.difference(plane, ImageChops.offset(plane, 0, 1)).histogram()[0]
    return (across + down) / (2 * total)


def one_colour(plane):
    """Whether a plane is (almost) all white or all black, so nothing can be drawn in it."""
    white = plane.histogram()[255] / (plane.width * plane.height)
    return white < 0.001 or white > 0.999


def _open(target):
    """(picture, []), or (None, the step and note that say why the planes aren't drawn here)."""
    data = target.data
    if data[12:16] == b"IHDR" and len(data) >= 33 and zlib.crc32(data[12:29]) != struct.unpack(">I", data[29:33])[0]:
        if real_size(data[16:29], struct.unpack(">I", data[29:33])[0]):
            # the png_size check makes a copy with the real size, and that copy gets this check
            return None, [step("bit_planes", "skipped here: they are saved for the repaired copy with the real size"),
                          Finding(Kind.NOTE, "bit planes are saved for the repaired copy, which has the real size",
                                  check="bit_planes")]
        data = _png_with_checksum_fixed(data)   # Pillow refuses a wrong IHDR checksum
    try:
        picture = Image.open(io.BytesIO(data))
        picture.load()
    except Exception as problem:   # damaged, cut short, or a layout Pillow doesn't know
        reason = str(problem).split(" <")[0] or type(problem).__name__
        return None, [step("bit_planes", "skipped: Pillow couldn't read the pixels (see below)"),
                      Finding(Kind.NOTE, f"bit planes not saved: Pillow couldn't read the pixels ({reason})",
                              check="bit_planes")]
    if picture.mode not in ("L", "LA", "RGB", "RGBA"):
        has_alpha = "A" in picture.getbands() or (picture.mode == "P" and "transparency" in picture.info)
        picture = picture.convert("RGBA" if has_alpha else "RGB")
    return picture, []


def _png(plane, scale):
    """The plane as a black-and-white PNG, each pixel a scale x scale block."""
    if scale > 1:
        plane = plane.resize((plane.width * scale, plane.height * scale), Image.Resampling.NEAREST)
    buffer = io.BytesIO()
    plane.convert("1", dither=Image.Dither.NONE).save(buffer, "PNG")
    return buffer.getvalue()


@check("bit_planes", about="Saves all 8 bit planes of every colour as pictures (like Stegsolve) and points out "
       "any that look drawn on", types=("png", "bmp"), needs=("Pillow",))
def bit_planes(target, context):
    if Image is None:
        return [step("bit_planes", "skipped: Pillow is not installed"),
                Finding(Kind.NOTE, "bit planes skipped: drawing them needs Pillow. "
                        "Install it with: python -m pip install pillow", check="bit_planes")]
    picture, problem = _open(target)
    if problem:
        return problem

    limit = context.config.get("limits", {}).get("plane_pixels", DEFAULT_PLANE_PIXELS)
    width, height = picture.size
    cropped = ""
    if width * height > limit:
        rows = max(1, limit // width)
        picture = picture.crop((0, 0, width, rows))
        cropped = (f"; only the first {rows:,} of {height:,} rows, the most that fits in {limit:,} pixels "
                   "('plane_pixels' under [limits] in flagscan.toml)")
    scale = 1
    if min(picture.size) < SMALLEST_SIDE:
        scale = max(1, min(math.ceil(SMALLEST_SIDE / min(picture.size)), LARGEST_SIDE // max(picture.size)))

    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    folder = f"{stem}_planes"
    names = [CHANNEL_NAMES.get(band, band.lower()) for band in picture.getbands()]
    saved, spotted = [], []
    for band, name in zip(picture.getbands(), names):
        channel = picture.getchannel(band)
        planes = {bit: channel.point(_BIT_TABLES[bit]) for bit in range(8)}
        for bit in range(7, -1, -1):
            file_name = f"{name}_bit{bit}.png"
            saved.append(Finding(Kind.SAVED, f"{name} bit {bit}", check="bit_planes", save_as=f"{folder}/{file_name}",
                                 data=Target(name=file_name, data=_png(planes[bit], scale))))
        solid = {bit: one_colour(planes[bit]) for bit in range(8)}
        for bit in LOW_PLANES:
            if solid[bit]:
                continue   # one colour all over: nothing is drawn in it
            agree = neighbours_agree(planes[bit])
            if agree < SMOOTH:
                continue   # static, as low planes normally are
            above = None if solid[bit + 1] else neighbours_agree(planes[bit + 1])
            if above is not None and agree - above >= SMOOTHER_BY:
                spotted.append((name, bit, f"{agree:.0%} of neighbouring pixels agree, against {above:.0%} "
                                           f"in bit {bit + 1} above it"))
            elif all(solid[higher] for higher in range(bit + 1, 8)):
                spotted.append((name, bit, f"every plane above it is one solid colour, so the {name} values "
                                           "only differ in their lowest bits"))

    channels = ", ".join(names[:-1]) + " and " + names[-1] if len(names) > 1 else names[0]
    note = f"bit planes: {len(saved)} pictures, one for each bit of {channels}"
    if scale > 1:
        note += f" (scaled up {scale}x so they are easy to see)"
    findings = [Finding(Kind.NOTE, note + cropped, check="bit_planes")]
    for name, bit, why in spotted:
        findings.append(Finding(Kind.WARNING, f"the {name} bit {bit} plane looks drawn on: {why}", check="bit_planes"))
        findings.append(Finding(Kind.NEXT, f"Open the {name} bit {bit} plane and look at it: "
                                f"{name}_bit{bit}.png in {folder}", check="bit_planes"))
    return findings + saved
