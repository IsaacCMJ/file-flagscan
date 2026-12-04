"""Walking a JPEG's segments: one walk shared by every check that reads a JPEG's structure
(jpeg_segments, metadata and hidden_files). How a JPEG is built is explained in
checks/jpeg_segments.py.

Two kinds of bytes can sit between segments:

  * fill bytes: extra FF bytes before a marker (FF FF FF E1 ...). The standard allows them.
  * junk: anything else. The standard doesn't allow it, but libjpeg (behind most viewers) skips it
    with a "Corrupt JPEG data: N extraneous bytes" warning and carries on, so junk is a hiding place.

The walk skips fill bytes, and steps over junk to where the segments carry on, but only to a place
from which they run cleanly, back to back, up to the picture data (a start-of-scan segment whose
length fits its own count of colour components). Random bytes almost never do that, so a file that
is really broken stays "damaged" instead of being read as segments found by chance. When a second
patch of junk comes before the picture data, the walk picks up between the two at a segment that is
clearly real (an APP segment it knows by name, a plain-text comment, tables whose sizes add up), the
way a viewer does, so that segment isn't counted as junk.
"""
import re
import struct
from dataclasses import dataclass, field

SOS, EOI = 0xDA, 0xD9
NO_LENGTH = {0x01, *range(0xD0, 0xD9)}   # TEM, the restart markers RST0 to RST7, and SOI carry no length
MAX_CLEAN_RUN = 1000   # a header never has this many segments; past it, damaged data is looping

# APP segments the tool knows: the APP number, how their data starts (a pattern), and a short name.
# Most come from exiftool's own table (exiftool 13.50, Image/ExifTool/JPEG.pm): the ones it tells
# apart by their first bytes. Those it only tells apart by the camera's make (DJI's and InfiRay's
# thermal data) stay unknown. A known segment is named in the summary line and not noted.
KNOWN_APP = [(number, re.compile(pattern, re.DOTALL), name) for number, pattern, name in [
    (0, rb"JFIF\x00", "JFIF"), (0, rb"JFXX\x00", "JFXX"), (0, rb"(II|MM).{4}HEAPJPGM", "CIFF"), (0, rb"AVI1", "AVI1"),
    (0, rb"Ocad", "Ocad"),
    (1, rb"Exif\x00", "Exif"), (1, rb"http://ns\.adobe\.com/xap/1\.0/\x00", "XMP"),
    (1, rb"http://ns\.adobe\.com/xmp/extension/\x00", "XMP extension"), (1, rb"QVCI\x00", "QVCI"),
    (1, rb"FLIR\x00", "FLIR"), (1, rb"PARROT\x00(II\x2a\x00|MM\x00\x2a)", "Parrot"),
    (2, rb"ICC_PROFILE\x00", "ICC"), (2, rb"MPF\x00", "MPF"), (2, rb"FPXR\x00", "FlashPix"),
    (2, rb"....IJPEG\x00", "InfiRay"), (2, rb"urn:", "URN"), (2, rb"(QVGA\x00|BGTH)?\xff\xd8\xff\xdb", "preview"),
    (3, rb"(Meta|META|Exif)\x00\x00", "Meta"), (3, rb"Stim\x00", "Stim"), (3, rb"_JPSJPS_", "JPS"),
    (3, rb"\xff\xd8\xff\xdb", "preview"),
    (4, rb"SCALADO\x00", "Scalado"), (4, rb"FPXR\x00", "FlashPix"), (4, rb"Qualcomm Dual Camera Attributes", "Qualcomm"),
    (5, rb"RMETA\x00", "Ricoh"), (5, rb".*?ssuniqueid\x00", "Samsung"),
    (6, rb"EPPIM\x00", "EPPIM"), (6, rb"NTIF\x00", "NITF"), (6, rb"TDHD\x01\x00\x00\x00", "HP"), (6, rb"GoPro\x00", "GoPro"),
    (6, rb"DTAT\x00\x00.\{", "DJI"),
    (7, rb"PENTAX \x00", "Pentax"), (7, rb"RICOH\x00", "Ricoh"), (7, rb"HUAWEI\x00\x00", "Huawei"),
    (7, rb"\x1aQualcomm Camera Attributes", "Qualcomm"), (7, rb"DJI-DBG\x00", "DJI"),
    (8, rb"SPIFF\x00", "SPIFF"), (8, rb"SEAL\x00", "SEAL"),
    (9, rb"Media Jukebox\x00", "Media Jukebox"), (9, rb"SEAL\x00", "SEAL"),
    (10, rb"UNICODE\x00", "comment"), (10, rb"AROT\x00\x00.{4}", "HDR gain"),
    (11, rb"HDR_RI ", "JPEG-HDR"), (11, rb"JP", "JUMBF"),   # JUMBF boxes hold C2PA content credentials
    (12, rb".*?(\[picture info\]|Type=)", "PictureInfo"), (12, rb"Ducky", "Ducky"),
    (13, rb"(Photoshop 3\.0\x00|Adobe_Photoshop2\.5)", "Photoshop"), (13, rb"Adobe_CM", "Adobe_CM"),
    (14, rb"Adobe", "Adobe"), (15, rb"Q\s*\d+", "GraphicConverter"),
]]


def app_name(number, body):
    """The short name of an APP segment the tool knows (JFIF, Exif, MPF...), or None."""
    for known_number, pattern, name in KNOWN_APP:
        if number == known_number and pattern.match(body):
            return name
    return None


@dataclass
class Walk:
    """What a walk through a JPEG found."""
    segments: list = field(default_factory=list)   # (offset, marker, body), in file order
    junk: list = field(default_factory=list)       # (offset, bytes): bytes between segments that belong to none
    problem: tuple = None   # None, or (what went wrong, where): "damaged", "cut short" or "no end"


def _after_scan(data, position):
    """Where the compressed picture starting at `position` ends: the next real marker. A stuffed
    FF 00, a restart marker (FF D0 to FF D7) or a fill byte (FF FF) is still part of the picture."""
    while True:
        position = data.find(b"\xff", position)
        if position == -1 or position + 1 >= len(data):
            return None
        following = data[position + 1]
        if following in (0x00, 0xFF) or 0xD0 <= following <= 0xD7:
            position += 1
            continue
        return position


def _real_scan_start(data, position, length):
    """Whether an SOS segment's length fits what it says: 6 bytes plus 2 for each of its 1 to 4
    colour components. A chance FF DA in random bytes almost never passes this."""
    if position + 5 > len(data):
        return False
    components = data[position + 4]
    return 1 <= components <= 4 and length == 6 + 2 * components


def _clean_to_scan(data, position):
    """Whether, from `position`, segments run back to back (fill bytes allowed) up to the picture
    data: the sign that the walk can carry on from here after junk."""
    first = True
    for _ in range(MAX_CLEAN_RUN):
        if position + 2 > len(data) or data[position] != 0xFF:
            return False
        marker = data[position + 1]
        if marker == 0xFF:   # a fill byte before a marker
            position += 1
            continue
        if marker == 0x00 or marker == EOI or (first and marker in NO_LENGTH):
            return False
        first = False
        if marker in NO_LENGTH:
            position += 2
            continue
        if position + 4 > len(data):
            return False
        length = struct.unpack(">H", data[position + 2:position + 4])[0]
        if length < 2 or position + 2 + length > len(data):
            return False
        if marker == SOS:
            return _real_scan_start(data, position, length)
        position += 2 + length
    return False


def _tables_fit(body, size):
    """Whether a DQT or DHT body is nothing but whole tables: each starts with a byte naming its kind
    (high half 0 or 1) and number (low half 0 to 3), and `size` says how long a table is."""
    at = 0
    while at < len(body):
        if body[at] >> 4 > 1 or body[at] & 0x0F > 3:
            return False
        length = size(body, at)
        if length is None:
            return False
        at += length
    return bool(body) and at == len(body)


def _dqt_size(body, at):
    return 1 + 64 * ((body[at] >> 4) + 1)   # 64 values of 1 byte, or of 2 bytes


def _dht_size(body, at):
    # 16 counts (how many codes of each length), then that many values
    return 17 + sum(body[at + 1:at + 17]) if at + 17 <= len(body) else None


def _looks_real(marker, body):
    """Whether a segment is clearly a real one, not bytes that happen to start with FF: an APP
    segment the tool knows by name, a comment of plain text, or tables and a frame header whose
    sizes add up."""
    if 0xE0 <= marker <= 0xEF:
        return app_name(marker - 0xE0, body) is not None
    if marker == 0xFE:
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return False
        return bool(text) and all(char.isprintable() or char in "\t\r\n" for char in text)
    if marker == 0xDB:
        return _tables_fit(body, _dqt_size)
    if marker == 0xC4:
        return _tables_fit(body, _dht_size)
    if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):   # a frame: 6 bytes, then 3 per component
        return len(body) >= 6 and 1 <= body[5] <= 4 and len(body) == 6 + 3 * body[5]
    if marker == 0xDD:   # DRI, the restart interval
        return len(body) == 2
    return False


def _real_then_junk(data, position, limit):
    """Whether, from `position`, one or more clearly real segments run back to back and then more
    junk starts, all before `limit`."""
    found = False
    while position < limit:
        if data[position] != 0xFF or data[position + 1] == 0x00:
            return found   # more junk
        marker = data[position + 1]
        if marker == 0xFF:   # a fill byte before a marker
            position += 1
            continue
        if marker in NO_LENGTH or marker in (EOI, SOS) or position + 4 > limit:
            return False
        length = struct.unpack(">H", data[position + 2:position + 4])[0]
        end = position + 2 + length
        if length < 2 or end > limit or not _looks_real(marker, data[position + 4:end]):
            return False
        found = True
        position = end
    return False


def _resume_at(data, position):
    """Where the walk carries on after junk found at `position`, or None when there is no such place.

    The sure place is the first FF from which the segments run cleanly up to the picture data. An
    earlier FF is taken instead when clearly real segments start there and more junk follows them,
    so two patches of junk don't swallow the segment between them (a viewer picks up there too)."""
    surely = data.find(b"\xff", position)
    while surely != -1 and not _clean_to_scan(data, surely):
        surely = data.find(b"\xff", surely + 1)
    if surely == -1:
        return None
    candidate = data.find(b"\xff", position, surely)
    while candidate != -1:
        if _real_then_junk(data, candidate, surely):
            return candidate
        candidate = data.find(b"\xff", candidate + 1, surely)
    return surely


def walk(data, header_only=False):
    """Walk the segments after the start marker (FF D8). With `header_only`, stop after the first
    start-of-scan (SOS) segment: the header is all the thumbnail, MPF and end finders need."""
    result, position = Walk(), 2
    while position + 2 <= len(data):
        if data[position] != 0xFF or data[position + 1] == 0x00:
            # FF 00 is no marker either: inside the picture data it stands for a plain FF byte
            resume = _resume_at(data, position)
            if resume is None:
                result.problem = ("damaged", position)
                return result
            result.junk.append((position, data[position:resume]))
            position = resume
            continue
        marker = data[position + 1]
        if marker == 0xFF:   # a fill byte before a marker
            position += 1
            continue
        if marker in NO_LENGTH:
            result.segments.append((position, marker, b""))
            position += 2
            continue
        if marker == EOI:
            result.segments.append((position, marker, b""))
            return result
        if position + 4 > len(data):
            result.problem = ("cut short", position)
            return result
        length = struct.unpack(">H", data[position + 2:position + 4])[0]
        if length < 2 or position + 2 + length > len(data):
            result.problem = ("cut short", position)
            return result
        result.segments.append((position, marker, data[position + 4:position + 2 + length]))
        position += 2 + length
        if marker == SOS:
            if header_only:
                return result
            position = _after_scan(data, position)
            if position is None:
                result.problem = ("no end", len(data))
                return result
    result.problem = ("no end", len(data))
    return result


def read_segments(data):
    """The walk as ([(offset, marker, body)], problem), problem being None or (what, where)."""
    walked = walk(data)
    return walked.segments, walked.problem
