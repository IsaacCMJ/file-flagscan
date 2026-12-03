"""EXIF and XMP: the metadata a camera, phone or editor writes into a picture (Step 24).

How EXIF is built
-----------------
EXIF is a small TIFF file tucked inside the picture: in a JPEG's APP1 segment (after "Exif\\0\\0"),
or in a PNG's eXIf chunk. It starts with a header that says the byte order and where the first
directory is:

    49 49 2A 00 08 00 00 00    "II" = little-endian (Intel), 2A 00 = 42, first directory at 8
    4D 4D 00 2A 00 00 00 08    "MM" = big-endian (Motorola)

A directory (IFD) is a count, then that many 12-byte entries, then where the next directory is:

    tag (2)   type (2)   count (4)   the value, or where the value is (4)

The value sits in those last 4 bytes when it fits; otherwise they say where it is, counted from
the start of the TIFF header. Types: 1 BYTE, 2 ASCII text, 3 SHORT, 4 LONG, 5 RATIONAL (a fraction:
two LONGs), 7 UNDEFINED (raw bytes), 9 SLONG and 10 SRATIONAL (signed).

IFD0 holds the basics (Make, Model, Software, Artist, Copyright, ImageDescription...) and points
to the Exif directory (tag 8769: dates, camera settings, UserComment) and the GPS directory
(tag 8825). The directory after IFD0, IFD1, describes the thumbnail.

How XMP is built
----------------
XMP is XML: an rdf:Description element whose attributes and child elements are the fields, such
as dc:creator, dc:description or xmp:CreatorTool. A field holding several values keeps them in
an rdf:Seq, rdf:Bag or rdf:Alt list of rdf:li items.
"""
import math
import re
import struct
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass

TIFF_TAGS = {   # IFD0, IFD1 and the Exif directory share one set of tag numbers
    0x000B: "ProcessingSoftware", 0x00FE: "NewSubfileType", 0x00FF: "SubfileType", 0x0100: "ImageWidth",
    0x0101: "ImageLength", 0x0102: "BitsPerSample", 0x0103: "Compression", 0x0106: "PhotometricInterpretation",
    0x010A: "FillOrder", 0x010D: "DocumentName", 0x010E: "ImageDescription", 0x010F: "Make", 0x0110: "Model",
    0x0111: "StripOffsets", 0x0112: "Orientation", 0x0115: "SamplesPerPixel", 0x0116: "RowsPerStrip",
    0x0117: "StripByteCounts", 0x011A: "XResolution", 0x011B: "YResolution", 0x011C: "PlanarConfiguration",
    0x0128: "ResolutionUnit", 0x012D: "TransferFunction", 0x0131: "Software", 0x0132: "DateTime",
    0x013B: "Artist", 0x013C: "HostComputer", 0x013E: "WhitePoint", 0x013F: "PrimaryChromaticities",
    0x0201: "JPEGInterchangeFormat", 0x0202: "JPEGInterchangeFormatLength", 0x0211: "YCbCrCoefficients",
    0x0212: "YCbCrSubSampling", 0x0213: "YCbCrPositioning", 0x0214: "ReferenceBlackWhite", 0x02BC: "XMLPacket",
    0x4746: "Rating", 0x4749: "RatingPercent", 0x8298: "Copyright", 0x829A: "ExposureTime", 0x829D: "FNumber",
    0x8769: "ExifOffset", 0x8822: "ExposureProgram", 0x8824: "SpectralSensitivity", 0x8825: "GPSInfo",
    0x8827: "ISOSpeedRatings", 0x8828: "OECF", 0x8830: "SensitivityType", 0x8832: "RecommendedExposureIndex",
    0x9000: "ExifVersion", 0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized", 0x9010: "OffsetTime",
    0x9011: "OffsetTimeOriginal", 0x9012: "OffsetTimeDigitized", 0x9101: "ComponentsConfiguration",
    0x9102: "CompressedBitsPerPixel", 0x9201: "ShutterSpeedValue", 0x9202: "ApertureValue",
    0x9203: "BrightnessValue", 0x9204: "ExposureBiasValue", 0x9205: "MaxApertureValue", 0x9206: "SubjectDistance",
    0x9207: "MeteringMode", 0x9208: "LightSource", 0x9209: "Flash", 0x920A: "FocalLength", 0x9214: "SubjectArea",
    0x927C: "MakerNote", 0x9286: "UserComment", 0x9290: "SubSecTime", 0x9291: "SubSecTimeOriginal",
    0x9292: "SubSecTimeDigitized", 0x9C9B: "XPTitle", 0x9C9C: "XPComment", 0x9C9D: "XPAuthor",
    0x9C9E: "XPKeywords", 0x9C9F: "XPSubject", 0xA000: "FlashpixVersion", 0xA001: "ColorSpace",
    0xA002: "ExifImageWidth", 0xA003: "ExifImageHeight", 0xA004: "RelatedSoundFile", 0xA005: "InteropOffset",
    0xA20B: "FlashEnergy", 0xA20E: "FocalPlaneXResolution", 0xA20F: "FocalPlaneYResolution",
    0xA210: "FocalPlaneResolutionUnit", 0xA214: "SubjectLocation", 0xA215: "ExposureIndex",
    0xA217: "SensingMethod", 0xA300: "FileSource", 0xA301: "SceneType", 0xA302: "CFAPattern",
    0xA401: "CustomRendered", 0xA402: "ExposureMode", 0xA403: "WhiteBalance", 0xA404: "DigitalZoomRatio",
    0xA405: "FocalLengthIn35mmFilm", 0xA406: "SceneCaptureType", 0xA407: "GainControl", 0xA408: "Contrast",
    0xA409: "Saturation", 0xA40A: "Sharpness", 0xA40B: "DeviceSettingDescription", 0xA40C: "SubjectDistanceRange",
    0xA420: "ImageUniqueID", 0xA430: "CameraOwnerName", 0xA431: "BodySerialNumber", 0xA432: "LensSpecification",
    0xA433: "LensMake", 0xA434: "LensModel", 0xA435: "LensSerialNumber", 0xA460: "CompositeImage", 0xA500: "Gamma",
    0xC4A5: "PrintImageMatching", 0xEA1C: "Padding",
}
GPS_TAGS = {
    0x00: "GPSVersionID", 0x01: "GPSLatitudeRef", 0x02: "GPSLatitude", 0x03: "GPSLongitudeRef",
    0x04: "GPSLongitude", 0x05: "GPSAltitudeRef", 0x06: "GPSAltitude", 0x07: "GPSTimeStamp", 0x08: "GPSSatellites",
    0x09: "GPSStatus", 0x0A: "GPSMeasureMode", 0x0B: "GPSDOP", 0x0C: "GPSSpeedRef", 0x0D: "GPSSpeed",
    0x0E: "GPSTrackRef", 0x0F: "GPSTrack", 0x10: "GPSImgDirectionRef", 0x11: "GPSImgDirection",
    0x12: "GPSMapDatum", 0x13: "GPSDestLatitudeRef", 0x14: "GPSDestLatitude", 0x15: "GPSDestLongitudeRef",
    0x16: "GPSDestLongitude", 0x17: "GPSDestBearingRef", 0x18: "GPSDestBearing", 0x19: "GPSDestDistanceRef",
    0x1A: "GPSDestDistance", 0x1B: "GPSProcessingMethod", 0x1C: "GPSAreaInformation", 0x1D: "GPSDateStamp",
    0x1E: "GPSDifferential", 0x1F: "GPSHPositioningError",
}
INTEROP_TAGS = {0x01: "InteropIndex", 0x02: "InteropVersion"}

TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}
_NUMBER_CODES = {3: "H", 4: "I", 6: "b", 8: "h", 9: "i", 11: "f", 12: "d", 13: "I"}
POINTERS = {0x8769: "Exif", 0x8825: "GPS", 0xA005: "Interop"}   # tags that lead to another directory
MAX_ENTRIES = 1000   # a directory claiming more entries than this is damaged
XP_TAGS = {0x9C9B, 0x9C9C, 0x9C9D, 0x9C9E, 0x9C9F}   # Windows' own fields: UTF-16 text stored as BYTEs
CHARSET_TAGS = {("Exif", 0x9286), ("GPS", 0x1B), ("GPS", 0x1C)}   # 8 bytes naming the character set, then text
DMS_TAGS = {0x02, 0x04, 0x14, 0x16}   # GPS angles as degrees, minutes, seconds


@dataclass
class Field:
    directory: str   # "IFD0", "Exif", "GPS", "Interop" or "IFD1" (the thumbnail's)
    tag: int
    kind: int        # the TIFF type
    value: object    # bytes for ASCII, BYTE and UNDEFINED; a tuple of numbers, fractions as (top, bottom)


def _decode(raw, kind, count, order):
    if kind == 2:
        return raw.split(b"\x00", 1)[0]   # text, up to the zero byte that ends it
    if kind in (1, 7):
        return raw
    if kind in (5, 10):
        code = order + ("II" if kind == 5 else "ii")
        return tuple(struct.unpack(code, raw[at:at + 8]) for at in range(0, len(raw), 8))
    return struct.unpack(order + _NUMBER_CODES[kind] * count, raw)


def read_exif(tiff):
    """Read an EXIF block (a TIFF header and its directories).

    Returns (fields, byte order "<" or ">", problem): problem is None, or a sentence saying what
    couldn't be read. A damaged entry is skipped and the rest are still read."""
    order = {b"II": "<", b"MM": ">"}.get(tiff[:2])
    if order is None or len(tiff) < 8 or struct.unpack(order + "H", tiff[2:4])[0] != 42:
        return [], None, "it doesn't start with a TIFF header"
    fields, problems, visited = [], [], set()
    to_read = [("IFD0", struct.unpack(order + "I", tiff[4:8])[0])]
    while to_read:
        directory, at = to_read.pop(0)
        if at == 0 or at in visited:
            continue   # no directory, or one already read (a loop)
        visited.add(at)
        if at + 2 > len(tiff):
            problems.append(("directory outside", directory, f"the {directory} directory is outside the EXIF data"))
            continue
        count = struct.unpack(order + "H", tiff[at:at + 2])[0]
        if count > MAX_ENTRIES or at + 2 + 12 * count > len(tiff):
            problems.append(("directory damaged", directory, f"the {directory} directory is damaged"))
            continue
        for number in range(count):
            entry = at + 2 + 12 * number
            tag, kind, many = struct.unpack(order + "HHI", tiff[entry:entry + 8])
            size = TYPE_SIZES.get(kind)
            if size is None:
                name = field_name(directory, tag)
                problems.append(("no such type", name, f"{name} has a type ({kind}) that doesn't exist"))
                continue
            length = size * many
            if length <= 4:
                raw = tiff[entry + 8:entry + 8 + length]
            else:
                where = struct.unpack(order + "I", tiff[entry + 8:entry + 12])[0]
                if where + length > len(tiff):
                    name = field_name(directory, tag)
                    problems.append(("points outside", name, f"{name} points outside the EXIF data"))
                    continue
                raw = tiff[where:where + length]
            value = _decode(raw, kind, many, order)
            if tag in POINTERS and directory in ("IFD0", "IFD1", "Exif") and kind in (4, 13) and value:
                to_read.append((POINTERS[tag], value[0]))   # another directory, not a field of its own
                continue
            fields.append(Field(directory, tag, kind, value))
        if directory == "IFD0" and at + 6 + 12 * count <= len(tiff):
            to_read.append(("IFD1", struct.unpack(order + "I", tiff[at + 2 + 12 * count:at + 6 + 12 * count])[0]))
    return fields, order, _problem_text(problems)


# How many problems of one kind are said together: "300 entries with a type that doesn't exist (...)"
_MANY = {"directory outside": "directories outside the EXIF data", "directory damaged": "damaged directories",
         "no such type": "entries with a type that doesn't exist", "points outside": "entries that point outside the EXIF data"}


def _problem_text(problems):
    """The problems as one sentence, or None. Up to three of a kind are each said in full; more are
    counted, naming the first three, so a badly damaged EXIF can't fill the report with one line."""
    by_kind = {}
    for kind, name, sentence in problems:
        by_kind.setdefault(kind, []).append((name, sentence))
    parts = []
    for kind, items in by_kind.items():
        if len(items) <= 3:
            parts += [sentence for _, sentence in items]
        else:
            first = ", ".join(name for name, _ in items[:3])
            parts.append(f"{len(items):,} {_MANY[kind]} ({first} and {len(items) - 3:,} more)")
    return "; ".join(parts) or None


def field_name(directory, tag):
    table = GPS_TAGS if directory == "GPS" else INTEROP_TAGS if directory == "Interop" else TIFF_TAGS
    name = table.get(tag, f"tag 0x{tag:04X}")
    return f"Thumbnail {name}" if directory == "IFD1" else name


def _text(raw):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _readable(raw):
    return bool(raw) and sum(32 <= byte < 127 or byte in (9, 10, 13) for byte in raw) / len(raw) >= 0.9


def _hex(raw, shown=16):
    text = " ".join(f"{byte:02x}" for byte in raw[:shown])
    return text + (f" ... ({len(raw):,} bytes)" if len(raw) > shown else "")


def _number(value):
    return f"{value:g}" if isinstance(value, float) else str(value)


def _fraction(top, bottom):
    if bottom == 0:
        return f"{top}/0"
    if top % bottom == 0:
        return str(top // bottom)
    if top == 1:
        return f"1/{bottom}"   # an exposure time reads best this way: 1/120
    return f"{top / bottom:g}"


def _charset_text(raw, order):
    """UserComment and two GPS fields: 8 bytes naming the character set, then the text."""
    charset, body = raw[:8], raw[8:]
    if charset.startswith(b"UNICODE"):
        text = body.decode("utf-16-le" if order == "<" else "utf-16-be", "replace")
    elif charset.startswith(b"JIS"):
        text = body.decode("shift_jis", "replace")
    else:   # ASCII, or not named (eight zero bytes)
        text = _text(body)
    return text.strip("\x00 ")


def field_text(field, order):
    """(what to show for a field, its text to run through the decoders, or None for numbers and raw bytes)."""
    value, directory, tag = field.value, field.directory, field.tag
    if field.kind == 2:
        return _text(value), value
    if field.kind in (1, 7):
        if directory in ("IFD0", "IFD1") and tag in XP_TAGS:
            text = value.decode("utf-16-le", "replace").rstrip("\x00")
            return text, text.encode("utf-8")
        if (directory, tag) in CHARSET_TAGS:
            text = _charset_text(value, order)
            return text, text.encode("utf-8")
        if directory == "GPS" and tag == 0x00:
            return ".".join(str(byte) for byte in value), None
        if directory == "GPS" and tag == 0x05 and value:
            return "below sea level" if value[0] == 1 else "above sea level", None
        if tag == 0x927C:
            return f"{len(value):,} bytes in the camera maker's own format", None
        trimmed = value.rstrip(b"\x00")
        if _readable(trimmed):
            return _text(trimmed), trimmed
        return _hex(value), None
    if field.kind in (5, 10):
        if directory == "GPS" and tag in DMS_TAGS and len(value) == 3:
            degrees, minutes, seconds = (_fraction(*part) for part in value)
            return f"{degrees}° {minutes}' {seconds}\"", None
        if directory == "GPS" and tag == 0x07 and len(value) == 3:
            return ":".join(_fraction(*part).rjust(2, "0") for part in value), None
        shown = ", ".join(_fraction(*part) for part in value[:16])
        return shown + (f" ... ({len(value)} values)" if len(value) > 16 else ""), None
    shown = ", ".join(_number(number) for number in value[:16])
    return shown + (f" ... ({len(value)} values)" if len(value) > 16 else ""), None


def _plain_numbers(value):
    """A field's numbers worked out: fractions (top, bottom) divided, whole numbers kept as they
    are. None for text, raw bytes, a fraction over zero, or a number that isn't finite.

    GPS fields are meant to be fractions, but a camera or a hand-made file can store them as whole
    numbers (SHORT, LONG) or even as text, so every kind is checked before any sum is done."""
    if not isinstance(value, tuple) or not value:
        return None
    numbers = []
    for part in value:
        if isinstance(part, tuple) and len(part) == 2:
            top, bottom = part
            if bottom == 0:
                return None
            part = top / bottom
        if not isinstance(part, (int, float)) or not math.isfinite(part):
            return None
        numbers.append(part)
    return numbers


def _degrees(value):
    """Degrees, minutes, seconds as one number of degrees, or None."""
    numbers = _plain_numbers(value)
    if not numbers:
        return None
    return sum(number / 60 ** index for index, number in enumerate(numbers[:3]))


def _first_byte(value):
    """The first byte of a text or raw field (a GPS reference such as N, S, E or W), else None."""
    return value[:1] if isinstance(value, bytes) else None


def _clock_part(part):
    return _fraction(*part) if isinstance(part, tuple) else _number(part)


def gps_position(fields):
    """The GPS position as (latitude, longitude, altitude or None, time or None), with south and west
    negative, or None when the picture has no position, or its fields hold something other than
    numbers (then each field is still listed on its own)."""
    gps = {field.tag: field.value for field in fields if field.directory == "GPS"}
    latitude, longitude = _degrees(gps.get(0x02)), _degrees(gps.get(0x04))
    if latitude is None or longitude is None:
        return None
    if _first_byte(gps.get(0x01)) in (b"S", b"s"):
        latitude = -latitude
    if _first_byte(gps.get(0x03)) in (b"W", b"w"):
        longitude = -longitude
    altitude = None
    heights = _plain_numbers(gps.get(0x06))
    if heights:
        altitude = heights[0]
        below = gps.get(0x05)   # 1 means below sea level: a BYTE as the standard says, or a number
        if _first_byte(below) == b"\x01" or (isinstance(below, tuple) and below[:1] == (1,)):
            altitude = -altitude
    time = None
    clock = gps.get(0x07)
    if isinstance(clock, tuple) and len(clock) == 3 and _plain_numbers(clock) is not None:
        date = gps.get(0x1D)
        time = (_text(date) + " " if isinstance(date, bytes) and date else "") + \
            ":".join(_clock_part(part).rjust(2, "0") for part in clock) + " UTC"
    return latitude, longitude, altitude, time


_XMLNS = re.compile(rb"""xmlns:([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']""")
RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
XML = "http://www.w3.org/XML/1998/namespace"   # the xml: prefix, as in xml:lang
DESCRIPTION = f"{{{RDF}}}Description"
LISTS = {f"{{{RDF}}}Seq", f"{{{RDF}}}Bag", f"{{{RDF}}}Alt"}
MAX_DEPTH = 32   # XMP structures nest a few levels; deeper than this is read as plain text


def read_xmp(packet):
    """Every value in an XMP packet as [(name, text)], names like dc:creator. None when the packet
    isn't usable XML.

    A field's value can be written as text (<dc:creator>Kt5</dc:creator>) or as an attribute
    (dc:creator="Kt5"). A list (rdf:Seq, rdf:Bag, rdf:Alt) of plain text is one value, its items
    joined with "; ". A list of records, such as Photoshop's edit history, keeps each record's values
    in attributes or parts of its own; each of those is a value, named by field, item number and
    part: "xmpMM:History 2 stEvt:softwareAgent". A structure (xmpMM:DerivedFrom, exif:Flash) is
    named the same way, without a number."""
    if not isinstance(packet, bytes):
        return None
    if b"<!DOCTYPE" in packet or b"<!ENTITY" in packet:
        return None   # XMP never needs these, and entities can blow up when they are expanded
    if not packet.startswith((b"\xff\xfe", b"\xfe\xff")):   # (UTF-16 ends in a zero byte that belongs to it)
        packet = packet.rstrip(b"\x00 \t\r\n")   # zero bytes or spaces some writers pad the packet with
    prefixes = {uri.decode("utf-8", "replace"): prefix.decode("ascii") for prefix, uri in _XMLNS.findall(packet)}
    try:
        root = ElementTree.fromstring(packet)
    except ElementTree.ParseError:
        return None

    def name(tag):
        if tag.startswith("{"):
            uri, local = tag[1:].split("}", 1)
            return f"{prefixes.get(uri, uri)}:{local}"
        return tag

    def own_attributes(element):
        # rdf:about, rdf:parseType and xml:lang say how the XML is written, not what's in the picture
        return [(name(key), value) for key, value in element.attrib.items()
                if not key.startswith((f"{{{RDF}}}", f"{{{XML}}}"))]

    def own_text(element):
        # a value can also be a link, written rdf:resource="http://..."
        return (element.text or "").strip() or element.get(f"{{{RDF}}}resource", "").strip()

    def plain_item(item):
        return not len(item) and not own_attributes(item)

    def values(element, label, depth):
        """(name, text) for every value inside one field, its own name being `label`."""
        found = [(f"{label} {attribute}", value) for attribute, value in own_attributes(element)]
        text = own_text(element)
        if depth >= MAX_DEPTH:
            texts = [piece.strip() for piece in element.itertext() if piece.strip()]
            return found + ([(label, "; ".join(texts))] if texts else [])
        plain, parts = [], []
        for child in element:
            if child.tag in LISTS:
                for number, item in enumerate(child, 1):
                    if plain_item(item):
                        if own_text(item):
                            plain.append(own_text(item))
                    else:   # a record: its values are named by its number in the list
                        parts += values(item, f"{label} {number}", depth + 1)
            elif child.tag == DESCRIPTION:   # a structure written the long way: its values are this field's
                parts += values(child, label, depth + 1)
            else:   # a part of a structure
                parts += values(child, f"{label} {name(child.tag)}", depth + 1)
        joined = [text] if text else []
        joined += plain
        return found + ([(label, "; ".join(joined))] if joined else []) + parts

    # the outermost rdf:Description elements, in file order; one inside a field is part of that field
    descriptions, stack = [], [root]
    while stack:
        element = stack.pop()
        if element.tag == DESCRIPTION:
            descriptions.append(element)
        else:
            stack.extend(reversed(list(element)))
    fields = []
    for description in descriptions:
        fields += own_attributes(description)
        for child in description:
            fields += values(child, name(child.tag), 1)
    return fields
