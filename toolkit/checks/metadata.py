"""Check: the metadata in a JPEG or PNG picture: every EXIF field by name, the XMP fields, and a
GPS position with a map link (Step 24). How EXIF and XMP are built is explained in toolkit/exif.py.

Where they are kept:
  * JPEG: EXIF in an APP1 segment starting "Exif\\0\\0", XMP in an APP1 segment starting with
    Adobe's address "http://ns.adobe.com/xap/1.0/"
  * PNG: EXIF in an eXIf chunk, XMP in a text chunk named "XML:com.adobe.xmp"
  * either: XMP can also sit inside the EXIF itself, in its XMLPacket field
Every text field goes through the decoders, so a base64 flag in the Artist field is reported as
found in "EXIF Artist". All the values of one picture share one decoding budget, the same 500
pieces the Decode check gives one text ('pieces' under [limits]): EXIF first, then XMP. A picture
with thousands of fields is still listed in full, but only decoded until the budget runs out.
"""
from ..decoding import DEFAULT_PIECES, first_pieces
from ..exif import field_name, field_text, gps_position, read_exif, read_xmp
from ..filetype import identify
from ..jpeg import read_segments
from ..model import Finding, Kind
from . import check, step
from .decode import decode_findings
from .png_chunks import read_chunks, read_text_chunk

EXIF_START = b"Exif\x00\x00"
XMP_START = b"http://ns.adobe.com/xap/1.0/\x00"
XMP_KEYWORD = b"XML:com.adobe.xmp"


def find_metadata(data, type_key):
    """([EXIF blocks, each a TIFF], [XMP packets]) in a JPEG or a PNG."""
    exif, xmp = [], []
    if type_key == "jpg":
        segments, _ = read_segments(data)
        for _, marker, body in segments:
            if marker == 0xE1 and body.startswith(EXIF_START):
                exif.append(body[len(EXIF_START):])
            elif marker == 0xE1 and body.startswith(XMP_START):
                xmp.append(body[len(XMP_START):])
    elif type_key == "png":
        chunks, _ = read_chunks(data)
        for _, name, body, _ in chunks:
            if name == b"eXIf":
                exif.append(body)
            elif name in (b"tEXt", b"zTXt", b"iTXt"):
                try:
                    keyword, text, _ = read_text_chunk(name, body)
                except Exception:   # a damaged text chunk is the chunks check's to report
                    continue
                if keyword == XMP_KEYWORD:
                    xmp.append(text)
    return exif, xmp


def _line(text, limit=100):
    """A value on one line: no line breaks, odd characters as dots, cut short if long."""
    text = "".join(char if char.isprintable() else "." for char in " ".join(text.split()))
    return text if len(text) <= limit else text[:limit] + "..."


def _count(number, word):
    return f"{number:,} {word}" + ("" if number == 1 else "s")


def _shown(field, order):
    """What to show for a field, or None if it can't be shown (one odd field mustn't stop the rest)."""
    try:
        return field_text(field, order)
    except Exception:
        return None


def _summary(fields, order):
    found = {}
    for field in fields:
        shown = _shown(field, order)
        if shown is not None:
            found[field_name(field.directory, field.tag)] = shown[0]
    parts = [f"{_count(len(fields), 'field')}, {'little' if order == '<' else 'big'}-endian"]
    camera = " ".join(found[name] for name in ("Make", "Model") if found.get(name))
    if camera:
        parts.append(f"camera {_line(camera, 60)}")
    taken = found.get("DateTimeOriginal") or found.get("DateTime")
    if taken:
        parts.append(f"taken {_line(taken, 30)}")
    return "EXIF: " + "; ".join(parts)


class _Budget:
    """One decoding budget for every value of a picture's metadata: values are decoded in order
    until the pieces run out; the ones after that are listed but not decoded."""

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
        return decode_findings(text, context, "metadata", lambda _: label, limit=left)


def _gps_place_fields(fields):
    """Whether the GPS directory holds both a latitude and a longitude field."""
    tags = {field.tag for field in fields if field.directory == "GPS"}
    return 0x02 in tags and 0x04 in tags


@check("metadata", about="Every EXIF field by name, the XMP fields, and a GPS position with a map link, in JPEG "
       "and PNG pictures", types=("jpg", "png"), title="Metadata")
def metadata(target, context):
    type_key, _ = identify(target.data)
    exif_blocks, xmp_packets = find_metadata(target.data, type_key)
    findings, exif_count, xmp_count, position = [], 0, 0, None
    budget, unreadable_xmp = _Budget(context), 0

    for tiff in exif_blocks:
        fields, order, problem = read_exif(tiff)
        exif_count += len(fields)
        if fields:
            findings.append(Finding(Kind.NOTE, _summary(fields, order), check="metadata"))
        for field in fields:
            if field.tag == 0x02BC and field.directory in ("IFD0", "IFD1") and isinstance(field.value, bytes):
                xmp_packets.append(field.value)   # XMP kept inside the EXIF: shown with the XMP below
                continue
            name = field_name(field.directory, field.tag)
            shown = _shown(field, order)
            if shown is None:
                findings.append(Finding(Kind.NOTE, f"EXIF {name}: couldn't be shown", check="metadata"))
                continue
            findings.append(Finding(Kind.NOTE, f"EXIF {name}: {_line(shown[0])}", check="metadata"))
            if shown[1]:
                findings += budget.decode(shown[1], context, f"EXIF {name}")
        if problem:
            what = "couldn't read all of it" if fields else "couldn't be read"
            findings.append(Finding(Kind.NOTE, f"EXIF: {what}: {problem}", check="metadata"))
        if position is None:
            try:
                position = gps_position(fields)
            except Exception:   # the fields are listed above either way
                position = None
            if position is None and _gps_place_fields(fields):
                findings.append(Finding(Kind.NOTE, "GPS: a latitude and a longitude are there, but no position could "
                                        "be worked out from them (see their lines above)", check="metadata"))

    if position:
        latitude, longitude, altitude, time = position
        where = (f"{abs(latitude):.6f} {'N' if latitude >= 0 else 'S'}, "
                 f"{abs(longitude):.6f} {'E' if longitude >= 0 else 'W'}")
        if altitude is not None:
            where += f", altitude {altitude:g} m"
        if time:
            where += f", GPS time {time}"
        findings.append(Finding(Kind.NOTE, f"GPS position: {where}", check="metadata"))
        findings.append(Finding(Kind.NEXT, "Look the place up on a map: "
                                f"https://www.google.com/maps?q={latitude:.6f},{longitude:.6f}", check="metadata"))

    for packet in xmp_packets:
        fields = read_xmp(packet)
        if fields is None:
            unreadable_xmp += 1
            findings.append(Finding(Kind.NOTE, "XMP: couldn't be read, it isn't plain XML", check="metadata"))
            continue
        xmp_count += len(fields)
        findings.append(Finding(Kind.NOTE, f"XMP: {_count(len(fields), 'field')}", check="metadata"))
        for name, value in fields:
            findings.append(Finding(Kind.NOTE, f"XMP {name}: {_line(value)}", check="metadata"))
            findings += budget.decode(value.encode("utf-8"), context, f"XMP {name}")

    flags = sum(1 for finding in findings if finding.kind is Kind.FLAG)
    if flags:
        outcome = "flag found" if flags == 1 else f"{flags} flags found"
    else:
        parts = []
        if exif_count:
            parts.append(_count(exif_count, "EXIF field"))
        elif exif_blocks:
            parts.append("EXIF found, but it couldn't be read")
        if xmp_count:
            parts.append(_count(xmp_count, "XMP field"))
        elif unreadable_xmp:
            parts.append("XMP found, but it couldn't be read")
        elif xmp_packets:
            parts.append("an empty XMP packet")
        if position:
            parts.append("a GPS position")
        joiner = "; " if any("," in part for part in parts) else ", "
        outcome = joiner.join(parts) + " (see below)" if parts else "no EXIF or XMP"
    steps = [step("metadata", outcome)]
    if budget.decoded < budget.values:
        steps.append(step("metadata", f"decoded {budget.decoded:,} of {budget.values:,} values, EXIF first "
                                      "('pieces' under [limits] in flagscan.toml)"))
    return steps + findings
