"""Check: walks the chunks of a PNG, looking at the places a picture viewer never shows.

After its 8 magic bytes a PNG is a list of chunks, each one [length][4-letter name][body][checksum].
Three things here are worth a look. Text chunks are comments no viewer displays. A chunk with a
name PNG doesn't define is ignored by every viewer, so anything can ride in it. And a checksum
that doesn't match its chunk means the chunk was edited by hand after the file was made.
"""
import os
import struct
import zlib

from ..filetype import PNG_MAGIC, identify
from ..model import Finding, Kind, Target
from . import check
from .decode import _preview, decode_findings
from .flag_search import flag_pattern

# every chunk name the PNG standard (and its animation extension) defines
STANDARD_CHUNKS = {
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB", b"cICP",
    b"tEXt", b"zTXt", b"iTXt", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME", b"eXIf", b"acTL", b"fcTL", b"fdAT",
}
TEXT_CHUNKS = (b"tEXt", b"zTXt", b"iTXt")

# Chunks that aren't in the core PNG spec but are written by real programs or newer standards, so
# they shouldn't be called "made-up". A number is the size that chunk always has: a different size
# is suspicious and still gets warned about. None means the size varies, so any size is trusted.
KNOWN_CHUNKS = {
    b"cLLI": 8, b"mDCV": 24,                               # HDR light levels (PNG Third Edition, 2025)
    b"iDOT": 28,                                           # Apple: in every macOS screenshot
    b"vpAg": 9, b"oFFs": 9, b"sTER": 1,                    # ImageMagick virtual page; image offset; stereo flag
    b"sCAL": None, b"pCAL": None, b"gIFg": None,           # registered extension chunks
    b"gIFx": None, b"fRAc": None, b"dSIG": None,
    b"caBX": None,                                         # C2PA / JUMBF provenance
    b"npTc": None, b"npOl": None, b"npLb": None,           # Android nine-patch
}


def known_chunk(name, body):
    """Whether a chunk's name is one a real program or standard writes (at an expected size, if it
    has a fixed one). An unknown name, or a known name at the wrong fixed size, is not known."""
    size = KNOWN_CHUNKS.get(name, False)
    return size is None or size == len(body)


def read_chunks(data):
    """Return ([(offset, name, body, checksum_ok)], where it stopped being followable or None)."""
    chunks, position = [], len(PNG_MAGIC)
    while position < len(data):
        if position + 12 > len(data):
            return chunks, position
        length, name = struct.unpack(">I4s", data[position:position + 8])
        end = position + 12 + length
        if end > len(data):
            return chunks, position   # the chunk claims to run past the end of the file
        body = data[position + 8:position + 8 + length]
        stored = struct.unpack(">I", data[end - 4:end])[0]
        chunks.append((position, name, body, zlib.crc32(name + body) == stored))
        position = end
        if name == b"IEND":
            return chunks, None    # anything after this is the hidden_files check's business
    return chunks, None


def read_text_chunk(name, body):
    """Return (keyword, text, was_compressed) for a tEXt, zTXt or iTXt chunk."""
    keyword, _, rest = body.partition(b"\x00")
    if name == b"tEXt":
        return keyword, rest, False
    if name == b"zTXt":
        return keyword, zlib.decompress(rest[1:]), True     # one byte for the method, then the data
    compressed = bool(rest[:1] == b"\x01")
    _language, _, rest = rest[2:].partition(b"\x00")
    _translated_keyword, _, text = rest.partition(b"\x00")
    return keyword, zlib.decompress(text) if compressed else text, compressed


def _summary(chunks):
    """IHDR, IDAT x3, IEND: runs of the same chunk are counted, not repeated."""
    parts, index = [], 0
    names = [name.decode("latin-1") for _, name, _, _ in chunks]
    while index < len(names):
        run = index
        while run < len(names) and names[run] == names[index]:
            run += 1
        parts.append(names[index] + (f" x{run - index}" if run - index > 1 else ""))
        index = run
    return ", ".join(parts)


@check("png_chunks", about="Walks a PNG's chunks: text comments, made-up chunks, and checksums that show editing",
       types=("png",), title="PNG chunks")
def png_chunks(target, context):
    chunks, stopped_at = read_chunks(target.data)
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    pattern = flag_pattern(context.prefix)
    findings = []

    header = next((body for _, name, body, _ in chunks if name == b"IHDR"), None)
    size = ""
    if header and len(header) >= 8:
        size = "%d x %d pixels, " % struct.unpack(">II", header[:8])
    if chunks:
        findings.append(Finding(Kind.NOTE, f"{size}chunks: {_summary(chunks)}", check="png_chunks"))

    for offset, name, body, checksum_ok in chunks:
        label = name.decode("latin-1")
        where = f"{label} chunk at offset 0x{offset:x}"
        if name in TEXT_CHUNKS:
            try:
                keyword, text, was_compressed = read_text_chunk(name, body)
            except (zlib.error, IndexError):
                findings.append(Finding(Kind.WARNING, "a text chunk that can't be read: its compressed data is damaged",
                                        check="png_chunks", where=where))
                continue
            key = keyword.decode("latin-1")
            findings.append(Finding(Kind.NOTE, f"text chunk {key}: {_preview(text)}", check="png_chunks", where=where))
            if was_compressed:
                # compressed text is invisible to the plain flag search, so look in it here
                for match in pattern.finditer(text):
                    findings.append(Finding(Kind.FLAG, match.group().decode("ascii"), check="png_chunks",
                                            where=f"text chunk '{key}'", how="compressed text"))
            findings += decode_findings(text, context, "png_chunks", lambda _: f"text chunk '{key}'")
        elif name not in STANDARD_CHUNKS and not known_chunk(name, body):
            kind = identify(body)
            extension = kind[0] if kind[0] not in ("unknown", "text") else ("txt" if kind[0] == "text" else "bin")
            new_name = f"{stem}_chunk_{label}.{extension}"
            findings.append(Finding(Kind.WARNING, f"made-up chunk {label} ({len(body):,} bytes): PNG has no chunk "
                                    f"of that name, and viewers skip it. It starts: {_preview(body, 40)}",
                                    check="png_chunks", where=where))
            findings.append(Finding(Kind.DATA, f"the chunk's contents: {new_name}", check="png_chunks",
                                    data=Target(name=new_name, data=body, origin=f"{target.name}, {label} chunk")))
        if not checksum_ok:
            if name == b"IHDR":
                findings.append(Finding(Kind.WARNING, "the IHDR chunk's checksum is wrong: the width or height was "
                                        "probably edited to hide part of the picture", check="png_chunks", where=where))
                findings.append(Finding(Kind.NEXT, "The picture's size was probably edited: try a larger height in a hex "
                                        "editor, or repair it with a tool such as PCRT", check="png_chunks"))
            else:
                findings.append(Finding(Kind.WARNING, f"the {label} chunk's checksum is wrong: it was edited after "
                                        "the file was made", check="png_chunks", where=where))

    if stopped_at is not None:
        findings.append(Finding(Kind.WARNING, "the chunks can't be followed any further: the PNG is cut short or damaged",
                                check="png_chunks", where=f"offset 0x{stopped_at:x}"))
    return findings
