"""The converters (Step 31): pictures into one PDF, and a picture into another format; and (Step 32) a
dump back into the file it was made from.

    python flagscan.py --pdf notes.pdf page1.png page2.png page10.png
    python flagscan.py --pdf notes.pdf scans\\
    python flagscan.py --convert png photo.webp
    python flagscan.py --rebuild dump.txt
    Get-Clipboard | python flagscan.py --rebuild -

Pictures can be named one by one, as a folder (every file directly inside it) or with a wildcard,
which flagscan expands itself because PowerShell hands "*.png" on as typed. Pages always go in the
natural order of their paths, numbers read as numbers (page2 before page10), whatever order they
were typed in: so PowerShell and bash give the same PDF, although bash sorts page*.png as page1,
page10, page2 before flagscan sees it.

A JPEG goes into the PDF byte for byte and is turned upright as it is drawn; any other picture is
read by Pillow, turned upright, and stored lossless (how is in toolkit/pdf.py). Transparent parts
get white behind them. Nothing is ever overwritten: a name already taken gets a number, as in
notes (1).pdf.
"""
import contextlib
import glob
import io
import os
import re
import struct
import sys
import zlib

from . import dumps, exif, jpeg, pdf
from .filetype import PNG_MAGIC

DEFAULT_DPI = (96.0, 96.0)   # for a picture that doesn't say: Windows' screen, so a screenshot keeps its size on screen
WILDCARD = re.compile(r"[*?\[]")
INSTALL = "python -m pip install pillow"
CODED = {0xC0, 0xC1, 0xC2}   # baseline, extended and progressive JPEG frames: the kinds PDF readers decode
TURNED = range(2, 9)   # the EXIF orientations that mean the picture is stored turned or mirrored

# What --convert makes: the name typed, Pillow's name for the format, whether the format keeps
# see-through parts (GIF only knows fully see-through, so it gets white behind instead), and whether
# it holds several frames (an animated GIF, PNG or WebP, a TIFF of several pages).
FORMATS = {"png": ("PNG", True, True), "jpg": ("JPEG", False, False), "jpeg": ("JPEG", False, False),
           "bmp": ("BMP", False, False), "gif": ("GIF", False, True), "webp": ("WEBP", True, True),
           "tif": ("TIFF", True, True), "tiff": ("TIFF", True, True)}
NAMES = {"JPEG": "JPEG", "PNG": "PNG", "GIF": "GIF", "BMP": "BMP", "WEBP": "WebP", "TIFF": "TIFF"}


class ConvertError(Exception):
    """What was typed can't be converted. The message says why."""


class Skip(Exception):
    """A file that gives no page or picture. The message says why, to follow its name."""


def _pillow():
    """Pillow's Image, ImageFile, ImageOps and ImageSequence, or None when it isn't installed."""
    try:
        from PIL import Image, ImageFile, ImageOps, ImageSequence
    except ImportError:
        return None
    return Image, ImageFile, ImageOps, ImageSequence


@contextlib.contextmanager
def _whole_pictures_only(pillow):
    """Pillow reads a picture that was cut short as far as it goes, without a word, when
    LOAD_TRUNCATED_IMAGES is on, and the scanner's pixel checks turn it on for the whole program
    once they are loaded. A converter turns it off while it reads, so a cut-short picture is
    reported, not put in half drawn, and puts it back as it was afterwards."""
    if pillow is None:
        yield
        return
    ImageFile = pillow[1]
    before = ImageFile.LOAD_TRUNCATED_IMAGES
    ImageFile.LOAD_TRUNCATED_IMAGES = False
    try:
        yield
    finally:
        ImageFile.LOAD_TRUNCATED_IMAGES = before


def natural_key(path):
    """The sort key for natural order: text compared without case, a run of digits as a number,
    so page2 comes before page10. Splitting on runs of digits gives text and numbers in turn,
    always text first, so two keys never compare a number with text."""
    pieces = re.split(r"([0-9]+)", os.path.abspath(path))
    return [int(piece) if index % 2 else piece.lower() for index, piece in enumerate(pieces)], path


def collect(inputs):
    """Every file named, every file directly inside a folder named, and every file a wildcard
    matches, each once, in natural order. A name that is none of these stops the run."""
    found, seen = [], set()
    for item in inputs:
        if os.path.isfile(item):
            paths = [item]
        elif os.path.isdir(item):
            paths = [entry.path for entry in os.scandir(item) if entry.is_file()]
        elif WILDCARD.search(item):
            paths = [path for path in glob.glob(item) if os.path.isfile(path)]
            if not paths:
                raise ConvertError(f"nothing matches {item}")
        else:
            raise ConvertError(f"no such file or folder: {item}")
        for path in paths:
            same = os.path.normcase(os.path.abspath(path))
            if same not in seen:
                seen.add(same)
                found.append(path)
    return sorted(found, key=natural_key)


def free_name(path):
    """`path`, or when that is taken, the first of `name (1).ext`, `name (2).ext`... that isn't."""
    if not os.path.exists(path):
        return path
    stem, extension = os.path.splitext(path)
    number = 1
    while os.path.exists(f"{stem} ({number}){extension}"):
        number += 1
    return f"{stem} ({number}){extension}"


def size_text(count):
    if count < 1024:
        return f"{count:,} bytes"
    if count < 1024 * 1024:
        return f"{count / 1024:.1f} KB"
    return f"{count / 1024 / 1024:.1f} MB"


def picture_kind(data):
    """The kind of picture the bytes start like, or None. Used to say why a file was skipped."""
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data.startswith(PNG_MAGIC):
        return "PNG"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF"
    if data[:2] == b"BM" and data[6:10] == b"\x00\x00\x00\x00":
        return "BMP"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WebP"
    if data[:4] in (b"II*\x00", b"MM\x00*"):
        return "TIFF"
    if data[4:8] == b"ftyp" and data[8:12] in (b"avif", b"avis"):
        return "AVIF"   # newer Pillows read it, when built with libavif
    if data[4:8] == b"ftyp" and data[8:12] in (b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1"):
        return "HEIC"   # iPhones' usual format, which Pillow can't read without a plugin
    return None


HEIC = "is a HEIC picture (iPhones' usual format), which Pillow can't read: save it as JPEG first"


def _a(kind):
    return f"an {kind}" if kind[0] in "AEIOU" else f"a {kind}"


def _not_read(kind):
    """Why Pillow couldn't open a file, worded from what the file starts like."""
    if kind == "HEIC":
        return HEIC
    if kind == "AVIF":
        return "is an AVIF picture, which this Pillow can't read"
    return "isn't a picture" if kind is None else f"looks like {_a(kind)} but couldn't be read"


def _good_dpi(dpi):
    """A picture's dpi as (x, y) when it says something usable, else the default. Under 10 dpi is
    taken as not saying: Pillow gives 1 dpi for a TIFF that has no resolution at all, and a JPEG
    can say 1 dot per inch when its writer meant only the shape of its pixels."""
    try:
        x, y = float(dpi[0]), float(dpi[1])
    except (TypeError, ValueError, IndexError):
        return DEFAULT_DPI
    return (x, y) if 10 <= x <= 100000 and 10 <= y <= 100000 else DEFAULT_DPI


def _rational(value):
    """An EXIF fraction ((top, bottom),) as a number, or None."""
    try:
        top, bottom = value[0]
        return top / bottom if bottom else None
    except (TypeError, ValueError, IndexError):
        return None


def _jpeg_details(segments):
    """A JPEG's dpi (from its JFIF header, else its EXIF) and EXIF orientation, from its segments."""
    dpi, orientation = None, 1
    for _, marker, body in segments:
        if marker == 0xE0 and body.startswith(b"JFIF\x00") and len(body) >= 12 and dpi is None:
            units, x, y = body[7], *struct.unpack(">HH", body[8:12])
            if units in (1, 2) and x and y:   # 1: dots per inch, 2: dots per centimetre; 0 is only a shape
                dpi = (x * 2.54, y * 2.54) if units == 2 else (float(x), float(y))
        elif marker == 0xE1 and body.startswith(b"Exif\x00\x00"):
            fields, _, _ = exif.read_exif(body[6:])
            values = {field.tag: field.value for field in fields if field.directory == "IFD0"}
            turn = values.get(0x0112)
            if isinstance(turn, tuple) and turn and isinstance(turn[0], int) and 1 <= turn[0] <= 8:
                orientation = turn[0]
            x, y, unit = _rational(values.get(0x011A)), _rational(values.get(0x011B)), values.get(0x0128, (2,))
            if dpi is None and x and y and unit in ((2,), (3,)):   # 2: inches, 3: centimetres
                dpi = (x * 2.54, y * 2.54) if unit == (3,) else (x, y)
    return _good_dpi(dpi), orientation


def _jpeg_page(data):
    """A JPEG as a page, its bytes as they are: (Picture, what the page line says), or None when a
    PDF reader might not decode it as stored (lossless, arithmetic-coded or 12-bit, damaged, or with
    stray bytes between its segments), and Pillow unpacks it instead. Bytes after its end marker (a
    file tacked on) are left out."""
    walked = jpeg.walk(data)
    if walked.junk or (walked.problem and walked.problem[0] != "no end"):
        return None
    frame = next(((marker, body) for _, marker, body in walked.segments
                  if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC)), None)
    if frame is None or frame[0] not in CODED or len(frame[1]) < 6:
        return None
    precision, height, width, components = struct.unpack(">BHHB", frame[1][:6])
    if precision != 8 or not width or not height or components not in (1, 3, 4):
        return None
    adobe = any(marker == 0xEE and body.startswith(b"Adobe") for _, marker, body in walked.segments)
    dpi, orientation = _jpeg_details(walked.segments)
    end = next((offset + 2 for offset, marker, _ in walked.segments if marker == jpeg.EOI), len(data))
    page_width, page_height, shrunk = pdf.page_size(width, height, dpi, orientation)
    picture = pdf.Picture(width, height, {1: "DeviceGray", 3: "DeviceRGB", 4: "DeviceCMYK"}[components],
                          "DCTDecode", data[:end], page_width, page_height, orientation,
                          (1, 0) * 4 if components == 4 and adobe else ())   # Adobe stores CMYK inverted
    shown = (height, width) if orientation in (5, 6, 7, 8) else (width, height)
    words = [f"{shown[0]} x {shown[1]}", "JPEG copied as is"]
    if end < len(data):
        words[-1] += f" (the {len(data) - end:,} bytes after its end marker left out)"
    elif walked.problem:
        words[-1] += " (it has no end marker, so it may be cut short)"
    words += ["turned upright"] * (orientation != 1) + ["shrunk to fit the largest PDF page"] * shrunk
    return picture, ", ".join(words)


def _see_through(image):
    return image.mode in ("RGBA", "RGBa", "LA", "La", "PA") or "transparency" in image.info


def _on_white(image, Image):
    """The picture with white behind its see-through parts: each colour becomes
    alpha x colour + (1 - alpha) x white. A grey picture stays grey."""
    grey = image.mode in ("1", "L", "LA", "La")
    solid = image.convert("LA" if grey else "RGBA")
    page = Image.new("L" if grey else "RGB", solid.size, 255 if grey else (255, 255, 255))
    page.paste(solid, mask=solid.getchannel("A"))
    return page


def _eight_bit(image):
    """A 16-bit (or 32-bit) grey picture as 8-bit grey, scaled: 65,535 becomes 255, not just cut off."""
    if image.mode == "F":
        return image.convert("L")
    return image.convert("I").point(lambda value: value / 257).convert("L")


def _for_page(image, Image):
    """The picture as a page stores it: (picture, colour space, whether it had see-through parts)."""
    if image.mode.startswith("I;16") or image.mode in ("I", "F"):
        return _eight_bit(image), "DeviceGray", False
    if _see_through(image):
        flat = _on_white(image, Image)
        return flat, "DeviceGray" if flat.mode == "L" else "DeviceRGB", True
    if image.mode in ("1", "L"):
        return image.convert("L"), "DeviceGray", False
    if image.mode == "CMYK":
        return image, "DeviceCMYK", False
    return image.convert("RGB"), "DeviceRGB", False


def _pixel_pages(data, kind, pillow):
    """Each frame of a picture Pillow reads, as a page stored lossless: (Picture, page line words)."""
    Image, _, ImageOps, ImageSequence = pillow
    try:
        image = Image.open(io.BytesIO(data))
        image.load()
    except Image.UnidentifiedImageError:
        raise Skip(_not_read(kind)) from None
    except Exception as problem:
        raise Skip(f"couldn't be read ({problem})") from None
    with image:
        number = 0
        try:
            count = getattr(image, "n_frames", 1)   # counting reads the frames' headers, which may be damaged
            for number, frame in enumerate(ImageSequence.Iterator(image), 1):
                orientation = frame.getexif().get(0x0112, 1)
                dpi = _good_dpi(frame.info.get("dpi"))
                if orientation in (5, 6, 7, 8):
                    dpi = (dpi[1], dpi[0])
                flat, colours, had_see_through = _for_page(ImageOps.exif_transpose(frame), Image)
                width, height = flat.size
                page_width, page_height, shrunk = pdf.page_size(width, height, dpi)
                picture = pdf.Picture(width, height, colours, "FlateDecode", zlib.compress(flat.tobytes()),
                                      page_width, page_height)
                words = [f"frame {number} of {count}"] * (count > 1) + [f"{width} x {height}", "stored lossless"]
                words += ["turned upright"] * (orientation in TURNED)
                words += ["white behind the transparent parts"] * had_see_through
                words += ["shrunk to fit the largest PDF page"] * shrunk
                yield picture, ", ".join(words)
        except Exception as problem:
            past = f" past frame {number - 1}" if number > 1 else ""   # the frames before it are in the PDF
            raise Skip(f"couldn't be read{past} ({problem})") from None


def pages_of(path, pillow):
    """The pages one file gives, one at a time: (Picture, what its page line says). Raises Skip."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as problem:
        raise Skip(f"couldn't be read ({problem.strerror})") from None
    kind = picture_kind(data)
    if kind == "JPEG":
        page = _jpeg_page(data)
        if page:
            yield page
            return
    if pillow is None:
        if kind in (None, "HEIC"):
            raise Skip(_not_read(kind))
        what = "a damaged or unusual JPEG" if kind == "JPEG" else _a(kind)
        raise Skip(f"is {what}, which needs Pillow to read ({INSTALL})")
    yield from _pixel_pages(data, kind, pillow)


def make_pdf(inputs, output, say=print):
    """Put every picture in `inputs` into one PDF, a page each, in natural order. Returns 0, or
    raises ConvertError when there is nothing to put in it."""
    if not output.lower().endswith(".pdf"):
        output += ".pdf"
    folder = os.path.dirname(output)
    if folder and not os.path.isdir(folder):
        raise ConvertError(f"no such folder for the PDF: {folder}")
    files = collect(inputs)
    target = free_name(output)
    part = free_name(target + ".part")   # written here first, so a run that stops halfway leaves no broken PDF
    pillow, count = _pillow(), 0
    try:
        with open(part, "wb") as handle, _whole_pictures_only(pillow):
            writer = pdf.PdfWriter(handle)
            for path in files:
                try:
                    for picture, words in pages_of(path, pillow):
                        count += 1
                        writer.add(picture)
                        say(f"  page {count}: {path}, {words}")
                except Skip as reason:
                    say(f"  skipped: {path} {reason}")
            if count:
                writer.finish()
        if not count:
            raise ConvertError("none of these is a picture that can go in a PDF")
        os.replace(part, target)
    except OSError as problem:
        raise ConvertError(f"couldn't write {target} ({problem.strerror})") from None
    finally:
        try:
            if os.path.exists(part):
                os.remove(part)
        except OSError:
            pass
    taken = f", as {output} already existed" if target != output else ""
    say(f"{count} page{'s' * (count != 1)} written to {target} ({size_text(os.path.getsize(target))}){taken}")
    return 0


def _for_format(image, name, keeps_see_through, Image):
    """The picture in a form `name` can store. Returns (picture, whether white went behind it)."""
    if image.mode == "F" or image.mode == "I" or (image.mode.startswith("I;16") and name not in ("PNG", "TIFF")):
        image = _eight_bit(image)   # PNG and TIFF keep 16-bit grey; the others hold 8 bits
    if _see_through(image) and not keeps_see_through:
        return _on_white(image, Image), True
    if image.mode == "CMYK" and name not in ("JPEG", "TIFF"):
        image = image.convert("RGB")
    elif name == "JPEG" and image.mode not in ("L", "RGB", "CMYK"):
        image = image.convert("L" if image.mode == "1" else "RGB")
    elif name == "GIF" and image.mode not in ("1", "L", "P"):
        image = image.convert("RGB")
    return image, False


def _write_new(path, data):
    """Write a file that must not exist yet ("x": never over one made in the meantime either).
    A half-written one is removed."""
    with open(path, "xb") as handle:
        try:
            handle.write(data)
        except OSError:
            handle.close()
            os.remove(path)
            raise


def _convert_one(path, key, pillow):
    """Save one picture again in the format `key`, beside it. Returns (the new file, words). Raises Skip."""
    Image, _, ImageOps, ImageSequence = pillow
    name, keeps_see_through, keeps_frames = FORMATS[key]
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as problem:
        raise Skip(f"couldn't be read ({problem.strerror})") from None
    try:
        image = Image.open(io.BytesIO(data))
        image.load()
    except Image.UnidentifiedImageError:
        raise Skip(_not_read(picture_kind(data))) from None
    except Exception as problem:
        raise Skip(f"couldn't be read ({problem})") from None
    with image:
        if image.format == name:
            raise Skip(f"is already a {NAMES[name]} picture")
        try:
            count = getattr(image, "n_frames", 1)
            ready, whitened, turned, times = [], False, False, []
            # the frames are one picture moved from frame to frame, so each is copied as it comes
            # (exif_transpose returns a copy)
            for frame in ImageSequence.Iterator(image) if keeps_frames else [image]:
                turned = turned or frame.getexif().get(0x0112, 1) in TURNED
                times.append(frame.info.get("duration"))
                picture, white = _for_format(ImageOps.exif_transpose(frame), name, keeps_see_through, Image)
                ready.append(picture)
                whitened = whitened or white
        except Exception as problem:
            raise Skip(f"couldn't be read ({problem})") from None
        try:
            options = {"JPEG": {"quality": 95}, "WEBP": {"lossless": True}}.get(name, {})
            if image.info.get("icc_profile") and name in ("PNG", "JPEG", "WEBP", "TIFF"):
                options["icc_profile"] = image.info["icc_profile"]   # keeps the colours looking the same
            if len(ready) > 1:
                if name != "GIF" and len({frame.mode for frame in ready}) > 1:
                    # a GIF's first frame is a palette picture and the rest plain colour: one mode for
                    # all (Pillow would give the rest the first one's palette); GIF sorts its own out
                    common = "RGBA" if any(_see_through(frame) for frame in ready) else "RGB"
                    ready = [frame.convert(common) for frame in ready]
                options.update(save_all=True, append_images=ready[1:], loop=image.info.get("loop", 0))
                if all(times):
                    options["duration"] = times
            packed = io.BytesIO()   # saved in memory first, so a format that refuses leaves no file behind
            ready[0].save(packed, name, **options)
        except Exception as problem:
            raise Skip(f"couldn't be saved as {NAMES[name]} ({problem})") from None
    target = free_name(os.path.splitext(path)[0] + "." + key)
    try:
        _write_new(target, packed.getvalue())
    except OSError as problem:
        raise Skip(f"couldn't be saved as {target} ({problem.strerror})") from None
    words =["all frames"] * (len(ready) > 1) + [f"first of {count} frames"] * (count > 1 and len(ready) == 1)
    words += ["turned upright"] * turned + ["white behind the transparent parts"] * whitened
    return target, "".join(f", {word}" for word in words)


def change_format(wanted, inputs, say=print):
    """Save every picture in `inputs` again as `wanted` (png, jpg, bmp, gif, webp, tif), beside the
    original. Returns 0, or raises ConvertError when none could be saved."""
    key = wanted.lower().lstrip(".")
    if key not in FORMATS:
        raise ConvertError(f"--convert makes {', '.join(FORMATS)} pictures, not {wanted}")
    pillow = _pillow()
    if pillow is None:
        raise ConvertError(f"changing a picture's format needs Pillow. Install it with: {INSTALL}")
    made = 0
    with _whole_pictures_only(pillow):
        for path in collect(inputs):
            try:
                target, words = _convert_one(path, key, pillow)
            except Skip as reason:
                say(f"  skipped: {path} {reason}")
                continue
            made += 1
            say(f"  {path} -> {target} ({size_text(os.path.getsize(target))}){words}")
    kind = NAMES[FORMATS[key][0]]
    if not made:
        raise ConvertError(f"none of these could be saved as {kind}")
    say(f"{made} picture{'s' * (made != 1)} saved as {kind}")
    return 0


PIPED = "the piped text"


def _read_file(path):
    with open(path, "rb") as handle:
        return handle.read()


def rebuild(inputs, say=print, piped=None):
    """Write the file each dump in `inputs` was made from, beside the dump, named after it with the
    extension of what it is (Step 32). "-" reads piped text and writes pasted.<ext> in the current
    folder; `piped`, if given, stands in for the pipe. Returns 0, or raises ConvertError when no file
    was written."""
    sources = []
    if "-" in inputs:
        if piped is None:
            if sys.stdin is None or sys.stdin.isatty():
                raise ConvertError("- reads piped text, as in: Get-Clipboard | python flagscan.py --rebuild -")
            piped = sys.stdin.buffer.read
        sources.append((PIPED, "pasted", "", piped))
    for path in collect([item for item in inputs if item != "-"]):
        sources.append((path, os.path.basename(path), os.path.dirname(path), lambda path=path: _read_file(path)))
    made = 0
    for label, name, folder, read in sources:
        try:
            data = read()
        except OSError as problem:
            say(f"skipped: {label} couldn't be read ({problem.strerror})")
            continue
        made += _rebuild_one(label, name, folder, dumps.read(data), say)
    if not made:
        raise ConvertError("nothing was rebuilt")
    if made > 1:
        say(f"{made} files rebuilt")
    return 0


def _rebuild_one(label, name, folder, reading, say):
    """Write out the dumps found in one text and report them. Returns how many files were written."""
    several = len(reading.dumps) > 1
    if not reading.dumps:
        found = "no dump that could be read" if reading.unread else "no dump found"
        say(f"read {label}: {found} in its {reading.lines:,} line{'s' * (reading.lines != 1)}")
    elif several:
        say(f"read {label}: {len(reading.dumps)} dumps")
    indent = "    " if several else "  "
    made, writes = 0, []
    for dump in reading.dumps:
        _, what, extension = dumps.file_kind(dump.data)
        size = size_text(len(dump.data))
        if several:
            say(f"  {dumps.lines_text(dump.first, dump.last)}: {dump.kind}, {size}, {what}")
        else:
            count = dump.last - dump.first + 1
            span = f"{count} line{'s' * (count != 1)}" if dump.whole else dumps.lines_text(dump.first, dump.last)
            say(f"read {label} as {dump.kind}: {span}, {size}, {what}")
        for note in dump.notes:
            say(f"{indent}{note}")
        wanted = os.path.join(folder, dumps.file_name(name, dump, several, extension))
        target = free_name(wanted)
        try:
            _write_new(target, dump.data)
        except OSError as problem:
            writes.append(f"{indent if several else ''}couldn't write {target} ({problem.strerror})")
        else:
            made += 1
            taken = f", as {wanted} already exists" if target != wanted else ""
            writes.append(f"{indent if several else ''}written to {target}{taken}")
        if several:
            say(writes.pop())
    if reading.dumps and reading.left_out:
        what = "a dump" if several else "the dump"
        many = reading.left_out != 1
        say(f"  {reading.left_out:,} line{'s' * many} that {'are' if many else 'is'}n't part of {what} "
            f"{'were' if many else 'was'} left out")
    for item in reading.unread:
        say(f"  {dumps.lines_text(item.first, item.last)}: {item.what}, not read: {item.reason}")
    for line in writes:
        say(line)
    return made
