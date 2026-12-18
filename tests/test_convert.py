"""Tests for Step 31: the converters. --pdf puts pictures into one PDF, a page each, in natural
order (page2 before page10); --convert saves a picture again in another format.

Each PDF is read back the way a PDF reader reads it: from the xref table at its end to each object,
so a wrong offset or length fails the test."""
import io
import os
import random
import re
import struct
import sys
import tempfile
import unittest
import zlib
from collections import namedtuple
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import HAS_PILLOW, run
from toolkit import pdf
from toolkit.convert import natural_key

if HAS_PILLOW:
    from PIL import Image, ImageFile, ImageOps

needs_pillow = unittest.skipUnless(HAS_PILLOW, "needs Pillow")
NO_PILLOW = {"PIL": None}   # with this in sys.modules, "from PIL import Image" fails as if Pillow weren't installed
JFIF_NO_DPI = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01"   # the samples' JFIF header: units 0 (a shape, no dpi), 1 x 1

Page = namedtuple("Page", "box drawing image data")   # page size in points, its drawing, its picture's dictionary and bytes


class PdfFile:
    """A PDF this tool wrote, read back from its xref table, whose rows say where each object starts."""

    def __init__(self, path):
        self.data = data = Path(path).read_bytes()
        assert data.startswith(b"%PDF-1.4\n"), data[:20]
        tail = re.search(rb"trailer\n<< (.*) >>\nstartxref\n(\d+)\n%%EOF\n\Z", data)
        assert tail, data[-200:]
        self.trailer = tail.group(1).decode("ascii")
        at = int(tail.group(2))
        head = re.match(rb"xref\n0 (\d+)\n", data[at:])
        assert head, data[at:at + 40]
        self.size = int(head.group(1))
        rows = data[at + head.end():at + head.end() + 20 * self.size]
        assert rows[:20] == b"0000000000 65535 f \n", rows[:20]
        self.offsets = {}
        for number in range(1, self.size):
            row = rows[20 * number:20 * number + 20]
            assert re.fullmatch(rb"\d{10} 00000 n \n", row), row
            self.offsets[number] = int(row[:10])

    def object(self, number):
        """The object's dictionary as text, and its stream's bytes (None when it has none)."""
        data, at = self.data, self.offsets[number]
        start = f"{number} 0 obj\n".encode("ascii")
        assert data[at:at + len(start)] == start, (number, data[at:at + 20])
        at = end = at + len(start)
        depth = 0
        while True:
            assert end < len(data), f"object {number}'s dictionary never ends"
            if data[end:end + 2] == b"<<":
                depth, end = depth + 1, end + 2
            elif data[end:end + 2] == b">>":
                depth, end = depth - 1, end + 2
                if depth == 0:
                    break
            else:
                end += 1
        text = data[at:end].decode("ascii")
        if data[end:end + 8] != b"\nstream\n":
            assert data[end:end + 8] == b"\nendobj\n", data[end:end + 20]
            return text, None
        length = int(re.search(r"/Length (\d+)", text).group(1))
        stream = data[end + 8:end + 8 + length]
        assert data[end + 8 + length:end + 26 + length] == b"\nendstream\nendobj\n", "the /Length is wrong"
        return text, stream

    def pages(self):
        catalog, _ = self.object(int(re.search(r"/Root (\d+) 0 R", self.trailer).group(1)))
        tree, _ = self.object(int(re.search(r"/Pages (\d+) 0 R", catalog).group(1)))
        kids = [int(number) for number in re.findall(r"(\d+) 0 R", re.search(r"/Kids \[([^\]]*)\]", tree).group(1))]
        assert int(re.search(r"/Count (\d+)", tree).group(1)) == len(kids)
        result = []
        for kid in kids:
            page, _ = self.object(kid)
            box = [float(side) for side in re.search(r"/MediaBox \[([^\]]*)\]", page).group(1).split()]
            assert box[:2] == [0, 0], box
            image, data = self.object(int(re.search(r"/Im1 (\d+) 0 R", page).group(1)))
            _, drawing = self.object(int(re.search(r"/Contents (\d+) 0 R", page).group(1)))
            result.append(Page(box[2:], drawing.decode("ascii"), image, data))
        return result


def value(dictionary, key):
    """/Key's value in a dictionary's text: a /Name, a number or an [array]; None when it isn't there."""
    found = re.search(rf"/{key} (\[[^\]]*\]|/?[\w.-]+)", dictionary)
    return found.group(1) if found else None


def pixels(page):
    """A page stored lossless: its picture's pixels, unpacked."""
    assert value(page.image, "Filter") == "/FlateDecode", page.image
    return zlib.decompress(page.data)


def cmyk_jpeg(adobe):
    """The samples' JPEG skeleton with 4 colours (CMYK) instead of 1, and an Adobe APP14 segment if asked."""
    whole = make_samples.jpeg_parts()
    one = make_samples.jpeg_segment(0xC0, struct.pack(">BHHB", 8, 480, 640, 1) + b"\x01\x11\x00")
    four = make_samples.jpeg_segment(0xC0, struct.pack(">BHHB", 8, 480, 640, 4)
                                     + b"".join(bytes([number, 0x11, 0]) for number in range(1, 5)))
    assert one in whole
    whole = whole.replace(one, four)
    if adobe:   # "Adobe", version 100, two flag words, colour transform 0
        whole = whole[:2] + make_samples.jpeg_segment(0xEE, b"Adobe\x00\x64\x00\x00\x00\x00\x00") + whole[2:]
    return whole


def random_rgb(width, height, seed=31):
    """A picture of random pixels: any change to a single value would show."""
    return Image.frombytes("RGB", (width, height), random.Random(seed).randbytes(width * height * 3))


class Folder(unittest.TestCase):
    """Each test gets an empty folder to make its pictures in."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="flagscan-convert-")
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def file(self, name, data):
        path = self.folder / name
        path.write_bytes(data)
        return path

    def picture(self, name, image, **options):
        path = self.folder / name
        image.save(path, **options)
        return path

    def names(self):
        return sorted(path.name for path in self.folder.iterdir())


class NaturalOrder(unittest.TestCase):
    """Pages go in natural order: a run of digits is read as a number."""

    def test_numbers_read_as_numbers(self):
        names = ["page10.png", "page2.png", "Page1.png", "page1b.png", "cover.png"]
        self.assertEqual(sorted(names, key=natural_key),
                         ["cover.png", "Page1.png", "page1b.png", "page2.png", "page10.png"])

    def test_same_number_written_two_ways(self):
        """page01 and page1 hold the same number: the names themselves then decide, whatever the typed order."""
        self.assertEqual(sorted(["page1.png", "page01.png"], key=natural_key), ["page01.png", "page1.png"])
        self.assertEqual(sorted(["page01.png", "page1.png"], key=natural_key), ["page01.png", "page1.png"])

    def test_numbers_in_folder_names(self):
        second, first = os.path.join("scan10", "a.png"), os.path.join("scan2", "z.png")
        self.assertEqual(sorted([second, first], key=natural_key), [first, second])


class DoneWhen(Folder):
    """Step 31's done-when: 3 pictures become one PDF with page2 before page10."""

    @needs_pillow
    def test_three_pictures_one_pdf(self):
        paths = {}
        for number, name in enumerate(["page1.png", "page2.png", "page10.png"]):
            paths[name] = self.picture(name, random_rgb(40 + 10 * number, 30, seed=number))
        code, out, err = run("--pdf", self.folder / "notes.pdf",
                             paths["page10.png"], paths["page2.png"], paths["page1.png"])   # typed out of order
        self.assertEqual((code, err), (0, ""))
        pages = PdfFile(self.folder / "notes.pdf").pages()
        self.assertEqual(len(pages), 3)
        for page, name in zip(pages, ["page1.png", "page2.png", "page10.png"]):
            with Image.open(paths[name]) as original:
                self.assertEqual(pixels(page), original.convert("RGB").tobytes(), name)
        self.assertIn(f"page 2: {paths['page2.png']}, 50 x 30, stored lossless", out)
        self.assertIn(f"page 3: {paths['page10.png']}, 60 x 30, stored lossless", out)
        self.assertRegex(out, r"\n3 pages written to .*notes\.pdf \([\d.]+ KB\)\n$")

    def test_three_jpegs_without_pillow(self):
        """The same with JPEGs, which need no Pillow: their bytes go in as they are."""
        jpegs = {name: self.file(name, make_samples.jpeg_parts(width=width)).read_bytes()
                 for name, width in (("page1.jpg", 100), ("page2.jpg", 200), ("page10.jpg", 300))}
        with mock.patch.dict(sys.modules, NO_PILLOW):
            code, out, err = run("--pdf", self.folder / "notes.pdf",
                                 self.folder / "page10.jpg", self.folder / "page1.jpg", self.folder / "page2.jpg")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual([page.data for page in PdfFile(self.folder / "notes.pdf").pages()],
                         [jpegs["page1.jpg"], jpegs["page2.jpg"], jpegs["page10.jpg"]])


class PdfStructure(Folder):
    """The parts of the PDF a reader relies on."""

    def test_every_object_where_the_table_says(self):
        for name in ("a.jpg", "b.jpg"):
            self.file(name, make_samples.jpeg_parts())
        run("--pdf", self.folder / "out.pdf", self.folder / "a.jpg", self.folder / "b.jpg")
        made = PdfFile(self.folder / "out.pdf")
        texts = [made.object(number)[0] for number in made.offsets]   # each checks it starts with "N 0 obj"
        self.assertEqual(len(texts), 2 * 3 + 3)   # 3 objects a page, the page list, the catalog, the info
        self.assertIn(f"/Size {made.size}", made.trailer)
        self.assertIn("<< /Producer (flagscan) >>", texts)

    def test_numbers_written_plainly(self):
        self.assertEqual(pdf._number(640 / 300 * 72), "153.6")
        self.assertEqual(pdf._number(14400.0), "14400")
        self.assertEqual(pdf._number(100), "100")
        self.assertEqual(pdf._number(-0.00001), "0")
        self.assertEqual(pdf._number(-480), "-480")
        self.assertEqual(pdf._number(1 / 3), "0.3333")


class Jpegs(Folder):
    """A JPEG goes in byte for byte (/DCTDecode): nothing to install and nothing lost. None of these
    needs Pillow: the JPEGs are the samples' hand-built ones."""

    def pdf_of(self, data, name="photo.jpg"):
        self.file(name, data)
        output = self.folder / (Path(name).stem + ".pdf")
        code, out, err = run("--pdf", output, self.folder / name)
        self.assertEqual((code, err), (0, ""), out)
        pages = PdfFile(output).pages()
        self.assertEqual(len(pages), 1)
        return pages[0], out

    def test_copied_as_is(self):
        data = make_samples.jpeg_parts()   # 640 x 480, grey, no dpi of its own
        page, out = self.pdf_of(data)
        self.assertEqual(page.data, data)
        self.assertEqual(value(page.image, "Filter"), "/DCTDecode")
        self.assertEqual(value(page.image, "ColorSpace"), "/DeviceGray")
        self.assertEqual((value(page.image, "Width"), value(page.image, "Height")), ("640", "480"))
        self.assertEqual(page.box, [480, 360])   # 96 dpi when the picture doesn't say: 640 / 96 x 72 points
        self.assertEqual(page.drawing, "q 480 0 0 360 0 0 cm /Im1 Do Q")
        self.assertIn("640 x 480, JPEG copied as is\n", out)

    def test_progressive(self):
        data = make_samples.jpeg_parts(progressive=True)
        page, _ = self.pdf_of(data)
        self.assertEqual(page.data, data)

    def test_tacked_on_file_left_out(self):
        data, tail = make_samples.jpeg_parts(), b"PK\x03\x04 a zip tacked on"
        page, out = self.pdf_of(data + tail)
        self.assertEqual(page.data, data)
        self.assertIn(f"JPEG copied as is (the {len(tail)} bytes after its end marker left out)", out)

    def test_no_end_marker(self):
        data = make_samples.jpeg_parts(end=False)
        page, out = self.pdf_of(data)
        self.assertEqual(page.data, data)
        self.assertIn("JPEG copied as is (it has no end marker, so it may be cut short)", out)

    def test_dpi_from_jfif(self):
        per_inch = make_samples.jpeg_parts().replace(JFIF_NO_DPI, b"JFIF\x00\x01\x01\x01\x01\x2c\x01\x2c")   # 300 dpi
        page, _ = self.pdf_of(per_inch)
        self.assertEqual(page.box, [153.6, 115.2])
        per_cm = make_samples.jpeg_parts().replace(JFIF_NO_DPI, b"JFIF\x00\x01\x01\x02\x00\x64\x00\x64")   # 100 dots/cm
        page, _ = self.pdf_of(per_cm, name="cm.jpg")
        self.assertAlmostEqual(page.box[0], 640 / 254 * 72, places=3)
        one_dpi = make_samples.jpeg_parts().replace(JFIF_NO_DPI, b"JFIF\x00\x01\x01\x01\x00\x01\x00\x01")
        page, _ = self.pdf_of(one_dpi, name="one.jpg")
        self.assertEqual(page.box, [480, 360])   # 1 dpi isn't believed: 96, as when it doesn't say

    def test_dpi_from_exif(self):
        tiff = make_samples.exif_bytes([(0x011A, 5, [(150, 1)]), (0x011B, 5, [(150, 1)]), (0x0128, 3, [2])])
        page, _ = self.pdf_of(make_samples.jpeg_with_exif(tiff))
        self.assertEqual(page.box, [307.2, 230.4])

    def test_turned_upright(self):
        """EXIF orientation 6, a phone photo taken upright: the stored picture needs a quarter turn
        clockwise, so the page is as tall as the stored picture is wide. The bytes stay the same:
        the turning is in the page's drawing."""
        data = make_samples.jpeg_with_exif(make_samples.exif_bytes([(0x0112, 3, [6])]))
        page, out = self.pdf_of(data)
        self.assertEqual(page.data, data)
        self.assertEqual(page.box, [360, 480])
        self.assertEqual(page.drawing, "q 0 -480 360 0 0 480 cm /Im1 Do Q")
        self.assertIn("480 x 640, JPEG copied as is, turned upright\n", out)

    def test_cmyk(self):
        """A CMYK JPEG from Photoshop (or Pillow) says "Adobe" in an APP14 segment and stores its
        colours inverted, so the page says to invert them back (/Decode)."""
        page, _ = self.pdf_of(cmyk_jpeg(adobe=True))
        self.assertEqual(value(page.image, "ColorSpace"), "/DeviceCMYK")
        self.assertEqual(value(page.image, "Decode"), "[1 0 1 0 1 0 1 0]")
        page, _ = self.pdf_of(cmyk_jpeg(adobe=False), name="plain.jpg")
        self.assertIsNone(value(page.image, "Decode"))

    def test_huge_page_shrunk(self):
        """A page may be at most 14,400 points (200 inches) a side: a bigger one is shrunk to fit."""
        page, out = self.pdf_of(make_samples.jpeg_parts(width=60000))   # 625 inches wide at 96 dpi
        self.assertEqual(page.box, [14400, 115.2])   # shrunk to 200 inches, and its height with it
        self.assertIn("60000 x 480, JPEG copied as is, shrunk to fit the largest PDF page", out)

    def test_unusual_kind_needs_pillow(self):
        """A lossless JPEG (SOF3) is a kind most PDF readers can't show: without Pillow, it is skipped."""
        self.file("lossless.jpg", make_samples.jpeg_parts().replace(b"\xff\xc0", b"\xff\xc3"))
        with mock.patch.dict(sys.modules, NO_PILLOW):
            code, out, err = run("--pdf", self.folder / "out.pdf", self.folder / "lossless.jpg")
        self.assertEqual(code, 2)
        self.assertIn("lossless.jpg is a damaged or unusual JPEG, which needs Pillow to read"
                      " (python -m pip install pillow)", out)
        self.assertIn("error: none of these is a picture that can go in a PDF", err)
        self.assertEqual(self.names(), ["lossless.jpg"])   # no PDF, and no half-written one


@needs_pillow
class OtherPictures(Folder):
    """Every other picture is read by Pillow, turned upright and stored lossless (/FlateDecode)."""

    def pdf_of(self, *names, output="out.pdf"):
        code, out, err = run("--pdf", self.folder / output, *(self.folder / name for name in names))
        self.assertEqual((code, err), (0, ""), out)
        return PdfFile(self.folder / output).pages(), out

    def test_exact_pixels(self):
        image = random_rgb(64, 48)
        names = ["noise.png", "noise.bmp", "noise.tif", "noise.webp"]
        for name in names:
            self.picture(name, image, **({"lossless": True} if name.endswith(".webp") else {}))
        pages, out = self.pdf_of(*names)
        self.assertEqual(len(pages), 4)
        for page in pages:
            self.assertEqual(value(page.image, "ColorSpace"), "/DeviceRGB")
            self.assertEqual(pixels(page), image.tobytes())
        self.assertEqual(out.count("64 x 48, stored lossless\n"), 4)

    def test_white_behind_transparency(self):
        image = Image.new("RGBA", (3, 1))
        for column, colour in enumerate([(255, 0, 0, 128), (0, 0, 0, 0), (0, 0, 255, 255)]):
            image.putpixel((column, 0), colour)
        self.picture("clear.png", image)
        pages, out = self.pdf_of("clear.png")
        self.assertEqual(pixels(pages[0]), bytes([255, 127, 127, 255, 255, 255, 0, 0, 255]))   # half red is pink
        self.assertIn("3 x 1, stored lossless, white behind the transparent parts\n", out)

    def test_palette_and_grey_transparency(self):
        palette = Image.new("P", (2, 1))
        palette.putpalette([10, 20, 30, 200, 0, 0])
        palette.putpixel((1, 0), 1)
        self.picture("palette.gif", palette, transparency=0)
        grey = Image.new("LA", (2, 1))
        grey.putpixel((0, 0), (50, 0))
        grey.putpixel((1, 0), (50, 255))
        self.picture("grey.png", grey)
        pages, _ = self.pdf_of("grey.png", "palette.gif")
        self.assertEqual(value(pages[0].image, "ColorSpace"), "/DeviceGray")   # a grey picture stays grey
        self.assertEqual(pixels(pages[0]), bytes([255, 50]))
        self.assertEqual(pixels(pages[1]), bytes([255, 255, 255, 200, 0, 0]))

    def test_16_bit_grey(self):
        """65,535 is white and 32,896 middle grey: scaled to 8 bits, not cut off."""
        image = Image.new("I;16", (2, 1))
        image.putpixel((0, 0), 65535)
        image.putpixel((1, 0), 32896)
        self.picture("deep.png", image)
        pages, _ = self.pdf_of("deep.png")
        self.assertEqual(pixels(pages[0]), bytes([255, 128]))

    def test_every_frame_a_page(self):
        frames = [Image.new("RGB", (4, 4), colour) for colour in ((255, 0, 0), (0, 255, 0), (0, 0, 255))]
        frames[0].save(self.folder / "moving.gif", save_all=True, append_images=frames[1:], duration=100)
        first, second = Image.new("RGB", (5, 5), (9, 9, 9)), Image.new("L", (7, 3), 77)
        first.save(self.folder / "scan.tif", save_all=True, append_images=[second])
        pages, out = self.pdf_of("moving.gif", "scan.tif")
        self.assertEqual([pixels(page)[:3] for page in pages[:3]], [b"\xff\x00\x00", b"\x00\xff\x00", b"\x00\x00\xff"])
        self.assertIn("frame 2 of 3, 4 x 4, stored lossless\n", out)
        # at 96 dpi: the TIFF has no resolution, which Pillow gives as 1 dpi
        self.assertEqual([page.box for page in pages[3:]], [[3.75, 3.75], [5.25, 2.25]])
        self.assertEqual(value(pages[4].image, "ColorSpace"), "/DeviceGray")

    def test_damaged_frame(self):
        """A GIF cut short in its third frame: the frames before it are still pages, and the line
        says where reading stopped. The same when the scanner's pixel checks have told Pillow to
        read cut-short pictures as far as they go (LOAD_TRUNCATED_IMAGES): the converter turns
        that off while it reads, and puts it back afterwards."""
        frames = [random_rgb(40, 40, seed=number) for number in range(3)]
        packed = io.BytesIO()
        frames[0].save(packed, "GIF", save_all=True, append_images=frames[1:], duration=100)
        self.file("cut.gif", packed.getvalue()[:-30])
        for setting in (False, True):
            with self.subTest(LOAD_TRUNCATED_IMAGES=setting), \
                    mock.patch.object(ImageFile, "LOAD_TRUNCATED_IMAGES", setting):
                pages, out = self.pdf_of("cut.gif", output=f"read{setting}.pdf")
                self.assertEqual(len(pages), 2)
                self.assertIn("cut.gif couldn't be read past frame 2 (image file is truncated", out)
                self.assertIs(ImageFile.LOAD_TRUNCATED_IMAGES, setting)

    def test_dpi(self):
        self.picture("print.png", Image.new("RGB", (600, 300)), dpi=(300, 300))
        pages, _ = self.pdf_of("print.png")
        self.assertEqual([round(side, 2) for side in pages[0].box], [144, 72])

    def test_turned_upright(self):
        image = Image.frombytes("RGB", (3, 2), bytes(range(18)))
        exif = Image.Exif()
        exif[0x0112] = 6
        self.picture("phone.png", image, exif=exif)
        pages, out = self.pdf_of("phone.png")
        self.assertEqual(pixels(pages[0]), image.transpose(Image.Transpose.ROTATE_270).tobytes())
        self.assertEqual(pages[0].box, [1.5, 2.25])
        self.assertEqual(pages[0].drawing, "q 1.5 0 0 2.25 0 0 cm /Im1 Do Q")   # already upright: drawn as it is
        self.assertIn("2 x 3, stored lossless, turned upright\n", out)

    def test_cmyk_jpeg_from_pillow(self):
        self.picture("print.jpg", Image.new("CMYK", (8, 8), (0, 255, 0, 0)))
        pages, out = self.pdf_of("print.jpg")
        self.assertEqual(pages[0].data, (self.folder / "print.jpg").read_bytes())
        self.assertEqual(value(pages[0].image, "Decode"), "[1 0 1 0 1 0 1 0]")

    def test_every_orientation_matches_pillow(self):
        """The drawing that turns a JPEG upright, checked against Pillow's own turning
        (ImageOps.exif_transpose): each stored pixel's centre, sent through the drawing's stretch,
        lands on the same colour in Pillow's upright picture."""
        stored = Image.frombytes("RGB", (3, 2), bytes(range(18)))
        for orientation in range(1, 9):
            with self.subTest(orientation=orientation):
                image = stored.copy()
                image.getexif()[0x0112] = orientation
                upright = ImageOps.exif_transpose(image)
                width, height = upright.size
                a, b, c, d, e, f = pdf.orientation_matrix(orientation, width, height)
                for row in range(2):
                    for column in range(3):
                        u, v = (column + 0.5) / 3, 1 - (row + 0.5) / 2   # the picture's top is the square's top
                        x, y = a * u + c * v + e, b * u + d * v + f
                        self.assertEqual(upright.getpixel((int(x), int(height - y))), stored.getpixel((column, row)))


class Inputs(Folder):
    """What can be typed: files, folders and wildcards. What isn't a picture is skipped with a line."""

    def setUp(self):
        super().setUp()
        for name, width in (("scan1.jpg", 10), ("scan2.jpg", 20), ("scan10.jpg", 30)):
            self.file(name, make_samples.jpeg_parts(width=width))

    def widths(self, name="out.pdf"):
        return [int(value(page.image, "Width")) for page in PdfFile(self.folder / name).pages()]

    def test_folder(self):
        """Every file directly inside the folder; a folder inside it is left alone."""
        self.file("notes.txt", b"not a picture")
        (self.folder / "inner").mkdir()
        (self.folder / "inner" / "deeper.jpg").write_bytes(make_samples.jpeg_parts(width=99))
        code, out, err = run("--pdf", self.folder / "out.pdf", self.folder)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.widths(), [10, 20, 30])
        self.assertIn(f"  skipped: {self.folder / 'notes.txt'} isn't a picture\n", out)

    def test_wildcard(self):
        """PowerShell passes scan*.jpg on as typed, so flagscan expands it itself."""
        code, out, err = run("--pdf", self.folder / "out.pdf", self.folder / "scan*.jpg")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.widths(), [10, 20, 30])

    def test_typed_twice_one_page(self):
        code, out, err = run("--pdf", self.folder / "out.pdf", self.folder / "scan1.jpg",
                             self.folder / "scan1.jpg", self.folder / "scan*.jpg")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.widths(), [10, 20, 30])

    def test_nothing_matches(self):
        code, out, err = run("--pdf", self.folder / "out.pdf", self.folder / "*.png")
        self.assertEqual(code, 2)
        self.assertIn(f"error: nothing matches {self.folder / '*.png'}", err)
        self.assertNotIn("out.pdf", self.names())

    def test_no_such_file(self):
        code, out, err = run("--pdf", self.folder / "out.pdf", self.folder / "scan1.jpg", self.folder / "gone.jpg")
        self.assertEqual(code, 2)
        self.assertIn(f"error: no such file or folder: {self.folder / 'gone.jpg'}", err)
        self.assertNotIn("out.pdf", self.names())

    def test_never_overwrites(self):
        self.file("out.pdf", b"an older PDF")
        code, out, err = run("--pdf", self.folder / "out.pdf", self.folder / "scan1.jpg")
        self.assertEqual(code, 0, err)
        self.assertEqual((self.folder / "out.pdf").read_bytes(), b"an older PDF")
        self.assertEqual(self.widths("out (1).pdf"), [10])
        self.assertIn(f"1 page written to {self.folder / 'out (1).pdf'} (", out)
        self.assertIn(f"), as {self.folder / 'out.pdf'} already existed\n", out)

    def test_pdf_ending_added(self):
        code, out, err = run("--pdf", self.folder / "notes", self.folder / "scan1.jpg")
        self.assertEqual(code, 0, err)
        self.assertIn("notes.pdf", self.names())

    def test_no_such_folder_for_the_pdf(self):
        code, out, err = run("--pdf", self.folder / "nowhere" / "out.pdf", self.folder / "scan1.jpg")
        self.assertEqual(code, 2)
        self.assertIn("error: no such folder for the PDF: ", err)

    def test_nothing_usable(self):
        self.file("notes.txt", b"not a picture")
        code, out, err = run("--pdf", self.folder / "out.pdf", self.folder / "notes.txt")
        self.assertEqual(code, 2)
        self.assertIn("notes.txt isn't a picture", out)
        self.assertIn("error: none of these is a picture that can go in a PDF", err)
        self.assertEqual(self.names(), ["notes.txt", "scan1.jpg", "scan10.jpg", "scan2.jpg"])

    def test_heic(self):
        self.file("phone.heic", b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic" + bytes(40))
        code, out, err = run("--pdf", self.folder / "out.pdf", self.folder / "phone.heic", self.folder / "scan1.jpg")
        self.assertEqual(code, 0, err)
        self.assertIn("phone.heic is a HEIC picture (iPhones' usual format), which Pillow can't read:"
                      " save it as JPEG first\n", out)


class WithoutPillow(Folder):
    """Without Pillow, JPEGs still go into a PDF; anything else says how to get Pillow."""

    def test_other_pictures_skipped(self):
        self.file("a.jpg", make_samples.jpeg_parts())
        self.file("b.png", make_samples.png_bytes())
        with mock.patch.dict(sys.modules, NO_PILLOW):
            code, out, err = run("--pdf", self.folder / "out.pdf", self.folder / "a.jpg", self.folder / "b.png")
        self.assertEqual(code, 0, err)
        self.assertIn("b.png is a PNG, which needs Pillow to read (python -m pip install pillow)\n", out)
        self.assertEqual(len(PdfFile(self.folder / "out.pdf").pages()), 1)

    def test_change_format_needs_pillow(self):
        self.file("photo.jpg", make_samples.jpeg_parts())
        with mock.patch.dict(sys.modules, NO_PILLOW):
            code, out, err = run("--convert", "png", self.folder / "photo.jpg")
        self.assertEqual(code, 2)
        self.assertIn("error: changing a picture's format needs Pillow."
                      " Install it with: python -m pip install pillow", err)
        self.assertEqual(self.names(), ["photo.jpg"])


class Options(unittest.TestCase):
    """--pdf and --convert put flagscan into converter mode, with no flag prefix; mistakes are caught
    before anything is read or written."""

    def assert_rejected(self, args, message):
        code, out, err = run(*args)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn(message, err)
        self.assertIn("usage:", err)

    def test_both(self):
        self.assert_rejected(["--pdf", "a.pdf", "--convert", "png", "x.jpg"],
                             "use one converter at a time, not --pdf and --convert")   # worded for four since Step 32

    def test_text(self):
        self.assert_rejected(["--pdf", "a.pdf", "--text", "abc", "x.jpg"], "--text is for scanning")

    def test_no_pictures(self):
        self.assert_rejected(["--pdf", "a.pdf"], "no pictures were given")
        self.assert_rejected(["--convert", "png"], "no pictures were given")

    def test_picture_where_the_pdf_name_goes(self):
        self.assert_rejected(["--pdf", "page1.png", "page2.png"], "--pdf takes the PDF's name first")

    def test_unknown_format(self):
        code, out, err = run("--convert", "svg", "x.png")
        self.assertEqual(code, 2)
        self.assertIn("error: --convert makes png, jpg, jpeg, bmp, gif, webp, tif, tiff pictures, not svg", err)

    def test_help(self):
        code, out, _ = run("--help")
        self.assertIn("--pdf notes.pdf page1.png", out)
        self.assertIn("--convert png photo.webp", out)


@needs_pillow
class ChangeFormat(Folder):
    """--convert saves each picture again beside it, never over a file."""

    def convert(self, wanted, *names):
        return run("--convert", wanted, *(self.folder / name for name in names))

    def test_webp_to_png(self):
        image = random_rgb(16, 8)
        self.picture("photo.webp", image, lossless=True)
        code, out, err = self.convert("png", "photo.webp")
        self.assertEqual((code, err), (0, ""))
        with Image.open(self.folder / "photo.png") as made:
            self.assertEqual(made.format, "PNG")
            self.assertEqual(made.convert("RGB").tobytes(), image.tobytes())
        self.assertIn(f"  {self.folder / 'photo.webp'} -> {self.folder / 'photo.png'} (", out)
        self.assertTrue(out.endswith("\n1 picture saved as PNG\n"), out)

    def test_never_overwrites(self):
        self.picture("photo.webp", random_rgb(4, 4), lossless=True)
        self.file("photo.png", b"an older PNG")
        code, out, err = self.convert("png", "photo.webp")
        self.assertEqual(code, 0, err)
        self.assertEqual((self.folder / "photo.png").read_bytes(), b"an older PNG")
        self.assertIn("photo (1).png", self.names())

    def test_transparent_to_jpeg(self):
        self.picture("logo.png", Image.new("RGBA", (8, 8), (0, 0, 0, 0)))
        code, out, err = self.convert("jpg", "logo.png")
        self.assertEqual(code, 0, err)
        with Image.open(self.folder / "logo.jpg") as made:
            self.assertEqual(made.mode, "RGB")
            self.assertGreaterEqual(min(made.getpixel((4, 4))), 250)   # white, give or take JPEG's rounding
        self.assertIn(", white behind the transparent parts\n", out)

    def test_already_that_format(self):
        self.picture("photo.png", Image.new("RGB", (4, 4)))
        code, out, err = self.convert("png", "photo.png")
        self.assertEqual(code, 2)
        self.assertIn("photo.png is already a PNG picture\n", out)
        self.assertIn("error: none of these could be saved as PNG", err)
        self.assertEqual(self.names(), ["photo.png"])

    def test_frames(self):
        frames = [Image.new("RGB", (4, 4), colour) for colour in ((255, 0, 0), (0, 255, 0), (0, 0, 255))]
        frames[0].save(self.folder / "moving.gif", save_all=True, append_images=frames[1:], duration=100, loop=0)
        code, out, err = self.convert("png", "moving.gif")
        self.assertEqual(code, 0, err)
        with Image.open(self.folder / "moving.png") as made:
            self.assertEqual(made.n_frames, 3)
            made.seek(2)
            self.assertEqual(made.convert("RGB").getpixel((0, 0)), (0, 0, 255))
        self.assertIn(", all frames\n", out)
        code, out, err = self.convert("jpg", "moving.gif")
        self.assertIn(", first of 3 frames\n", out)

    def test_turned_upright(self):
        exif = Image.Exif()
        exif[0x0112] = 6
        self.picture("phone.jpg", Image.new("RGB", (30, 20)), exif=exif)
        code, out, err = self.convert("png", "phone.jpg")
        with Image.open(self.folder / "phone.png") as made:
            self.assertEqual(made.size, (20, 30))
        self.assertIn(", turned upright\n", out)

    def test_cmyk_to_png(self):
        self.picture("print.jpg", Image.new("CMYK", (4, 4), (0, 0, 0, 0)))
        code, out, err = self.convert("png", "print.jpg")
        self.assertEqual(code, 0, err)
        with Image.open(self.folder / "print.png") as made:
            self.assertEqual((made.mode, made.getpixel((0, 0))), ("RGB", (255, 255, 255)))

    def test_16_bit_grey(self):
        image = Image.new("I;16", (2, 1))
        image.putpixel((0, 0), 65535)
        image.putpixel((1, 0), 32896)
        self.picture("deep.png", image)
        self.convert("tif", "deep.png")
        with Image.open(self.folder / "deep.tif") as made:   # TIFF keeps all 16 bits
            self.assertEqual([made.getpixel((0, 0)), made.getpixel((1, 0))], [65535, 32896])
        self.convert("bmp", "deep.png")
        with Image.open(self.folder / "deep.bmp") as made:   # BMP holds 8: scaled, not cut off
            self.assertEqual([made.getpixel((0, 0)), made.getpixel((1, 0))], [255, 128])


if __name__ == "__main__":
    unittest.main()
