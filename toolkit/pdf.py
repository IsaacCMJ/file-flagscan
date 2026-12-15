"""Writing a PDF of pictures, one picture to a page (Step 31). Nothing to install: a PDF is mostly
text, and this writes it directly.

How a PDF is built
------------------
A PDF is a list of numbered objects that point to each other ("3 0 R" means "object 3"):

    1 0 obj << /Type /Catalog /Pages 2 0 R >>                    where a reader starts
    2 0 obj << /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>       the pages, in order
    3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 600 450]  a page 600 x 450 points
               /Resources << /XObject << /Im1 4 0 R >> >> /Contents 5 0 R >>
    4 0 obj << /Type /XObject /Subtype /Image /Width 800 /Height 600 /ColorSpace /DeviceRGB
               /BitsPerComponent 8 /Filter /DCTDecode /Length 51234 >>
    stream ...the picture's bytes... endstream
    5 0 obj << /Length 31 >> stream q 600 0 0 450 0 0 cm /Im1 Do Q endstream

then a table of where each object starts in the file (xref), so a reader can jump straight to one,
and a trailer naming the catalog. Sizes are in points, 1/72 of an inch.

A reader draws a picture into a 1 x 1 square; the page's drawing (object 5) stretches that square
over the page first: `q` saves the state, `a b c d e f cm` sets the stretch, `/Im1 Do` draws the
picture, `Q` restores the state. The stretch sends the square's point (x, y) to
(a x + c y + e, b x + d y + f), so it can also turn or mirror the picture.

How a picture is stored
-----------------------
A reader unpacks JPEG itself (/DCTDecode), so a JPEG goes in byte for byte. Every other picture is
unpacked to its pixels (row by row from the top, the colour values of each pixel in turn) and
packed with zlib (/FlateDecode), which every reader knows. Nothing is lost either way.
"""
from dataclasses import dataclass

MAX_SIDE = 14400   # points (200 inches): the largest page side Adobe Reader opens


def orientation_matrix(orientation, width, height):
    """The stretch (a, b, c, d, e, f) that draws a picture upright on a page `width` x `height`
    points, for the EXIF orientation it was stored with (1 to 8).

    The picture's top left corner is the square's (0, 1). Orientation 6, the usual phone photo
    taken upright, means the stored picture must be turned a quarter clockwise: its top row
    becomes the page's right side, so (0, 1) goes to the page's top right (width, height)."""
    W, H = width, height
    return {
        1: (W, 0, 0, H, 0, 0),     # as stored
        2: (-W, 0, 0, H, W, 0),    # mirrored left to right
        3: (-W, 0, 0, -H, W, H),   # upside down
        4: (W, 0, 0, -H, 0, H),    # mirrored top to bottom
        5: (0, -H, -W, 0, W, H),   # mirrored along the line from top left to bottom right
        6: (0, -H, W, 0, 0, H),    # a quarter turn clockwise
        7: (0, H, W, 0, 0, 0),     # mirrored along the line from top right to bottom left
        8: (0, H, -W, 0, W, 0),    # a quarter turn anticlockwise
    }.get(orientation, (W, 0, 0, H, 0, 0))


@dataclass
class Picture:
    """One page's picture, ready to go into the PDF."""
    width: int            # pixels, as stored
    height: int
    colours: str          # "DeviceRGB", "DeviceGray" or "DeviceCMYK"
    packing: str          # "DCTDecode" (a JPEG's own bytes) or "FlateDecode" (zlib-packed pixels)
    data: bytes
    page_width: float     # points, as shown: already turned when the picture is stored sideways
    page_height: float
    orientation: int = 1  # how the stored picture is turned (EXIF), undone when it is drawn
    decode: tuple = ()    # a /Decode array: an Adobe CMYK JPEG stores its colours inverted


def page_size(width, height, dpi, orientation=1):
    """The page in points for a picture `width` x `height` pixels at `dpi` (x, y), as shown:
    turned when the orientation is a quarter turn (5 to 8), and shrunk to fit MAX_SIDE when bigger.
    Returns (page width, page height, whether it was shrunk)."""
    page_width, page_height = width / dpi[0] * 72, height / dpi[1] * 72
    if orientation in (5, 6, 7, 8):
        page_width, page_height = page_height, page_width
    largest = max(page_width, page_height)
    if largest <= MAX_SIDE:
        return page_width, page_height, False
    return page_width * MAX_SIDE / largest, page_height * MAX_SIDE / largest, True


def _number(value):
    """A number as a PDF writes it: no exponent, at most 4 decimals, no trailing zeros."""
    text = f"{value:.4f}".rstrip("0").rstrip(".")
    return "0" if text in ("", "-0") else text


class PdfWriter:
    """Writes a PDF one page at a time, so a folder of photos never sits in memory all at once.
    Objects 1 (the catalog) and 2 (the page list) are written last, once every page is known: a
    PDF's objects may come in any order, since the xref table says where each one is."""

    def __init__(self, handle):
        self.handle = handle
        self.offsets = {}       # object number: where it starts in the file
        self.pages = []         # the page objects' numbers, in page order
        self.next_number = 3
        self.position = 0
        self._write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")   # the second line marks the file as holding binary data

    def _write(self, data):
        self.handle.write(data)
        self.position += len(data)

    def _object(self, number, body, stream=None):
        self.offsets[number] = self.position
        self._write(f"{number} 0 obj\n".encode("ascii") + body)
        if stream is not None:
            self._write(b"\nstream\n" + stream + b"\nendstream")
        self._write(b"\nendobj\n")

    def add(self, picture):
        page, image, drawing = self.next_number, self.next_number + 1, self.next_number + 2
        self.next_number += 3
        decode = f" /Decode [{' '.join(str(value) for value in picture.decode)}]" if picture.decode else ""
        self._object(image, (f"<< /Type /XObject /Subtype /Image /Width {picture.width} /Height {picture.height}"
                             f" /ColorSpace /{picture.colours} /BitsPerComponent 8{decode}"
                             f" /Filter /{picture.packing} /Length {len(picture.data)} >>").encode("ascii"),
                     picture.data)
        stretch = orientation_matrix(picture.orientation, picture.page_width, picture.page_height)
        content = f"q {' '.join(_number(value) for value in stretch)} cm /Im1 Do Q".encode("ascii")
        self._object(drawing, f"<< /Length {len(content)} >>".encode("ascii"), content)
        self._object(page, (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_number(picture.page_width)}"
                            f" {_number(picture.page_height)}] /Resources << /XObject << /Im1 {image} 0 R >> >>"
                            f" /Contents {drawing} 0 R >>").encode("ascii"))
        self.pages.append(page)

    def finish(self):
        kids = " ".join(f"{number} 0 R" for number in self.pages)
        self._object(2, f"<< /Type /Pages /Kids [{kids}] /Count {len(self.pages)} >>".encode("ascii"))
        self._object(1, b"<< /Type /Catalog /Pages 2 0 R >>")
        info = self.next_number
        self._object(info, b"<< /Producer (flagscan) >>")
        size = info + 1
        table_at = self.position
        rows = [f"xref\n0 {size}\n", "0000000000 65535 f \n"]   # every row is exactly 20 bytes
        rows += [f"{self.offsets[number]:010d} 00000 n \n" for number in range(1, size)]
        self._write("".join(rows).encode("ascii"))
        self._write(f"trailer\n<< /Size {size} /Root 1 0 R /Info {info} 0 R >>\nstartxref\n{table_at}\n%%EOF\n"
                    .encode("ascii"))
