"""Check: the wider pixel scan again, in the 7 other directions (Step 22).

Step 20 and the wider pixel scan visit the pixels row by row from the top-left. A hiding tool can
start somewhere else: from the bottom row (a BMP file is stored bottom row first, so a tool that
works on the file's own bytes starts there), from the right, or down each column instead of along
each row. For a picture

    a b c
    d e f

rows from the top-left visit  a b c d e f,  rows from the bottom-left  d e f a b c,  and columns
from the top-left  a d b e c f.  This check makes every reading of the wider scan (lowest 1 to 4
bits, every channel order, both packings) in each of the 7 directions that aren't rows from the
top-left. That is 7 times the work, so the config runs it only with --profile full.

A direction that runs backwards (from the right, or from the bottom) reads a message hidden the
usual way backwards: "the password" comes out as "drowssap eht". The usual direction already reads
it the right way round, so here a decoded result that starts by reversing is left out as a copy.
"""
from ..model import Finding, Kind
from . import check
from .pixel_bits_wide import DIRECTIONS, FIRST, describe_orders, limit_note, open_picture, scan_readings

OTHER_DIRECTIONS = [direction for direction in DIRECTIONS if direction != FIRST]


@check("pixel_directions", about="The wider pixel scan in the 7 other directions: rows and columns from every "
       "corner (used by --profile full)", types=("png", "bmp"), speed="slow", needs=("Pillow",), title="Pixel directions")
def pixel_directions(target, context):
    picture, problem = open_picture(target, "pixel_directions")
    if problem:
        return problem
    findings, made, cut = scan_readings(target, context, "pixel_directions", picture, OTHER_DIRECTIONS,
                                        backwards_copies=True)
    width, height = picture.size
    note = (f"pixel directions: {made} readings in 7 more directions (rows from the top-right, bottom-left and "
            f"bottom-right; columns from all four corners; lowest 1 to 4 bits; {describe_orders(picture.getbands())}; "
            f"MSB- and LSB-first), {width} x {height} pixels" + limit_note(cut, context))
    return [Finding(Kind.NOTE, note, check="pixel_directions")] + findings
