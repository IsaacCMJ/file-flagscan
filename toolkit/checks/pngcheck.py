"""Check: pngcheck, the PNG checker by Alexander Lehmann, Andreas Dilger and Greg Roelofs (Step 27b).

How a PNG holds its picture
---------------------------
A PNG is a list of chunks: IHDR (the size, and how many bits each colour value has), IDAT (the
pixels) and IEND (the end), with others such as text chunks in between. The pixels go through two
steps before they are stored:
  1. Each row of pixels gets one byte in front, its filter (0 to 4). A filter stores each value as
     a difference from a neighbour (filter 1: minus the pixel to its left), which compresses better.
  2. All the rows together are compressed with zlib, the compression zip uses, and the result is
     cut into IDAT chunks.
A 16 x 16 colour picture has rows of 1 + 16 x 3 = 49 bytes, 784 bytes in all, which zlib packs into
22 when the picture is one colour. The last 4 of those are zlib's own checksum of the unpacked rows
(Adler-32), so changing almost any byte makes zlib refuse the stream, even when the chunk's own
checksum (its CRC) was fixed to match.

What pngcheck adds
------------------
flagscan's chunk check (Step 18) walks the chunks and their checksums but never unpacks the pixels,
and Pillow (Steps 20 to 22) unpacks them but forgives a lot. pngcheck unpacks the pixels and checks
every row's filter, and knows the rules for each chunk's values and for their order (IHDR first,
the IDAT chunks together, IEND last). It also reads inside chunks the chunk check only measures:
Apple's iDOT chunk (in every macOS screenshot) starts with how many parts the rows are split into,
then has 12 bytes for each part, and pngcheck checks that the size fits that count. The chunk check
trusts any iDOT of Apple's 28 bytes.

pngcheck stops at the first problem it meets and checks nothing after it, so a wrong checksum hides
any damage further on. A copy repaired by the edited-size check (Step 19) gets its own run. When it
stops at a problem another check reports, flagscan says where it stopped; not for data after IEND,
which pngcheck only meets once it has checked the whole PNG.

Its answer is read in its plain mode: a line for the problem, the file name and two spaces before
it ("in.png  invalid IDAT row-filter type (7)"), then "ERROR: in.png"; or "OK: in.png (16x16,
24-bit RGB, ...)" when it found nothing wrong. A line with one space ("in.png cICP   IEC 61966-2-1
sRGB") is information it prints even in plain mode, not a problem.

A problem another check already reported on the same file is left out (Isaac's rule from Step 27:
the tool fills the gaps): a wrong checksum, an odd chunk name or length, an unknown chunk and an
iDOT chunk of the wrong size (the chunk check), and data after IEND (the hidden-files check, which
also decides when zeros and blank lines there are only padding).
"""
import re

from .. import tools
from ..model import Finding, Kind
from . import check, step

IMAGE = "in.png"
PROBLEM = re.compile(r"in\.png:? {2,}(\S.*)")   # two spaces or more: with one, it's a line of information
VERDICT = re.compile(r"(OK|ERROR): in\.png\b")
AFTER_END = re.compile(r"additional data after IEND")   # met only once the whole PNG was checked
# Problems another check reports too: (the problem, that check, the place its warning must be about).
# Left out when that check ran on the same file; when a place is given, only if it warned about it.
ALREADY = (
    (re.compile(r"CRC error|invalid chunk (name|length)|unknown, public chunk"), "png_chunks", ""),
    (re.compile(r"\biDOT\b"), "png_chunks", "iDOT chunk"),   # it trusts an iDOT of 28 bytes without reading it
    (AFTER_END, "hidden_files", ""),
)
# what the problems only pngcheck finds mean, in plain words
MEANING = (
    (re.compile(r"zlib|inflate"), "the compressed pixel data is damaged, so the picture can't be fully unpacked"),
    (re.compile(r"row-filter"), "a row of pixels starts with a filter number that doesn't exist (only 0 to 4 do)"),
    (re.compile(r"^invalid IHDR"), "the header holds a value no PNG can have"),
    (re.compile(r"\biDOT\b"), "Apple's iDOT chunk starts with how many parts the rows are split into, and this "
                              "one's size doesn't fit that count, so it may hold something else"),
    (re.compile(r"\bmust\b|not allowed|doesn't end|^no \w+ chunk"), "a chunk is out of place, or missing"),
)
ADVICE = "Check the compressed pixels and the order of the chunks: pngcheck -v {file}"


def read_answer(output):
    """(the problems pngcheck named, its verdict: "OK", "ERROR", or None if its answer had none)."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    verdict = next((match.group(1) for line in lines if (match := VERDICT.match(line))), None)
    return [match.group(1) for line in lines if (match := PROBLEM.fullmatch(line))], verdict


def already_reported(problem, earlier):
    """Whether another check reported this problem already. `earlier`: the findings on the same file."""
    for pattern, name, place in ALREADY:
        if pattern.search(problem):
            return any(finding.check == name and (not place or (finding.kind is Kind.WARNING
                                                                and finding.where.startswith(place)))
                       for finding in earlier)
    return False


def _own_advice(target):
    return Finding(Kind.NEXT, ADVICE.replace("{file}", target.name), check="pngcheck")


@check("pngcheck", about="Damage in a PNG the other checks don't report: broken compressed pixels, bad row filters, "
       "chunks out of order", types=("png",), needs=("pngcheck",), title="PNGcheck")
def pngcheck(target, context):
    seconds = tools.seconds_from(context)
    result = tools.run("pngcheck", [IMAGE], {IMAGE: target.data}, seconds)
    if not result.ran:
        return [step("pngcheck", "skipped: pngcheck isn't installed"), tools.skipped("pngcheck", "pngcheck"),
                _own_advice(target)]
    if result.timed_out:
        return [step("pngcheck", f"stopped after {seconds} seconds (see below)"),
                tools.stopped("pngcheck", "pngcheck", seconds)]
    if result.code is None:   # it couldn't be started at all
        return [step("pngcheck", "skipped: pngcheck couldn't be started (see below)"),
                Finding(Kind.WARNING, f"pngcheck couldn't be started: {result.output}", check="pngcheck")]
    problems, verdict = read_answer(result.output)
    if verdict is None or (verdict == "ERROR" and not problems):   # not an answer pngcheck 4 gives
        others = [line.strip() for line in result.output.splitlines()
                  if line.strip() and not VERDICT.match(line.strip())]
        said = others[-1][:200] if others else "no reason given"
        what = "found a problem flagscan can't read" if verdict else "gave an answer flagscan can't read"
        return [step("pngcheck", "couldn't read its answer (see below)"),
                Finding(Kind.WARNING, f"pngcheck {what}: {said}", check="pngcheck")]
    if verdict == "OK":
        return [step("pngcheck", "no problems found")]
    earlier = [finding for owner, finding in context.found if owner is target]
    new = [problem for problem in problems if not already_reported(problem, earlier)]
    if not new and AFTER_END.search(problems[-1]):
        return [step("pngcheck", "nothing the other checks don't show")]
    if not new:
        return [step("pngcheck", "stopped at a problem left to the other checks (see below)"),
                Finding(Kind.NOTE, "pngcheck stops at the first problem it meets, and checked nothing after this "
                        f"one: {problems[-1]}", check="pngcheck")]
    findings = [step("pngcheck", f"{len(new)} problem{'s' if len(new) != 1 else ''} the other checks missed (see below)")]
    for problem in new:
        meaning = next((text for pattern, text in MEANING if pattern.search(problem)), "")
        findings.append(Finding(Kind.WARNING, f"pngcheck: {problem}" + (f": {meaning}" if meaning else ""),
                                check="pngcheck"))
    return findings
