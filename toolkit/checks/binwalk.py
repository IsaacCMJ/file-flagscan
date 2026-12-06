"""Check: files inside files that the hidden-files check doesn't know, found by binwalk (Step 27).

What binwalk is
---------------
Every file format starts with a signature (a PNG with 89 50 4E 47, a bzip2 stream with "BZh").
The hidden-files check (Step 16) looks for 10 of them in the middle of a file. binwalk knows
hundreds: filesystems, firmware, bzip2, xz and LZMA streams, tar, keys and certificates. It
reads the file and prints a table: where each signature was found, and what it is.

"Both run; the tool fills the gaps" (Isaac's choice)
----------------------------------------------------
binwalk also reports plenty that isn't news. Each find is checked against what the scan already
knows about this file, and left out when it is:
  * the file itself, at offset 0, when flagscan already knows its type;
  * at an offset where the hidden-files check already found something (a file inside, data after
    the end, a thumbnail);
  * a known part of a known file: a PNG's own compressed pixels and its EXIF, a JPEG's EXIF, a
    PDF's compressed pages, a zip's own member headers and end record. A known file is this file,
    or one hidden-files found inside it, up to where that file officially ends. Inside an archive
    flagscan opens (zip, gzip, bzip2, xz, tar), every find is left to the archives check, which
    opens what's inside: binwalk would only see the members again, or chance matches in the
    compressed data;
  * not a file at all: a copyright line, a Unix path, a table of constants a program carries;
  * in a program (ELF, Windows .exe), anything flagscan can't open: machine code matches binwalk's
    short firmware signatures by chance (one ordinary Linux program gave over a dozen made-up
    "ESP32 firmware images").
Every other find gets a note, and what flagscan can open itself (a bzip2 stream, a tar, a picture)
is also cut out from where it starts to the end of the file and scanned as its own block (Isaac's
choice "note + scan what it opens"), at most 20 per file ('hidden' under [limits]).

A piece cut out of a file binwalk already read isn't read again: its bytes were searched as part
of that file, so binwalk would only repeat the same finds. Such pieces (hidden-files' finds, a
JPEG's odd segments, binwalk's own cut-outs) say so with "hidden_files" in their skip_checks.

binwalk runs through the tool adapter (toolkit/tools.py), here or inside WSL, on every file in
every scan (Isaac's choice): about 1.5 seconds each from Windows, 1.1 seconds in WSL.
"""
import os
import re

from .. import tools
from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check, step
from .hidden_files import ARCHIVES, DEFAULT_MAX_HIDDEN, END_FINDERS

ROW = re.compile(r"^(\d+)\s+0x[0-9A-Fa-f]+\s+(\S.*?)\s*$", re.MULTILINE)   # DECIMAL  HEXADECIMAL  DESCRIPTION
OFFSET = re.compile(r"^offset 0x([0-9a-f]+)$")                            # how hidden-files says where
# A known file's own parts, by its type: what binwalk reports inside every such file.
OWN_PARTS = {
    "png": re.compile(r"(Zlib compressed data|TIFF image data)"),   # its compressed pixels and text; its EXIF
    "jpg": re.compile(r"TIFF image data"),                          # its EXIF
    "pdf": re.compile(r"Zlib compressed data"),                     # its compressed pages, fonts and pictures
    "zip": re.compile(r"(Zip archive data|End of Zip archive)"),    # its own members' headers and end record
}
# Signatures that mark text or a table of numbers, never the start of a file.
NOT_FILES = re.compile(r"(Copyright string|Unix path|Neighborly text|HTML document footer)|"
                       r"(hash constants|index table|polynomial table|S-Box)", re.IGNORECASE)
PROGRAMS = {"elf", "exe"}
UNOPENED = ("unknown", "text")   # identify() names these when it doesn't know the bytes as a file
WINDOW = 65536   # enough of a file's first bytes for identify() to name its type by its signature
# The advice in flagscan.toml that this check carries out: "binwalk <file>", but not "binwalk -e",
# which saves what it finds to disk (see ALREADY_DONE_BY in advisor.py).
RUN_IT = re.compile(r":\s*binwalk\s+(?!-e\b)")


def read_table(output):
    """binwalk's table as [(offset, description)], in the order printed."""
    return [(int(offset), description) for offset, description in ROW.findall(output)]


def _kind_at(data, offset):
    """What flagscan calls the file that starts at `offset`, judged by its first bytes (copying the
    whole rest of a big file for every find would be slow)."""
    return identify(data[offset:offset + WINDOW])[0]


def _found_by_hidden_files(target, context):
    """The offsets where the hidden-files check reported something in this same file."""
    offsets = set()
    for owner, finding in context.found:
        match = OFFSET.match(finding.where) if owner is target and finding.check == "hidden_files" else None
        if match:
            offsets.add(int(match.group(1), 16))
    return offsets


def _extent(data, start, type_key):
    """Where a known file of this type that starts at `start` officially ends; the end of the data
    when that can't be worked out."""
    finder = END_FINDERS.get(type_key)
    end = finder(data[start:]) if finder else None
    return start + end if end else len(data)


def _known_files(target, type_key, offsets):
    """The files the scan already knows are in this one, as [(start, end, type)]: this file, and each
    one the hidden-files check found inside it that flagscan recognises."""
    known = [(0, _extent(target.data, 0, type_key), type_key)] if type_key not in UNOPENED else []
    for offset in sorted(offsets):
        inner = _kind_at(target.data, offset)
        if inner not in UNOPENED:
            known.append((offset, _extent(target.data, offset, inner), inner))
    return known


def _already_known(offset, description, known):
    """Whether a find is a known part of a known file: anything inside an archive flagscan opens, or
    one of the parts binwalk always reports inside a file of that type."""
    for start, end, kind in known:
        if start <= offset < end:
            if kind in ARCHIVES:
                return True
            own = OWN_PARTS.get(kind)
            if own and own.match(description):
                return True
    return False


def _own_advice(target, context, type_key):
    """When binwalk can't run, the advice to run it by hand stays, given as this check's own: the
    advisor drops the general line once this check has run (see ALREADY_DONE_BY in advisor.py)."""
    lines = context.config.get("next_actions", {}).get(type_key, [])
    return [Finding(Kind.NEXT, line.replace("{file}", target.name), check="binwalk")
            for line in lines if RUN_IT.search(line)]


@check("binwalk", about="Files inside files that the hidden-files check doesn't know (bzip2, xz, tar, filesystems...), "
       "found by binwalk", needs=("binwalk",), title="Binwalk")
def binwalk(target, context):
    if "hidden_files" in target.skip_checks:   # a piece cut out of a file whose bytes were all searched
        return [step("binwalk", "skipped: already done on the file this came from")]
    type_key, _ = identify(target.data)
    seconds = tools.seconds_from(context)
    result = tools.run("binwalk", ["in.bin"], {"in.bin": target.data}, seconds)
    if not result.ran:
        return ([step("binwalk", "skipped: binwalk isn't installed"), tools.skipped("binwalk", "binwalk")]
                + _own_advice(target, context, type_key))
    if result.timed_out:
        return [step("binwalk", f"stopped after {seconds} seconds (see below)"), tools.stopped("binwalk", "binwalk", seconds)]
    table = read_table(result.output)
    if result.code != 0 and not table:
        lines = [line.strip() for line in result.output.splitlines() if line.strip()]
        said = lines[-1] if lines else "no reason given"
        return [step("binwalk", "couldn't read the file (see below)"),
                Finding(Kind.NOTE, f"binwalk couldn't read the file: {said[:200]}", check="binwalk")]
    if not table:
        return [step("binwalk", "nothing found")]

    offsets = _found_by_hidden_files(target, context)
    known = _known_files(target, type_key, offsets)
    new = []
    for offset, description in table:
        if offset in offsets or (offset == 0 and type_key not in UNOPENED):
            continue   # hidden-files found it already, or it is this file itself
        if _already_known(offset, description, known) or NOT_FILES.search(description):
            continue
        opens = _kind_at(target.data, offset) not in UNOPENED
        if type_key in PROGRAMS and not opens:
            continue   # in machine code, a signature flagscan can't follow is most likely chance
        new.append((offset, description, opens))
    if not new:
        return [step("binwalk", "nothing new in its only find" if len(table) == 1
                     else f"nothing new in its {len(table)} finds")]

    most = context.config.get("limits", {}).get("hidden", DEFAULT_MAX_HIDDEN)
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    findings = [step("binwalk", f"{len(new)} find{'s' if len(new) != 1 else ''} hidden files didn't make (see below)")]
    for offset, description, opens in new[:most]:
        findings.append(Finding(Kind.NOTE, f"binwalk: {description} (at 0x{offset:x})", check="binwalk"))
        if opens and offset > 0:
            kind = _kind_at(target.data, offset)
            new_name = f"{stem}_binwalk_0x{offset:x}.{kind}"
            findings.append(Finding(Kind.DATA, f"cut out: {new_name}", check="binwalk",
                                    data=Target(name=new_name, data=target.data[offset:],
                                                origin=f"{target.name}, binwalk at offset 0x{offset:x}",
                                                skip_checks=("hidden_files", "binwalk"))))
    if len(new) > most:
        findings.append(Finding(Kind.NOTE, f"{len(new) - most} more binwalk finds were not followed "
                                f"(the limit is {most}: 'hidden' under [limits] in flagscan.toml)", check="binwalk"))
    return findings
