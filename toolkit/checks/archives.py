"""Check: opens archives (zip, gzip, bzip2, xz, tar) in memory and hands over what is inside.

Each file found inside goes back to the engine as new data, so it gets every check the tool
has, and an archive inside an archive is opened level by level. Nothing is written to disk.

Two limits keep this safe. No single file larger than the cap is unpacked, because a tiny
"zip bomb" can claim to unpack to gigabytes. And a password-protected file is never guessed at:
its name is listed, since names are often a hint, and that is all.
"""
import bz2
import io
import lzma
import os
import tarfile
import zipfile
import zlib

from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check
from .decode import _preview

DEFAULT_UNPACK_MB = 50
MAX_NAMES_SHOWN = 10


class TooBig(Exception):
    """A file would unpack to more than the cap."""


def _cap(context):
    return int(context.config.get("limits", {}).get("unpack_mb", DEFAULT_UNPACK_MB) * 1024 * 1024)


def _read_capped(handle, cap):
    """Read a whole member, but stop as soon as it proves bigger than the cap."""
    data = handle.read(cap + 1)
    if len(data) > cap:
        raise TooBig
    return data


def _mb(cap):
    return f"{cap / (1024 * 1024):g} MB"


def _names(names):
    shown = ", ".join(names[:MAX_NAMES_SHOWN])
    return shown + (f" and {len(names) - MAX_NAMES_SHOWN} more" if len(names) > MAX_NAMES_SHOWN else "")


def _inside(parent, name, data, kind):
    return Finding(Kind.DATA, f"inside: {name}", check="archives",
                   data=Target(name=name, data=data, origin=f"{parent.name}, inside the {kind}"))


def open_zip(target, cap):
    findings = []
    try:
        archive = zipfile.ZipFile(io.BytesIO(target.data))
    except zipfile.BadZipFile as problem:
        return [Finding(Kind.WARNING, f"this zip can't be opened ({problem}): it may be damaged on purpose", check="archives")]
    if archive.comment:
        findings.append(Finding(Kind.NOTE, "zip comment: " + _preview(archive.comment), check="archives"))
    members = [info for info in archive.infolist() if not info.is_dir()]
    findings.append(Finding(Kind.NOTE, f"{len(members)} file{'s' if len(members) != 1 else ''} inside: "
                            + (_names([info.filename for info in members]) or "none"), check="archives"))
    locked = []
    for info in members:
        if info.flag_bits & 0x1:   # bit 0 of a zip entry's flags means "encrypted"
            locked.append(info.filename)
            continue
        try:
            with archive.open(info) as handle:
                findings.append(_inside(target, info.filename, _read_capped(handle, cap), "zip"))
        except TooBig:
            findings.append(Finding(Kind.WARNING, f"not unpacked: {info.filename} is larger than {_mb(cap)} "
                                    "('unpack_mb' under [limits] in flagscan.toml)", check="archives"))
        except Exception as problem:   # damaged data, or a compression method Python doesn't have
            findings.append(Finding(Kind.WARNING, f"could not unpack {info.filename}: {problem}", check="archives"))
    if locked:
        findings.append(Finding(Kind.WARNING, f"password-protected, not opened: {_names(locked)}", check="archives"))
        findings.append(Finding(Kind.NEXT, "Look for the zip's password elsewhere in the challenge (the description, "
                                f"comments, metadata, other files), then: unzip -P <password> {target.name}", check="archives"))
    return findings


def open_tar(target, cap):
    findings = []
    try:
        with tarfile.open(fileobj=io.BytesIO(target.data)) as archive:
            members = [member for member in archive.getmembers() if member.isfile()]
            findings.append(Finding(Kind.NOTE, f"{len(members)} file{'s' if len(members) != 1 else ''} inside: "
                                    + (_names([member.name for member in members]) or "none"), check="archives"))
            for member in members:
                try:
                    findings.append(_inside(target, member.name, _read_capped(archive.extractfile(member), cap), "tar"))
                except TooBig:
                    findings.append(Finding(Kind.WARNING, f"not unpacked: {member.name} is larger than {_mb(cap)} "
                                            "('unpack_mb' under [limits] in flagscan.toml)", check="archives"))
    except tarfile.TarError as problem:
        findings.append(Finding(Kind.WARNING, f"this tar can't be read ({problem})", check="archives"))
    return findings


def open_compressed(target, cap, type_key):
    """gzip, bzip2 and xz each hold one compressed file, not a list of files."""
    worker = {"gz": lambda: zlib.decompressobj(16 + zlib.MAX_WBITS),
              "bz2": bz2.BZ2Decompressor, "xz": lzma.LZMADecompressor}[type_key]()
    try:
        data = worker.decompress(target.data, cap + 1)
    except (zlib.error, OSError, EOFError, lzma.LZMAError) as problem:
        return [Finding(Kind.WARNING, f"could not unpack ({problem}): the data may be damaged", check="archives")]
    if len(data) > cap:
        return [Finding(Kind.WARNING, f"not unpacked: it is larger than {_mb(cap)} "
                        "('unpack_mb' under [limits] in flagscan.toml)", check="archives")]
    base = os.path.basename(target.name)
    stem, extension = os.path.splitext(base)
    name = stem if extension.lower() in (".gz", ".bz2", ".xz") and stem else base + "_unpacked"
    if extension.lower() == ".tgz":
        name = stem + ".tar"
    return [_inside(target, name, data, {"gz": "gzip", "bz2": "bzip2", "xz": "xz"}[type_key])]


@check("archives", about="Opens zip, gzip, bzip2, xz and tar archives in memory and scans what is inside",
       types=("zip", "gz", "bz2", "xz", "tar"))
def archives(target, context):
    type_key, _ = identify(target.data)
    cap = _cap(context)
    if type_key == "zip":
        return open_zip(target, cap)
    if type_key == "tar":
        return open_tar(target, cap)
    return open_compressed(target, cap, type_key)
