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
import struct
import tarfile
import zipfile
import zlib

from ..filetype import identify
from ..model import Finding, Kind, Target, Time
from . import check
from .decode import _preview

DEFAULT_UNPACK_MB = 50
MAX_NAMES_SHOWN = 10
SINCE_1601 = 11644473600   # seconds from 1601, where Windows counts from, to 1970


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


def _inside(parent, name, data, kind, own_name, times=()):
    return Finding(Kind.DATA, f"inside: {name}", check="archives",
                   data=Target(name=name, data=data, origin=f"{parent.name}, inside the {kind}", own_name=own_name,
                               times=tuple(times)))


def _zip_times(info):
    """The times a zip keeps for one of its files, for the file's footprint (Step 50). Every zip has the local
    time, in steps of 2 seconds, and doesn't say in which time zone. Many programs add exact times in UTC, in an
    extra field: Linux's zip (UT), 7-Zip and WinRAR (NTFS's own times), macOS and older Unix zips (UX)."""
    times, extra, at = [Time("modified", info.date_time, "zip", "local")], info.extra, 0
    while at + 4 <= len(extra):
        kind, size = struct.unpack_from("<HH", extra, at)
        body, at = extra[at + 4:at + 4 + size], at + 4 + size
        exact = []
        if kind == 0x5455 and len(body) >= 5 and body[0] & 1:   # UT: which times are there, then each
            exact = [("modified", *struct.unpack_from("<i", body, 1))]
        elif kind == 0x5855 and len(body) >= 8:                 # UX
            exact = zip(("accessed", "modified"), struct.unpack_from("<ii", body))
        elif kind == 0x000A and len(body) >= 32 and body[4:8] == b"\x01\x00\x18\x00":   # NTFS, in steps of 100 ns
            exact = [(what, steps // 10_000_000 - SINCE_1601) for what, steps in
                     zip(("modified", "accessed", "created"), struct.unpack_from("<QQQ", body, 8)) if steps]
        times += [Time(what, when, "zip", "UTC") for what, when in exact]
    return times


def _gzip_header(data):
    """(the name, the time) a gzip keeps of the file it was made from, for the file's footprint (Step 50): "" and 0
    where it has none."""
    if len(data) < 12:
        return "", 0
    flags, when, at = data[3], struct.unpack_from("<I", data, 4)[0], 10
    if flags & 0x04:   # an extra field comes before the name
        at += 2 + struct.unpack_from("<H", data, at)[0]
    name = data[at:max(data.find(b"\x00", at), at)] if flags & 0x08 else b""
    try:
        return name.decode("utf-8"), when
    except UnicodeDecodeError:   # the standard says Latin-1; Linux writes the name as it is
        return name.decode("latin-1"), when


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
                findings.append(_inside(target, info.filename, _read_capped(handle, cap), "zip", info.filename,
                                        _zip_times(info)))
        except TooBig:
            findings.append(Finding(Kind.WARNING, f"not unpacked: {info.filename} is larger than {_mb(cap)} "
                                    "('unpack_mb' under [limits] in flagscan.toml)", check="archives"))
        except Exception as problem:   # damaged data, or a compression method Python doesn't have
            findings.append(Finding(Kind.WARNING, f"could not unpack {info.filename}: {problem}", check="archives"))
    if locked:
        target.locked = tuple(locked)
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
                    findings.append(_inside(target, member.name, _read_capped(archive.extractfile(member), cap), "tar",
                                            member.name, [Time("modified", member.mtime, "tar", "UTC")]))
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
    stored, when = _gzip_header(target.data) if type_key == "gz" else ("", 0)
    if not stored and target.own_name and name != base + "_unpacked":
        stored = name   # notes.txt.gz was made from notes.txt
    return [_inside(target, name, data, {"gz": "gzip", "bz2": "bzip2", "xz": "xz"}[type_key], stored,
                    [Time("modified", when, "gzip", "UTC")] if when else [])]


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
