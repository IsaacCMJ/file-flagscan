"""File type from the first bytes (the "magic bytes"). The file's name plays no part."""
import struct

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

# (where the signature sits, the signature bytes, the type's key in flagscan.toml, how the report names it)
# Nearly every signature is at the very start (offset 0). To recognise a new type, add a line here,
# its extensions to EXTENSIONS below, and a list under [next_actions] in flagscan.toml.
SIGNATURES = [
    (0, PNG_MAGIC, "png", "PNG image"),
    (0, b"\xff\xd8\xff", "jpg", "JPEG image"),
    (0, b"GIF87a", "gif", "GIF image"),
    (0, b"GIF89a", "gif", "GIF image"),
    (0, b"%PDF-", "pdf", "PDF document"),
    (0, b"PK\x03\x04", "zip", "ZIP archive"),
    (0, b"\x1f\x8b\x08", "gz", "gzip archive"),
    (0, b"BZh", "bz2", "bzip2 archive"),
    (0, b"\xfd7zXZ\x00", "xz", "xz archive"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"),
    (0, b"Rar!\x1a\x07", "rar", "RAR archive"),
    (257, b"ustar", "tar", "tar archive"),
    (0, b"\x7fELF", "elf", "Linux program (ELF)"),
    (0, b"SQLite format 3\x00", "sqlite", "SQLite database"),
    (0, b"ID3", "mp3", "MP3 audio"),
    (0, b"\xd4\xc3\xb2\xa1", "pcap", "network capture (pcap)"),
    (0, b"\xa1\xb2\xc3\xd4", "pcap", "network capture (pcap)"),
    (0, b"\x0a\x0d\x0d\x0a", "pcap", "network capture (pcapng)"),
]

# The extensions people give each type. Used to notice a name that doesn't fit the content.
EXTENSIONS = {
    "png": ("png",), "jpg": ("jpg", "jpeg", "jfif"), "gif": ("gif",), "bmp": ("bmp",), "pdf": ("pdf",),
    "zip": ("zip", "docx", "xlsx", "pptx", "odt", "jar", "apk"), "gz": ("gz", "tgz"), "bz2": ("bz2",), "xz": ("xz",),
    "7z": ("7z",), "rar": ("rar",), "tar": ("tar",), "elf": ("elf", "so", "o"), "exe": ("exe", "dll"),
    "sqlite": ("sqlite", "sqlite3", "db"), "wav": ("wav",), "mp3": ("mp3",), "pcap": ("pcap", "pcapng", "cap"),
    "text": ("txt", "md", "csv", "log", "json", "xml", "html", "py", "js", "c"),
    # .img and .raw are left out: they also name firmware, Android images and camera photos, which
    # would then be warned about as "not a disk image"
    "disk": ("dd", "iso"),
}
DESCRIPTIONS = {key: description for _, _, key, description in SIGNATURES}
DESCRIPTIONS.update({"bmp": "BMP image", "wav": "WAV audio", "exe": "Windows program", "text": "text",
                     "disk": "disk image"})

_READABLE = bytes(range(32, 127)) + b"\t\n\r"


def _texty(text):
    """Whether decoded text is really text: almost no control characters or replacement marks."""
    if not text:
        return False
    bad = sum(1 for char in text if ord(char) < 32 and char not in "\t\n\r") + text.count("�")
    return bad / len(text) <= 0.05


def _utf16_text(data):
    """The UTF-16 flavour ('utf-16' for a file with a byte-order mark, else 'utf-16-le'/'utf-16-be')
    when the data reads as UTF-16 text, otherwise None.

    A file written in UTF-16 stores every character as two bytes. For the ASCII range that means a
    zero for the high byte of each pair, so a strong, regular run of zeros (all on one side of each
    pair) gives it away even without a byte-order mark."""
    sample = data[:4096]
    sample = sample[:len(sample) // 2 * 2]   # whole 2-byte units only
    if len(sample) < 4:
        return None
    if sample[:2] in (b"\xff\xfe", b"\xfe\xff"):
        flavour = "utf-16"   # the mark says which way round the bytes go
    else:
        units = len(sample) // 2
        high_le = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)   # high byte of a little-endian unit
        high_be = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)   # high byte of a big-endian unit
        if high_le >= units * 0.6 and high_be <= units * 0.1:
            flavour = "utf-16-le"
        elif high_be >= units * 0.6 and high_le <= units * 0.1:
            flavour = "utf-16-be"
        else:
            return None
    try:
        text = sample.decode(flavour)
    except UnicodeDecodeError:
        text = sample.decode(flavour, "ignore")
    return flavour if _texty(text) else None


def _is_ascii_text(data):
    """Plain text in the ASCII range: at least 95% of the first 4,096 bytes are readable."""
    start = data[:4096]
    return bool(start) and len(start.translate(None, _READABLE)) / len(start) <= 0.05


def _is_utf8_text(data):
    """Text in any language written in UTF-8 (with characters outside ASCII). Pure ASCII is left to
    _is_ascii_text, so it stays plain "text"."""
    start = data[:4096]
    cut = len(start)
    while cut and (start[cut - 1] & 0xC0) == 0x80:   # don't split a multi-byte character at the sample's edge
        cut -= 1
    if not any(byte >= 0x80 for byte in start[:cut]):
        return False
    try:
        text = start[:cut].decode("utf-8")
    except UnicodeDecodeError:
        return False
    return _texty(text)


def to_utf8(data):
    """A text file's bytes as UTF-8. UTF-16 is converted so the decoders can read it (otherwise every
    other byte is a zero and nothing matches); anything else is returned unchanged."""
    flavour = _utf16_text(data)
    if flavour:
        return data[:len(data) // 2 * 2].decode(flavour, "ignore").encode("utf-8")
    return data


UTF16_MARKS = (b"\xff\xfe", b"\xfe\xff")   # the byte-order marks: little-endian, big-endian


def read_utf16(data):
    """Bytes that are UTF-16 text, as UTF-8; None for anything else (Step 44). For what a decoder gives:
    the hex of a PDF's text string, the base64 of PowerShell's -EncodedCommand. The rule is the one a
    whole file is judged by (_utf16_text): a byte-order mark, or a zero on the same side of most pairs.

    Most decoded results aren't UTF-16, so the zero bytes are counted first: without a mark, at least
    6 in 10 of the pairs _utf16_text looks at hold a zero, so fewer than 3 zeros in 10 bytes can't be."""
    end = min(len(data), 4096) // 2 * 2   # the whole pairs _utf16_text looks at
    if not data.startswith(UTF16_MARKS) and data.count(0, 0, end) * 10 < end * 3:
        return None
    flavour = _utf16_text(data)
    return data[:len(data) // 2 * 2].decode(flavour, "ignore").encode("utf-8") if flavour else None


def _special(data):
    """Types whose signature needs more than one fixed run of bytes."""
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if data[:2] == b"BM" and data[6:10] == b"\x00\x00\x00\x00" and len(data) >= 26:
        return "bmp"   # "BM" alone is too short to trust; a real BMP also has four zero bytes here
    if data[:2] == b"MZ" and len(data) >= 64:
        header_at = int.from_bytes(data[60:64], "little")   # a Windows program says where its "PE" header is
        if data[header_at:header_at + 4] == b"PE\x00\x00":
            return "exe"
    return None


def _fat(data):
    """"FAT12/FAT16/FAT32 file system" when the data starts with a FAT boot sector, else None.

    The boot sector's table of numbers (the BPB) must make sense, and it must name itself FAT.
    Which FAT it is goes by the number of clusters, the way Microsoft's own specification decides."""
    if data[0] not in (0xEB, 0xE9) or (data[0] == 0xEB and data[2] != 0x90):   # a jump over the table
        return None
    per_sector, per_cluster, reserved, copies, roots, total16, media, per_fat16 = struct.unpack_from("<HBHBHHBH", data, 11)
    if (per_sector not in (512, 1024, 2048, 4096) or per_cluster not in (1, 2, 4, 8, 16, 32, 64, 128) or not reserved
            or copies not in (1, 2) or media < 0xF0 or not (data[54:57] == b"FAT" or data[82:87] == b"FAT32")):
        return None
    per_fat = per_fat16 or struct.unpack_from("<I", data, 36)[0]
    total = total16 or struct.unpack_from("<I", data, 32)[0]
    clusters = (total - reserved - copies * per_fat - (roots * 32 + per_sector - 1) // per_sector) // per_cluster
    if not per_fat or clusters <= 0:
        return None
    return f"FAT{12 if clusters < 4085 else 16 if clusters < 65525 else 32} file system"


def _ext(data):
    """"ext2/ext3/ext4 file system" when an ext superblock sits 1,024 bytes in, else None. Its magic
    number is only 2 bytes, so the counts around it must make sense too."""
    if data[1080:1082] != b"\x53\xef" or len(data) < 2048:
        return None
    inodes, blocks = struct.unpack_from("<II", data, 1024)
    log_block, per_group = struct.unpack_from("<I", data, 1048)[0], struct.unpack_from("<I", data, 1064)[0]
    revision = struct.unpack_from("<I", data, 1100)[0]
    if not inodes or not blocks or log_block > 6 or not per_group or revision > 1:
        return None
    compat, incompat = struct.unpack_from("<II", data, 1116)
    if incompat & (0x40 | 0x80 | 0x200):   # extents, 64-bit, flexible groups: only ext4 has them
        return "ext4 file system"
    return "ext3 file system" if compat & 0x4 else "ext2 file system"   # 0x4: it keeps a journal


def _mbr(data):
    """Whether sector 0 is a DOS (MBR) partition table: the boot signature, and four entries that each
    look like a partition or are empty, at least one partition, starting inside the image."""
    if len(data) < 1024 or data[510:512] != b"\x55\xaa":
        return False
    used = 0
    for slot in range(4):
        entry = data[446 + 16 * slot:446 + 16 * (slot + 1)]
        status, kind = entry[0], entry[4]
        start, sectors = struct.unpack_from("<II", entry, 8)
        if kind == 0:
            if any(entry):
                return False
            continue
        if status not in (0x00, 0x80) or not start or not sectors:
            return False
        used += start * 512 < len(data)
    return used > 0


def _disk(data):
    """The description of a disk image (a partition table) or a file system, else None. The type key
    is "disk" for them all: one check reads them, through Sleuth Kit (Step 28)."""
    if len(data) < 512:
        return None
    if data[510:512] == b"\x55\xaa":   # a boot sector: file systems that name themselves in it
        if data[3:11] == b"NTFS    ":
            return "NTFS file system"
        if data[3:11] == b"EXFAT   ":
            return "exFAT file system"
        fat = _fat(data)
        if fat:
            return fat
    ext = _ext(data)
    if ext:
        return ext
    if data[1024:1026] in (b"H+", b"HX") and data[1026:1028] in (b"\x00\x04", b"\x00\x05"):
        return "HFS+ file system"
    if data[32769:32774] == b"CD001" and data[32768] in (0, 1, 2, 3, 255):
        return "ISO 9660 CD image"
    if data[512:520] == b"EFI PART" or data[4096:4104] == b"EFI PART":   # 512-byte or 4,096-byte sectors
        return "disk image (GPT partition table)"
    if _mbr(data):
        return "disk image (DOS partition table)"
    return None


def identify(data):
    """Return (key, description) for what the data really is."""
    for offset, signature, key, description in SIGNATURES:
        if data[offset:offset + len(signature)] == signature:
            return key, description
    key = _special(data)
    if key:
        return key, DESCRIPTIONS[key]
    disk = _disk(data)
    if disk:
        return "disk", disk
    if not data:
        return "unknown", "empty file"
    if _utf16_text(data):
        return "text", "text (UTF-16)"
    if _is_ascii_text(data):
        return "text", "text"
    if _is_utf8_text(data):
        return "text", "text (UTF-8)"
    return "unknown", "unknown data"


def type_for_extension(name):
    """The type a file's name claims, from its extension, or None if the extension says nothing."""
    extension = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    for key, extensions in EXTENSIONS.items():
        if extension in extensions:
            return key
    return None
