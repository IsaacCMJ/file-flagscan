"""File type from the first bytes (the "magic bytes"). The file's name plays no part."""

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
}
DESCRIPTIONS = {key: description for _, _, key, description in SIGNATURES}
DESCRIPTIONS.update({"bmp": "BMP image", "wav": "WAV audio", "exe": "Windows program", "text": "text"})

_READABLE = bytes(range(32, 127)) + b"\t\n\r"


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


def identify(data):
    """Return (key, description) for what the data really is."""
    for offset, signature, key, description in SIGNATURES:
        if data[offset:offset + len(signature)] == signature:
            return key, description
    key = _special(data)
    if key:
        return key, DESCRIPTIONS[key]
    if not data:
        return "unknown", "empty file"
    start = data[:4096]
    unreadable = len(start.translate(None, _READABLE))  # deletes the readable bytes; the rest is unreadable
    if unreadable / len(start) <= 0.05:
        return "text", "text"
    return "unknown", "unknown data"


def type_for_extension(name):
    """The type a file's name claims, from its extension, or None if the extension says nothing."""
    extension = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    for key, extensions in EXTENSIONS.items():
        if extension in extensions:
            return key
    return None
