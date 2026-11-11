"""File type from the first bytes (the "magic bytes"). The file's name plays no part."""

# (the bytes a file of this type starts with, the type's key in flagscan.toml, how the report names it)
# To recognise a new type, add a line here and a matching list under [next_actions] in flagscan.toml.
SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image"),
    (b"\xff\xd8\xff", "jpg", "JPEG image"),
    (b"PK\x03\x04", "zip", "ZIP archive"),
    (b"%PDF-", "pdf", "PDF document"),
]

_READABLE = bytes(range(32, 127)) + b"\t\n\r"


def identify(data):
    """Return (key, description) for what the data really is. The file's name plays no part."""
    for signature, key, description in SIGNATURES:
        if data.startswith(signature):
            return key, description
    if not data:
        return "unknown", "empty file"
    start = data[:4096]
    unreadable = len(start.translate(None, _READABLE))  # deletes the readable bytes; the rest is unreadable
    if unreadable / len(start) <= 0.05:
        return "text", "text"
    return "unknown", "unknown data"

