"""File type from the first bytes (the "magic bytes"), and the next actions for that type."""
from .model import Finding, Kind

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


def file_type_findings(target, next_actions):
    """The file's real type as a note, then the next actions the config lists for that type."""
    key, description = identify(target.data)
    findings = [Finding(Kind.NOTE, description, check="file_type")]
    for action in next_actions.get(key, []):
        # replace, not str.format: an action may contain braces of its own
        findings.append(Finding(Kind.NEXT, action.replace("{file}", target.name), check="file_type"))
    return findings
