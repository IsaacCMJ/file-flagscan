#!/usr/bin/env python3
"""Builds the sample challenge files, each with a known answer.

    python make_samples.py          writes them into samples/

Every sample is listed once, in SAMPLES, together with what the tool must say about it.
The tests read the same list, so a sample and its expected result can't drift apart.
All sample flags use the prefix "sample".
"""
import io
import random
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

PREFIX = "sample"
SAMPLES_DIR = Path(__file__).resolve().parent / "samples"

_noise = random.Random(2026)  # a fixed seed: the "random" bytes are the same on every run


def noise(count):
    """Random-looking bytes that can never contain a flag by accident (no '{')."""
    return bytes(b for b in _noise.randbytes(count * 2) if b != ord("{"))[:count]


def _zip_bytes():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(zipfile.ZipInfo("hello.txt", date_time=(2026, 1, 1, 0, 0, 0)), "hello")
    return buffer.getvalue()


@dataclass
class Sample:
    name: str                 # file name inside samples/
    data: bytes               # what the file contains
    type: str                 # what the tool must call it
    flags: list = field(default_factory=list)   # the flags it must report, in order
    about: str = ""           # the trick this sample exists to test


SAMPLES = [
    Sample("plain_flag.txt", b"The flag is sample{plain_sight} and that's all.\n", "text",
           ["sample{plain_sight}"], "a flag in plain text"),
    Sample("binary_flag.dat", noise(400) + b"sample{inside_binary}" + noise(400), "unknown data",
           ["sample{inside_binary}"], "a flag in the middle of binary data"),
    Sample("upper_prefix.txt", b"SAMPLE{Upper_Case_Prefix}\n", "text",
           ["SAMPLE{Upper_Case_Prefix}"], "the prefix in capitals still matches"),
    Sample("two_flags.txt", b"first sample{one} then sample{two}\n", "text",
           ["sample{one}", "sample{two}"], "two different flags in one file"),
    Sample("repeated_flag.txt", b"sample{again} sample{again} sample{again}\n", "text",
           ["sample{again}"], "the same flag three times is reported once"),
    Sample("almost_flags.txt", b"sample{has space} sample{} sample{never closed sample\n", "text",
           [], "things that look nearly like flags but aren't"),
    Sample("noise.dat", noise(20000), "unknown data", [], "random bytes give no flag"),
    Sample("picture.png", b"\x89PNG\r\n\x1a\n" + noise(300), "PNG image", [], "PNG signature"),
    Sample("photo.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + noise(300), "JPEG image", [], "JPEG signature"),
    Sample("bundle.zip", _zip_bytes(), "ZIP archive", [], "zip signature"),
    Sample("paper.pdf", b"%PDF-1.4\n" + noise(300), "PDF document", [], "PDF signature"),
    Sample("png_named.txt", b"\x89PNG\r\n\x1a\n" + noise(300), "PNG image", [],
           "a PNG with a .txt name: the first bytes decide, not the name"),
    Sample("empty.dat", b"", "empty file", [], "a file with nothing in it"),
]


def build(folder=SAMPLES_DIR):
    """Write every sample into the folder and return the folder."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    for sample in SAMPLES:
        (folder / sample.name).write_bytes(sample.data)
    return folder


if __name__ == "__main__":
    target = build(sys.argv[1] if len(sys.argv) > 1 else SAMPLES_DIR)
    print(f"{len(SAMPLES)} samples written to {target}")
