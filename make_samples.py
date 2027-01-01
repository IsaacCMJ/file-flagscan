#!/usr/bin/env python3
"""Builds the sample challenge files, each with a known answer.

    python make_samples.py              writes them into samples/
    python make_samples.py --steghide   makes the steghide samples in stored_samples/ again
    python make_samples.py --disk       makes the ext4 file systems in stored_samples/ again
    python make_samples.py --dumps      makes dumped.zip and its dumps in stored_samples/ again

Every sample is listed once, in SAMPLES, together with what the tool must say about it.
The tests read the same list, so a sample and its expected result can't drift apart.
All sample flags use the prefix "sample".
"""
import base64
import bz2
import gzip
import hashlib
import io
import ipaddress
import lzma
import math
import random
import struct
import sys
import tarfile
import wave
import zipfile
import zlib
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
    how: str = ""             # if set, the "via ..." the report must show for the flag
    readable: list = field(default_factory=list)   # the readable messages it must show, best first
    inside: dict = field(default_factory=dict)     # {name of something found inside it: the flags that must show there}
    needs: str = ""           # a library or program the tool needs to get the right answer: "Pillow", "steghide"
    profile: str = "quick"    # "full": its flags are only found with --profile full, and a quick scan finds none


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


def text_sample(name, flag, encoded, about, how, before=b"", after=b"\n"):
    """A text file holding one encoded flag, optionally with ordinary writing around it."""
    return Sample(name, before + encoded + after, "text", [flag], about, how)


# Step 9: one layer of encoding
SAMPLES += [
    text_sample("base64.txt", "sample{one_layer_base64}", base64.b64encode(b"sample{one_layer_base64}"),
                "base64 as the whole file", "base64"),
    text_sample("base64_no_padding.txt", "sample{padding_cut}", base64.b64encode(b"sample{padding_cut}").rstrip(b"="),
                "base64 with its = padding cut off", "base64"),
    text_sample("base64_in_a_sentence.txt", "sample{inside_a_sentence}", base64.b64encode(b"sample{inside_a_sentence}"),
                "base64 as one word inside ordinary writing", "base64", before=b"The password you want is ", after=b" ok?\n"),
    text_sample("base32.txt", "sample{base32_here}", base64.b32encode(b"sample{base32_here}"),
                "base32", "base32"),
    text_sample("hex_line.txt", "sample{hex_on_its_own_line}", b"sample{hex_on_its_own_line}".hex().encode(),
                "hex on one line of a longer note", "hex", before=b"Intercepted message follows.\n", after=b"\nEnd of message.\n"),
    text_sample("hex_spaced.txt", "sample{spaced_hex}", b"sample{spaced_hex}".hex(" ").encode(),
                "hex written as pairs with spaces", "hex"),
    text_sample("binary.txt", "sample{ones_and_zeros}", " ".join(f"{b:08b}" for b in b"sample{ones_and_zeros}").encode(),
                "binary, eight bits per character", "binary"),
    text_sample("decimal.txt", "sample{char_codes}", " ".join(str(b) for b in b"sample{char_codes}").encode(),
                "decimal character codes", "decimal"),
    text_sample("url.txt", "sample{percent_encoded}", "".join(f"%{b:02x}" for b in b"sample{percent_encoded}").encode(),
                "URL (percent) encoding", "url"),
    Sample("ordinary_writing.txt", b"Meeting notes: the deadline moved to Friday, and nobody should panic about it.\n"
           b"Remember to bring 12 chairs, 3 tables and the long extension cable from room 204.\n", "text", [],
           "plain writing must not decode into a flag"),
]


def layers(data, count):
    """base64 applied `count` times."""
    for _ in range(count):
        data = base64.b64encode(data)
    return data


# Step 10: stacked layers
SAMPLES += [
    text_sample("two_layers.txt", "sample{hex_inside_base64}", base64.b64encode(b"sample{hex_inside_base64}".hex().encode()),
                "base64 of hex", "base64 -> hex"),
    text_sample("three_layers.txt", "sample{three_deep}",
                base64.b32encode(base64.b64encode(b"sample{three_deep}".hex().encode())),
                "base32 of base64 of hex", "base32 -> base64 -> hex"),
    text_sample("six_layers.txt", "sample{six_times}", layers(b"sample{six_times}", 6),
                "base64 six times over, exactly the chain limit", " -> ".join(["base64"] * 6)),
    Sample("eight_layers.txt", layers(b"sample{eight_times}", 8) + b"\n", "text", [],
           "base64 eight times: past the default chain limit of 6, so not found until 'chain' is raised"),
]


def caesar(data, shift):
    """Move every letter `shift` places along the alphabet (rot13 is shift 13)."""
    moved = bytearray()
    for byte in data:
        if 97 <= byte <= 122:
            byte = (byte - 97 + shift) % 26 + 97
        elif 65 <= byte <= 90:
            byte = (byte - 65 + shift) % 26 + 65
        moved.append(byte)
    return bytes(moved)


def rot47(data):
    return bytes((b - 33 + 47) % 94 + 33 if 33 <= b <= 126 else b for b in data)


def atbash(data):
    return bytes(219 - b if 97 <= b <= 122 else 155 - b if 65 <= b <= 90 else b for b in data)


# Step 11: brute decoders
SAMPLES += [
    text_sample("rot13.txt", "sample{Rot_Thirteen}", caesar(b"sample{Rot_Thirteen}", 13),
                "rot13, capitals kept", "rot13"),
    text_sample("caesar_shift_3.txt", "sample{shifted_by_three}", caesar(b"sample{shifted_by_three}", 3),
                "a Caesar shift of 3 is undone by a shift of 23", "rot23",
                before=b"Wkh iodj lv ", after=b"\n"),
    text_sample("rot13_then_base64.txt", "sample{rot_inside_base64}",
                base64.b64encode(caesar(b"sample{rot_inside_base64}", 13)),
                "base64 of rot13 text", "base64 -> rot13"),
    text_sample("reversed_base64.txt", "sample{written_backwards}",
                base64.b64encode(b"sample{written_backwards}")[::-1],
                "base64 written backwards", "reverse -> base64"),
    text_sample("reversed.txt", "sample{mirror}", b"sample{mirror}"[::-1],
                "the flag simply written backwards", "reverse"),
    text_sample("atbash.txt", "sample{alphabet_backwards}", atbash(b"sample{alphabet_backwards}"),
                "atbash: a becomes z", "atbash"),
    text_sample("rot47.txt", "sample{r0t_47!}", rot47(b"sample{r0t_47!}"),
                "rot47 moves digits and punctuation too", "rot47"),
]


def xor(data, key):
    return bytes(byte ^ key[i % len(key)] for i, byte in enumerate(data))


# Step 12: XOR
SAMPLES += [
    text_sample("xor_one_byte_hex.txt", "sample{one_byte_key}", xor(b"sample{one_byte_key}", b"\x5a").hex().encode(),
                "XOR with a single-byte key, given as hex", "hex -> xor key 0x5a"),
    text_sample("xor_key_base64.txt", "sample{repeating_key}", base64.b64encode(xor(b"sample{repeating_key}", b"KEY")),
                "XOR with the repeating key KEY, given as base64", "base64 -> xor key 'KEY'"),
    text_sample("xor_six_byte_key.txt", "sample{longest_key_found}",
                xor(b"sample{longest_key_found}", b"SECRET").hex().encode(),
                "a 6-byte key: the longest one the 7 known bytes of 'sample{' can prove", "hex -> xor key 'SECRET'"),
    Sample("xor_seven_byte_key.txt", xor(b"sample{key_too_long}", b"SECRETS").hex().encode() + b"\n", "text", [],
           "a 7-byte key leaves no byte of proof, so it is not recovered"),
    Sample("xor_raw.dat", xor(b"sample{raw_xored_file}", b"\xa7"), "unknown data", ["sample{raw_xored_file}"],
           "the XORed bytes handed over as a file, not as hex", "xor key 0xa7"),
]


def morse(text):
    from toolkit.decoding import MORSE
    codes = {letter: code for code, letter in MORSE.items()}
    return " / ".join(" ".join(codes[char] for char in word) for word in text.upper().split()).encode()


# Step 13: readable results (decoded messages that hold no flag)
SAMPLES += [
    Sample("morse_message.txt", morse("the password is butterfly") + b"\n", "text", [],
           "a morse message with no flag in it", readable=["THE PASSWORD IS BUTTERFLY"]),
    Sample("rot13_sentence.txt", caesar(b"The secret meeting is at noon by the old bridge", 13) + b"\n", "text", [],
           "a rot13 sentence: 24 of the 25 shifts are gibberish and must not be shown",
           readable=["The secret meeting is at noon by the old bridge"]),
    Sample("base64_hint.txt", b"Note left on the desk:\n" + base64.b64encode(b"look inside the second file for the key") + b"\n",
           "text", [], "a base64 hint on one line of a note", readable=["look inside the second file for the key"]),
    Sample("decoy_and_hint.txt", b"sample{this_one_is_a_decoy}\n" + base64.b64encode(b"that flag is not the answer, the key is hidden") + b"\n",
           "text", ["sample{this_one_is_a_decoy}"], "a flag in plain sight plus a decoded hint: both must be shown",
           readable=["that flag is not the answer, the key is hidden"]),
    Sample("leet_hint.txt", base64.b64encode(b"th3 p@ssw0rd 1s h1dd3n 1ns1d3 th3 f1l3") + b"\n", "text", [],
           "a hint written with digits and symbols for letters (0 for o, 1 for i or l, @ for a)",
           readable=["th3 p@ssw0rd 1s h1dd3n 1ns1d3 th3 f1l3"]),
]


def _tar_bytes():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo("hello.txt")
        info.size = 5
        archive.addfile(info, io.BytesIO(b"hello"))
    return buffer.getvalue()


# the start of a real PNG: the 8 magic bytes, then the IHDR chunk (length, name, 13 bytes of size info, checksum)
PNG_START = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\x0dIHDR" + b"\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00" + b"\x90\x91\x68\x36"
JPEG_START = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00"

# Step 14: more file types, wrong extensions, broken headers
SAMPLES += [
    Sample("anim.gif", b"GIF89a" + noise(200), "GIF image", [], "GIF signature"),
    Sample("bitmap.bmp", b"BM" + (150).to_bytes(4, "little") + bytes(4) + noise(140), "BMP image", [], "BMP signature"),
    Sample("notes.gz", gzip.compress(b"hello", mtime=0), "gzip archive", [], "gzip signature"),
    Sample("notes.bz2", bz2.compress(b"hello"), "bzip2 archive", [], "bzip2 signature"),
    Sample("pack.7z", b"7z\xbc\xaf\x27\x1c" + noise(200), "7-Zip archive", [], "7-Zip signature"),
    Sample("pack.rar", b"Rar!\x1a\x07\x00" + noise(200), "RAR archive", [], "RAR signature"),
    Sample("pack.tar", _tar_bytes(), "tar archive", [], "tar: its signature sits at byte 257, not at the start"),
    Sample("program.elf", b"\x7fELF" + noise(200), "Linux program (ELF)", [], "ELF signature"),
    Sample("program.exe", b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\x00\x00" + noise(200),
           "Windows program", [], "a Windows program: MZ at the start plus PE where its header says"),
    Sample("sound.wav", b"RIFF" + (236).to_bytes(4, "little") + b"WAVE" + noise(200), "WAV audio", [], "WAV signature"),
    Sample("song.mp3", b"ID3\x03\x00" + noise(200), "MP3 audio", [], "MP3 with an ID3 tag"),
    Sample("capture.pcap", b"\xd4\xc3\xb2\xa1" + noise(200), "network capture (pcap)", [], "pcap signature"),
    Sample("data.sqlite", b"SQLite format 3\x00" + noise(200), "SQLite database", [], "SQLite signature"),
    Sample("text_named.png", b"this is only text, whatever the name says\n", "text", [],
           "text with a .png name: a wrong extension the other way round"),
    Sample("broken_header.png", b"\x00\x00\x00\x00" + PNG_START[4:] + noise(200), "unknown data", [],
           "a PNG whose first 4 bytes were zeroed: IHDR at byte 12 still gives it away"),
    Sample("broken_header.jpg", b"\x00\x00\x00\x00" + JPEG_START[4:] + noise(200), "unknown data", [],
           "a JPEG whose first 4 bytes were zeroed: JFIF at byte 6 still gives it away"),
]


def unreadable(count):
    """Bytes with no readable run in them at all, so a sample's strings are exactly the ones put there."""
    return bytes(_noise.choice(range(128, 256)) for _ in range(count))


def binary_with(*texts):
    """A binary file: unreadable bytes with the given pieces of text scattered through it."""
    data = unreadable(300)
    for text in texts:
        data += text + b"\x00" + unreadable(200)
    return data


# Step 15: strings inside binary files
SAMPLES += [
    Sample("strings_base64.dat", binary_with(b"version 1.0.4", b"token=" + base64.b64encode(b"sample{base64_in_a_binary}")),
           "unknown data", ["sample{base64_in_a_binary}"], "a base64 flag inside a binary file", "base64"),
    Sample("strings_utf16.dat", binary_with("the flag is sample{wide_text}".encode("utf-16-le")),
           "unknown data", ["sample{wide_text}"],
           "a flag stored as UTF-16, with a zero byte after every character", "utf-16"),
    Sample("strings_utf16_base64.dat", binary_with(base64.b64encode(b"sample{wide_and_encoded}").decode().encode("utf-16-le")),
           "unknown data", ["sample{wide_and_encoded}"], "base64 stored as UTF-16", "utf-16 -> base64"),
    Sample("strings_rot13.dat", binary_with(b"build 20261111", caesar(b"sample{rotated_in_a_binary}", 13)),
           "unknown data", ["sample{rotated_in_a_binary}"],
           "a rot13 flag inside a binary: found because every string goes through the decoders", "rot13"),
    Sample("strings_keywords.dat", binary_with(b"password=hunter2", b"libc.so.6", b"hint: look at the pixels"),
           "unknown data", [], "strings that mention CTF words are listed with their position"),
    Sample("strings_hint.dat", binary_with(base64.b64encode(b"the key is hidden in the second file")),
           "unknown data", [], "a base64 hint inside a binary", readable=["the key is hidden in the second file"]),
]


def _png_chunk(name, body):
    return struct.pack(">I", len(body)) + name + body + struct.pack(">I", zlib.crc32(name + body))


def png_bytes(width=16, height=16, extra=b""):
    """A small but complete PNG: the 8 magic bytes, then the IHDR, IDAT and IEND chunks.
    `extra` is any further chunks (made with _png_chunk) to put between IHDR and IDAT."""
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)       # 8 bits per colour, RGB
    rows = b"".join(b"\x00" + bytes([40, 90, 160]) * width for _ in range(height))   # one plain colour
    return (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", header) + extra
            + _png_chunk(b"IDAT", zlib.compress(rows)) + _png_chunk(b"IEND", b""))


def jpeg_bytes():
    """The skeleton of a JPEG: start marker, JFIF header, one table, the image data, and the FF D9 end marker."""
    return (b"\xff\xd8" + b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
            + b"\xff\xdb\x00\x43\x00" + bytes([16]) * 64
            + b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00" + bytes(range(128, 200))
            + b"\xff\xd9")


def pdf_bytes():
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"


def zip_bytes(members, compression=zipfile.ZIP_STORED):
    """A zip holding the given {name: bytes}. Stored (not compressed) unless asked otherwise."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, data in members.items():
            archive.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data, compression)
    return buffer.getvalue()


# Step 16: files inside files, and data after a file's end
SAMPLES += [
    Sample("zip_after_png.png", png_bytes() + zip_bytes({"inside.txt": b"well done: sample{zip_stuck_on_a_png} " * 4},
                                                         zipfile.ZIP_DEFLATED), "PNG image", [],
           "a compressed zip stuck on after the end of a PNG: the flag only shows once the zip is opened",
           inside={"inside.txt": ["sample{zip_stuck_on_a_png}"]}),
    Sample("text_after_png.png", png_bytes() + b"sample{after_the_png_end}", "PNG image", ["sample{after_the_png_end}"],
           "a flag written after the PNG's IEND chunk"),
    Sample("hint_after_jpeg.jpg", jpeg_bytes() + base64.b64encode(b"the password is hidden in the other file"),
           "JPEG image", [], "a base64 hint after the JPEG's end marker",
           readable=["the password is hidden in the other file"]),
    Sample("text_after_pdf.pdf", pdf_bytes() + b"appended later: sample{after_pdf_eof}\n", "PDF document",
           ["sample{after_pdf_eof}"], "a flag after a PDF's %%EOF"),
    Sample("text_after_zip.zip", zip_bytes({"a.txt": b"hello"}) + b"sample{after_the_zip_end}", "ZIP archive",
           ["sample{after_the_zip_end}"], "a flag after a zip's end record"),
    Sample("png_inside.dat", unreadable(300) + png_bytes() + unreadable(100), "unknown data", [],
           "a whole PNG in the middle of other data"),
    Sample("whole.png", png_bytes(), "PNG image", [], "a complete PNG with nothing added: no warning expected"),
    Sample("whole.jpg", jpeg_bytes(), "JPEG image", [], "a complete JPEG with nothing added: no warning expected"),
]


def squeezed(text):
    """Text long and repetitive enough that compressing it really hides it from a plain search."""
    return (text + b" ") * 4


def tar_bytes(members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def lock_zip(data):
    """Mark every file in a zip as password-protected, by setting the "encrypted" bit in its
    two headers. Python can't make a truly encrypted zip, and the tool only reads the bit."""
    data = bytearray(data)
    for signature, flags_at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        start = data.find(signature)
        while start != -1:
            data[start + flags_at] |= 0x01
            start = data.find(signature, start + 4)
    return bytes(data)


def nested_zip(depth, innermost):
    """A zip in a zip in a zip..., `depth` zips deep, around one innermost text file."""
    data, name = innermost, "core.txt"
    for level in range(depth, 0, -1):
        data, name = zip_bytes({name: data}, zipfile.ZIP_DEFLATED), f"layer{level}.zip"
    return data


_commented = io.BytesIO()
with zipfile.ZipFile(_commented, "w") as _archive:
    _archive.writestr(zipfile.ZipInfo("readme.txt", date_time=(2026, 1, 1, 0, 0, 0)), "see the comment")
    _archive.comment = b"the password is hidden in the picture"

# Step 17: archives
SAMPLES += [
    Sample("flag_in.zip", zip_bytes({"readme.txt": b"nothing here", "secret/flag.txt": squeezed(b"sample{inside_a_zip}")},
                                    zipfile.ZIP_DEFLATED), "ZIP archive", [],
           "a flag in a compressed file inside a zip", inside={"flag.txt": ["sample{inside_a_zip}"], "readme.txt": []}),
    Sample("flag.txt.gz", gzip.compress(squeezed(b"sample{inside_gzip}"), mtime=0), "gzip archive", [],
           "a gzip file: one compressed file, named by dropping .gz", inside={"flag.txt": ["sample{inside_gzip}"]}),
    Sample("flag.txt.bz2", bz2.compress(squeezed(b"sample{inside_bzip2}")), "bzip2 archive", [],
           "a bzip2 file", inside={"flag.txt": ["sample{inside_bzip2}"]}),
    Sample("flag.txt.xz", lzma.compress(squeezed(b"sample{inside_xz}")), "xz archive", [],
           "an xz file", inside={"flag.txt": ["sample{inside_xz}"]}),
    Sample("flag_in.tar", tar_bytes({"notes/a.txt": b"nothing", "notes/b64.txt": base64.b64encode(b"sample{decoded_inside_a_tar}")}),
           "tar archive", ["sample{decoded_inside_a_tar}"],
           "a tar holds its files uncompressed, so the outer file's strings check already decodes this one; "
           "the file inside reports it too", "base64", inside={"b64.txt": ["sample{decoded_inside_a_tar}"]}),
    Sample("doll.tar.gz", gzip.compress(tar_bytes({"layer.zip": zip_bytes({"deep/flag.txt": squeezed(b"sample{zip_in_tar_in_gzip}")},
                                                                         zipfile.ZIP_DEFLATED)}), mtime=0),
           "gzip archive", [], "a zip in a tar in a gzip: three layers opened one after another",
           inside={"doll.tar": [], "layer.zip": [], "flag.txt": ["sample{zip_in_tar_in_gzip}"]}),
    Sample("locked.zip", lock_zip(zip_bytes({"flag.txt": b"you can't read this", "hint_is_in_the_name.txt": b"nor this"})),
           "ZIP archive", [], "a password-protected zip: names are listed, nothing is opened or guessed"),
    Sample("commented.zip", _commented.getvalue(), "ZIP archive", [], "a zip with a comment, a classic place for a hint",
           inside={"readme.txt": []}),
    Sample("five_deep.zip", nested_zip(5, squeezed(b"sample{five_zips_deep}")), "ZIP archive", [],
           "five zips inside each other", inside={"core.txt": ["sample{five_zips_deep}"]}),
]


def text_chunk(keyword, text):
    """A tEXt chunk: a keyword, a zero byte, then the text. Viewers never show it."""
    return _png_chunk(b"tEXt", keyword + b"\x00" + text)


def compressed_text_chunk(keyword, text):
    """A zTXt chunk: like tEXt, but the text is zlib-compressed, so a plain search can't see it."""
    return _png_chunk(b"zTXt", keyword + b"\x00\x00" + zlib.compress(text))


def international_text_chunk(keyword, text):
    """An iTXt chunk, uncompressed: keyword, two flag bytes, an empty language and translated keyword, the text."""
    return _png_chunk(b"iTXt", keyword + b"\x00\x00\x00\x00\x00" + text)


def with_wrong_checksum(chunk):
    return chunk[:-1] + bytes([chunk[-1] ^ 0xFF])


def png_with_edited_height(real_height=32, shown_height=16):
    """A PNG whose height was lowered in the IHDR chunk without fixing the chunk's checksum."""
    png = bytearray(png_bytes(16, real_height))
    png[20:24] = struct.pack(">I", shown_height)   # bytes 16-19 are the width, 20-23 the height
    return bytes(png)


def png_with_edited_width(real_width=24, shown_width=12):
    png = bytearray(png_bytes(real_width, 16))
    png[16:20] = struct.pack(">I", shown_width)
    return bytes(png)


def png_with_bad_checksum():
    """A PNG whose IHDR checksum was overwritten, so no width or height can fit it."""
    png = bytearray(png_bytes())
    png[29:33] = b"\x12\x34\x56\x78"
    return bytes(png)


# Step 18: PNG chunks
SAMPLES += [
    Sample("png_comment_base64.png", png_bytes(extra=text_chunk(b"Comment", base64.b64encode(b"sample{in_a_png_comment}"))),
           "PNG image", ["sample{in_a_png_comment}"], "a base64 flag in a PNG text chunk", "base64"),
    Sample("png_comment_plain.png", png_bytes(extra=text_chunk(b"Author", b"sample{plain_png_comment}")),
           "PNG image", ["sample{plain_png_comment}"], "a flag written straight into a text chunk"),
    Sample("png_compressed_text.png", png_bytes(extra=compressed_text_chunk(b"Comment", squeezed(b"sample{in_compressed_text}"))),
           "PNG image", ["sample{in_compressed_text}"],
           "a flag in a zTXt chunk: compressed, so the plain flag search can't see it", "compressed text"),
    Sample("png_itxt_hint.png", png_bytes(extra=international_text_chunk(b"Description", b"the password is in the blue pixels")),
           "PNG image", [], "a hint in an iTXt chunk is shown as it is"),
    Sample("png_made_up_chunk.png", png_bytes(extra=_png_chunk(b"seCr", zip_bytes({"hidden.txt": squeezed(b"sample{in_a_made_up_chunk}")},
                                                                                 zipfile.ZIP_DEFLATED))),
           "PNG image", [], "a zip inside a chunk whose name PNG doesn't define",
           inside={"hidden.txt": ["sample{in_a_made_up_chunk}"]}),
    Sample("png_edited_chunk.png", png_bytes(extra=with_wrong_checksum(text_chunk(b"Comment", b"this text was changed by hand"))),
           "PNG image", [], "a chunk whose checksum no longer matches: it was edited after the file was made"),
    Sample("png_edited_height.png", png_with_edited_height(), "PNG image", [],
           "the height was lowered in IHDR and the checksum left alone, hiding the bottom of the picture"),
]

# Step 19: edited size
SAMPLES += [
    Sample("png_edited_width.png", png_with_edited_width(), "PNG image", [],
           "the width was lowered instead of the height"),
    Sample("png_bad_checksum.png", png_with_bad_checksum(), "PNG image", [],
           "the IHDR checksum itself was overwritten, so no size fits it"),
]


def png_from_pixels(width, height, values, alpha=False):
    """A PNG built from raw colour values: R, G, B (and A) for each pixel, row by row from the top.

    Each row is stored with a 0 in front of it, which tells a PNG reader "this row is stored
    as it is" (no filter). Real PNG writers pick cleverer filters to compress better.
    """
    channels = 4 if alpha else 3
    header = struct.pack(">IIBBBBB", width, height, 8, 6 if alpha else 2, 0, 0, 0)   # colour type 6 = RGBA, 2 = RGB
    stride = width * channels
    rows = b"".join(b"\x00" + bytes(values[row * stride:(row + 1) * stride]) for row in range(height))
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", header) + _png_chunk(b"IDAT", zlib.compress(rows)) + _png_chunk(b"IEND", b"")


def bmp_from_pixels(width, height, values):
    """A 24-bit BMP from raw R, G, B values given row by row from the top.

    A BMP is stored the other way up (the bottom row first) and each pixel as blue, green, red,
    with every row padded to a multiple of 4 bytes. Pillow undoes all of that when it reads one.
    """
    stride = width * 3
    padding = b"\x00" * (-stride % 4)
    rows = []
    for row in range(height - 1, -1, -1):
        line = values[row * stride:(row + 1) * stride]
        rows.append(b"".join(bytes([line[i + 2], line[i + 1], line[i]]) for i in range(0, stride, 3)) + padding)
    pixel_data = b"".join(rows)
    info = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pixel_data), 2835, 2835, 0, 0)
    header = b"BM" + struct.pack("<IHHI", 14 + len(info) + len(pixel_data), 0, 0, 14 + len(info))
    return header + info + pixel_data


def hide_in_last_bits(values, message, channels=3, use=(0, 1, 2), order="msb"):
    """Hide a message in the last bit of the colour values, the way LSB tools do.

    `values` are the colour values of every pixel in turn (R, G, B, R, G, B, ...), `channels`
    is how many values each pixel has, and `use` says which of them carry bits: (0, 1, 2) is
    red, green and blue, (2,) is blue alone, (3,) is alpha.
    """
    values = bytearray(values)
    bits = "".join(f"{byte:08b}" if order == "msb" else f"{byte:08b}"[::-1] for byte in message)
    places = [i for i in range(len(values)) if i % channels in use]
    if len(bits) > len(places):
        raise ValueError(f"the message needs {len(bits)} bits but the picture only has {len(places)}")
    for place, bit in zip(places, bits):
        values[place] = (values[place] & 0b11111110) | int(bit)   # keep the first 7 bits, set the last one
    return bytes(values)


def busy_pixels(width, height, channels=3):
    """Colour values with no pattern, like a photo, so the last bits are noise until something is hidden."""
    return _noise.randbytes(width * height * channels)


LSB_FLAG = b"sample{hidden_in_the_last_bits}\x00"   # hiding tools often end a message with a zero byte


# Step 20: pixel bits (LSB). Pillow is needed to read them, so each sample says so.
SAMPLES += [
    Sample("lsb_rgb.png", png_from_pixels(32, 32, hide_in_last_bits(busy_pixels(32, 32), LSB_FLAG)),
           "PNG image", ["sample{hidden_in_the_last_bits}"], "a flag in the last bits of red, green and blue",
           "least significant bits", needs="Pillow"),
    Sample("lsb_blue_only.png", png_from_pixels(32, 32, hide_in_last_bits(busy_pixels(32, 32), b"sample{only_blue}\x00", use=(2,))),
           "PNG image", ["sample{only_blue}"], "a flag in the last bit of the blue values alone",
           "least significant bits", needs="Pillow"),
    Sample("lsb_reversed_bits.png",
           png_from_pixels(32, 32, hide_in_last_bits(busy_pixels(32, 32), b"sample{bits_backwards}\x00", order="lsb")),
           "PNG image", ["sample{bits_backwards}"], "bits packed LSB-first: each byte's bits in reverse",
           "least significant bits", needs="Pillow"),
    Sample("lsb_alpha.png",
           png_from_pixels(32, 32, hide_in_last_bits(busy_pixels(32, 32, 4), b"sample{in_the_alpha}\x00", channels=4, use=(3,)),
                           alpha=True),
           "PNG image", ["sample{in_the_alpha}"], "a flag in the alpha (transparency) values",
           "least significant bits", needs="Pillow"),
    Sample("lsb_base64.png",
           png_from_pixels(32, 32, hide_in_last_bits(busy_pixels(32, 32), base64.b64encode(b"sample{encoded_then_hidden}") + b"\x00")),
           "PNG image", ["sample{encoded_then_hidden}"], "base64 hidden in the pixel bits: the decoders finish the job",
           "least significant bits -> base64", needs="Pillow"),
    Sample("lsb_hint.png",
           png_from_pixels(32, 32, hide_in_last_bits(busy_pixels(32, 32), b"the password is in the second file\x00")),
           "PNG image", [], "a hint hidden in the pixel bits: shown as text", needs="Pillow"),
    Sample("lsb_zip.png",
           png_from_pixels(32, 32, hide_in_last_bits(busy_pixels(32, 32),
                                                     zip_bytes({"flag.txt": squeezed(b"sample{zip_in_the_pixels}")},
                                                               zipfile.ZIP_DEFLATED))),
           "PNG image", [], "a whole zip hidden in the pixel bits", needs="Pillow",
           inside={"lsb_zip.lsb_RGB_msb.zip": [], "flag.txt": ["sample{zip_in_the_pixels}"]}),
    Sample("lsb_in.bmp", bmp_from_pixels(32, 32, hide_in_last_bits(busy_pixels(32, 32), b"sample{bitmap_bits}\x00")),
           "BMP image", ["sample{bitmap_bits}"], "a flag in the last bits of a BMP (stored bottom row first, BGR)",
           "least significant bits", needs="Pillow"),
    Sample("lsb_nothing.png", png_from_pixels(32, 32, busy_pixels(32, 32)), "PNG image", [],
           "a busy picture with nothing hidden: no flag and no text expected", needs="Pillow"),
]


# A 5 x 7 pixel font with just the letters needed to write FLAG into a bit plane.
GLYPHS = {
    "F": ["#####", "#....", "#....", "####.", "#....", "#....", "#...."],
    "L": ["#....", "#....", "#....", "#....", "#....", "#....", "#####"],
    "A": [".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"],
    "G": [".###.", "#...#", "#....", "#.###", "#...#", "#...#", ".###."],
}


def word_mask(word, width, height, scale=2, left=4, top=5):
    """A picture of a word as 0s and 1s, row by row from the top: 1 where the letters are."""
    mask = [[0] * width for _ in range(height)]
    x = left
    for letter in word:
        for row, line in enumerate(GLYPHS[letter]):
            for column, cell in enumerate(line):
                if cell == "#":
                    for dy in range(scale):
                        for dx in range(scale):
                            mask[top + row * scale + dy][x + column * scale + dx] = 1
        x += 5 * scale + 2
    return [bit for row in mask for bit in row]


def draw_in_bit(values, mask, channels=3, channel=0, bit=0):
    """Draw the mask into one bit of one channel: that bit becomes 1 inside the drawing and 0
    outside it. Each colour value changes by at most 1 (for bit 0), so the picture looks the same."""
    values = bytearray(values)
    for pixel, on in enumerate(mask):
        place = pixel * channels + channel
        values[place] = (values[place] & ~(1 << bit) & 0xFF) | (on << bit)
    return bytes(values)


def opaque(rgb):
    """Red, green, blue values with a fully opaque alpha value (255) added to every pixel."""
    return b"".join(rgb[i:i + 3] + b"\xff" for i in range(0, len(rgb), 3))


def flat_pixels(width, height):
    """A flat-colour picture, like a logo: the left half one red, the right half one blue."""
    row = bytes([200, 40, 40]) * (width // 2) + bytes([30, 30, 200]) * (width - width // 2)
    return row * height


FLAG_MASK = word_mask("FLAG", 64, 24)

# Step 21: bit planes as pictures
SAMPLES += [
    Sample("plane_drawing.png", png_from_pixels(64, 24, draw_in_bit(busy_pixels(64, 24), FLAG_MASK)), "PNG image", [],
           "the word FLAG drawn into red bit 0 of a busy picture: invisible, but plain in that plane", needs="Pillow"),
    Sample("plane_alpha_drawing.png",
           png_from_pixels(64, 24, draw_in_bit(opaque(busy_pixels(64, 24)), FLAG_MASK, channels=4, channel=3), alpha=True),
           "PNG image", [], "FLAG drawn into alpha bit 0 of an opaque picture: alpha is 254 or 255, nothing else",
           needs="Pillow"),
    Sample("plane_flat.png", png_from_pixels(64, 24, flat_pixels(64, 24)), "PNG image", [],
           "a flat two-colour picture: smooth planes everywhere, and no drawing to report", needs="Pillow"),
]


def pixel_visits(width, height, columns_first=False, from_right=False, from_bottom=False):
    """The pixel numbers (0 is the top-left pixel, counting row by row) in the order a hider visits them."""
    xs = range(width - 1, -1, -1) if from_right else range(width)
    ys = range(height - 1, -1, -1) if from_bottom else range(height)
    if columns_first:
        return [y * width + x for x in xs for y in ys]
    return [y * width + x for y in ys for x in xs]


def hide_in_low_bits(values, width, height, message, bits=1, order="RGB", layout="RGB", packing="msb",
                     columns_first=False, from_right=False, from_bottom=False):
    """Hide a message the way the wider LSB tools can (Step 22): in the lowest `bits` bits of each
    colour value, the highest of them first, with the channels taken in `order` and the pixels
    visited in a chosen direction. Written bit by bit, so it shares nothing with the tool's reader.

    `values` are the colour values of every pixel, row by row from the top-left, in the picture's
    own channel layout (`layout`, "RGB" or "RGBA").
    """
    values = bytearray(values)
    stream = "".join(f"{byte:08b}" if packing == "msb" else f"{byte:08b}"[::-1] for byte in message)
    places = [(pixel * len(layout) + layout.index(channel), bit)
              for pixel in pixel_visits(width, height, columns_first, from_right, from_bottom)
              for channel in order
              for bit in range(bits - 1, -1, -1)]
    if len(stream) > len(places):
        raise ValueError(f"the message needs {len(stream)} bits but the picture only has {len(places)}")
    for (place, bit), value in zip(places, stream):
        values[place] = (values[place] & ~(1 << bit) & 0xFF) | (int(value) << bit)
    return bytes(values)


# Step 22: the wider pixel scan. Every scan reads rows from the top-left; the 7 other directions
# are read only with --profile full, so those samples say profile="full".
SAMPLES += [
    Sample("lsb_2bits_bgr.png",
           png_from_pixels(32, 32, hide_in_low_bits(busy_pixels(32, 32), 32, 32, b"sample{two_bits_blue_first}\x00",
                                                    bits=2, order="BGR")),
           "PNG image", ["sample{two_bits_blue_first}"], "a flag in the lowest 2 bits of each value, blue, green, red order",
           "least significant bits", needs="Pillow"),
    Sample("lsb_4bits_argb.png",
           png_from_pixels(32, 32, hide_in_low_bits(busy_pixels(32, 32, 4), 32, 32, b"sample{four_bits_alpha_first}\x00",
                                                    bits=4, order="ARGB", layout="RGBA", packing="lsb"), alpha=True),
           "PNG image", ["sample{four_bits_alpha_first}"],
           "a flag in the lowest 4 bits, alpha first (ARGB), packed LSB-first", "least significant bits", needs="Pillow"),
    Sample("lsb_columns.png",
           png_from_pixels(32, 32, hide_in_low_bits(busy_pixels(32, 32), 32, 32, b"sample{down_the_columns}\x00",
                                                    columns_first=True)),
           "PNG image", ["sample{down_the_columns}"],
           "a flag in the last bits, column by column from the top-left: only --profile full reads columns",
           "least significant bits", needs="Pillow", profile="full"),
    Sample("lsb_file_order.bmp",
           bmp_from_pixels(32, 32, hide_in_low_bits(busy_pixels(32, 32), 32, 32, b"sample{in_bmp_file_order}\x00",
                                                    order="BGR", from_bottom=True)),
           "BMP image", ["sample{in_bmp_file_order}"],
           "a flag in a BMP's own byte order (bottom row first, blue first): only --profile full reads from the bottom",
           "least significant bits", needs="Pillow", profile="full"),
]


# v0.4 review fixes (2026-12-02)

def buried_base64(flag, before=400, after=200):
    """A log file of ordinary lines with a base64 flag on one line deep inside it. With `before`
    plus `after` over the 500-piece limit, it also proves the encoded line is tried before the cap."""
    lines = [f"2026-11-30 12:00:{n % 60:02d} service {n} started normally and handled the request"
             for n in range(before + after)]
    lines[before] = base64.b64encode(flag).decode()
    return ("\n".join(lines) + "\n").encode("ascii")


def jpeg_with_thumbnail(thumbnail):
    """A JPEG shaped like a camera photo: an APP1 (Exif) segment holding a small JPEG thumbnail,
    then the main image. `thumbnail` is the small JPEG's bytes."""
    payload = b"Exif\x00\x00" + thumbnail
    app1 = b"\xff\xe1" + struct.pack(">H", 2 + len(payload)) + payload
    main = jpeg_bytes()
    return main[:2] + app1 + main[2:]   # after the FF D8 start marker, before the rest


def apple_idot(height=16):
    """Apple's iDOT chunk, 28 bytes, laid out as in a macOS screenshot: how many parts the rows are
    split into (2, so they can be unpacked side by side), then 12 bytes for each part, which (as
    people who took screenshots apart worked out) give its first row, its number of rows, and where
    its pixel data starts, counted from the start of the iDOT chunk. This sample keeps all its pixels
    in one IDAT chunk, so both parts point at it; neither pngcheck nor flagscan checks where they point.
    (Until Step 27b this sample's iDOT was 28 zero bytes, which pngcheck rightly calls invalid: a count
    of 0 parts fits a 4-byte chunk.)"""
    half = height // 2
    return struct.pack(">7I", 2, 0, half, 40, half, height - half, 40)   # 40: the iDOT chunk's own length


SAMPLES += [
    # Fix 1: a base64 flag far enough down a long log that the old 300-piece limit missed it
    Sample("buried_base64.txt", buried_base64(b"sample{deep_in_the_log}"), "text",
           ["sample{deep_in_the_log}"], "a base64 flag on line 400 of a 600-line log", "base64"),
    # Fix 2: text that isn't plain ASCII still counts as text and is still decoded
    Sample("utf8_chinese.txt",
           ("旗幟藏在這裏：" + base64.b64encode(b"sample{utf8_is_text}").decode() + "\n完\n").encode("utf-8"),
           "text (UTF-8)", ["sample{utf8_is_text}"], "a base64 flag in a UTF-8 file with Chinese text", "base64"),
    Sample("utf16_flag.txt",
           ("a note, then the flag\n" + base64.b64encode(b"sample{utf16_is_text}").decode() + "\n").encode("utf-16"),
           "text (UTF-16)", ["sample{utf16_is_text}"], "a base64 flag in a UTF-16 file (turned into UTF-8 to decode)",
           "base64"),
    # Fix 3: the EXIF thumbnail in a photo is noted, not reported as a hidden JPEG
    Sample("photo_with_thumb.jpg", jpeg_with_thumbnail(jpeg_bytes()), "JPEG image", [],
           "a JPEG carrying a small JPEG thumbnail in its EXIF header, like a camera photo",
           inside={"photo_with_thumb.thumbnail.jpg": []}),
    # Fix 4: PNG chunks real programs write are not called "made-up"
    Sample("png_apple_idot.png", png_bytes(extra=_png_chunk(b"iDOT", apple_idot())), "PNG image", [],
           "a PNG with Apple's iDOT chunk (28 bytes), as in every macOS screenshot"),
    Sample("png_bad_idot.png", png_bytes(extra=_png_chunk(b"iDOT", bytes(10))), "PNG image", [],
           "a PNG with an iDOT chunk of the wrong size (10, not 28): still suspicious"),
]


# Step 23: JPEG structure

def jpeg_segment(marker, body):
    """One JPEG segment: FF, the marker byte, the length (2 bytes, counting themselves), the body."""
    return bytes([0xFF, marker]) + struct.pack(">H", 2 + len(body)) + body


def jpeg_parts(extra=b"", width=640, height=480, progressive=False, end=True):
    """A JPEG skeleton with a real frame header (its size and kind), and room for extra segments
    (comments, APP segments) right after the JFIF header."""
    frame = jpeg_segment(0xC2 if progressive else 0xC0, struct.pack(">BHHB", 8, height, width, 1) + b"\x01\x11\x00")
    return (b"\xff\xd8" + jpeg_segment(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00") + extra
            + jpeg_segment(0xDB, b"\x00" + bytes([16]) * 64) + frame
            + jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3f\x00") + bytes(range(128, 200))
            + (b"\xff\xd9" if end else b""))


def jpeg_with_mpf(second, after=b"", shift=0, order="<"):
    """A phone-style multi-picture JPEG: an APP2 "MPF" index listing the main picture and a second
    one, stored straight after the main picture's end marker, the way a phone stores a depth map or
    an HDR gain map. `shift` makes the index point that many bytes off (a lying index); `after` is
    anything stuck on after the second picture; `order` is the index's byte order ("<" or ">")."""
    rest = jpeg_parts()[2:]                          # everything after the start marker
    index_size = 8 + 42 + 32                         # TIFF header, a table of 3 tags, 2 picture entries
    main_size = 2 + (4 + 4 + index_size) + len(rest)   # start marker, the APP2 segment, the rest
    header_at = 2 + 4 + 4                            # FF D8, FF E2 and its length, "MPF\0"
    header = ((b"II*\x00" if order == "<" else b"MM\x00*") + struct.pack(order + "I", 8)
              + struct.pack(order + "H", 3)
              + struct.pack(order + "HHI", 0xB000, 7, 4) + b"0100"            # MPF version
              + struct.pack(order + "HHII", 0xB001, 4, 1, 2)                  # number of pictures
              + struct.pack(order + "HHII", 0xB002, 7, 32, 50)                # the picture entries, at 50
              + struct.pack(order + "I", 0)
              + struct.pack(order + "IIIHH", 0x20030000, main_size, 0, 0, 0)   # 1: the main picture
              + struct.pack(order + "IIIHH", 0x00020002, len(second), main_size - header_at + shift, 0, 0))
    main = b"\xff\xd8" + jpeg_segment(0xE2, b"MPF\x00" + header) + rest
    assert len(main) == main_size
    return main + second + after


SAMPLES += [
    Sample("jpeg_comment.jpg",
           jpeg_parts(jpeg_segment(0xFE, b"made with GIMP")
                      + jpeg_segment(0xFE, base64.b64encode(b"sample{base64_in_a_comment}"))),
           "JPEG image", ["sample{base64_in_a_comment}"], "a base64 flag in the second of two JPEG comments", "base64"),
    Sample("jpeg_after_end.jpg", jpeg_parts() + b"sample{after_the_jpeg_end}", "JPEG image",
           ["sample{after_the_jpeg_end}"], "a flag written after the JPEG's end marker"),
    Sample("jpeg_mpf.jpg", jpeg_with_mpf(jpeg_parts(width=320, height=240)), "JPEG image", [],
           "a phone-style multi-picture JPEG: its MPF index lists a second picture after the end, which is normal",
           inside={"jpeg_mpf_mpf2.jpg": []}),
    Sample("jpeg_mpf_extra.jpg",
           jpeg_with_mpf(jpeg_parts(width=320, height=240), after=b"sample{after_the_mpf_pictures}"),
           "JPEG image", ["sample{after_the_mpf_pictures}"],
           "a multi-picture JPEG with a flag stuck on after its last listed picture: still warned about"),
    Sample("jpeg_mpf_lie.jpg",
           jpeg_with_mpf(jpeg_parts(width=320, height=240), after=b"some bytes so the index stays inside", shift=1),
           "JPEG image", [], "an MPF index that points one byte off: not trusted, so the warning stays"),
    Sample("jpeg_unknown_app.jpg",
           jpeg_parts(jpeg_segment(0xE9, b"SECRET\x00" + base64.b64encode(b"sample{in_an_unknown_app}"))),
           "JPEG image", ["sample{in_an_unknown_app}"], "a base64 flag in an APP9 segment no known program writes",
           inside={"jpeg_unknown_app_app9_0x14.txt": ["sample{in_an_unknown_app}"]}),   # APP9 sits at offset 0x14
    Sample("jpeg_cut_short.jpg", jpeg_parts(end=False), "JPEG image", [], "a JPEG with no end marker"),
]


# Step 24: metadata (EXIF and XMP)

def exif_bytes(ifd0, exif=(), gps=(), thumbnail=(), order="<"):
    """A small but real EXIF block, a TIFF header and its directories, built by hand so the samples
    need no Pillow. Each directory is a list of (tag, type, value): type 2 text (a str), 3 SHORT and
    4 LONG (lists of numbers), 5 RATIONAL (a list of (top, bottom) fractions), 1 BYTE and
    7 UNDEFINED (bytes). The Exif and GPS directories are linked from IFD0, and `thumbnail`
    becomes IFD1, the directory after IFD0."""

    def packed(kind, value):
        if kind == 2:
            return value.encode("utf-8") + b"\x00"
        if kind in (1, 7):
            return value
        if kind == 5:
            return b"".join(struct.pack(order + "II", top, bottom) for top, bottom in value)
        return b"".join(struct.pack(order + ("H" if kind == 3 else "I"), number) for number in value)

    def directory(entries, at, next_at=0):
        """A directory's bytes when it starts at `at`: count, entries, the next directory, its data."""
        table = 2 + 12 * len(entries) + 4
        rows, data = b"", b""
        for tag, kind, value in sorted(entries, key=lambda entry: entry[0]):
            raw = packed(kind, value)
            count = len(raw) // {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1}[kind]
            if len(raw) <= 4:
                field = raw.ljust(4, b"\x00")
            else:
                field = struct.pack(order + "I", at + table + len(data))
                data += raw
            rows += struct.pack(order + "HHI", tag, kind, count) + field
        return struct.pack(order + "H", len(entries)) + rows + struct.pack(order + "I", next_at) + data

    def first(exif_at, gps_at, ifd1_at):
        links = ([(0x8769, 4, [exif_at])] if exif else []) + ([(0x8825, 4, [gps_at])] if gps else [])
        return directory(list(ifd0) + links, 8, ifd1_at if thumbnail else 0)

    exif_at = 8 + len(first(0, 0, 0))          # the links' values don't change IFD0's size
    exif_dir = directory(list(exif), exif_at) if exif else b""
    gps_at = exif_at + len(exif_dir)
    gps_dir = directory(list(gps), gps_at) if gps else b""
    ifd1_at = gps_at + len(gps_dir)
    ifd1_dir = directory(list(thumbnail), ifd1_at) if thumbnail else b""
    header = (b"II*\x00" if order == "<" else b"MM\x00*") + struct.pack(order + "I", 8)
    return header + first(exif_at, gps_at, ifd1_at) + exif_dir + gps_dir + ifd1_dir


def jpeg_with_exif(tiff=None, xmp=None):
    """A JPEG with an APP1 Exif segment and/or an APP1 XMP segment, right after the start marker."""
    segments = b""
    if tiff is not None:
        segments += jpeg_segment(0xE1, b"Exif\x00\x00" + tiff)
    if xmp is not None:
        segments += jpeg_segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + xmp)
    whole = jpeg_parts()
    return whole[:2] + segments + whole[2:]


def xmp_packet(creator, description, tool="GIMP 2.10"):
    """An XMP packet the way an editor writes one: the tool as an attribute, the creator in a list
    (rdf:Seq) and the description as a language alternative (rdf:Alt)."""
    return ('<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>'
            '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"'
            f' xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:CreatorTool="{tool}">'
            f'<dc:creator><rdf:Seq><rdf:li>{creator}</rdf:li></rdf:Seq></dc:creator>'
            f'<dc:description><rdf:Alt><rdf:li xml:lang="x-default">{description}</rdf:li></rdf:Alt></dc:description>'
            '</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>').encode("utf-8")


def b64(text):
    return base64.b64encode(text).decode()


GPS_HONG_KONG = [(0x01, 2, "N"), (0x02, 5, [(22, 1), (16, 1), (456, 10)]),
                 (0x03, 2, "E"), (0x04, 5, [(114, 1), (9, 1), (4608, 100)]),
                 (0x05, 1, b"\x00"), (0x06, 5, [(15, 1)]),
                 (0x07, 5, [(2, 1), (12, 1), (33, 1)]), (0x1D, 2, "2024:05:01")]

SAMPLES += [
    Sample("exif_fields.jpg",
           jpeg_with_exif(exif_bytes(
               [(0x010F, 2, "Canon"), (0x0110, 2, "EOS 5D"), (0x0131, 2, "GIMP 2.10"), (0x013B, 2, "Kt5"),
                (0x010E, 2, b64(b"sample{in_the_description}")), (0x0132, 2, "2024:05:01 10:12:33")],
               exif=[(0x829A, 5, [(1, 120)]), (0x829D, 5, [(18, 10)]), (0x8827, 3, [100]),
                     (0x9000, 7, b"0232"), (0x9003, 2, "2024:05:01 10:12:33")])),
           "JPEG image", ["sample{in_the_description}"],
           "a base64 flag in EXIF ImageDescription, and a 3-letter hint in Artist", "base64"),
    # (not sample{exif_...}: base64 of any flag starting sample{e happens to give a second, fake flag
    # through Step 12's 1-byte XOR proof, which would make this sample about XOR instead of EXIF)
    Sample("exif_gps.jpg", jpeg_with_exif(exif_bytes([(0x010F, 2, "Apple"), (0x0110, 2, "iPhone 15")], gps=GPS_HONG_KONG)),
           "JPEG image", [], "a phone photo with a GPS position: 22.279333 N, 114.162800 E"),
    Sample("exif_xp.jpg",
           jpeg_with_exif(exif_bytes([(0x9C9C, 1, (b64(b"sample{windows_xp_comment}") + "\x00").encode("utf-16-le"))])),
           "JPEG image", ["sample{windows_xp_comment}"], "a base64 flag in Windows' XPComment field (UTF-16)", "base64"),
    Sample("exif_big_endian.jpg", jpeg_with_exif(exif_bytes([(0x013B, 2, b64(b"sample{big_endian_exif}"))], order=">")),
           "JPEG image", ["sample{big_endian_exif}"], "a base64 flag in a big-endian (MM) EXIF block", "base64"),
    Sample("exif_in.png", png_bytes(extra=_png_chunk(b"eXIf", exif_bytes([(0x8298, 2, b64(b"sample{png_exif_copyright}"))]))),
           "PNG image", ["sample{png_exif_copyright}"], "a base64 flag in the Copyright field of a PNG's eXIf chunk",
           "base64"),
    Sample("xmp_fields.jpg", jpeg_with_exif(xmp=xmp_packet("Kt5", b64(b"sample{xmp_description}"))),
           "JPEG image", ["sample{xmp_description}"], "a base64 flag in an XMP description (dc:description)", "base64"),
    Sample("xmp_in.png",
           png_bytes(extra=international_text_chunk(b"XML:com.adobe.xmp", xmp_packet("Kt5", b64(b"sample{png_xmp}")))),
           "PNG image", ["sample{png_xmp}"], "a base64 flag in a PNG's XMP (an iTXt chunk)", "base64"),
]


# v0.5 review fixes (2026-12-02)

# GPS degrees stored as whole numbers (SHORT and LONG) instead of fractions, as some cameras and
# hand-made files do: 22 deg 16' 45" N, 114 deg 9' 46" E, 15 m up
GPS_WHOLE_NUMBERS = [(0x01, 2, "N"), (0x02, 3, [22, 16, 45]), (0x03, 2, "E"), (0x04, 4, [114, 9, 46]),
                     (0x06, 3, [15])]


def exif_with_thumbnail(ifd0, thumbnail):
    """An EXIF block whose IFD1 points at a JPEG thumbnail stored right after its directories, the
    way cameras write it (JPEGInterchangeFormat is where it starts, ...Length its size)."""
    def tiff(at):
        return exif_bytes(ifd0, thumbnail=[(0x0201, 4, [at]), (0x0202, 4, [len(thumbnail)])])
    return tiff(len(tiff(0))) + thumbnail   # the numbers don't change the directories' size


def photoshop_thumbnail_segment(thumbnail):
    """An APP13 segment the way Photoshop writes one: "Photoshop 3.0", then image resources, each
    "8BIM", a 2-byte ID, a name (empty: two zero bytes) and a 4-byte size. Resource 0x040C is the
    thumbnail: a 28-byte header (format, width, height, sizes, bits per pixel), then a small JPEG."""
    resource = struct.pack(">IIIIIIHH", 1, 160, 120, 480, 480 * 120, len(thumbnail), 24, 1) + thumbnail
    return jpeg_segment(0xED, b"Photoshop 3.0\x00" + b"8BIM" + struct.pack(">HH", 0x040C, 0)
                        + struct.pack(">I", len(resource)) + resource + bytes(len(resource) % 2))


def photoshop_photo(exif_thumbnail, photoshop_thumbnail):
    """A JPEG saved by Photoshop: an EXIF thumbnail in APP1 and Photoshop's own in APP13."""
    exif = exif_with_thumbnail([(0x0131, 2, "Adobe Photoshop 25.1 (Windows)")], exif_thumbnail)
    whole = jpeg_parts()
    return (whole[:20] + jpeg_segment(0xE1, b"Exif\x00\x00" + exif)
            + photoshop_thumbnail_segment(photoshop_thumbnail) + whole[20:])   # after the JFIF header


def photoshop_xmp(layer_text):
    """XMP the way Photoshop writes it: its edit history and DerivedFrom as attributes of each record,
    and the words typed on each text layer (photoshop:TextLayers). One history entry is written the
    long way (rdf:parseType="Resource"), one text layer as a nested rdf:Description, and the packet
    is padded with zero bytes, as some writers do."""
    return ('<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>'
            '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            '<rdf:Description rdf:about="" xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/"'
            ' xmlns:stEvt="http://ns.adobe.com/xap/1.0/sType/ResourceEvent#"'
            ' xmlns:stRef="http://ns.adobe.com/xap/1.0/sType/ResourceRef#"'
            ' xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/">'
            '<xmpMM:History><rdf:Seq>'
            '<rdf:li stEvt:action="created" stEvt:when="2024-05-01T10:12:33+08:00"'
            ' stEvt:softwareAgent="Adobe Photoshop 25.1 (Windows)"/>'
            '<rdf:li rdf:parseType="Resource"><stEvt:action>saved</stEvt:action>'
            '<stEvt:instanceID>xmp.iid:5f1e3c2a-8b4d-4c6e-9f0a-1b2c3d4e5f60</stEvt:instanceID>'
            '<stEvt:when>2024-05-01T10:20:00+08:00</stEvt:when></rdf:li>'
            '</rdf:Seq></xmpMM:History>'
            '<xmpMM:DerivedFrom stRef:instanceID="xmp.iid:0a1b2c3d" stRef:documentID="xmp.did:4e5f6a7b"/>'
            '<photoshop:TextLayers><rdf:Bag>'
            '<rdf:li photoshop:LayerName="note" photoshop:LayerText="meet me at the old pier"/>'
            f'<rdf:li><rdf:Description photoshop:LayerName="hint" photoshop:LayerText="{layer_text}"/></rdf:li>'
            '</rdf:Bag></photoshop:TextLayers>'
            '</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>').encode("utf-8") + bytes(64)


def jpeg_with_junk(hidden):
    """A JPEG with bytes that belong to no segment, which viewers skip: two stray bytes just before
    its EXIF segment, and `hidden` between that segment and the quantization tables."""
    exif = jpeg_segment(0xE1, b"Exif\x00\x00" + exif_bytes([(0x013B, 2, "Kt5")]))
    whole = jpeg_parts()
    return whole[:20] + b"\x12\x34" + exif + hidden + whole[20:]   # after the JFIF header


def camera_photo(thumbnail, fill=0):
    """A JPEG with an EXIF segment whose IFD1 points at a small JPEG thumbnail, as cameras write it,
    with `fill` FF fill bytes before that segment's marker (the standard allows them)."""
    exif = exif_with_thumbnail([(0x010F, 2, "Canon"), (0x0110, 2, "EOS 5D")], thumbnail)
    whole = jpeg_parts()
    return whole[:20] + b"\xff" * fill + jpeg_segment(0xE1, b"Exif\x00\x00" + exif) + whole[20:]


def device_segments(comment):
    """APP segments real devices write: GoPro's (APP6), Qualcomm's camera settings (APP7, many
    Android phones), a C2PA content credential in a JUMBF box (APP11), and `comment` as a Unicode
    comment (APP10: "UNICODE", a zero byte, then UTF-16 text, high byte first)."""
    return (jpeg_segment(0xE6, b"GoPro\x00" + bytes(40))
            + jpeg_segment(0xE7, b"\x1aQualcomm Camera Attributes" + bytes(60))
            + jpeg_segment(0xEA, b"UNICODE\x00" + comment.encode("utf-16-be"))
            + jpeg_segment(0xEB, b"JP" + struct.pack(">HI", 1, 1) + struct.pack(">I", 32) + b"jumb" + bytes(24)))


SAMPLES += [
    # Fix 1: GPS and XMLPacket fields of an unexpected type crashed the whole metadata check
    Sample("exif_odd_gps.jpg",
           jpeg_with_exif(exif_bytes([(0x013B, 2, b64(b"sample{whole_number_gps}")), (0x02BC, 3, [1, 2, 3])],
                                     gps=GPS_WHOLE_NUMBERS)),
           "JPEG image", ["sample{whole_number_gps}"],
           "GPS degrees stored as whole numbers, an XMLPacket field holding numbers, and a base64 flag in Artist",
           "base64"),
    # Fix 2: two thumbnails, each saved under its own name
    Sample("photoshop_thumbs.jpg", photoshop_photo(jpeg_parts(width=160, height=120), jpeg_parts(width=160, height=107)),
           "JPEG image", [], "a photo saved by Photoshop, with an EXIF thumbnail and Photoshop's own",
           inside={"photoshop_thumbs.thumbnail.jpg": [], "photoshop_thumbs.thumbnail2.jpg": []}),
    # Fixes 4 and 10: values kept as attributes of list items, in a packet padded with zero bytes
    Sample("xmp_history.jpg", jpeg_with_exif(xmp=photoshop_xmp(b64(b"sample{layer_text}"))),
           "JPEG image", ["sample{layer_text}"],
           "a base64 flag in the words of a Photoshop text layer (XMP photoshop:LayerText)", "base64"),
    # Fix 5: bytes between segments, and fill bytes
    Sample("jpeg_junk.jpg", jpeg_with_junk(base64.b64encode(b"sample{skipped_by_viewers}")), "JPEG image",
           ["sample{skipped_by_viewers}"], "a base64 flag in bytes between two JPEG segments, which viewers skip",
           "base64", inside={"jpeg_junk_between_0x3a.txt": ["sample{skipped_by_viewers}"]}),   # the bytes sit at 0x3a
    Sample("jpeg_fill.jpg", camera_photo(jpeg_parts(width=160, height=120), fill=2), "JPEG image",
           [], "fill bytes (FF FF) before the EXIF segment: allowed, and its thumbnail is still a thumbnail",
           inside={"jpeg_fill.thumbnail.jpg": []}),
    # Fix 6: APP segments real devices write are known, and APP10's Unicode comment is read
    Sample("jpeg_device_apps.jpg", jpeg_parts(device_segments(b64(b"sample{unicode_comment}"))), "JPEG image",
           ["sample{unicode_comment}"], "APP segments from GoPro, Qualcomm and C2PA, and a base64 flag in a "
           "Unicode comment (APP10)", "base64"),
]


# Step 26: steghide. These samples can't be made by Python alone: how steghide hides a file (in
# places picked by the passphrase, compressed and encrypted) lives only in steghide itself. So they
# were made once with steghide and are kept in git, in stored_samples/. To make them again (needs
# Pillow, and steghide here or in WSL): python make_samples.py --steghide
STORED_DIR = Path(__file__).resolve().parent / "stored_samples"
STEGHIDE_SAMPLES = [   # (file name, passphrase, the hidden file's name, what it holds)
    ("steghide_empty.jpg", "", "note.txt", b"The flag is sample{no_passphrase_at_all}\n"),
    ("steghide_passphrase.jpg", "old pier", "flag.txt", b"sample{typed_on_the_command_line}\n"),
    ("steghide_milk.jpg", "milk", "flag.txt", b"sample{the_cat_drank_it}\n"),       # these two are the pictures in
    ("steghide_pier.jpg", "old pier", "flag.txt", b"sample{under_the_old_pier}\n"),   # nearness.zip (Step 51)
    ("steghide_bitmap.bmp", "", "note.txt", b"The flag is sample{steghide_in_a_bmp}\n"),
    ("steghide_sound.wav", "", "note.txt", b"The flag is sample{steghide_in_a_wav}\n"),
]


def steghide_covers():
    """What the steghide samples hide in: a photo-like JPEG (made with Pillow: the hand-made JPEG
    skeletons above hold no real picture data for steghide to use), a 24-bit BMP and a 16-bit WAV,
    as {extension: bytes}."""
    from PIL import Image
    grain = random.Random(26)   # its own seed, so the noise in every other sample stays the same
    width, height = 160, 120
    photo = Image.new("RGB", (width, height))
    photo.putdata([(x * 255 // width, y * 255 // height, grain.randrange(96, 160))
                   for y in range(height) for x in range(width)])
    picture = io.BytesIO()
    photo.save(picture, "JPEG", quality=90)
    bitmap = bmp_from_pixels(64, 48, bytes(grain.randrange(256) for _ in range(64 * 48 * 3)))
    sound = io.BytesIO()
    with wave.open(sound, "wb") as writer:
        writer.setnchannels(1)
        writer.setsampwidth(2)   # 16-bit samples
        writer.setframerate(8000)
        writer.writeframes(b"".join(struct.pack("<h", int(8000 * math.sin(i / 8)) + grain.randrange(-200, 200))
                                    for i in range(4000)))   # half a second of a hissing tone
    return {"jpg": picture.getvalue(), "bmp": bitmap, "wav": sound.getvalue()}


def remake_steghide_samples():
    """Hide each note with steghide and write the results into stored_samples/."""
    from toolkit import tools
    covers = steghide_covers()
    STORED_DIR.mkdir(exist_ok=True)
    for name, passphrase, hidden_name, hidden in STEGHIDE_SAMPLES:
        extension = name.rsplit(".", 1)[1]
        cover, stego = f"cover.{extension}", f"stego.{extension}"
        result = tools.run("steghide", ["embed", "-cf", cover, "-ef", hidden_name, "-sf", stego, "-p", passphrase,
                                        "-f", "-q"], {cover: covers[extension], hidden_name: hidden})
        if not result.ran:
            sys.exit("steghide isn't installed, here or in WSL. To install it in Ubuntu: sudo apt install steghide")
        if result.code != 0 or stego not in result.files:
            sys.exit(f"steghide couldn't hide {hidden_name} in {name}: {result.output.strip()}")
        (STORED_DIR / name).write_bytes(result.files[stego])
        print(f"{name}: {hidden_name} hidden with {repr(passphrase) if passphrase else 'an empty passphrase'}")


def stored(name):
    """The bytes of a sample kept in stored_samples/."""
    return (STORED_DIR / name).read_bytes()


SAMPLES += [
    Sample("steghide_empty.jpg", stored("steghide_empty.jpg"), "JPEG image", [],
           "a note hidden with steghide and an empty passphrase: scanned, and saved beside the picture",
           inside={"steghide_empty.steghide.note.txt": ["sample{no_passphrase_at_all}"]}, needs="steghide"),
    Sample("steghide_passphrase.jpg", stored("steghide_passphrase.jpg"), "JPEG image", [],
           'hidden with the passphrase "old pier": nothing comes out until it is typed with --passphrase',
           needs="steghide"),
    Sample("steghide_bitmap.bmp", stored("steghide_bitmap.bmp"), "BMP image", [], "a note hidden with steghide in a BMP",
           inside={"steghide_bitmap.steghide.note.txt": ["sample{steghide_in_a_bmp}"]}, needs="steghide"),
    Sample("steghide_sound.wav", stored("steghide_sound.wav"), "WAV audio", [], "a note hidden with steghide in a WAV",
           inside={"steghide_sound.steghide.note.txt": ["sample{steghide_in_a_wav}"]}, needs="steghide"),
]


# Step 26b: passphrase clues. Each of these is the "old pier" steghide sample above with the
# passphrase left somewhere the scan already reads -- a comment, an EXIF field -- so the clue
# check finds it and steghide opens the file with no passphrase typed. Built in Python from the
# stored sample (no new stored files): steghide reads the hidden file by content, so adding a
# segment leaves it untouched. The flag that comes out is steghide_passphrase.jpg's own.
CLUE_FLAG = "sample{typed_on_the_command_line}"   # what the "old pier" sample hides, now reached by a clue


def with_segment(jpeg, segment):
    """The JPEG with one more segment right after its start marker (FF D8)."""
    return jpeg[:2] + segment + jpeg[2:]


def exif_app1(ifd0):
    """An APP1 Exif segment carrying the given IFD0 fields, to drop into a JPEG."""
    return jpeg_segment(0xE1, b"Exif\x00\x00" + exif_bytes(ifd0))


SAMPLES += [
    Sample("steghide_clue_comment.jpg",
           with_segment(stored("steghide_passphrase.jpg"), jpeg_segment(0xFE, b"the passphrase is old pier")),
           "JPEG image", [], 'the steghide passphrase written in a JPEG comment ("the passphrase is old pier"): '
           "the clue check reads it out, so steghide opens the file with nothing typed", needs="steghide",
           inside={"steghide_clue_comment.steghide.flag.txt": [CLUE_FLAG]}),
    Sample("steghide_clue_artist.jpg",
           with_segment(stored("steghide_passphrase.jpg"), exif_app1([(0x013B, 2, "old pier")])),
           "JPEG image", [], "the passphrase in the EXIF Artist field, a place a person writes by hand",
           needs="steghide", inside={"steghide_clue_artist.steghide.flag.txt": [CLUE_FLAG]}),
]


# Step 49: linking files. The passphrase of steghide_passphrase.jpg, written in a text file of its own,
# the way a challenge leaves a hint beside a picture. Scanned in the same run as the picture, the clue
# round at the end of the run opens it:
#     python flagscan.py sample samples/steghide_hint.txt samples/steghide_passphrase.jpg
SAMPLES += [
    Sample("steghide_hint.txt", b"Remember: the password is old pier\n", "text", [],
           "the passphrase of steghide_passphrase.jpg in a file of its own: scanned in the same run, the "
           "clue round at the end opens the picture"),
]


# Step 51: nearness. Two pictures, each with a hint that says in its own way which picture it is for: one names it,
# the other has a name like the picture's. A settings file is read before them, with more labelled values than a
# picture gets tries, so by the clues alone (as in Step 49) both stay closed. By the signs that a file helps with a
# picture, each opens with the first clue tried on it:
#     python flagscan.py sample samples/nearness.zip
def settings_file(count):
    """Labelled values that open nothing: "key = 356a192b7"."""
    return "".join(f"{('key', 'secret', 'password')[number % 3]} = {hashlib.sha1(str(number).encode()).hexdigest()[:9]}\n"
                   for number in range(count)).encode()


SAMPLES += [
    Sample("nearness.zip", zip_bytes({"app.conf": settings_file(30), "cat.jpg": stored("steghide_milk.jpg"),
                                      "notes/readme.txt": b"cat.jpg, password: milk\n",
                                      "photo.jpg": stored("steghide_pier.jpg"),
                                      "photo_hint.txt": b"Remember: the password is old pier\n"}, zipfile.ZIP_DEFLATED),
           "ZIP archive", [], "two steghide pictures, a hint for each, and a settings file full of wrong passwords: the clue "
           "round tries the right hint on each picture first"),
]


# Step 27: outside tools. exiftool reads metadata flagscan's own reader skips (an IPTC caption in
# a JPEG, a PDF's document information) and undoes a text's own escaping (HTML's &#...;); binwalk
# knows file signatures the hidden-files check doesn't (a bzip2 stream, in the middle of other
# data or stuck on after a gzip). All are made here in Python: no stored files.
def iptc_segment(caption):
    """A JPEG APP13 segment the way Photoshop writes one: "Photoshop 3.0", then one image resource
    ("8BIM", number 0x0404, no name) holding IPTC data: the record version (dataset 2:00), then a
    caption (dataset 2:120, which exiftool calls Caption-Abstract)."""
    def dataset(number, value):
        return b"\x1c\x02" + bytes([number]) + struct.pack(">H", len(value)) + value
    iptc = dataset(0, b"\x00\x04") + dataset(120, caption)
    resource = b"8BIM" + struct.pack(">H", 0x0404) + b"\x00\x00" + struct.pack(">I", len(iptc)) + iptc
    return jpeg_segment(0xED, b"Photoshop 3.0\x00" + resource + b"\x00" * (len(iptc) % 2))   # padded to even


def pdf_with_info(info):
    """A small, valid PDF (a catalog and an empty page list) whose document information dictionary
    is `info`, with a correct cross-reference table, so exiftool reads it without a warning."""
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [] /Count 0 >>", info]
    data, offsets = b"%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        offsets.append(len(data))
        data += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    table = len(data)
    data += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    data += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    return data + b"trailer\n<< /Size %d /Root 1 0 R /Info 3 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, table)


def pdf_text(text):
    """A PDF text string the way many PDF writers store one: UTF-16 (big-endian, with the FE FF
    mark) written out as hex. The flag's letters never appear in the file as plain bytes."""
    return b"<FEFF" + text.encode("utf-16-be").hex().upper().encode() + b">"


BZIP2_NOTE = b"a note squeezed with bzip2: sample{bzip2_in_the_middle}\n"
# An HTML page whose description starts its flag with "&#115;" (the letter s written as a character
# reference), so the flag's prefix never appears in the file as plain text.
HTML_ENTITY_PAGE = (b'<!DOCTYPE html>\n<html>\n<head>\n<title>Club notes</title>\n'
                    b'<meta name="description" content="&#115;ample{html_entity_in_the_description}">\n'
                    b'</head>\n<body><p>Nothing to see here.</p></body>\n</html>\n')
GZIP_COVER = gzip.compress(b"a cover note: nothing to see here\n", mtime=0)
BZIP2_AFTER_NOTE = b"a note stuck on after the gzip: sample{bzip2_after_the_gzip}\n"

SAMPLES += [
    Sample("iptc_caption.jpg", with_segment(jpeg_bytes(), iptc_segment(b"sample{in_the_iptc_caption}")),
           "JPEG image", ["sample{in_the_iptc_caption}"],
           "a flag in the IPTC caption (Photoshop's APP13 segment), which flagscan's own metadata reader skips: "
           "exiftool lists it (the flag itself is plain text, so the flag search finds it too)"),
    Sample("pdf_author.pdf", pdf_with_info(b"<< /Title (Meeting notes) /Author " + pdf_text("sample{pdf_author_field}")
                                           + b" >>"),
           "PDF document", ["sample{pdf_author_field}"],
           "a flag in a PDF's Author field, stored as UTF-16 in hex: Strings reads the hex, then the UTF-16 "
           "(Step 44), and exiftool reads the field", "hex -> utf-16"),
    Sample("bzip2_inside.dat", unreadable(400) + bz2.compress(BZIP2_NOTE * 3) + unreadable(200), "unknown data", [],
           "a bzip2 stream in the middle of other data: hidden-files doesn't know the bzip2 signature, binwalk does",
           inside={"bzip2_inside_binwalk_0x190": ["sample{bzip2_in_the_middle}"]}, needs="binwalk"),
    Sample("html_entity.html", HTML_ENTITY_PAGE, "text", ["sample{html_entity_in_the_description}"],
           "a flag in an HTML page's description, its first letter written as &#115;: exiftool undoes the escaping",
           how="exiftool", needs="exiftool"),
    Sample("bzip2_after_gzip.gz", GZIP_COVER + bz2.compress(BZIP2_AFTER_NOTE), "gzip archive", [],
           "a bzip2 stream stuck on after a gzip stream: the archives check unpacks only the gzip, binwalk finds "
           "the rest (where the gzip ends is worked out, so the bzip2 doesn't count as inside it)",
           inside={f"bzip2_after_gzip_binwalk_0x{len(GZIP_COVER):x}": ["sample{bzip2_after_the_gzip}"]},
           needs="binwalk"),
]


# Step 28: disk images. A FAT file system and the partition tables around it are simple enough to
# build here, byte by byte, the way DOS and Windows lay them out. An ext4 file system is not: it was
# made once with Linux's own mke2fs and debugfs and is kept in stored_samples/ (python make_samples.py
# --disk makes it again, with mke2fs and debugfs here or in WSL). Reading any of them needs Sleuth Kit.
SECTOR = 512


def _fat_short_name(long_name, taken):
    """The 8.3 name DOS gives a file (NOTES.TXT, or SAMPLE~1.TXT when the long name doesn't fit)."""
    stem, dot, extension = long_name.upper().rpartition(".")
    if not dot:
        stem, extension = long_name.upper(), ""
    keep = lambda text, most: "".join(char for char in text if char.isascii() and char.isalnum())[:most]
    short_stem, short_extension = keep(stem, 8) or "FILE", keep(extension, 3)
    if (short_stem + ("." + short_extension if short_extension else "")) != long_name.upper() or \
            (short_stem, short_extension) in taken:
        number = 1
        while (f"{short_stem[:6]}~{number}", short_extension) in taken:
            number += 1
        short_stem = f"{short_stem[:6]}~{number}"
    taken.add((short_stem, short_extension))
    return short_stem.ljust(8).encode("ascii") + short_extension.ljust(3).encode("ascii")


def _fat_checksum(short):
    total = 0
    for byte in short:
        total = (((total & 1) << 7) + (total >> 1) + byte) & 0xFF
    return total


def _fat_long_name(long_name, short):
    """The long-name entries that come before a file's 8.3 entry, last part first. Each holds 13
    characters of the name in UTF-16, in three pieces (5, 6 and 2 characters)."""
    units = list(struct.unpack(f"<{len(long_name)}H", long_name.encode("utf-16-le"))) + [0]
    units += [0xFFFF] * (-len(units) % 13)
    parts = [units[i:i + 13] for i in range(0, len(units), 13)]
    entries = [struct.pack("<B5HBBB6HH2H", number | (0x40 if number == len(parts) else 0), *part[:5], 0x0F, 0,
                           _fat_checksum(short), *part[5:11], 0, *part[11:13])
               for number, part in enumerate(parts, 1)]
    return entries[::-1]


def fat12_image(files, deleted=(), label="SAMPLES", hidden_sectors=0):
    """A 360 KB FAT12 file system holding the files ({path: bytes}; folders are made as needed), each
    with a long name. The paths in `deleted` are then deleted the way DOS and Windows do it: the first
    byte of each of their directory entries becomes E5 and their clusters are freed in the FAT, but
    their bytes stay where they were."""
    total, per_cluster, reserved, copies, roots, per_fat, media = 720, 2, 1, 2, 112, 2, 0xFD
    cluster_bytes = per_cluster * SECTOR
    data_start = reserved + copies * per_fat + roots * 32 // SECTOR
    image = bytearray(total * SECTOR)
    fat = [0] * ((total - data_start) // per_cluster + 2)
    fat[0], fat[1] = 0xF00 | media, 0xFFF
    date, time = ((2026 - 1980) << 9) | (12 << 5) | 7, (10 << 11) | (30 << 5)   # 2026-12-07 10:30
    folders, taken = {"": []}, {"": set()}

    def add(path, data, is_folder=False):
        parent, _, name = path.rpartition("/")
        if parent not in folders:
            add(parent, b"", is_folder=True)
        folders[parent].append((path, name, _fat_short_name(name, taken[parent]), data, is_folder))
        if is_folder:
            folders[path], taken[path] = [], set()

    for path, data in files.items():
        add(path, data)

    clusters, chains, entries_at, free = {}, {}, {}, [2]

    def allocate(path, size):   # one piece, so a deleted file can come back
        count = -(-size // cluster_bytes)
        chain = list(range(free[0], free[0] + count))
        for here, after in zip(chain, chain[1:] + [0xFFF]):
            fat[here] = after
        free[0] += count
        clusters[path], chains[path] = (chain[0] if chain else 0), chain

    def folder_size(path):
        return 64 + sum(32 * (len(_fat_long_name(name, short)) + 1) for _, name, short, _, _ in folders[path])

    def place(folder):
        for path, _, _, data, is_folder in folders[folder]:
            allocate(path, folder_size(path) if is_folder else len(data))
            if is_folder:
                place(path)

    def entry(short, attributes, first, size):
        return struct.pack("<11sBBBHHHHHHHI", short, attributes, 0, 0, time, date, date, 0, time, date, first, size)

    def write(folder, at, parent):
        if folder:   # every folder but the top one starts with "." and ".."
            image[at:at + 64] = entry(b".          ", 0x10, clusters[folder], 0) + entry(b"..         ", 0x10, parent, 0)
            at += 64
        for path, name, short, data, is_folder in folders[folder]:
            records = _fat_long_name(name, short) + [entry(short, 0x10 if is_folder else 0x20, clusters[path],
                                                           0 if is_folder else len(data))]
            entries_at[path] = [at + 32 * number for number in range(len(records))]
            for record in records:
                image[at:at + 32] = record
                at += 32
            start = (data_start + (clusters[path] - 2) * per_cluster) * SECTOR
            if is_folder:
                write(path, start, clusters[folder] if folder else 0)
            elif data:
                image[start:start + len(data)] = data

    place("")
    write("", (reserved + copies * per_fat) * SECTOR, 0)
    for path in deleted:
        for at in entries_at[path]:
            image[at] = 0xE5
        for cluster in chains[path]:
            fat[cluster] = 0
    table = bytearray(per_fat * SECTOR)
    for number, value in enumerate(fat):   # FAT12: two 12-bit numbers in every three bytes
        at = number * 3 // 2
        word = struct.unpack_from("<H", table, at)[0]
        struct.pack_into("<H", table, at, (word & 0xF000) | value if number % 2 == 0 else (word & 0x000F) | (value << 4))
    for copy in range(copies):
        start = (reserved + copy * per_fat) * SECTOR
        image[start:start + len(table)] = table
    boot = struct.pack("<3s8sHBHBHHBHHHIIBBBI11s8s", b"\xeb\x3c\x90", b"MSDOS5.0", SECTOR, per_cluster, reserved, copies,
                       roots, total, media, per_fat, 9, 2, hidden_sectors, 0, 0, 0, 0x29, 0x20261207,
                       label.ljust(11)[:11].encode("ascii"), b"FAT12   ")
    image[:len(boot)] = boot
    image[510:512] = b"\x55\xaa"
    return bytes(image)


def mbr_disk(partitions, sectors):
    """A disk with a DOS (MBR) partition table. Each partition is (first sector, its bytes, type byte)."""
    disk = bytearray(sectors * SECTOR)
    for slot, (start, data, kind) in enumerate(partitions):
        disk[446 + 16 * slot:462 + 16 * slot] = struct.pack("<B3sB3sII", 0x80 if slot == 0 else 0, b"\xfe\xff\xff", kind,
                                                            b"\xfe\xff\xff", start, -(-len(data) // SECTOR))
        disk[start * SECTOR:start * SECTOR + len(data)] = data
    disk[510:512] = b"\x55\xaa"
    return bytes(disk)


BASIC_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"   # the GPT type of a Windows data partition


def gpt_disk(partitions, sectors, sector_size=SECTOR):
    """A disk with a GPT partition table, and the protective MBR in front of it that tells old
    programs the disk is in use. Each partition is (first sector, its bytes, type GUID, name). Newer
    disks have 4,096-byte sectors; GPT then counts in those."""
    import uuid
    disk = bytearray(sectors * sector_size)
    entries = bytearray(128 * 128)
    disk_guid = uuid.UUID("20261207-0028-4000-8000-000000000028")
    for slot, (start, data, kind, name) in enumerate(partitions):
        last = start + -(-len(data) // sector_size) - 1
        unique = uuid.UUID(int=disk_guid.int + slot + 1)
        entries[128 * slot:128 * (slot + 1)] = struct.pack("<16s16sQQQ72s", uuid.UUID(kind).bytes_le, unique.bytes_le,
                                                            start, last, 0, name.encode("utf-16-le"))
        disk[start * sector_size:start * sector_size + len(data)] = data
    last_lba = sectors - 1

    def header(mine, other, entries_at):
        fields = struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x00010000, 92, 0, 0, mine, other, 34, last_lba - 33,
                             disk_guid.bytes_le, entries_at, 128, 128, zlib.crc32(entries))
        return fields[:16] + struct.pack("<I", zlib.crc32(fields)) + fields[20:]

    disk[sector_size:sector_size + 92] = header(1, last_lba, 2)   # the table, and its spare copy at the end
    disk[2 * sector_size:2 * sector_size + len(entries)] = entries
    disk[(last_lba - 32) * sector_size:(last_lba - 32) * sector_size + len(entries)] = entries
    disk[last_lba * sector_size:last_lba * sector_size + 92] = header(last_lba, 1, last_lba - 32)
    disk[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xEE, b"\xff\xff\xff", 1, min(sectors - 1, 0xFFFFFFFF))
    disk[510:512] = b"\x55\xaa"
    return bytes(disk)


EXT4_FILES = {   # what the stored ext4 file system holds; tmp/gone.txt is then deleted, the way Linux does it
    "home/kim/notes.txt": b"Reminder for later: sample{read_from_the_partition}\n",
    "home/kim/.ash_history": b"ls /tmp\ncat /tmp/gone.txt\nrm /tmp/gone.txt\n",
    "etc/hostname": b"sample-box\n",
    "tmp/gone.txt": b"sample{wiped_by_linux}\n",
}
EXT4_TIME = 1796601600   # 2026-12-07 00:00 UTC, so the stored file system's times don't depend on the day it was made
# Made in a scratch folder. Linux deletes an ext4 file by freeing its blocks and emptying the list of
# them in its record (the size goes to 0); debugfs's "rm" only frees them, so the record is emptied by
# hand after it. The file's bytes stay in their block, where the flag search of the whole image finds them.
EXT4_SCRIPT = f"""set -e
find root -exec touch -h -d @{EXT4_TIME} {{}} +
E2FSPROGS_FAKE_TIME={EXT4_TIME} mke2fs -q -t ext4 -b 1024 -U 20261207-0028-4000-8000-000000000028 -E root_owner=0:0 \\
    -d root -F fs.img 1M
inode=$(debugfs -R "stat /tmp/gone.txt" fs.img 2>/dev/null | awk '/^Inode:/ {{print $2; exit}}')
debugfs -w -R "rm /tmp/gone.txt" fs.img
debugfs -w -R "sif <$inode> size 0" fs.img
for word in 0 1 2 3 4 5; do debugfs -w -R "sif <$inode> block[$word] 0" fs.img; done
debugfs -w -R "sif <$inode> block[0] 0xF30A" fs.img
debugfs -w -R "sif <$inode> block[1] 4" fs.img
"""


def _utc(text):
    """Seconds since 1970 for a time in UTC written "2026-11-30 09:12:03"."""
    import datetime
    return int(datetime.datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp())


# Step 28b: a small Linux system whose times tell a story, for the timeline. It is installed (30 files
# within minutes, their modified times the days their packages were built, long before), then worked
# on by hand two days later (5 files: a note, a password change, a key made and deleted, a draft
# whose folder was deleted with it, the shell history), then started again (2 files rewritten).
INSTALLED_AT = _utc("2026-11-30 09:12:03")
FIRST_START = _utc("2026-11-30 09:15:10")
BY_HAND = _utc("2026-12-02 22:41:07")
STARTED_AGAIN = _utc("2026-12-04 07:12:44")
PACKAGES_BUILT = [_utc(day) for day in ("2025-11-20 06:00:00", "2026-03-30 12:50:24", "2026-05-12 08:31:00",
                                        "2026-07-01 17:05:42")]
PROGRAMS = ["bin/busybox", "bin/sh", "sbin/apk", "sbin/init", "lib/ld-musl-x86_64.so.1", "lib/libc.musl-x86_64.so.1",
            "lib/libz.so.1", "lib/libcrypto.so.3", "lib/libssl.so.3", "usr/bin/ssh", "usr/bin/scp", "usr/bin/sftp",
            "usr/bin/wget", "usr/bin/zip", "usr/bin/unzip", "usr/bin/less", "usr/bin/nano", "usr/bin/vim",
            "usr/bin/head", "usr/sbin/sshd", "usr/sbin/crond", "usr/lib/libpcre2-8.so.0", "usr/lib/libncursesw.so.6",
            "usr/lib/libbz2.so.1"]
ACTIVITY_LOG = b"""Nov 30 09:15:10 activity-box syslog.info syslogd started: BusyBox v1.37.0
Nov 30 09:15:10 activity-box kern.notice kernel: Linux version 6.12.1-0-virt (buildozer@build-3-21-x86_64)
Nov 30 09:15:11 activity-box daemon.info init: starting pid 2010, tty '/dev/tty1': '/sbin/getty 38400 tty1'
Nov 30 09:15:12 activity-box auth.info sshd[2105]: Server listening on 0.0.0.0 port 22.
Nov 30 09:15:12 activity-box cron.info crond[2120]: crond (busybox 1.37.0) started, log level 8
Dec  2 22:00:00 activity-box cron.info crond[2120]: USER root pid 2290 cmd run-parts /etc/periodic/15min
Dec  2 22:40:58 activity-box authpriv.notice login[2071]: root login on 'tty1'
Dec  2 22:41:30 activity-box authpriv.notice passwd[2301]: password for root changed by root
Dec  2 22:44:03 activity-box auth.info sshd[2310]: Accepted password for root from 10.0.2.2 port 51644 ssh2
Dec  2 22:46:10 activity-box auth.info sshd[2320]: Failed password for invalid user admin from 10.0.2.2 port 51650 ssh2
Dec  2 22:48:10 activity-box auth.info sshd[2310]: Disconnected from user root 10.0.2.2 port 51644
Dec  4 07:12:46 activity-box syslog.info syslogd started: BusyBox v1.37.0
Dec  4 07:12:46 activity-box kern.notice kernel: Linux version 6.12.1-0-virt (buildozer@build-3-21-x86_64)
Dec  4 07:12:47 activity-box auth.info sshd[2104]: Server listening on 0.0.0.0 port 22.
"""
ACTIVITY_HISTORY = b"""vi notes.txt
passwd
head -c 32 /dev/urandom > /tmp/key.bin
mkdir /tmp/old
vi /tmp/old/draft.txt
rm -r /tmp/old
rm /tmp/key.bin
exit
"""
# every file: (its bytes, when it was created, when it last changed, when it was last modified). The
# programs all hold the same bytes, so a scan reads them once.
ACTIVITY_FILES = {
    **{path: (b"a program of the sample system\n", INSTALLED_AT + 5 * number, INSTALLED_AT + 5 * number,
              PACKAGES_BUILT[number % 4]) for number, path in enumerate(PROGRAMS)},
    "etc/hostname": (b"activity-box\n", INSTALLED_AT + 130, INSTALLED_AT + 130, INSTALLED_AT + 130),
    "etc/passwd": (b"root:x:0:0:root:/root:/bin/sh\n", INSTALLED_AT + 131, INSTALLED_AT + 131, INSTALLED_AT + 131),
    "etc/shadow": (b"root:$6$Ab12$w3HcTuPqRzZ0x9yKdLmNoP:20424:0:::::\n", INSTALLED_AT + 132, BY_HAND + 23, BY_HAND + 23),
    "etc/resolv.conf": (b"nameserver 10.0.2.3\n", INSTALLED_AT + 133, STARTED_AGAIN, STARTED_AGAIN),
    "etc/motd": (b"Welcome to the sample system.\n", INSTALLED_AT + 134, INSTALLED_AT + 134, INSTALLED_AT + 134),
    "var/log/messages": (ACTIVITY_LOG, FIRST_START, STARTED_AGAIN + 3, STARTED_AGAIN + 3),
    "root/notes.txt": (b"Note to self: sample{changed_apart_from_the_rest}\n", BY_HAND, BY_HAND, BY_HAND),
    "root/.ash_history": (ACTIVITY_HISTORY, BY_HAND, BY_HAND + 408, BY_HAND + 408),
    "tmp/key.bin": (bytes.fromhex("9f2c71d0a4e85b36c1f07e92d4ab6318e05c27f9b14d8a63f2e9c05b7a1d4e68"), BY_HAND + 133,
                    BY_HAND + 404, BY_HAND + 133),   # deleted at its changed time, the way Linux does it
    "tmp/old/draft.txt": (b"First draft: sample{its_name_is_gone}\n", BY_HAND + 178, BY_HAND + 323, BY_HAND + 178),
}
# every folder: (when it was created, when it last changed); tmp/old is deleted with the draft in it
ACTIVITY_FOLDERS = {
    **{folder: (INSTALLED_AT, INSTALLED_AT + 134) for folder in ("bin", "sbin", "lib", "usr", "usr/bin", "usr/sbin",
                                                           "usr/lib", "etc", "var", "lost+found")},
    "var/log": (INSTALLED_AT, FIRST_START), "root": (INSTALLED_AT, BY_HAND), "tmp": (INSTALLED_AT, BY_HAND + 404),
    "tmp/old": (BY_HAND + 173, BY_HAND + 323),
}


def _times(where, created, changed, modified):
    """debugfs commands that set a record's four times (and their parts of a second, to 0)."""
    times = {"crtime": created, "ctime": changed, "mtime": modified, "atime": modified}
    return "".join(f"sif {where} {name} @{when}\nsif {where} {name}_extra 0\n" for name, when in times.items())


def activity_script():
    """The shell script that makes the Step 28b file system from the files in root/. debugfs sets every
    time, as mke2fs gives files the time it runs; then the key is deleted the way Linux does it (its
    list of blocks emptied), and the draft's folder is deleted with it, so the draft's name is gone
    and Sleuth Kit finds only its record (in $OrphanFiles), its blocks still listed there."""
    by_path = "".join(_times(f"/{path}", created, changed, modified)
                      for path, (_, created, changed, modified) in ACTIVITY_FILES.items())
    by_path += "".join(_times(f"/{folder}", created, changed, changed) for folder, (created, changed)
                       in ACTIVITY_FOLDERS.items() if folder != "tmp/old")
    by_path += _times("<2>", INSTALLED_AT, INSTALLED_AT + 134, INSTALLED_AT + 134)   # the top folder, /
    _, key_created, key_gone, _ = ACTIVITY_FILES["tmp/key.bin"]
    _, draft_created, draft_gone, _ = ACTIVITY_FILES["tmp/old/draft.txt"]
    old_created, old_gone = ACTIVITY_FOLDERS["tmp/old"]
    after = (_times("<$key>", key_created, key_gone, key_created) + f"sif <$key> dtime @{key_gone}\n"
             + _times("<$draft>", draft_created, draft_gone, draft_created) + f"sif <$draft> dtime @{draft_gone}\n"
             + _times("<$old>", old_created, old_gone, draft_created) + f"sif <$old> dtime @{old_gone}\n"
             + _times("/tmp", INSTALLED_AT, key_gone, key_gone))
    wipe = "".join(f'debugfs -w -R "sif <${name}> block[{word}] 0" fs.img\n' for name in ("key", "old")
                   for word in range(6))
    return f"""set -e
find root -exec touch -h -d @{INSTALLED_AT} {{}} +
E2FSPROGS_FAKE_TIME={INSTALLED_AT} mke2fs -q -t ext4 -b 1024 -U 20261213-0028-4b00-8000-00000000028b -E root_owner=0:0 \\
    -d root -F fs.img 1M
number() {{ debugfs -R "stat $1" fs.img 2>/dev/null | awk '/^Inode:/ {{print $2; exit}}'; }}
key=$(number /tmp/key.bin)
draft=$(number /tmp/old/draft.txt)
old=$(number /tmp/old)
cat > times.txt <<'END'
{by_path}END
debugfs -w -f times.txt fs.img
debugfs -w -R "rm /tmp/key.bin" fs.img
debugfs -w -R "kill_file <$draft>" fs.img
debugfs -w -R "unlink /tmp/old/draft.txt" fs.img
debugfs -w -R "rmdir /tmp/old" fs.img
{wipe}for name in $key $old; do
    debugfs -w -R "sif <$name> size 0" fs.img
    debugfs -w -R "sif <$name> block[0] 0xF30A" fs.img
    debugfs -w -R "sif <$name> block[1] 4" fs.img
done
cat > after.txt <<END
{after}END
debugfs -w -f after.txt fs.img
"""


def _make_ext4(files, script, name):
    """Make an ext4 file system with mke2fs and debugfs (on this system or in WSL) from `files` and the
    shell `script`, and keep it in stored_samples/ as `name`."""
    import os
    import shutil
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory(prefix="flagscan-ext4-") as folder:
        for path, data in files.items():
            (Path(folder) / "root" / path).parent.mkdir(parents=True, exist_ok=True)
            (Path(folder) / "root" / path).write_bytes(data)
        (Path(folder) / "make.sh").write_text(script, newline="\n")
        if shutil.which("mke2fs"):
            command = ["sh", "make.sh"]
        elif os.name == "nt" and shutil.which("wsl.exe"):
            command = ["wsl.exe", "--cd", folder, "-e", "sh", "make.sh"]
        else:
            sys.exit("mke2fs isn't installed, here or in WSL. To install it in Ubuntu: sudo apt install e2fsprogs")
        done = subprocess.run(command, cwd=folder, capture_output=True, text=True)
        # debugfs names itself on every start ("debugfs 1.47.2 (1-Jan-2025)"), and a 1 MB file system is too
        # small for mke2fs to give it a journal; any other complaint is a failure
        complaints = [line for line in done.stderr.splitlines() if line.strip() and not line.startswith("debugfs ")
                      and line.strip() != "Filesystem too small for a journal"]
        if done.returncode != 0 or not (Path(folder) / "fs.img").exists() or complaints:
            sys.exit(f"making the ext4 file system failed: {done.stdout}{done.stderr}")
        STORED_DIR.mkdir(exist_ok=True)
        (STORED_DIR / name).write_bytes((Path(folder) / "fs.img").read_bytes())


def remake_disk_samples(which=("ext4_files.img", "ext4_activity.img")):
    """Make the stored ext4 file systems again, with mke2fs and debugfs on this system or in WSL."""
    if "ext4_files.img" in which:
        _make_ext4(EXT4_FILES, EXT4_SCRIPT, "ext4_files.img")
        print("ext4_files.img: made with mke2fs; tmp/gone.txt deleted the way Linux does it")
    if "ext4_activity.img" in which:
        _make_ext4({path: data for path, (data, *_) in ACTIVITY_FILES.items()}, activity_script(), "ext4_activity.img")
        print("ext4_activity.img: made with mke2fs; every time set with debugfs; tmp/key.bin deleted the way Linux "
              "does it, tmp/old deleted with the draft in it")


FAT_FILES = {
    "notes.txt": b"shopping: milk, eggs, bread\n",
    "photos/cat.txt": b"a picture of a cat would go here\n",
    "photos/secret.txt": b"sample{deleted_but_not_gone}\n",
    "sample{in_a_long_name}.txt": b"the name is the clue\n",
}

SAMPLES += [
    Sample("disk_fat.img", fat12_image(FAT_FILES, deleted=["photos/secret.txt"]), "FAT12 file system",
           ["sample{deleted_but_not_gone}", "sample{in_a_long_name}"],
           "a FAT file system whose deleted file comes back: it is scanned, and saved beside the image. A flag in a "
           "long file name is found too (long names are UTF-16, in pieces of 13 letters, so the raw bytes never "
           "hold it); the deleted file's own text is also in the raw bytes, where the flag search sees it",
           inside={"secret.txt": ["sample{deleted_but_not_gone}"]}, needs="sleuthkit"),
    Sample("disk_gpt.img", gpt_disk([(34, fat12_image({"readme.txt": b"sample{found_through_the_gpt}\n"},
                                                      hidden_sectors=34), BASIC_DATA, "SAMPLES")], 34 + 720 + 34),
           "disk image (GPT partition table)", ["sample{found_through_the_gpt}"],
           "a disk with a GPT partition table and one FAT partition: the file in it is scanned",
           inside={"readme.txt": ["sample{found_through_the_gpt}"]}, needs="sleuthkit"),
    Sample("disk_mbr_ext4.img", mbr_disk([(63, stored("ext4_files.img"), 0x83)], 63 + 1024 * 1024 // SECTOR),
           "disk image (DOS partition table)", ["sample{read_from_the_partition}", "sample{wiped_by_linux}"],
           "a disk with an MBR partition table and one ext4 partition: its files are scanned; a file deleted the way "
           "Linux does it has its name listed and its contents gone (the flag search of the whole image still finds "
           "its text, left behind in a free block)",
           inside={"notes.txt": ["sample{read_from_the_partition}"]}, needs="sleuthkit"),
]


def stored_zlib(data):
    """zlib data that isn't compressed at all: one "stored" block, holding the bytes as they are.

    The 2-byte zlib header (78 01), a block header byte (01: the last block, stored), the length
    and its bitwise opposite (2 bytes each, low byte first), the data, then zlib's own checksum of
    the data (Adler-32, 4 bytes). zlib.compress can give different bytes from one zlib version to
    the next; these never change, so a sample can change one byte and know what a reader will find.
    One stored block holds at most 65535 bytes.
    """
    return (b"\x78\x01\x01" + struct.pack("<HH", len(data), len(data) ^ 0xFFFF) + data
            + struct.pack(">I", zlib.adler32(data)))


PLAIN_ROWS = b"".join(b"\x00" + bytes([40, 90, 160]) * 16 for _ in range(16))   # png_bytes' 16 rows of one colour


def png_around(*chunks):
    """The PNG magic bytes and png_bytes' header (16 x 16, RGB), then the chunks given, then IEND."""
    header = struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", header) + b"".join(chunks) + _png_chunk(b"IEND", b"")


def png_with_broken_pixels():
    """A byte of the compressed pixel data was changed, and the IDAT chunk's checksum fixed to match.

    The chunk checksum (CRC) fits, so the chunk check sees nothing wrong. But zlib keeps a checksum
    of its own at the end of the data (Adler-32), and that one no longer matches."""
    data = bytearray(stored_zlib(PLAIN_ROWS))
    data[100] ^= 0xFF      # a green value in the second row: a stored block's data starts at byte 7
    return png_around(_png_chunk(b"IDAT", bytes(data)))


def png_with_bad_filter():
    """Every row starts with filter 7. Only 0 to 4 exist, so no reader knows how to rebuild the rows."""
    rows = b"".join(b"\x07" + bytes([40, 90, 160]) * 16 for _ in range(16))
    return png_around(_png_chunk(b"IDAT", stored_zlib(rows)))


def png_with_idat_apart():
    """The pixel data split over two IDAT chunks with a text chunk between them. PNG says the IDATs
    must come one after another; the picture still opens, so only a checker notices."""
    data = stored_zlib(PLAIN_ROWS)
    return png_around(_png_chunk(b"IDAT", data[:400]), text_chunk(b"Comment", b"put between the pixel chunks"),
                      _png_chunk(b"IDAT", data[400:]))


# Step 27b: damage that only pngcheck reports (the pngcheck tests check its warnings)
SAMPLES += [
    Sample("png_broken_pixels.png", png_with_broken_pixels(), "PNG image", [],
           "a byte of the compressed pixels was changed and the chunk checksum fixed, so only zlib's own "
           "checksum shows it: pngcheck reports the damage"),
    Sample("png_bad_filter.png", png_with_bad_filter(), "PNG image", [],
           "every row of pixels starts with a filter number that doesn't exist: pngcheck reports it"),
    Sample("png_idat_apart.png", png_with_idat_apart(), "PNG image", [],
           "a text chunk sits between the two IDAT chunks, where PNG doesn't allow one: pngcheck reports it"),
    Sample("png_odd_idot.png", png_bytes(extra=_png_chunk(b"iDOT", bytes(range(200, 228)))), "PNG image", [],
           "an iDOT chunk of Apple's size (28 bytes) holding other data: the chunk check trusts the size, "
           "pngcheck reads the count at its start and reports that the size doesn't fit it"),
]


def primes_below(limit):
    """The prime numbers below `limit`, by the sieve of Eratosthenes: cross out every multiple of
    each number still standing, and what is left is prime."""
    standing = bytearray([1]) * limit
    standing[:2] = b"\x00\x00"   # 0 and 1 aren't prime
    for number in range(2, int(limit ** 0.5) + 1):
        if standing[number]:
            standing[number * number::number] = bytes(len(range(number * number, limit, number)))
    return [number for number in range(limit) if standing[number]]


def hide_at_prime_pixels(values, width, height, message):
    """Hide a message the way zsteg's b1,rgb,lsb,xy,prime reads it: in bit 0 of red, green and blue,
    the first bit at the top of each byte, but only at the pixels whose number (0 is the top-left,
    counting row by row) is a prime: 2, 3, 5, 7, 11... Written bit by bit, sharing nothing with zsteg."""
    values = bytearray(values)
    stream = "".join(f"{byte:08b}" for byte in message)
    places = [pixel * 3 + channel for pixel in primes_below(width * height) for channel in range(3)]
    if len(stream) > len(places):
        raise ValueError(f"the message needs {len(stream)} bits but the prime pixels only have {len(places)}")
    for place, bit in zip(places, stream):
        values[place] = (values[place] & 0xFE) | int(bit)
    return bytes(values)


_NOTE_WORDS = ("the old pier was quiet at dawn and boats rocked in grey water while gulls called over the nets "
               "a man in a red coat walked past the harbour wall with his dog that ran ahead to the end of the "
               "jetty where one lamp still burned from the night before as fishermen mended ropes and talked "
               "about weather prices tides engines and the long winter ahead").split()


def long_note(flag):
    """About 2,000 characters of plain words in a shuffled order, then the flag: zlib packs it into
    more than 256 bytes, more than zsteg shows of a reading, so the whole reading must be copied out."""
    chooser = random.Random(27)   # its own seed: the words are the same on every run
    return " ".join(chooser.choice(_NOTE_WORDS) for _ in range(400)).encode() + b". The flag is " + flag + b"\n"


_SHORT_NOTE = zlib.compress(b"the key is under the mat: sample{zlib_after_its_length}\n", 9)
_PRIME_ZIP = zip_bytes({"prime_note.txt": squeezed(b"sample{a_zip_at_the_prime_pixels}")}, zipfile.ZIP_DEFLATED)

# Step 27b: pixel data only zsteg reads. zsteg runs only with --profile full, so these say profile="full".
SAMPLES += [
    Sample("zsteg_prime.png", png_from_pixels(32, 32, hide_at_prime_pixels(busy_pixels(32, 32), 32, 32,
                                                                           b"sample{only_at_the_prime_pixels}\x00")),
           "PNG image", ["sample{only_at_the_prime_pixels}"],
           "a flag in the last bits of only the prime-numbered pixels (2, 3, 5, 7...): zsteg reads those, "
           "flagscan's pixel checks don't", "zsteg", needs="zsteg", profile="full"),
    Sample("zsteg_zip_prime.png",
           png_from_pixels(64, 64, hide_at_prime_pixels(busy_pixels(64, 64), 64, 64, _PRIME_ZIP)),
           "PNG image", [], "a zip in the last bits of the prime-numbered pixels: zsteg names it, and it is copied out "
           "and opened", inside={"prime_note.txt": ["sample{a_zip_at_the_prime_pixels}"]}, needs="zsteg",
           profile="full"),
    Sample("zsteg_zlib.png",
           png_from_pixels(64, 64, hide_in_low_bits(busy_pixels(64, 64), 64, 64,
                                                    zlib.compress(long_note(b"sample{zlib_packed_in_the_pixels}"), 9))),
           "PNG image", [], "a long note packed with zlib in the last bits: its packed bytes (about 760) run past the "
           "256 zsteg shows, so the whole reading is copied out and unpacked",
           inside={"zsteg_zlib.zsteg_b1_rgb_lsb_xy.txt": ["sample{zlib_packed_in_the_pixels}"]}, needs="zsteg",
           profile="full"),
    Sample("zsteg_zlib_offset.png",
           png_from_pixels(32, 32, hide_in_low_bits(busy_pixels(32, 32), 32, 32,
                                                    struct.pack(">I", len(_SHORT_NOTE)) + _SHORT_NOTE)),
           "PNG image", [], "a short note packed with zlib after 4 bytes giving its length: zsteg finds the stream "
           "4 bytes in and unpacks it itself",
           inside={"zsteg_zlib_offset.zsteg_b1_rgb_lsb_xy.txt": ["sample{zlib_after_its_length}"]}, needs="zsteg",
           profile="full"),
]

# in disk_carving.img's free space (Step 36): only cutting them out finds their flags
CARVING_PNG = png_bytes(12, 12, extra=compressed_text_chunk(b"Comment", b"sample{carved_from_free_space}"))
CARVING_ZIP = zip_bytes({"flag.txt": b"sample{a_zip_in_free_space}\n"}, zipfile.ZIP_DEFLATED)


def carving_disk():
    """Step 36: a FAT disk holding two pictures and a zip as files (one picture deleted, so it comes
    back), and in its free space a picture and a zip that only cutting out finds: the picture's flag is
    in a compressed text chunk, the zip's is compressed, and over 64 KB of the disk follow the zip."""
    files = {"photos/cat.png": png_bytes(24, 24), "docs/notes.zip": zip_bytes({"todo.txt": b"sample{zipped_on_the_disk}\n"},
                                                                                  zipfile.ZIP_DEFLATED),
             "photos/old.png": png_bytes(20, 12)}
    image = bytearray(fat12_image(files, deleted=["photos/old.png"]))
    image[0x20000:0x20000 + len(CARVING_PNG)] = CARVING_PNG
    image[0x30000:0x30000 + len(CARVING_ZIP)] = CARVING_ZIP
    return bytes(image)


SAMPLES += [
    Sample("disk_carving.img", carving_disk(), "FAT12 file system", [],
           "the files on a disk are scanned once: hidden files and binwalk leave them to the disk check and name "
           "them, while the picture and the zip in free space are still cut out, each stopping where it ends "
           "(cut to the end of the disk, the zip couldn't be opened). No flag is in the raw bytes: one is zipped "
           "on the disk, one in a picture's compressed text, one zipped in free space",
           inside={"todo.txt": ["sample{zipped_on_the_disk}"], "disk_carving_0x20000.png": ["sample{carved_from_free_space}"],
                   "flag.txt": ["sample{a_zip_in_free_space}"]}, needs="sleuthkit"),
]


# Step 28b: an ext4 file system on its own (no partition table) whose times tell a story: the disk
# check's timeline points out the two groups apart from the install, shows the shell history and the
# log's lines about logins, and names the draft whose name is gone (made with debugfs, stored)
SAMPLES += [
    Sample("disk_activity.img", stored("ext4_activity.img"), "ext4 file system",
           ["sample{changed_apart_from_the_rest}", "sample{its_name_is_gone}"],
           "a small Linux system installed on 2026-11-30, worked on by hand on 2026-12-02, started again on "
           "2026-12-04: the timeline points out the 5 files of 2026-12-02 and the 2 of 2026-12-04 apart from the 30 "
           "of the install (the programs' modified times, the days their packages were built, don't count), and "
           "the report shows the shell history and the log's 4 lines about logins. A draft deleted with its folder "
           "has no name left: it comes back from $OrphanFiles",
           inside={"notes.txt": ["sample{changed_apart_from_the_rest}"],
                   "OrphanFile-36": ["sample{its_name_is_gone}"]}, needs="sleuthkit"),
]


# Step 29: network captures, built packet by packet, so no outside tool is needed and nothing is
# stored. Each packet is what crossed the network: Ethernet, then IPv4 or IPv6, then TCP or UDP,
# each with its checksum, then the data; the capture file adds the time each packet was seen.
SYN, RST, PSH, ACK, FIN = 0x02, 0x04, 0x08, 0x10, 0x01


def _internet_checksum(data):
    """The 16-bit sum that IP, TCP and UDP use as their checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


class Traffic:
    """The packets of a capture, in the order sent, 10 ms apart. tcp(), udp() and ping() add them."""

    def __init__(self):
        self.frames = []   # (microseconds since 1970, the packet as it crossed the network)
        self.clock = 1765670400 * 1_000_000   # 2025-12-14 00:00 UTC
        self.ident = 1

    def _ip(self, source, destination, protocol, payload):
        """An Ethernet frame holding an IP packet: IPv6 when the addresses are, else IPv4."""
        ends = ipaddress.ip_address(source).packed + ipaddress.ip_address(destination).packed
        if ":" in source:
            frame = b"\x86\xdd" + struct.pack("!IHBB", 0x60000000, len(payload), protocol, 64) + ends
        else:
            header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), self.ident, 0x4000, 64, protocol, 0) + ends
            frame = b"\x08\x00" + header[:10] + struct.pack("!H", _internet_checksum(header)) + header[12:]
        self.clock += 10_000
        self.ident += 1
        self.frames.append((self.clock, b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02" + frame + payload))

    @staticmethod
    def _pseudo(source, destination, protocol, length):
        """What a TCP or UDP checksum covers besides the segment: the addresses, the protocol, the length."""
        ends = ipaddress.ip_address(source).packed + ipaddress.ip_address(destination).packed
        return ends + (struct.pack("!I3xB", length, protocol) if ":" in source else struct.pack("!xBH", protocol, length))

    def _segment(self, source, destination, ports, numbers, flags, data=b""):
        header = struct.pack("!HHIIBBHHH", *ports, *numbers, 5 << 4, flags, 65535, 0, 0)
        total = _internet_checksum(self._pseudo(source, destination, 6, 20 + len(data)) + header + data)
        self._ip(source, destination, 6, header[:16] + struct.pack("!H", total) + header[18:] + data)

    def tcp(self, client, server, exchanges=(), refused=False):
        """A TCP conversation between client and server, each (address, port): the handshake, then each
        exchange (">" from the client or "<" from the server, the data) acknowledged by the other
        end, then both ends closing. refused: the server answers the first packet with a reset."""
        (near, near_port), (far, far_port) = client, server
        out, back = (near_port, far_port), (far_port, near_port)
        mine, theirs = 1000, 5000
        self._segment(near, far, out, (mine, 0), SYN)
        if refused:
            self._segment(far, near, back, (0, mine + 1), RST | ACK)
            return
        self._segment(far, near, back, (theirs, mine + 1), SYN | ACK)
        mine, theirs = mine + 1, theirs + 1
        self._segment(near, far, out, (mine, theirs), ACK)
        for way, data in exchanges:
            if way == ">":
                self._segment(near, far, out, (mine, theirs), PSH | ACK, data)
                mine += len(data)
                self._segment(far, near, back, (theirs, mine), ACK)
            else:
                self._segment(far, near, back, (theirs, mine), PSH | ACK, data)
                theirs += len(data)
                self._segment(near, far, out, (mine, theirs), ACK)
        self._segment(near, far, out, (mine, theirs), FIN | ACK)
        self._segment(far, near, back, (theirs, mine + 1), FIN | ACK)
        self._segment(near, far, out, (mine + 1, theirs + 1), ACK)

    def udp(self, source, destination, datagrams):
        """UDP datagrams from source to destination, each (address, port)."""
        (near, near_port), (far, far_port) = source, destination
        for data in datagrams:
            header = struct.pack("!HHHH", near_port, far_port, 8 + len(data), 0)
            total = _internet_checksum(self._pseudo(near, far, 17, 8 + len(data)) + header + data) or 0xFFFF
            self._ip(near, far, 17, header[:6] + struct.pack("!H", total) + data)

    def ping(self, source, destination, number, data):
        """An ICMP echo request (a ping) carrying data."""
        body = struct.pack("!BBHHH", 8, 0, 0, 0x5050, number) + data
        self._ip(source, destination, 1, body[:2] + struct.pack("!H", _internet_checksum(body)) + body[4:])


def pcap_bytes(traffic):
    """The classic pcap format: a 24-byte header (version 2.4, Ethernet), then each packet after 16
    bytes giving its time and length."""
    packets = [struct.pack("<IIII", when // 1_000_000, when % 1_000_000, len(frame), len(frame)) + frame
               for when, frame in traffic.frames]
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)


def _pcapng_block(kind, body):
    """A pcapng block: its type and length, the body padded to 4 bytes, its length again."""
    body += b"\x00" * (-len(body) % 4)
    return struct.pack("<II", kind, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))


def pcapng_bytes(traffic):
    """The pcapng format Wireshark saves in: a section header, one Ethernet interface, then each packet
    in an enhanced packet block, its time in microseconds."""
    blocks = [_pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)),
              _pcapng_block(0x00000001, struct.pack("<HHI", 1, 0, 65535))]
    blocks += [_pcapng_block(0x00000006, struct.pack("<IIIII", 0, when >> 32, when & 0xFFFFFFFF, len(frame), len(frame))
                             + frame) for when, frame in traffic.frames]
    return b"".join(blocks)


def dns_query(name, number):
    """A DNS question: what is the address of `name`?"""
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", number, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)


def tls_records():
    """The start of a TLS conversation: the client's hello, then two records of encrypted data."""
    hello = b"\x03\x03" + noise(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + b"\x00\x00"
    hello = b"\x01" + len(hello).to_bytes(3, "big") + hello
    sealed = [b"\x17\x03\x03" + struct.pack("!H", size) + noise(size) for size in (64, 48)]
    return [(">", b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello), ("<", sealed[0]), (">", sealed[1])]


def http_download():
    """A GET answered with a gzip-compressed note, the compressed note split over two packets."""
    body = gzip.compress(b"the note says: sample{sent_over_http}\n", mtime=0)
    answer = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: "
              + str(len(body)).encode() + b"\r\n\r\n" + body)
    cut = len(answer) - len(body) // 2
    return [(">", b"GET /files/secret.txt HTTP/1.1\r\nHost: 10.0.0.1\r\nUser-Agent: curl/8.5.0\r\n\r\n"),
            ("<", answer[:cut]), ("<", answer[cut:])]


def captured_traffic():
    """A capture with every kind of traffic Step 29 handles, and none of its flags whole in one packet."""
    me = "10.0.0.2"
    traffic = Traffic()
    # TCP 0: a flag sent in two packets
    traffic.tcp((me, 51000), ("10.0.0.9", 4444), [(">", b"hello, here it comes: sample{split_"),
                                                   (">", b"across_packets}\n"), ("<", b"thanks\n")])
    # TCP 1: a file downloaded over HTTP, gzip-compressed
    traffic.tcp((me, 51001), ("10.0.0.1", 80), http_download())
    # TCP 2: a flag typed over telnet, every letter echoed back by the server
    typed = [exchange for letter in b"sample{typed_over_telnet}" for exchange in ((">", bytes([letter])),
                                                                                    ("<", bytes([letter])))]
    traffic.tcp((me, 51002), ("10.0.0.5", 23), [("<", b"say: ")] + typed)
    # TCP 3 and 4: a file downloaded over FTP, in two packets
    traffic.tcp((me, 51003), ("10.0.0.21", 21), [
        ("<", b"220 ready\r\n"), (">", b"USER alice\r\n"), ("<", b"331 password?\r\n"), (">", b"PASS old pier\r\n"),
        ("<", b"230 logged in\r\n"), (">", b"PASV\r\n"), ("<", b"227 Entering Passive Mode (10,0,0,21,195,80).\r\n"),
        (">", b"RETR notes/plan.txt\r\n"), ("<", b"150 Opening data connection\r\n")])
    traffic.tcp((me, 51004), ("10.0.0.21", 50000), [("<", b"the plan: sample{over_"), ("<", b"ftp}\n")])
    # UDP 0: a flag sent in two datagrams
    traffic.udp((me, 40000), ("10.0.0.9", 9999), [b"sample{udp_", b"in_pieces}\n"])
    # TCP 5: TLS, encrypted: listed, not followed
    traffic.tcp((me, 51005), ("10.0.0.7", 443), tls_records())
    # UDP 1 and 2: two DNS lookups, counted; TCP 6: a connection refused, no data
    for number, name in enumerate(("files.example.com", "update.example.com")):
        traffic.udp((me, 53000 + number), ("10.0.0.53", 53), [dns_query(name, 7 + number)])
    traffic.tcp((me, 51006), ("10.0.0.9", 8080), refused=True)
    # two pings: packets outside any TCP or UDP conversation, counted
    for number in range(2):
        traffic.ping(me, "10.0.0.66", number, b"abcdefghijklmnop")
    return traffic


def ipv6_traffic():
    """A flag sent in two packets over IPv6."""
    traffic = Traffic()
    traffic.tcp(("2001:db8::2", 53000), ("2001:db8::9", 7777),
                [(">", b"over ipv6: sample{six_"), (">", b"in_two}\n"), ("<", b"ok\n")])
    return traffic


SAMPLES += [
    Sample("capture_traffic.pcapng", pcapng_bytes(captured_traffic()), "network capture (pcapng)", [],
           "tshark puts every conversation back together and exports the files sent: a flag split over two "
           "packets, a gzip-compressed file sent over HTTP in two packets, a flag typed over telnet with every "
           "letter echoed (each end on its own reads straight), a file sent over FTP, a flag in two UDP "
           "datagrams; TLS is listed, not followed; two DNS lookups, a refused connection and two pings are counted",
           inside={"tcp0_from_10.0.0.2_51000.txt": ["sample{split_across_packets}"],
                   "tcp2_from_10.0.0.2_51002.txt": ["sample{typed_over_telnet}"],
                   "tcp2_from_10.0.0.5_23.txt": ["sample{typed_over_telnet}"],
                   "udp0_from_10.0.0.2_40000.txt": ["sample{udp_in_pieces}"],
                   "secret.txt": ["sample{sent_over_http}"],
                   "notes%2fplan.txt": ["sample{over_ftp}"]}, needs="tshark"),
    Sample("capture_ipv6.pcap", pcap_bytes(ipv6_traffic()), "network capture (pcap)", [],
           "a flag split over two packets of an IPv6 conversation, in the classic pcap format",
           inside={"tcp0_from_2001-db8--2_53000.txt": ["sample{six_in_two}"]}, needs="tshark"),
]


# Step 32: dumps, a file written out as text. The stored ones are made by the real tools from dumped.zip,
# which is stored with them: zlib can compress the same file differently on another machine, and each dump
# must rebuild exactly the zip it was made from.
DUMPED_FLAG = b"sample{rebuilt_from_a_dump}"
DUMPS = {   # each stored dump of dumped.zip, and the command that made it
    "dump_xxd.txt": "xxd dumped.zip",
    "dump_xxd_plain.txt": "xxd -p dumped.zip",
    "dump_xxd_c_array.txt": "xxd -i dumped.zip",
    "dump_hexdump_c.txt": "hexdump -C dumped.zip",
    "dump_base64.txt": "base64 dumped.zip",
    "dump_swapped.txt": "hexdump dumped.zip",
    "dump_xxd_e.txt": "xxd -e dumped.zip",
}
FORMAT_HEX = "dump_format_hex.txt"   # Windows PowerShell's Format-Hex, written the way > writes it
NEUTRAL_FOLDER = "C:\\ctf"          # the folder Format-Hex's Path line names, instead of the one it ran in


def dumped_zip():
    """The zip the stored dumps are made from. Its flag is in a compressed file, so no dump shows it, and a
    second file of 160 zero bytes, stored as it is, makes hexdump -C write a * line."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data, compression in (("flag.txt", squeezed(DUMPED_FLAG), zipfile.ZIP_DEFLATED),
                                        ("blank.bin", bytes(160), zipfile.ZIP_STORED)):
            archive.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data, compression)
    return buffer.getvalue()


def remake_dump_samples():
    """Make dumped.zip and its dumps in stored_samples/ again: xxd, hexdump and base64 on this system or in
    WSL, and Format-Hex in Windows PowerShell, so on Windows only."""
    import os
    import re
    import shutil
    import subprocess
    import tempfile
    if os.name != "nt" or not shutil.which("powershell.exe"):
        sys.exit("the Format-Hex dump needs Windows PowerShell: run this on Windows")
    data = dumped_zip()
    with tempfile.TemporaryDirectory(prefix="flagscan-dumps-") as folder:
        (Path(folder) / "dumped.zip").write_bytes(data)
        script = "set -e\n" + "".join(f"{command} > {name}\n" for name, command in DUMPS.items())
        (Path(folder) / "make.sh").write_text(script, newline="\n")
        if shutil.which("xxd") and shutil.which("hexdump"):
            command = ["sh", "make.sh"]
        elif shutil.which("wsl.exe"):
            command = ["wsl.exe", "--cd", folder, "-e", "sh", "make.sh"]
        else:
            sys.exit("xxd and hexdump aren't installed, here or in WSL. To install them in Ubuntu: "
                     "sudo apt install xxd bsdextrautils")
        done = subprocess.run(command, cwd=folder, capture_output=True, text=True)
        if done.returncode or done.stderr.strip():
            sys.exit(f"making the dumps failed: {done.stdout}{done.stderr}")
        # UTF-16 with a byte-order mark and Windows line ends, as > writes it in Windows PowerShell; wide
        # enough that the Path line doesn't wrap, since its folder is swapped for a neutral one below
        done = subprocess.run(["powershell.exe", "-NoProfile", "-Command", "Format-Hex -Path dumped.zip | "
                               f"Out-File -Encoding unicode -Width 300 {FORMAT_HEX}"], cwd=folder, capture_output=True,
                              text=True)
        made = Path(folder) / FORMAT_HEX
        if done.returncode or not made.exists():
            sys.exit(f"Format-Hex failed: {done.stdout}{done.stderr}")
        text = made.read_bytes().decode("utf-16")
        text, swapped = re.subn(r"(?m)^(\s+[^:\r\n]+:\s*).*dumped\.zip\r?$",
                                lambda match: match.group(1) + NEUTRAL_FOLDER + "\\dumped.zip\r", text)
        if swapped != 1:
            sys.exit(f"Format-Hex's Path line wasn't found: {text[:300]!r}")
        STORED_DIR.mkdir(exist_ok=True)
        (STORED_DIR / "dumped.zip").write_bytes(data)
        (STORED_DIR / FORMAT_HEX).write_bytes(text.encode("utf-16"))
        for name in DUMPS:
            (STORED_DIR / name).write_bytes((Path(folder) / name).read_bytes())
    print(f"dumped.zip ({len(data)} bytes) and its dumps: {', '.join([*DUMPS, FORMAT_HEX])}")


def data_url_page():
    """A web page with a PNG in a data: URL. The PNG's flag is in a compressed text chunk, so only the
    rebuilt PNG shows it."""
    png = png_bytes(extra=compressed_text_chunk(b"Comment", squeezed(b"sample{png_in_a_web_page}")))
    return (b'<!DOCTYPE html>\n<html>\n<body>\n<p>Our new logo:</p>\n<img alt="logo" src="data:image/png;base64,'
            + base64.b64encode(png) + b'">\n</body>\n</html>\n')


def binary_digits(data, per_line=8):
    """Bytes written as groups of 8 binary digits, `per_line` groups a line."""
    groups = [f"{byte:08b}" for byte in data]
    return "\n".join(" ".join(groups[start:start + per_line]) for start in range(0, len(groups), per_line)).encode() + b"\n"


DUMPED_INSIDE = {"flag.txt": [DUMPED_FLAG.decode()], "blank.bin": []}

SAMPLES += [
    Sample("dumped.zip", stored("dumped.zip"), "ZIP archive", [], "the zip the stored dumps were made from",
           inside=DUMPED_INSIDE),
    Sample("dump_xxd.txt", stored("dump_xxd.txt"), "text", [], "an xxd dump of a zip: rebuilt and scanned",
           inside={"dump_xxd.zip": [], **DUMPED_INSIDE}),
    Sample("dump_xxd_plain.txt", stored("dump_xxd_plain.txt"), "text", [], "xxd -p: plain hex, 60 digits a line",
           inside={"dump_xxd_plain.zip": [], **DUMPED_INSIDE}),
    Sample("dump_xxd_c_array.txt", stored("dump_xxd_c_array.txt"), "text", [], "xxd -i: the bytes as a C array",
           inside={"dump_xxd_c_array.zip": [], **DUMPED_INSIDE},
           # Decode's junk, not a message: ROT47 turns "0x00, " into "_I__[", and the readable score counts the
           # word I each time it comes (see "Readable junk in hex dumps" under Improvements in PLAN.md)
           readable=["_I__[ _I__[ _I__[ _I__[ _I__[ _I__[ _I__[ _I__[ _I__[ _I__[ _I__[ _I__[",
                     "_I_`[ _I__[ _I__[ _I__[ _I__",
                     "_I__[ _I__[ _I__[ _I_a[ _I__[ _I_a[ _I__[ _Ie5[ _I__[ _I__[ _I__[ _I_6[",
                     "_I2_[ _I__[ _I__[ _I__[ _I_h[ _I__[ _I__[ _I__[ _I__[ _I__[ _I__[ _I__[",
                     "[__I_ [__I_ [__I_ [__I_ [__I_ [__I_ [__I_ [__I_ [__I_ [__I_ [__I_ [__I_"]),
    Sample("dump_hexdump_c.txt", stored("dump_hexdump_c.txt"), "text", [],
           "hexdump -C, whose * line stands for 8 more lines of zero bytes",
           inside={"dump_hexdump_c.zip": [], **DUMPED_INSIDE}),
    Sample("dump_base64.txt", stored("dump_base64.txt"), "text", [], "base64 wrapped at 76 characters",
           inside={"dump_base64.zip": [], **DUMPED_INSIDE}),
    Sample("dump_format_hex.txt", stored("dump_format_hex.txt"), "text (UTF-16)", [],
           "Windows PowerShell's Format-Hex saved with > (UTF-16): it left out the zip's last byte, a 00 on a line "
           "of its own, which is put back", inside={"dump_format_hex.zip": [], **DUMPED_INSIDE}),
    Sample("dump_swapped.txt", stored("dump_swapped.txt"), "text", [],
           "plain hexdump: 2-byte words, each pair of bytes swapped on a PC; refused, never read wrong",
           # Decode's junk again: ROT47 turns 2 into a, and the word a counts twice (see the C array above)
           readable=["____`g_ ____ _a__ _a__ e5__ ____ _6__ ___` ____",
                     "____ `___ __6_ ____ __5e __a_ __a_ ____ _g`____",
                     "____`a_ ec5a __a` ____ __f_ ____ ___g ____ ____",
                     "____ ____ g___ ____ _f__ ____ `a__ a5ce _a`____"]),
    Sample("dump_xxd_e.txt", stored("dump_xxd_e.txt"), "text", [],
           "xxd -e: each 4-byte group written backwards; refused, never read wrong"),
    Sample("dump_data_url.html", data_url_page(), "text", [],
           "a web page with a PNG in a data: URL, the PNG's flag in a compressed text chunk",
           inside={"dump_data_url.png": ["sample{png_in_a_web_page}"]}),
    Sample("dump_binary.txt", binary_digits(gzip.compress(squeezed(b"sample{zeros_and_ones_rebuilt}"), mtime=0)), "text",
           [], "a gzip file written as binary digits, 8 groups a line",
           inside={"dump_binary.gz": [], "dump_binary": ["sample{zeros_and_ones_rebuilt}"]}),
    Sample("dump_decimal.txt", str(list(zip_bytes({"flag.txt": squeezed(b"sample{numbers_to_a_zip}")},
                                                   zipfile.ZIP_DEFLATED))).encode() + b"\n", "text", [],
           "a zip written as a list of decimal numbers, [80, 75, 3, 4, ...]",
           inside={"dump_decimal.zip": [], "flag.txt": ["sample{numbers_to_a_zip}"]}),
]


# Step 37: a gzip has no end marker, so a gzip cut out of other data ran on to the end of it; now it is
# unpacked to find where it ends
GZIP_INSIDE = gzip.compress(b"a note squeezed with gzip: sample{gzip_cut_where_it_ends}\n" * 3, mtime=0)

SAMPLES += [
    Sample("gzip_inside.dat", unreadable(300) + GZIP_INSIDE + unreadable(200), "unknown data", [],
           "a gzip in the middle of other data: hidden files cuts it out where the gzip ends, found by unpacking it, "
           "not at the end of the file",
           inside={"gzip_inside_0x12c": ["sample{gzip_cut_where_it_ends}"]}),
]


# Step 44: UTF-16 text has a zero byte between its letters, so a decoder's result that is UTF-16 is read as text
# too, and a UTF-16 text file is searched for flags as text
def powershell_encoded(command):
    """A command the way PowerShell's -EncodedCommand takes it: base64 of UTF-16, little-endian, with no
    byte-order mark."""
    return base64.b64encode(command.encode("utf-16-le")).decode()


SAMPLES += [
    Sample("powershell_encoded.txt",
           ("a scheduled task's action, copied out:\npowershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand "
            + powershell_encoded("Write-Output 'sample{an_encoded_command}'") + "\n").encode(),
           "text", ["sample{an_encoded_command}"],
           "a PowerShell command line with -EncodedCommand: base64 of UTF-16 with no byte-order mark", "base64 -> utf-16"),
    Sample("hex_utf16.txt", b"the author field, as hex:\n" + pdf_text("sample{hex_then_utf16}")[1:-1] + b"\n",
           "text", ["sample{hex_then_utf16}"],
           "hex of UTF-16 text with a byte-order mark (FE FF), the way a PDF stores a text string", "hex -> utf-16"),
    Sample("utf16_plain_flag.txt",
           b"\xff\xfe" + "Name   Value\r\n----   -----\r\nflag   sample{plain_in_utf16}\r\n".encode("utf-16-le"),
           "text (UTF-16)", ["sample{plain_in_utf16}"],
           "a flag written plainly in a UTF-16 text file, with a byte-order mark and Windows line ends, as Windows "
           "PowerShell 5.1's > writes", "utf-16"),
]


# Step 50: footprints. A zip the way a person makes one: a hint that names the picture beside it, each file
# with the time it was last changed, and in the picture the camera's name and the time it was taken
def dated_zip(members):
    """A zip holding {name: (its bytes, when it was last changed)}, compressed, so only opening it shows them."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, (data, changed) in members.items():
            archive.writestr(zipfile.ZipInfo(name, date_time=changed), data, zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


SAMPLES += [
    Sample("footprints.zip", dated_zip({
        "hint.txt": (b"Look closely at photo.jpg: everything you need is in the picture.\n", (2026, 12, 1, 14, 2, 0)),
        "photo.jpg": (jpeg_with_exif(exif_bytes([(0x010F, 2, "Canon"), (0x0110, 2, "Canon EOS 80D")],
                                                exif=[(0x9003, 2, "2026:12:01 13:58:00")])), (2026, 12, 1, 14, 5, 0)),
    }), "ZIP archive", [],
           "a hint and the picture it names, in one zip: with --json, their footprints say which zip they came from, "
           "the time it kept for each, the camera that took the picture, and that the hint names the picture",
           inside={"hint.txt": [], "photo.jpg": []}),
]


# ---------------------------------------------------------------- files of crypto numbers (Step 56)

P_521, P_607 = 2**521 - 1, 2**607 - 1   # two known primes, so none has to be searched for


def xored(data, key):
    return bytes(byte ^ key[at % len(key)] for at, byte in enumerate(data))


def numbers_file(**numbers):
    return "".join(f"{name} = {value}\n" for name, value in numbers.items()).encode()


def dh_private_key():
    """A Diffie-Hellman exchange whose file gives away b. The flag is XORed with the SHA-256 of the shared key:
    32 bytes, too many to guess, so the scan can only point at the way in."""
    g, a, b = 3, 2**500 + 12345, 2**490 + 6789
    public = pow(g, a, P_521)
    shared = pow(public, b, P_521)
    key = hashlib.sha256(shared.to_bytes((shared.bit_length() + 7) // 8, "big")).digest()
    return numbers_file(g=g, p=P_521, A=public, b=b, enc=xored(b"sample{the_private_key_was_there}", key).hex())


def rsa_numbers(flag, **more):
    n = P_521 * P_607
    return numbers_file(n=n, e=65537, c=pow(int.from_bytes(flag, "big"), 65537, n), **more)


SAMPLES += [
    Sample("dh_private_key.txt", dh_private_key(), "text", [],
           "Diffie-Hellman numbers with a private key among them: named, with the formula that uses it"),
    Sample("rsa_factors.txt", rsa_numbers(b"sample{the_factors_were_there}", p=P_521, q=P_607), "text", [],
           "RSA numbers with the secret factors of n among them"),
    Sample("rsa_public.txt", rsa_numbers(b"sample{nothing_given_away}"), "text", [],
           "RSA numbers with nothing given away: named, with one thing to try"),
]


def build(folder=SAMPLES_DIR):
    """Write every sample into the folder and return the folder."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    for sample in SAMPLES:
        (folder / sample.name).write_bytes(sample.data)
    return folder


if __name__ == "__main__":
    if sys.argv[1:] == ["--steghide"]:
        remake_steghide_samples()
    elif sys.argv[1:] == ["--disk"]:
        remake_disk_samples()
    elif sys.argv[1:] == ["--dumps"]:
        remake_dump_samples()
    else:
        target = build(sys.argv[1] if len(sys.argv) > 1 else SAMPLES_DIR)
        print(f"{len(SAMPLES)} samples written to {target}")
