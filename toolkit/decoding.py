"""The decoders, and the search that tries them on a piece of text.

A decoder takes bytes and yields (label, decoded bytes) for each way it can decode them.
Every decoder here is strict: it first checks that the input looks right (hex needs an even
number of hex digits, base32 needs A-Z and 2-7...) and says no fast when it doesn't. That
strictness is what keeps wrong guesses out of the results.

To add a decoder: write a function below and put @decoder("name") on it.
"""
import base64
import binascii
import re
import urllib.parse
from collections import deque
from dataclasses import dataclass
from typing import Callable


@dataclass
class Decoder:
    name: str
    decode: Callable   # decode(bytes) -> yields (label, bytes)


DECODERS: list[Decoder] = []


def decoder(name):
    def register(function):
        DECODERS.append(Decoder(name, function))
        return function
    return register


_READABLE = bytes(range(32, 127)) + b"\t\n\r"


def readable_share(data):
    """How much of the data is ordinary readable characters, from 0.0 to 1.0."""
    if not data:
        return 0.0
    return 1 - len(data.translate(None, _READABLE)) / len(data)


def _text(data):
    """The data as plain text with the ends trimmed, or None if it isn't plain text."""
    try:
        return data.decode("ascii").strip()
    except UnicodeDecodeError:
        return None


# ---------------------------------------------------------------- the decoders

_BASE64 = re.compile(r"[A-Za-z0-9+/\-_\s]+=*")


@decoder("base64")
def base64_decode(data):
    text = _text(data)
    if not text or len(text) < 8 or not _BASE64.fullmatch(text):
        return
    text = re.sub(r"\s+", "", text).rstrip("=")
    text += "=" * (-len(text) % 4)   # CTF base64 often has its = padding cut off
    url_safe = b"-_" if ("-" in text or "_" in text) else None
    try:
        yield "base64", base64.b64decode(text, altchars=url_safe, validate=True)
    except binascii.Error:
        pass


_BASE32 = re.compile(r"[A-Z2-7\s]+=*")


@decoder("base32")
def base32_decode(data):
    text = _text(data)
    if not text or len(text) < 8 or not _BASE32.fullmatch(text):
        return
    text = re.sub(r"\s+", "", text).rstrip("=")
    text += "=" * (-len(text) % 8)
    try:
        yield "base32", base64.b32decode(text)
    except binascii.Error:
        pass


@decoder("hex")
def hex_decode(data):
    text = _text(data)
    if not text:
        return
    text = re.sub(r"0x|\\x|[\s:,]", "", text, flags=re.IGNORECASE)   # also accepts 0x41, \x41, 41:42, 41 42
    if len(text) >= 8 and len(text) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", text):
        yield "hex", bytes.fromhex(text)


@decoder("binary")
def binary_decode(data):
    text = _text(data)
    if not text or not re.fullmatch(r"[01\s]+", text):
        return
    groups = text.split()
    if len(groups) > 1 and all(len(group) == 8 for group in groups):
        yield "binary", bytes(int(group, 2) for group in groups)
        return
    bits = "".join(groups)
    if len(bits) >= 16 and len(bits) % 8 == 0:
        yield "binary", int(bits, 2).to_bytes(len(bits) // 8, "big")


@decoder("numbers")
def numbers_decode(data):
    """A list of character codes: decimal (102 108 97 103) or octal (146 154 141 147)."""
    text = _text(data)
    if not text or not re.fullmatch(r"\d{1,3}(?:[\s,;]+\d{1,3}){3,}", text):
        return
    numbers = re.split(r"[\s,;]+", text)
    values = [int(number) for number in numbers]
    if all(value < 256 for value in values):
        yield "decimal", bytes(values)
    try:
        octal = [int(number, 8) for number in numbers]
    except ValueError:
        return
    if all(value < 256 for value in octal):
        yield "octal", bytes(octal)


@decoder("url")
def url_decode(data):
    if len(re.findall(rb"%[0-9a-fA-F]{2}", data)) >= 2:
        yield "url", urllib.parse.unquote_to_bytes(data)


MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H",
    "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P",
    "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9", "..--.-": "_", "-....-": "-",
}


@decoder("morse")
def morse_decode(data):
    text = _text(data)
    if not text or not re.fullmatch(r"[.\-/|\s]+", text) or text.count(" ") < 2:
        return
    words = []
    for word in re.split(r"\s*[/|]\s*|\s{3,}", text):
        letters = [MORSE.get(code) for code in word.split()]
        if None in letters:
            return
        if letters:
            words.append("".join(letters))
    if words:
        yield "morse", " ".join(words).encode()


# ---------------------------------------------------------------- what to try decoding

_TOKEN = re.compile(rb"[A-Za-z0-9+/_\-]{12,}={0,2}")
MAX_PIECES = 300


def pieces(data):
    """The parts of a text worth trying: all of it, each line, and each long unbroken run.

    Returns (where, bytes) pairs. Encoded text is usually one line or one "word" inside
    ordinary writing, so trying only the whole file would miss it.
    """
    found, seen = [], set()

    def add(where, piece):
        piece = piece.strip()
        if len(piece) >= 8 and piece not in seen:
            seen.add(piece)
            found.append((where, piece))

    add("the whole text", data)
    lines = data.splitlines()
    if len(lines) > 1:
        for number, line in enumerate(lines, 1):
            add(f"line {number}", line)
    for match in _TOKEN.finditer(data):
        add(f"offset 0x{match.start():x}", match.group())
    return found[:MAX_PIECES]


# ---------------------------------------------------------------- the search

DEFAULT_CHAIN = 6      # the longest chain of decodings to try
MAX_RESULTS = 5000     # stop one search after this many decoded results
GARBAGE_BELOW = 0.9    # a result less readable than this is a dead end and isn't decoded further


def search(piece, pattern, max_chain=DEFAULT_CHAIN):
    """Search chains of decoders for a flag. Returns [(flag, [steps])], shortest chain first.

    Picture a tree: the piece is the root, and every decoder that accepts a result grows a branch
    from it. The search goes level by level (every 1-step decoding, then every 2-step chain...),
    so the shortest explanation for a flag is the one found. Three things keep the tree small:
    strict decoders refuse most inputs, a result already seen is never explored again, and a
    result that is mostly unreadable bytes is treated as a dead end.
    """
    hits, flags_found = [], set()
    seen = {piece}
    queue = deque([(piece, [])])
    results_made = 0
    while queue:
        data, steps = queue.popleft()
        if len(steps) >= max_chain:
            continue
        for item in DECODERS:
            try:
                results = list(item.decode(data))
            except Exception:   # a decoder choking on odd input is a "no", not a crash
                continue
            for label, decoded in results:
                if not decoded or decoded in seen:
                    continue
                seen.add(decoded)
                results_made += 1
                path = steps + [label]
                for match in pattern.finditer(decoded):
                    flag = match.group().decode("ascii")
                    if flag not in flags_found:
                        flags_found.add(flag)
                        hits.append((flag, path))
                if readable_share(decoded) >= GARBAGE_BELOW:
                    queue.append((decoded, path))
                if results_made >= MAX_RESULTS:
                    return hits
    return hits
