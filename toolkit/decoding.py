"""The decoders, and the search that tries them on a piece of text.

A decoder takes bytes and yields (label, decoded bytes) for each way it can decode them.
Most decoders are strict: they first check that the input looks right (hex needs an even
number of hex digits, base32 needs A-Z and 2-7...) and say no fast when it doesn't. That
strictness is what keeps wrong guesses out of the results. The brute decoders (caesar, rot47,
atbash, reverse) accept anything, so the search limits how they combine.

To add a decoder: write a function below and put @decoder("name") on it.
"""
import base64
import binascii
import itertools
import re
import urllib.parse
from collections import deque
from dataclasses import dataclass
from typing import Callable

from .filetype import read_utf16


@dataclass
class Decoder:
    name: str
    decode: Callable        # decode(bytes) -> yields (label, bytes)
    family: str = "strict"  # "strict", "rotation" (caesar, rot47, atbash) or "reverse"
    title: str = ""         # its name in the progress report, e.g. "Base64 Decode"
    refused: str = ""       # what the progress report says when it refused everything, e.g. "not base64"


DECODERS: list[Decoder] = []


def decoder(name, family="strict", title=None, refused=None):
    def register(function):
        DECODERS.append(Decoder(name, function, family, title or name.capitalize(), refused or f"not {name}"))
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


@decoder("base64", title="Base64 Decode", refused="not base64")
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


@decoder("base32", title="Base32 Decode", refused="not base32")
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


_HEX_SEPARATORS = re.compile(r"0x|\\x|[\s:,]", re.IGNORECASE)   # also accepts 0x41, \x41, 41:42, 41 42
_HEX_DIGITS = re.compile(r"[0-9a-fA-F]+")
# A character that is neither a hex digit nor part of a separator: a text holding one isn't hex, since taking the
# separators out leaves it there. Looked for first (Step 47), so prose is refused at the first such character,
# instead of after the separators were taken out of all of it.
_NOT_HEX = re.compile(r"[^0-9a-fA-FxX\\\s:,]")


@decoder("hex", title="Hex Decode", refused="not hex")
def hex_decode(data):
    text = _text(data)
    if not text or _NOT_HEX.search(text):
        return
    text = _HEX_SEPARATORS.sub("", text)
    if len(text) >= 8 and len(text) % 2 == 0 and _HEX_DIGITS.fullmatch(text):
        yield "hex", bytes.fromhex(text)


@decoder("binary", title="Binary Decode", refused="not binary (0s and 1s in groups of 8)")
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


@decoder("numbers", title="Decimal / Octal Decode", refused="not character codes")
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


@decoder("url", title="URL Decode", refused="no %-encoding")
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


@decoder("morse", title="Morse Decode", refused="not morse code")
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


# ---------------------------------------------------------------- the brute decoders
#
# These are different: they "work" on any text at all, so they can't refuse wrong input.
# Caesar alone gives 25 results for every piece. The search therefore limits them:
# a rotation is never tried straight after another rotation (rot3 then rot5 is just rot8).

_LOWER = bytes(range(97, 123))
_UPPER = bytes(range(65, 91))
CAESAR = {shift: bytes.maketrans(_LOWER + _UPPER,
                                 _LOWER[shift:] + _LOWER[:shift] + _UPPER[shift:] + _UPPER[:shift])
          for shift in range(1, 26)}
ATBASH = bytes.maketrans(_LOWER + _UPPER, _LOWER[::-1] + _UPPER[::-1])
ROT47 = bytes.maketrans(bytes(range(33, 127)), bytes(range(80, 127)) + bytes(range(33, 80)))
_HAS_LETTERS = re.compile(rb"[A-Za-z]")


@decoder("reverse", family="reverse", title="Reverse")
def reverse_decode(data):
    yield "reverse", data[::-1]


@decoder("caesar", family="rotation", title="Caesar / ROT13")
def caesar_decode(data):
    """Every letter moved along the alphabet. rot13 is the famous one; all 25 shifts are tried."""
    if _HAS_LETTERS.search(data):
        for shift in range(1, 26):
            yield f"rot{shift}", data.translate(CAESAR[shift])


@decoder("rot47", family="rotation", title="ROT47")
def rot47_decode(data):
    """Like rot13, but over all 94 printable characters, so digits and punctuation move too."""
    yield "rot47", data.translate(ROT47)


@decoder("atbash", family="rotation", title="Atbash")
def atbash_decode(data):
    """The alphabet backwards: a becomes z, b becomes y."""
    if _HAS_LETTERS.search(data):
        yield "atbash", data.translate(ATBASH)


# ---------------------------------------------------------------- XOR
#
# XOR combines every byte with a key byte, and doing it twice with the same key gives the
# original back. So "decrypting" is the same operation as encrypting; all that's missing is the key.

XOR_MAX_LENGTH = 65_536    # XOR is not tried on anything longer than this
XOR_PROOF = 1              # how many bytes a repeating key must be seen repeating before it is trusted
_XOR_TABLES = [bytes(byte ^ key for byte in range(256)) for key in range(256)]


def known_starts(prefix):
    """The exact bytes a flag may start with, e.g. b"sample{": the known text used to recover a key."""
    starts = []
    for variant in (prefix, prefix.lower(), prefix.upper()):
        start = variant.encode() + b"{"
        if start not in starts:
            starts.append(start)
    return starts


def _show_key(key):
    if all(32 <= byte < 127 for byte in key) and len(key) > 1:
        return "xor key '" + key.decode("ascii") + "'"
    return "xor key 0x" + key.hex()


_ALL_BYTES = bytes(range(256))


def single_byte_keys(data, starts=()):
    """The one-byte XOR keys worth trying on the data, smallest first. A flag needs a "{" and a "}", so
    only a key that turns bytes the data holds into both. The keys come from the byte values the data
    holds, found once (Step 43): before, the data was searched twice for each of the 255 keys.

    A flag also begins with one of `starts` (see known_starts), which hold its prefix in every case the
    flag pattern accepts, so a key must also turn two bytes in a row of the data into the last two of one
    of them, such as "e{" or "E{" (Step 47), instead of XORing all the data and searching it for a flag."""
    present = _ALL_BYTES.translate(None, _ALL_BYTES.translate(None, data))   # each value the data holds, once
    keys = {byte ^ 0x7B for byte in present} & {byte ^ 0x7D for byte in present} - {0}
    ends = {start[-2:] for start in starts if len(start) > 1}
    if ends:
        keys &= _keys_making(data, ends)
    return sorted(keys)


def _keys_making(data, pairs):
    """The one-byte keys that turn two bytes in a row of the data into one of `pairs`, found for all keys at once:
    a key turns bytes a, b into p, q only where a XOR b is p XOR q (the key cancels out), and the key is then
    b XOR q. So each byte is XORed with the next (as two big numbers), and the places holding p XOR q give the
    keys."""
    if len(data) < 2:
        return set()
    between = (int.from_bytes(data[:-1], "big") ^ int.from_bytes(data[1:], "big")).to_bytes(len(data) - 1, "big")
    keys = set()
    for first, second in pairs:
        place = between.find(first ^ second)
        while place != -1:
            keys.add(data[place + 1] ^ second)
            place = between.find(first ^ second, place + 1)
    return keys


def xor_attacks(data, pattern, starts):
    """Yield (label, flag) for every XOR key that turns the data into something holding a flag."""
    if not data or len(data) > XOR_MAX_LENGTH:
        return
    found = set()
    # 1) single-byte key: only 255 possibilities, so try them all (those that can make a flag).
    for key in single_byte_keys(data, starts):
        for match in pattern.finditer(data.translate(_XOR_TABLES[key])):
            flag = match.group().decode("ascii")
            if flag not in found:
                found.add(flag)
                yield _show_key(bytes([key])), flag
    # 2) repeating key, from known text. If the data starts with an encrypted flag, then
    #    data XOR "sample{" gives back the key bytes, repeating. A key of length k is trusted
    #    once it has been seen repeating for XOR_PROOF bytes inside that known start.
    for start in starts:
        if len(data) < len(start):
            continue
        stream = bytes(a ^ b for a, b in zip(data, start))
        for length in range(2, len(start) - XOR_PROOF + 1):
            if stream[length:] != stream[:-length]:
                continue   # not repeating every `length` bytes (compares the stream with itself, shifted)
            key = stream[:length]
            if not any(key):
                continue   # a key of zeros changes nothing: the flag is already in plain sight
            plain = bytes(byte ^ key[i % length] for i, byte in enumerate(data))
            for match in pattern.finditer(plain):
                flag = match.group().decode("ascii")
                if flag not in found:
                    found.add(flag)
                    yield _show_key(key), flag


# ---------------------------------------------------------------- does it read like language?

_LETTERS_AND_SPACES = _LOWER + _UPPER + b" _"
# log10 of how often each letter appears in English text (e is common, z is rare)
_LETTER_WEIGHT = dict(zip("abcdefghijklmnopqrstuvwxyz", (
    -1.09, -1.82, -1.55, -1.37, -0.90, -1.66, -1.70, -1.21, -1.15, -2.82, -2.11, -1.40, -1.62,
    -1.17, -1.12, -1.72, -3.02, -1.22, -1.20, -1.04, -1.55, -2.01, -1.62, -2.82, -1.70, -3.13)))
COMMON_WORDS = frozenset("""the be to of and a in that have i it for not on with he as you do at this but his by
from they we say her she or an will my one all would there their what so up out if about who get which go me
when make can like time no just him know take into year your good some could them see other than then now look
only come its over think also back after use two how our work first well way even new want because any these
give day most us is are was were has had here hello world find found inside second third meeting open door
next try under behind where""".split())

# Words that turn up in CTF hints and messages. Kept apart from the everyday words so the list
# is easy to find and add to: when the tool misses a hint, put its key words here.
CTF_WORDS = frozenset("""flag key password passphrase secret hidden hint clue answer code message file cipher
decode encode decrypt encrypt decrypted encrypted base hex binary xor rot caesar hash salt token admin root
user login shell exploit reverse crypto stego steganography forensics challenge ctf capture solve solved
image picture pixel pixels metadata zip archive extract""".split())

KNOWN_WORDS = COMMON_WORDS | CTF_WORDS   # what the readable score counts as real words

_KNOWN_WORDS = frozenset(word.encode() for word in KNOWN_WORDS)   # as bytes, as _score finds the words (Step 47)
_BYTE_WEIGHT = {ord(letter): weight for letter, weight in _LETTER_WEIGHT.items()}
_WORD = re.compile(rb"[a-z]+")

READABLE_ENOUGH = 1.2    # the lowest total score that counts as readable
ENOUGH_KNOWN_WORDS = 0.25   # at least this share of the letters must sit in common words


# CTF text often swaps letters for look-alike digits and symbols: f1@g, p@ssw0rd, h1dd3n.
# Before looking for words, the score reads those back as letters. A 1 can stand for i or l
# (h1dden, f1ag), so both readings are tried and the better one counts.
_LOOK_ALIKES = b"034578@$!"
_AS_LETTERS = b"oeastbasi"
LEET_READINGS = [bytes.maketrans(_LOOK_ALIKES + b"1", _AS_LETTERS + b"i"),
                 bytes.maketrans(_LOOK_ALIKES + b"1", _AS_LETTERS + b"l")]


_HAS_LOOK_ALIKES = re.compile(rb"[0134578@$!]")
# A word that a reading changes (Step 43): 3 or more letters, digits and @$! in a row, at least one of
# them a letter and at least one a look-alike. The look-behind lets a match start only where a word
# starts, so a word is read a few times, not again from every place in it.
_CHANGING_WORD = re.compile(rb"(?<![A-Za-z0-9@$!])(?=[A-Za-z0-9@$!]*[A-Za-z])(?=[A-Za-z0-9@$!]*[0134578@$!])"
                            rb"([A-Za-z0-9@$!]{3,})(?![A-Za-z0-9@$!])")


def _read_look_alikes(data, reading):
    """Swap look-alikes for letters, but only inside words of 3 or more characters that already
    hold a real letter. That leaves numbers alone: "73 61 6e" must not turn into words.

    Only the words that change are picked out, and they are translated in one list (Step 43):
    before, every word was handed to a Python function, even the many a reading leaves alone."""
    return _read_parts(_CHANGING_WORD.split(data), reading)


def _read_parts(parts, reading):
    """A reading of data split by _CHANGING_WORD: the text between the words that change, then each such word."""
    read = parts[:]
    read[1::2] = [word.translate(reading) for word in parts[1::2]]
    return b"".join(read)


def english_score(data):
    """The best of three readings: the data as written, and with look-alike symbols read as letters.

    The words that a reading changes are found once for both readings, and a reading is scored only when
    it differs from the data and from the other reading (Step 47): text holding a digit often has no word
    that a reading changes (a year, a version number), and the two readings differ only where a changing
    word holds a 1."""
    data = data[:2000]
    plain = _score(data)
    if not _HAS_LOOK_ALIKES.search(data):
        return plain   # nothing to read differently, so skip the extra work
    parts = _CHANGING_WORD.split(data)
    if len(parts) == 1:
        return plain   # no word that a reading changes: each reading is the data as written
    return max(plain, *map(_score, {_read_parts(parts, reading) for reading in LEET_READINGS}))


def _score(data):
    """How much the data reads like English. Real sentences score about 1.4 to 2; gibberish under 1.

    Two signals are added together. Letter frequency: English leans on e, t, a, o, and gibberish
    doesn't (about 1.0 for English, 0.2 for random letters). Known words: the share of the
    letters that sit in everyday words (COMMON_WORDS) or CTF words (CTF_WORDS), from 0 to 1.
    Letter frequency alone is fooled by short text and by English written backwards, so a
    result also needs enough known words to count.
    """
    if len(data) < 8 or 1 - len(data.translate(None, _LETTERS_AND_SPACES)) / len(data) < 0.8:
        return 0.0
    # The word test comes first because it is cheap and nearly all gibberish fails it,
    # which saves weighing every letter of a result that was never going to count.
    # The words are found in the bytes themselves (Step 47): bytes.lower() makes the same letters a to z as
    # str.lower() does on the bytes read as Latin-1, which lowers no other byte to one of them.
    words = _WORD.findall(data.lower())
    known = [word for word in words if word in _KNOWN_WORDS]
    if len(known) < 2:
        return 0.0   # one known word can be chance (a piece of a flag such as Rot_Thirteen); two is a message
    letters = b"".join(words)
    letter_count = len(letters)
    word_share = sum(len(word) for word in known) / letter_count
    if word_share < ENOUGH_KNOWN_WORDS:
        return 0.0
    # the same weights added in the same order as letter by letter, word by word
    letter_score = (sum(map(_BYTE_WEIGHT.__getitem__, letters)) / letter_count + 1.75) / 0.5
    return letter_score + word_share


# ---------------------------------------------------------------- what to try decoding

_TOKEN = re.compile(rb"[A-Za-z0-9+/_\-]{12,}={0,2}")
DEFAULT_PIECES = 500   # the most pieces one text is split into (the whole text, its lines, its unbroken runs)

# A line "looks encoded" when it is nothing but one encoding's alphabet, so it is worth trying ahead
# of ordinary prose: a single unbroken run with no spaces (base64, base32, hex, %-encoding), or only
# digits and spaces (binary, decimal and octal character codes), or only morse characters.
_RUN = re.compile(rb"(?i)[a-z0-9+/_=%.~\-]{8,}")
_DIGIT_GROUPS = re.compile(rb"[0-9 ]{8,}")
_MORSE = re.compile(rb"[.\-/ ]{8,}")


def _looks_encoded(line):
    text = line.strip()
    if len(text) < 8:
        return False
    if b" " not in text:
        return bool(_RUN.fullmatch(text))
    return bool(_DIGIT_GROUPS.fullmatch(text) or _MORSE.fullmatch(text))


def ordered_pieces(data):
    """Every part worth trying to decode, best first: the whole text, then the unbroken runs and the
    lines that look encoded, then the remaining lines in file order. Returns (where, bytes) pairs,
    each piece once, with no cap; the caller keeps as many as its limit allows.

    Encoded text usually sits as one line or one "word" inside ordinary writing, so trying only the
    whole file would miss it, and when a file has more pieces than the limit the encoded-looking ones
    should be tried before the prose.
    """
    seen = set()
    whole, encoded, tokens, plain = [], [], [], []

    def take(bucket, where, piece):
        piece = piece.strip()
        if len(piece) >= 8 and piece not in seen:
            seen.add(piece)
            bucket.append((where, piece))

    take(whole, "the whole text", data)
    lines = data.splitlines()
    if len(lines) > 1:
        for number, line in enumerate(lines, 1):
            # a line that is itself encoded is tried before prose, and keeps its friendly "line N"
            take(encoded if _looks_encoded(line) else plain, f"line {number}", line)
    for match in _TOKEN.finditer(data):
        # unbroken runs catch encoded text sitting inside a prose line; a run that is a whole line
        # was already taken above, so this mostly adds the mid-line ones
        take(tokens, f"offset 0x{match.start():x}", match.group())
    return whole + encoded + tokens + plain


def pieces(data, limit=DEFAULT_PIECES):
    """The first `limit` parts worth trying (see ordered_pieces), best first."""
    return ordered_pieces(data)[:limit]


EVERY_PIECE_BELOW = 1_000_000   # a text smaller than this (in bytes) has all its pieces listed and counted
_BREAK = re.compile(rb"\r\n|\r|\n")


def _lines(data):
    """The lines of a text one at a time, split where bytes.splitlines() splits, without making
    them all at once (rockyou.txt has 14 million). It looks for each line break, not for each line
    (Step 39): a pattern for a whole line read the rest of a text with no break again from every place
    in it, so a 1.6 MB log written on one line took 5.7 hours."""
    start = 0
    for match in _BREAK.finditer(data):
        yield data[start:match.start()]
        start = match.end()
    if start < len(data):
        yield data[start:]


def line_count(data):
    """How many lines bytes.splitlines() would give, counted without making them."""
    breaks = data.count(b"\n") + data.count(b"\r") - data.count(b"\r\n")
    return breaks + (1 if data and data[-1:] not in (b"\n", b"\r") else 0)


def first_pieces(data, limit):
    """The first `limit` pieces of ordered_pieces(data), and how many there are: (pieces, total,
    exact). The same pieces in the same order, but for a big text the walk stops as soon as
    nothing later can make the cut, instead of making millions of pieces only to keep 500 of them.
    Then `total` is the text's number of lines and `exact` is False."""
    if len(data) < EVERY_PIECE_BELOW:
        every = ordered_pieces(data)
        return every[:limit], len(every), True
    seen = set()
    whole, encoded, tokens, plain = [], [], [], []
    cut = False   # whether anything was left out, so the count is no longer exact

    def take(bucket, where, piece):
        piece = piece.strip()
        if len(piece) >= 8 and piece not in seen:
            seen.add(piece)
            bucket.append((where, piece))

    take(whole, "the whole text", data)
    room = limit - len(whole)   # what's left for the lines and runs, best first
    if room <= 0:
        return whole[:max(limit, 0)], line_count(data), False
    lines = _lines(data)
    first, second = next(lines, None), next(lines, None)
    if second is not None:   # more than one line, as in ordered_pieces
        for number, line in enumerate(itertools.chain([first, second], lines), 1):
            if _looks_encoded(line):
                take(encoded, f"line {number}", line)
                if len(encoded) >= room:
                    cut = True   # every place is taken by an encoded-looking line: nothing else can get in
                    break
            elif len(plain) < room:
                take(plain, f"line {number}", line)
            else:
                cut = True   # a plain line that would only come after the ones kept
    if room > len(encoded):
        for match in _TOKEN.finditer(data):
            take(tokens, f"offset 0x{match.start():x}", match.group())
            if len(encoded) + len(tokens) >= room:
                cut = True
                break
    chosen = (whole + encoded + tokens + plain)[:limit]
    if not cut and len(whole + encoded + tokens + plain) <= limit:
        return chosen, len(chosen), True
    return chosen, line_count(data), False


# ---------------------------------------------------------------- the search

DEFAULT_CHAIN = 6      # the longest chain of decodings to try
MAX_RESULTS = 5000     # stop one search after this many decoded results
GARBAGE_BELOW = 0.9    # a result less readable than this is a dead end and isn't decoded further
BRUTE_MAX_LENGTH = 20_000   # brute decoders skip pieces longer than this
XOR_TRIES = 60         # how many unreadable results one search will try as XORed data, nearest first


def _count(tally, name, what, amount=1):
    """Add to the record of what a decoder did (only when a record is being kept)."""
    if tally is not None:
        counts = tally.setdefault(name, {})
        counts[what] = counts.get(what, 0) + amount


def search(piece, pattern, max_chain=DEFAULT_CHAIN, starts=(), readable=None, tally=None):
    """Search chains of decoders for a flag. Returns [(flag, [steps])], shortest chain first.

    `starts` is the known beginning of a flag (see known_starts); with it, results of hex or
    base64 are also tried as XORed data. Pass a list as `readable` and every decoded result
    that reads like language (and holds no flag) is added to it as (score, bytes, [steps]).
    Pass a dict as `tally` and it records what each decoder did, for the progress report:
    tally[decoder name] counts "decoded" (it turned something into something else), "ran" (a
    brute decoder was let loose on a piece), "too_long", "not_text", and "flags" or "readable"
    (it was part of a chain that led to one). XOR is recorded under "xor", and reading a result as
    UTF-16 text (Step 44: "utf-16" in a chain) under "utf16", where "read" counts the results it read.

    Picture a tree: the piece is the root, and every decoder that accepts a result grows a branch
    from it. The search goes level by level (every 1-step decoding, then every 2-step chain...),
    so the shortest explanation for a flag is the one found. Three things keep the tree small:
    strict decoders refuse most inputs, a result already seen is never explored again, and a
    result that is mostly unreadable bytes is treated as a dead end.
    """
    hits, flags_found = [], set()
    seen = {piece}
    queue = deque([(piece, [], [], False)])   # (data, labels of the steps so far, their decoders, after a rotation)
    results_made = 0
    xor_budget = XOR_TRIES
    while queue:
        data, steps, names, after_rotation = queue.popleft()
        if len(steps) >= max_chain:
            continue
        text_like = None   # whether the data is text enough for the brute decoders, found once for all (Step 47)
        for item in DECODERS:
            if item.family != "strict":
                if len(data) > BRUTE_MAX_LENGTH:
                    _count(tally, item.name, "too_long")
                    continue   # brute decoders are too slow on very long pieces...
                if text_like is None:
                    text_like = readable_share(data) >= GARBAGE_BELOW
                if not text_like:
                    _count(tally, item.name, "not_text")
                    continue   # ...and only make sense on text
                if item.family == "rotation" and after_rotation:
                    continue
                _count(tally, item.name, "ran")
            try:
                results = list(item.decode(data))
            except Exception:   # a decoder choking on odd input is a "no", not a crash
                continue
            if results:
                _count(tally, item.name, "decoded", len(results))
            for label, decoded in results:   # (a UTF-16 reading of a result joins the end of the list, below)
                if not decoded or decoded in seen:
                    continue
                seen.add(decoded)
                results_made += 1
                is_reading = type(label) is tuple   # a reading's label is its path and its decoders' names
                if is_reading:
                    path, path_names = label
                    _count(tally, "utf16", "read")
                else:
                    path, path_names = steps + [label], names + [item.name]
                holds_flag = False
                for match in pattern.finditer(decoded):
                    holds_flag = True
                    flag = match.group().decode("ascii")
                    if flag not in flags_found:
                        flags_found.add(flag)
                        hits.append((flag, path))
                        for name in set(path_names):
                            _count(tally, name, "flags")
                if readable_share(decoded) >= GARBAGE_BELOW:
                    queue.append((decoded, path, path_names, item.family == "rotation"))
                    if readable is not None and not holds_flag:
                        score = english_score(decoded)
                        if score >= READABLE_ENOUGH:
                            readable.append((score, decoded, path))
                            for name in set(path_names):
                                _count(tally, name, "readable")
                if item.family == "strict" and not is_reading:
                    if xor_budget > 0:
                        # Bytes out of hex or base64 may be XORed data. They aren't always unreadable:
                        # text XORed with a key of letters often comes out as digits and punctuation.
                        xor_budget -= 1
                        _count(tally, "xor", "too_long" if len(decoded) > XOR_MAX_LENGTH else "ran")
                        for xor_label, flag in xor_attacks(decoded, pattern, starts):
                            if flag not in flags_found:
                                flags_found.add(flag)
                                hits.append((flag, path + [xor_label]))
                                for name in set(path_names) | {"xor"}:
                                    _count(tally, name, "flags")
                    if len(path) < max_chain:
                        # A result that is UTF-16 text has a zero byte between its letters, so it is read as
                        # text too, one step further on (Step 44): the hex of a PDF's text string, the base64
                        # of PowerShell's -EncodedCommand. That reading is text, so XOR isn't tried on it.
                        text = read_utf16(decoded)
                        if text:
                            results.append(((path + ["utf-16"], path_names + ["utf16"]), text))
                if results_made >= MAX_RESULTS:
                    return hits
    return hits
    return hits


def decoder_outcome(item, counts):
    """The progress-report outcome of one decoder, from its tally over a file's whole search."""
    if counts.get("flags"):
        return "flag found"
    if counts.get("readable"):
        return "readable text found (see below)"
    if item.family == "strict":
        return "decoded, nothing spotted" if counts.get("decoded") else item.refused
    if counts.get("decoded"):
        return "tried all 25 shifts, nothing spotted" if item.name == "caesar" else "tried, nothing spotted"
    if counts.get("ran"):
        return "nothing to change (no letters)"
    if counts.get("too_long"):
        return f"skipped: the text is too long (over {BRUTE_MAX_LENGTH:,} characters)"
    if counts.get("not_text"):
        return "skipped: not readable text"
    return "not tried"


XOR_TRIED = "tried every 1-byte key and keys from the flag's start, nothing spotted"


def xor_outcome(counts):
    """The progress-report outcome of XOR inside the decoder search."""
    if counts.get("flags"):
        return "flag found"
    if counts.get("ran"):
        return XOR_TRIED
    if counts.get("too_long"):
        return f"skipped: what was decoded is over {XOR_MAX_LENGTH // 1024} KB"
    return "nothing to try (it works on what hex, base64 and the like decode to)"


def utf16_outcome(counts):
    """The progress-report outcome of reading decoded bytes as UTF-16 text inside the decoder search (Step 44)."""
    if counts.get("flags"):
        return "flag found"
    if counts.get("readable"):
        return "readable text found (see below)"
    read = counts.get("read", 0)
    if read:
        return f"read {read:,} decoded result{'s' if read != 1 else ''} as UTF-16, nothing spotted"
    return "no decoded result was UTF-16"
