"""--encode (Step 32): a text in each encoding flagscan's decoders read.

    python flagscan.py --encode "academy{"

Two uses: recognising a ciphertext by how it looks, and knowing what a flag's start looks like
once encoded, to search for it.

Base64 and base32 have a catch. Base64 turns each group of 3 bytes into 4 characters, so the same
text comes out differently depending on where it starts in a group: inside a longer piece of base64,
"academy{" shows as YWNhZGVteX, FjYWRlbXl7 or hY2FkZW15e. Each form keeps only the characters that
come from the text alone (the ones at the edges also hold bits of the bytes around it). Base32 works
in groups of 5 bytes, so it has 5 forms.
"""
import base64
import urllib.parse

from .decoding import ATBASH, CAESAR, MORSE, ROT47

_TO_MORSE = {letter: code for code, letter in MORSE.items()}
NAME_WIDTH = 10


def shifted(data, group, bits, encode):
    """The forms `data` takes inside a longer encoding, one for each place it can start in a group of
    `group` bytes; `bits` is how many bits each character holds (6 for base64, 5 for base32). A form is
    the characters made from `data`'s bits alone."""
    forms = []
    for before in range(group):
        encoded = encode(bytes(before) + data).decode("ascii")
        start = -(-8 * before // bits)             # the first character after the bytes before it
        end = 8 * (before + len(data)) // bits     # the last one before the bytes that follow it
        forms.append(encoded[start:end])
    return forms


def morse(text):
    """The text in Morse code, words split by " / ", and the characters Morse has no code for. Those
    split words too, so the braces of sample{read back} leave SAMPLE / READ / BACK."""
    words, codes, missing = [], [], []
    for char in text + " ":
        if char.upper() in _TO_MORSE:   # Morse has no small letters: a and A are both .-
            codes.append(_TO_MORSE[char.upper()])
            continue
        if not char.isspace() and char not in missing:
            missing.append(char)
        if codes:
            words.append(" ".join(codes))
            codes = []
    return " / ".join(words), missing


def _shown(data):
    """Bytes as text to print: UTF-8, with anything that isn't written as \\x.. (a reversed é)."""
    return data.decode("utf-8", "backslashreplace")


def encodings(data):
    """(name, the encoded text, what more to say) for each encoding, in the decoders' order. Base64 and
    base32 are followed by their shifted forms, named by where the text starts in a group."""
    rows = []
    for name, group, bits, encode in (("base64", 3, 6, base64.b64encode), ("base32", 5, 5, base64.b32encode)):
        rows.append((name, encode(data).decode("ascii"), ""))
        for before, form in enumerate(shifted(data, group, bits, encode)):
            where = "at the start of a group" if not before else f"{before} byte{'s' * (before > 1)} later"
            if form:
                rows.append(("", form, where))
    rows.append(("hex", data.hex(), ""))
    rows.append(("binary", " ".join(f"{byte:08b}" for byte in data), ""))
    rows.append(("decimal", " ".join(str(byte) for byte in data), ""))
    rows.append(("octal", " ".join(f"{byte:03o}" for byte in data), ""))
    rows.append(("URL", urllib.parse.quote(data, safe=""), ""))
    rows.append(("", "".join(f"%{byte:02X}" for byte in data), "every byte"))
    code, missing = morse(_shown(data))
    rows.append(("Morse", code, f"no Morse code for {' '.join(missing)}, so left out" if missing else ""))
    rows.append(("ROT13", _shown(data.translate(CAESAR[13])), ""))
    rows.append(("ROT47", _shown(data.translate(ROT47)), ""))
    rows.append(("Atbash", _shown(data.translate(ATBASH)), ""))
    rows.append(("reversed", _shown(data[::-1]), ""))
    return rows


def show(text, say=print):
    """Print `text` in each encoding. Returns 0."""
    data = text.encode("utf-8")
    say(f"{text} ({len(data):,} byte{'s' * (len(data) != 1)}) in each encoding flagscan's decoders read.")
    say("Inside longer base64 or base32, the text shows as one of the forms under it, by where it starts.")
    say("")
    for name, encoded, more in encodings(data):
        indent = "  " if not name and more and more != "every byte" else ""
        line = f"{name.ljust(NAME_WIDTH)} {indent}{encoded}"
        say(f"{line}   ({more})" if more else line)
    return 0
