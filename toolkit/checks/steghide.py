"""Check: asks steghide for a file hidden inside a JPEG, BMP or WAV file.

How the trick works
-------------------
steghide hides a whole file (a note, a zip, another picture) inside a picture or a sound.
  * In a JPEG it doesn't touch the pixels. A JPEG stores each 8 x 8 block of the picture as a
    list of numbers saying how much of each stripe pattern the block holds, and steghide changes
    some of those numbers by one.
  * In a BMP or a WAV it changes some colour values or sound samples very slightly.
The passphrase decides which places carry the hidden bits, and the hidden file is also compressed
and encrypted (AES-128, which steghide calls rijndael-128) with a key made from the passphrase.
Without the right passphrase the hidden bits look like noise, so no other check can see them.

An empty passphrase is allowed, and beginner challenges often use it. So the check tries the
empty passphrase first, then each passphrase typed with --passphrase, in the order typed, then
the clues the passphrase_clues check found in this same file (short texts already dug out of it:
a comment, a metadata value, a decoded line), and stops at the first one that works. The clues
arrive as this file's "possible passphrase" notes in the context; if that check didn't run,
there are none, and the behaviour is the empty-and-typed one. `uses` names that check, so a scan
that names steghide runs it first, even where its list leaves it out (`--brief --steghide`, Step 38b).

steghide gives the same answer for a wrong passphrase and for a file with nothing hidden, so the
report can only say "nothing came out with ...", never "nothing is hidden".

steghide runs through the tool adapter (toolkit/tools.py), here or inside WSL. The hidden file is
always written as out.bin in the adapter's temporary folder, and its stored name is read from
"steghide info" instead: a file made to trick the tool could store a name such as ../../x, and
steghide would write there. The stored name is still shown, as it can be a clue.
"""
import os
import re

from .. import tools
from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check, step
from .passphrase_clues import NOTE_PREFIX

OUT = "out.bin"
NOTHING = "could not extract any data with that passphrase"   # a wrong passphrase, or nothing hidden
STORED_NAME = re.compile(r'^\s*embedded file "(.*)":\s*$', re.MULTILINE)   # how "steghide info" names it
UNSAFE = re.compile(r'[\x00-\x1f\x7f<>:"|?*]')   # characters Windows refuses in a file name
# The advice the file_type check gives for JPEG, BMP and WAV, which this check carries out. Given here
# too, as this check's own advice, for when steghide isn't installed (see ALREADY_DONE_BY in advisor.py).
TRY_IT_YOURSELF = 'Try steghide with an empty passphrase: steghide extract -sf {file} -p ""'


def _clues(context, target):
    """The clues the passphrase_clues check found in this same file: (clue, where it came from) pairs,
    read back from the "possible passphrase" notes it left in the context. Empty if it didn't run."""
    found = []
    for owner, finding in context.found:
        if owner is target and finding.check == "passphrase_clues" and finding.message.startswith(NOTE_PREFIX):
            found.append((finding.message[len(NOTE_PREFIX):], finding.where or "the file"))
    return found


def _passphrases(context, target):
    """What to try, each once, in order: the empty passphrase, then the ones typed with --passphrase,
    then the clues found in this file. Each is (passphrase, source): the source is None for the empty
    and typed ones, or where a clue came from, so a match can say which clue worked and so nothing
    came out can count the clues apart from the rest."""
    tried = [("", None)]
    seen = {""}
    for passphrase in context.passphrases:
        if passphrase not in seen:
            seen.add(passphrase)
            tried.append((passphrase, None))
    for clue, source in _clues(context, target):
        if clue not in seen:
            seen.add(clue)
            tried.append((clue, source))
    return tried


def _said(passphrase):
    """How the report names a passphrase: an empty passphrase, or "sunset"."""
    return f'"{passphrase}"' if passphrase else "an empty passphrase"


def _shown(text):
    """Text from inside the file, with control characters written out so they can't upset the terminal."""
    return "".join(char if char.isprintable() else f"\\x{ord(char):02x}" for char in text)


def _safe_name(stored):
    """The stored name made safe to save beside the scanned file: its last part only (no folders),
    without the characters Windows refuses, and not too long."""
    name = UNSAFE.sub("_", re.split(r"[\\/]", stored)[-1]).strip(" .")
    return name[:100] or "hidden"


def _found(target, picture, passphrase, source, data, seconds):
    info = tools.run("steghide", ["info", picture, "-p", passphrase], {picture: target.data}, seconds)
    match = STORED_NAME.search(info.output) if info.code == 0 else None
    stored = match.group(1) if match else ""   # steghide can be told not to store a name (-N)
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    new_name = f"{stem}.steghide.{_safe_name(stored)}"
    what = f'a hidden file "{_shown(stored)}"' if stored else "a hidden file with no stored name"
    size = f"{len(data):,} byte{'s' if len(data) != 1 else ''}"
    which = f'passphrase "{passphrase}"' if passphrase else "empty passphrase"
    from_clue = f", a clue from {source}" if source else ""   # only clues name where they came from
    return [step("steghide", f"a hidden file came out with {_said(passphrase)} (see below)"),
            Finding(Kind.WARNING, f"steghide: {what} ({size}) came out with {_said(passphrase)}{from_clue}",
                    check="steghide"),
            Finding(Kind.DATA, f"the hidden file: {new_name}", check="steghide", save_as=new_name,
                    data=Target(name=new_name, data=data, origin=f"{target.name}, steghide ({which})"))]


def _nothing(target, context, tried):
    if len(tried) == 1:
        outcome = "nothing came out with an empty passphrase"
    else:
        # the empty and typed ones are listed; the clues are counted, as there can be up to 20 of them
        named = [passphrase for passphrase, source in tried if source is None]
        clues = [passphrase for passphrase, source in tried if source is not None]
        listed = ", ".join(f'"{passphrase}"' if passphrase else "empty" for passphrase in named)
        if clues:
            listed += f", {len(clues)} clue{'s' if len(clues) != 1 else ''} from the file"
        outcome = f"nothing came out with {len(tried)} passphrases ({listed})"
    another = "another" if len(tried) > 1 else "a"
    if target.depth == 0:
        how = f"python flagscan.py {context.prefix} {target.name} --passphrase <passphrase>"
    else:   # found inside another file: there is no file on disk to name
        how = "scan again with --passphrase <passphrase> added"
    return [step("steghide", outcome),
            Finding(Kind.NEXT, f"If the challenge gives {another} passphrase anywhere, try it: {how}", check="steghide")]


def _complaint(output, picture, target):
    """steghide's own words for why it couldn't read the file: its last line, naming the real file."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    said = lines[-1] if lines else "no reason given"
    said = said.removeprefix("steghide: ").replace(f'"{picture}"', f'"{os.path.basename(target.name)}"')
    return _shown(said)


@check("steghide", about="Files hidden with steghide, tried with an empty passphrase, any typed with "
       "--passphrase, and clues found in the file", types=("jpg", "bmp", "wav"), needs=("steghide",),
       uses=("passphrase_clues",))
def steghide(target, context):
    type_key, _ = identify(target.data)
    picture = f"in.{type_key}"   # steghide goes by the bytes, not the name, but its messages name the file
    seconds = tools.seconds_from(context)
    tried = []
    for passphrase, source in _passphrases(context, target):
        result = tools.run("steghide", ["extract", "-sf", picture, "-p", passphrase, "-xf", OUT, "-f"],
                           {picture: target.data}, seconds)
        if not result.ran:
            return [step("steghide", "skipped: steghide isn't installed"), tools.skipped("steghide", "steghide"),
                    Finding(Kind.NEXT, TRY_IT_YOURSELF.replace("{file}", target.name), check="steghide")]
        if result.timed_out:
            return [step("steghide", f"stopped after {seconds} seconds (see below)"),
                    tools.stopped("steghide", "steghide", seconds)]
        if result.code is None:   # it couldn't be started at all
            return [step("steghide", "skipped: steghide couldn't be started (see below)"),
                    Finding(Kind.WARNING, f"steghide couldn't be started: {result.output}", check="steghide")]
        tried.append((passphrase, source))
        if result.code == 0 and OUT in result.files:
            return _found(target, picture, passphrase, source, result.files[OUT], seconds)
        if NOTHING not in result.output:   # not a wrong passphrase: steghide can't read this file at all
            return [step("steghide", "skipped: steghide couldn't read the file (see below)"),
                    Finding(Kind.NOTE, f"steghide couldn't read the file: {_complaint(result.output, picture, target)}",
                            check="steghide")]
    return _nothing(target, context, tried)
