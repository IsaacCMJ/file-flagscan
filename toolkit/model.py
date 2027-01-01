"""The two shapes everything passes around: what is being examined, and what was found."""
from dataclasses import dataclass, field
from enum import Enum


class Kind(Enum):
    """The kinds of Finding. The reporter decides how each one looks."""
    FLAG = "flag"            # a flag was found
    NOTE = "note"            # a neutral fact about the file
    WARNING = "warning"      # something that looks wrong or suspicious
    NEXT = "next action"     # something you could do next
    DATA = "new data"        # new data to examine: a file found inside, decoded text
    SAVED = "saved file"     # a file to write to disk but not examine, such as a bit-plane picture
    STEP = "step"            # what one step of the scan did, e.g. "Base64 Decode: not base64"; shown as progress


@dataclass
class Target:
    """The thing being examined."""
    name: str           # what the report calls it
    data: bytes         # its contents, held in memory
    origin: str = ""    # how we got to it; empty for a file you passed in
    depth: int = 0      # 0 for a file you passed in, 1 for something found inside it, and so on
    checks_run: tuple = ()   # filled in by the engine: the names of the checks that ran on it
    skip_checks: tuple = ()  # checks that must not run on it, because whatever made it already did their work
    prepared: dict = field(default_factory=dict, compare=False, repr=False)   # answers a check got for it while
                             # running on another target, {check name: answer}, used when that check runs on it (since
                             # Step 45: binwalk reads the files waiting in a scan together)


@dataclass
class Context:
    """What every check is told about the run."""
    prefix: str     # the flag prefix from the command line
    config: dict    # everything in flagscan.toml
    passphrases: tuple = ()   # passphrases typed with --passphrase, in the order typed (since Step 26)
    found: tuple = ()         # what earlier checks found in this scan, oldest first, as (the Target it was found
                              # in, the Finding) pairs; the engine fills it in for each check (since Step 26b)
    waiting: object = None    # in a scan, a function giving the targets waiting in its queue that this same check
                              # will run on too, oldest first, so a check can do their work along with this one's;
                              # None outside a scan (since Step 45)


@dataclass
class Finding:
    """One thing a check reports. Checks return these and never print."""
    kind: Kind
    message: str                   # what to tell the user
    check: str = ""                # the check that found it
    where: str = ""                # the place in the file, e.g. "text chunk 'Comment'"
    how: str = ""                  # the steps that led there, e.g. "base64"
    data: Target | None = None     # for Kind.DATA: the new thing to examine; for Kind.SAVED: the file to write
    save_as: str = ""              # the name to save the data under, beside the scanned file. Kind.SAVED
                                   # may put it in a folder, e.g. "chall_planes/red_bit0.png"
