"""The shapes everything passes around: what is being examined, and what was found."""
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


@dataclass(frozen=True)
class Time:
    """A time kept for a file, as it was written there: never converted from one clock to another (since Step 50)."""
    what: str       # what happened then: "modified", "created", "taken"...
    when: object    # seconds since 1970, or (year, month, day, hour, minute, second), or the first three for a day alone
    source: str     # what kept it: "zip", "tar", "disk", "your disk", "camera"...
    clock: str      # "UTC", or how far from it ("+08:00"), or "local": the time of day where it was written, which
                    # doesn't say where that was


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
    # What its footprint is made of (toolkit/footprint.py, since Step 50), filled in by whatever hands the file over
    own_name: str = ""       # the name it had where it was found (its path inside a zip, a gzip's stored name); empty
                             # when it had none there, and flagscan made up the one above
    times: tuple = ()        # the times kept for it there, each a Time
    locked: tuple = ()       # filled in by the archives check: the names of the files locked inside it
    footprint: object = field(default=None, compare=False, repr=False)   # its footprint, in a run that makes them

    def rename(self, name):
        """Call it `name` from here on, in its footprint too: the copy saved of it got that name (Step 52)."""
        self.name = name
        if self.footprint is not None:
            self.footprint.name = name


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
    save_as: str = ""              # the name to save the data under, beside the scanned file; it gets a number
                                   # when something else has that name (since Step 52). Kind.SAVED may put it in
                                   # a folder, e.g. "chall_planes/red_bit0.png"
