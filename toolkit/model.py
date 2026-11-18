"""The two shapes everything passes around: what is being examined, and what was found."""
from dataclasses import dataclass
from enum import Enum


class Kind(Enum):
    """The kinds of Finding. The reporter decides how each one looks."""
    FLAG = "flag"            # a flag was found
    NOTE = "note"            # a neutral fact about the file
    WARNING = "warning"      # something that looks wrong or suspicious
    NEXT = "next action"     # something you could do next
    DATA = "new data"        # new data to examine: a file found inside, decoded text


@dataclass
class Target:
    """The thing being examined."""
    name: str           # what the report calls it
    data: bytes         # its contents, held in memory
    origin: str = ""    # how we got to it; empty for a file you passed in
    depth: int = 0      # 0 for a file you passed in, 1 for something found inside it, and so on
    checks_run: tuple = ()   # filled in by the engine: the names of the checks that ran on it
    skip_checks: tuple = ()  # checks that must not run on it, because whatever made it already did their work


@dataclass
class Context:
    """What every check is told about the run."""
    prefix: str     # the flag prefix from the command line
    config: dict    # everything in flagscan.toml


@dataclass
class Finding:
    """One thing a check reports. Checks return these and never print."""
    kind: Kind
    message: str                   # what to tell the user
    check: str = ""                # the check that found it
    where: str = ""                # the place in the file, e.g. "text chunk 'Comment'"
    how: str = ""                  # the steps that led there, e.g. "base64"
    data: Target | None = None     # for Kind.DATA: the new thing to examine
    save_as: str = ""              # for Kind.DATA: a file name, if the new thing is worth saving to disk
