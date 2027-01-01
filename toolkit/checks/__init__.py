"""The check registry. Every file in this folder that uses @check becomes part of the tool.

To add a check: create one new file here, write a function that takes (target, context) and
returns a list of Findings, and put @check(...) on it. Nothing else needs editing.
"""
import importlib
import pkgutil
from dataclasses import dataclass
from typing import Callable

from ..model import Finding, Kind


@dataclass
class Check:
    name: str              # the name used in flagscan.toml and in --list
    about: str             # one line saying what it looks for
    types: tuple           # the file types it applies to; empty means any file
    speed: str             # "fast" or "slow"
    needs: tuple           # outside tools or libraries it can't run without
    run: Callable          # the function itself: run(target, context) -> list of Findings
    title: str = ""        # its name in the progress report, e.g. "PNG chunks"; made from `name` if not given
    uses: tuple = ()       # checks whose finds in the same file it builds on; a tool named brings them in (Step 38b)


REGISTRY: dict[str, Check] = {}


def default_title(name):
    """file_type -> "File type": the progress-report name of a check that doesn't give its own."""
    return name.replace("_", " ").capitalize()


def check(name, about, types=(), speed="fast", needs=(), title=None, uses=()):
    """Put this on a function to register it as a check."""
    def register(function):
        REGISTRY[name] = Check(name, about, tuple(types), speed, tuple(needs), function, title or default_title(name),
                               tuple(uses))
        return function
    return register


def step(name, outcome):
    """A progress line for a check that says for itself what it did, e.g. step("strings", "skipped: ...")."""
    item = REGISTRY.get(name)
    return Finding(Kind.STEP, f"{item.title if item else default_title(name)}: {outcome}", check=name)


def load_checks():
    """Import every file in this folder, which runs their @check lines. Returns the registry."""
    importlib.invalidate_caches()
    for module in pkgutil.iter_modules(__path__):
        importlib.import_module(f"{__name__}.{module.name}")
    return REGISTRY
