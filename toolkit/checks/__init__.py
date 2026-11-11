"""The check registry. Every file in this folder that uses @check becomes part of the tool.

To add a check: create one new file here, write a function that takes (target, context) and
returns a list of Findings, and put @check(...) on it. Nothing else needs editing.
"""
import importlib
import pkgutil
from dataclasses import dataclass
from typing import Callable


@dataclass
class Check:
    name: str              # the name used in flagscan.toml and in --list
    about: str             # one line saying what it looks for
    types: tuple           # the file types it applies to; empty means any file
    speed: str             # "fast" or "slow"
    needs: tuple           # outside tools or libraries it can't run without
    run: Callable          # the function itself: run(target, context) -> list of Findings


REGISTRY: dict[str, Check] = {}


def check(name, about, types=(), speed="fast", needs=()):
    """Put this on a function to register it as a check."""
    def register(function):
        REGISTRY[name] = Check(name, about, tuple(types), speed, tuple(needs), function)
        return function
    return register


def load_checks():
    """Import every file in this folder, which runs their @check lines. Returns the registry."""
    importlib.invalidate_caches()
    for module in pkgutil.iter_modules(__path__):
        importlib.import_module(f"{__name__}.{module.name}")
    return REGISTRY
