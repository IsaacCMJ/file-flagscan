"""Reads flagscan.toml, the file where the tool's advice (and later its search order) can be edited."""
import tomllib
from pathlib import Path

CONFIG_PATH = Path(__file__).resolve().parent.parent / "flagscan.toml"


class ConfigError(Exception):
    """flagscan.toml is missing or can't be understood. The message says what is wrong."""


def load_config(path=CONFIG_PATH):
    try:
        with open(path, "rb") as handle:
            return tomllib.load(handle)
    except FileNotFoundError:
        raise ConfigError(f"the config file is missing: {path}") from None
    except tomllib.TOMLDecodeError as problem:
        raise ConfigError(f"the config file has a mistake in it ({path}): {problem}") from None
