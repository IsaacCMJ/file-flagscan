"""The tool adapter: the one place that finds and runs outside programs (steghide, zsteg, binwalk...).

Checks never start a program themselves. They ask this module, which:
  1. finds the program: on this system first, then, on Windows, inside WSL (Ubuntu);
  2. writes the data to examine into a fresh temporary folder, because outside programs can only
     read real files while flagscan keeps everything in memory;
  3. runs the program inside that folder with a list of arguments, never through a shell, so a
     strange file name or passphrase can never turn into a command; and with a time limit;
  4. collects what it printed and every new file it wrote in the folder, or in folders it made
     there (tsk_recover keeps a disk image's folders); what it printed is kept as bytes too, for a
     program that writes data rather than text (zsteg -E);
  5. deletes the folder again, even after an error.
A program that isn't installed gives a result saying so, and the check reports "skipped" with the
install command. A missing, failing or hanging program never stops a scan.
A scan can be told to use none of them (--no-tools) or only some (--binwalk --zsteg): CHOICES below
names the programs each option stands for, and the engine leaves the other checks out (Step 34b).
"""
import functools
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field

from .model import Finding, Kind

DEFAULT_SECONDS = 120   # the longest one program may run ('tool_seconds' under [limits] in flagscan.toml)


@dataclass(frozen=True)
class Tool:
    name: str      # the command
    about: str     # what it is for, shown by --tools
    install: str   # how to install it in Ubuntu (WSL), shown when it is missing


TOOLS = [
    Tool("steghide", "hides and extracts files in JPEG, BMP, WAV and AU pictures and sounds (Step 26)",
         "sudo apt install steghide"),
    Tool("stegseek", "cracks steghide passphrases with a word list, very fast (Step 26)", "sudo apt install stegseek"),
    Tool("zsteg", "tries many pixel-bit readings in PNG and BMP (Step 27b)",
         "sudo apt install ruby, then: sudo gem install zsteg"),
    Tool("pngcheck", "checks every chunk of a PNG and unpacks its pixels (Step 27b)", "sudo apt install pngcheck"),
    Tool("exiftool", "reads the metadata of almost any file (Step 27)", "sudo apt install libimage-exiftool-perl"),
    Tool("binwalk", "finds and extracts files hidden inside files (Step 27)", "sudo apt install binwalk"),
    Tool("mmls", "Sleuth Kit: lists the partitions of a disk image (Step 28)", "sudo apt install sleuthkit"),
    Tool("fls", "Sleuth Kit: lists every file in a disk image, deleted ones too (Step 28)",
         "sudo apt install sleuthkit"),
    Tool("tsk_recover", "Sleuth Kit: copies the files out of a disk image, deleted ones too (Step 28)",
         "sudo apt install sleuthkit"),
    Tool("tshark", "Wireshark's command-line tool, for network captures (Step 29)", "sudo apt install tshark"),
    Tool("node", "runs CyberChef; needs Node.js 24 or newer (Step 30)",
         "get Node.js 24 from nodejs.org or with nvm (Ubuntu's own package is version 22, too old)"),
]
TOOLS_BY_NAME = {tool.name: tool for tool in TOOLS}

# The outside tools a scan can be told to use (Step 34b): an option named after each (--binwalk) picks it,
# with the programs it stands for, and --no-tools picks none. stegseek and node are never run by a scan.
CHOICES = {"steghide": ("steghide",), "zsteg": ("zsteg",), "pngcheck": ("pngcheck",), "exiftool": ("exiftool",),
           "binwalk": ("binwalk",), "sleuthkit": ("mmls", "fls", "tsk_recover"), "tshark": ("tshark",)}


@dataclass(frozen=True)
class Location:
    where: str   # "this system" or "WSL"
    path: str    # where the program is, on that system


@dataclass
class Result:
    """What happened when a tool was asked to run."""
    tool: str
    ran: bool = False          # False when the tool isn't installed, so nothing was run
    code: int | None = None    # the program's exit code (0 usually means it worked)
    output: str = ""           # what it printed: its normal output, then its error output
    files: dict = field(default_factory=dict)   # new files it wrote in its folder: {name: bytes}; a file in a
                                                # folder it made keeps that folder, with "/" (out/home/notes.txt)
    timed_out: bool = False    # it was stopped for running past the time limit
    where: str = ""            # "this system" or "WSL"
    stdout: bytes = b""        # its normal output exactly as written, for a program that writes data there
                               # rather than text (zsteg -E, Step 27b); `output` is that and its error
                               # output, read as text


def _wsl_available():
    """Whether this is Windows with WSL to fall back on."""
    return os.name == "nt" and shutil.which("wsl.exe") is not None


def _look_in_wsl(names):
    """{name: path inside WSL} for those of the names installed there. One call for all of them,
    because each call into WSL costs about 0.3 seconds."""
    script = 'for t in "$@"; do printf "%s=%s\\n" "$t" "$(command -v "$t")"; done'
    try:
        answer = subprocess.run(["wsl.exe", "-e", "sh", "-c", script, "sh", *names], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return {}   # WSL isn't usable right now: those tools count as missing
    paths = {}
    for line in answer.stdout.decode("utf-8", "replace").splitlines():
        name, _, path = line.partition("=")
        if name in names and path.strip():
            paths[name] = path.strip()
    return paths


@functools.lru_cache(maxsize=None)
def locate_all():
    """{tool name: Location, or None when it's missing}, worked out once per run:
    on this system first, then, on Windows, inside WSL."""
    found = {tool.name: None for tool in TOOLS}
    for name in found:
        path = shutil.which(name)
        if path:
            found[name] = Location("this system", path)
    missing = [name for name, location in found.items() if location is None]
    if missing and _wsl_available():
        for name, path in _look_in_wsl(missing).items():
            found[name] = Location("WSL", path)
    return found


def run(name, args, files=None, seconds=DEFAULT_SECONDS):
    """Run an outside tool with `args` inside a fresh folder that holds `files` ({name: bytes}).

    The program runs inside that folder, so arguments name its files exactly as they are given in
    `files` (for example "in.jpg"), whether it runs here or in WSL. Never raises for a missing,
    failing or hanging program: the Result says what happened.
    """
    location = locate_all().get(name)
    if location is None:
        return Result(name)
    files = files or {}
    folder = tempfile.mkdtemp(prefix="flagscan-tool-")
    try:
        for file_name, data in files.items():
            with open(os.path.join(folder, file_name), "wb") as handle:
                handle.write(data)
        if location.where == "WSL":
            # Linux's own "timeout" stops the program inside WSL: stopping wsl.exe alone might
            # leave it running there. Python's limit is a backstop a little later.
            command = ["wsl.exe", "--cd", folder, "-e", "timeout", "--kill-after=5", str(seconds), name, *args]
            limit = seconds + 15
        else:
            command = [location.path, *args]
            limit = seconds
        try:
            done = subprocess.run(command, cwd=folder, capture_output=True, timeout=limit)
        except subprocess.TimeoutExpired:
            return Result(name, ran=True, timed_out=True, where=location.where)
        except OSError as problem:
            return Result(name, ran=True, output=f"could not start it: {problem}", where=location.where)
        written = {}
        for root, folders, names in os.walk(folder):
            # a link could lead out of the folder (a file made to trick the tool), so links are never followed
            folders[:] = sorted(name for name in folders if not os.path.islink(os.path.join(root, name)))
            for file_name in sorted(names):
                path = os.path.join(root, file_name)
                relative = os.path.relpath(path, folder).replace(os.sep, "/")
                if relative not in files and not os.path.islink(path) and os.path.isfile(path):
                    with open(path, "rb") as handle:
                        written[relative] = handle.read()
        output = (done.stdout + done.stderr).decode("utf-8", "replace")
        stopped = location.where == "WSL" and done.returncode in (124, 137)   # what "timeout" returns
        return Result(name, ran=True, code=done.returncode, output=output, files=written, timed_out=stopped,
                      where=location.where, stdout=done.stdout)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def seconds_from(context):
    return context.config.get("limits", {}).get("tool_seconds", DEFAULT_SECONDS)


def skipped(name, check):
    """The note a check gives when the tool it needs isn't installed."""
    return Finding(Kind.NOTE, f"{check} skipped: {name} isn't installed. To install it in Ubuntu: "
                   f"{TOOLS_BY_NAME[name].install}", check=check)


def stopped(name, check, seconds):
    """The warning a check gives when its tool ran past the time limit."""
    return Finding(Kind.WARNING, f"{name} was stopped after {seconds} seconds: raise 'tool_seconds' under "
                   "[limits] in flagscan.toml to give it longer", check=check)
