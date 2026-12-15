"""Shell histories and system logs found on a disk image (Step 28b): which files they are, and what
of each the disk's report shows.

Shell history
-------------
A shell saves the commands typed into a file in the user's home folder: .bash_history (bash),
.ash_history (BusyBox's ash, the shell of Alpine Linux), .zsh_history, .sh_history, fish's
fish_history (in .local/share/fish), and on Windows PowerShell's ConsoleHost_history.txt (in
AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine). It is the user's own record of what they
did. Some shells write when each command was typed: bash a line "#1796251267" before the command
(when HISTTIMEFORMAT is set), zsh ": 1796251267:0;command", fish a "when:" line after it. The
report shows a history whole, up to 50 commands, else its last 50, each with its time (UTC) where
the shell wrote one.

System logs
-----------
/var/log/messages (Alpine, older Red Hat), syslog and auth.log (Debian, Ubuntu) and secure (Red
Hat), and their older copies (messages.0, syslog.1, auth.log.2.gz, secure-20261130). A log runs to
thousands of lines, mostly start-up noise, so the report shows only its lines about logins and
accounts: login, su, sudo (with the command it ran), sshd's accepted and failed logins, systemd's
new sessions, new users and groups, password changes. Up to 20, the last ones when there are more,
with the log's length. The times in a log are the machine's own clock, usually without the year.
"""
import re
import zlib

HISTORIES = {".bash_history", ".ash_history", ".zsh_history", ".sh_history", "fish_history",
             "consolehost_history.txt"}   # compared in lower case: Windows doesn't mind the case
LOG = re.compile(r"(?:^|/)var/log/(?:messages|syslog|auth\.log|secure)(?:[.-]\d+)?(?:\.gz)?\Z", re.IGNORECASE)
HISTORY_LINES = 50   # a history longer than this shows its last 50 commands
LOG_LINES = 20       # a log with more lines about logins and accounts shows its last 20
LINE_CHARS = 200     # a longer line is cut, with "..."

BASH_TIME = re.compile(r"#(\d{9,11})")                    # bash, before a command
ZSH_LINE = re.compile(r": (\d{9,11}):\d+;(.*)", re.DOTALL)  # zsh's extended history
FISH_COMMAND = re.compile(r"- cmd: (.*)")
FISH_TIME = re.compile(r"\s+when: (\d{9,11})")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

# a log line about logins and accounts: the program's name, maybe its process number, then ":".
# sshd and systemd-logind say much else, so only their logins count
ACCOUNTS = re.compile(r"\b(?:login|su|sudo|passwd|chpasswd|chage|useradd|adduser|usermod|userdel|deluser|groupadd"
                      r"|addgroup|groupdel|delgroup|gpasswd)(?:\[\d+\])?:", re.IGNORECASE)
SSH_LOGIN = re.compile(r"\bsshd(?:\[\d+\])?:.*\b(?:Accepted|Failed|Invalid user)\b", re.IGNORECASE)
NEW_SESSION = re.compile(r"\bsystemd-logind(?:\[\d+\])?: New session\b", re.IGNORECASE)


def is_history(path):
    return path.rsplit("/", 1)[-1].lower() in HISTORIES


def is_log(path):
    return bool(LOG.search(path))


def owner(path):
    """Whose a history is, from where it lies: "root" for /root/..., "kim" for /home/kim/... or
    (Windows) /Users/kim/...; "" when the path doesn't say."""
    parts = path.split("/")
    if parts[0] == "root" and len(parts) > 1:
        return "root"
    if parts[0].lower() in ("home", "users", "documents and settings") and len(parts) > 2:
        return parts[1]
    return ""


def clean(text):
    """A line as the report shows it: control characters written as \\x1b and the like, a tab as
    spaces, and cut at LINE_CHARS."""
    text = CONTROL.sub(lambda match: f"\\x{ord(match.group()):02x}", text.replace("\t", "    "))
    return text if len(text) <= LINE_CHARS else text[:LINE_CHARS - 3] + "..."


def read_history(data, name):
    """The commands in a shell history, oldest first: [(when, command)], `when` in seconds since
    1970 where the shell wrote it, else None. `name` is the file's name (fish has a format of its own)."""
    text = data.decode("utf-8", "replace").lstrip("\ufeff")   # a byte-order mark, if any
    found = []
    if name.lower() == "fish_history":
        for line in text.splitlines():
            command = FISH_COMMAND.fullmatch(line)
            if command:
                found.append((None, command.group(1)))
                continue
            when = FISH_TIME.fullmatch(line)
            if when and found and found[-1][0] is None:
                found[-1] = (int(when.group(1)), found[-1][1])
        return found
    when = None
    for line in text.splitlines():
        if not line.strip():
            continue
        stamp = BASH_TIME.fullmatch(line)
        if stamp:
            when = int(stamp.group(1))
            continue
        zsh = ZSH_LINE.fullmatch(line)
        if zsh:
            found.append((int(zsh.group(1)), zsh.group(2)))
        else:
            found.append((when, line))
        when = None
    return found


def read_log(data, cap):
    """A log's text. An older copy packed with gzip (auth.log.2.gz) is unpacked first, up to `cap`
    bytes; None when it can't be."""
    if data[:2] == b"\x1f\x8b":
        try:
            data = zlib.decompressobj(wbits=31).decompress(data, cap)
        except zlib.error:
            return None
    return data.decode("utf-8", "replace")


def account_lines(text):
    """The lines of a log about logins and accounts, in order."""
    return [line for line in text.splitlines()
            if ACCOUNTS.search(line) or SSH_LOGIN.search(line) or NEW_SESSION.search(line)]
