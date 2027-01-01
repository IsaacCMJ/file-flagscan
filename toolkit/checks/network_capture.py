"""Check: puts the conversations in a network capture back together, and the files sent in it, with
tshark, Wireshark's command-line tool, and hands them over to be scanned (Step 29).

How a capture holds a conversation, and how tshark puts one back together: see toolkit/capture.py.

What the check does
-------------------
Two tshark runs, through the tool adapter:
  1. a line per packet (-T fields): which conversation it is in, between which addresses, how much
     data it carries and what tshark called it. From these come the conversations in the order they
     started, the bytes each end sent, and which are encrypted: those where tshark read TLS or DTLS
     records or an SSH greeting, and QUIC and WireGuard. Only records tshark could read count, so a
     plain shell on port 443 isn't taken for TLS;
  2. the chosen conversations followed (-z follow,tcp,raw,N) and every file sent over HTTP, FTP,
     TFTP, SMB or email exported (--export-objects), in one run.
What each end of a conversation sent becomes new data of its own, with its own block and every
check, like a file from a zip. A flag split over packets reads straight there, and so does one
typed over telnet, where the other end echoes every letter back (the whole conversation, in order,
would read "ssaammppllee"). Each exported file is new data too, with HTTP's packaging undone
(chunks joined, gzip unpacked). When what one end sent is exactly a file that was exported (an FTP
download), only the file is handed over, under its own name.

What is followed: the conversations that carry data, in the order they started, at most
'capture_streams' (50); and at most 'capture_files' (50) files, those sent over HTTP in the order
they were sent, then the others by name. Encrypted conversations are listed but not followed:
without the keys their bytes are noise. Name lookups over UDP (DNS, mDNS, LLMNR, NetBIOS) are only
counted. A conversation or a file over 'unpack_mb' (50 MB) is listed, not scanned.

The report: a line per conversation (who talked to whom, the bytes each way, what tshark called it,
and whether it was followed, or why not), the files sent, and the packets outside any TCP or UDP
conversation (pings, ARP, USB) counted by protocol.
"""
import hashlib
from collections import Counter
from urllib.parse import unquote

from .. import capture, tools
from ..filetype import EXTENSIONS, identify
from ..model import Finding, Kind, Target
from . import check, step
from .archives import DEFAULT_UNPACK_MB

DEFAULT_STREAMS = 50
DEFAULT_FILES = 50
CAPTURE = "in.pcap"   # tshark goes by the contents, so this serves pcap and pcapng alike
# the files tshark exports, each kind into a folder of its own: (tshark's name for the kind, the
# folder, how the report says it was sent)
EXPORTS = (("http", "http", "over HTTP"), ("ftp-data", "ftp", "over FTP"), ("tftp", "tftp", "over TFTP"),
           ("smb", "smb", "over SMB"), ("imf", "email", "by email"))
SENT = {folder: how for _, folder, how in EXPORTS}
ORDER = {folder: number for number, (_, folder, _) in enumerate(EXPORTS)}
LISTED = 20   # conversations not followed that get a line of their own; the rest are counted
CUT_SHORT = "cut short in the middle of a packet"
TLS_KEYS = ("If the challenge gives a TLS key log file, load it in Wireshark to read the encrypted conversations: "
            "Edit > Preferences > Protocols > TLS > (Pre)-Master-Secret log filename")
# The advice flagscan.toml gives for network captures, which this check carries out (see
# ALREADY_DONE_BY in advisor.py). Given here too, as this check's own, for when tshark didn't run.
WIRESHARK = ("Open it in Wireshark and use Follow > TCP Stream on the conversations",
             "Export any files that were transferred: File > Export Objects > HTTP")


def _plural(count, word):
    return f"{count:,} {word}{'' if count == 1 else 's'}"


def _fields(names):
    return [part for name in names for part in ("-e", name)]


def _safe(end):
    """An end of a conversation as part of a file name: "10.0.0.2:51000" -> "10.0.0.2_51000",
    "[2001:db8::2]:53000" -> "2001-db8--2_53000"."""
    host, _, port = end.rpartition(":")
    return f"{host.strip('[]').replace(':', '-')}_{port}"


def _trouble(result, seconds):
    """The findings for a run that didn't happen or didn't finish, or None when it ran. Wireshark's
    advice is then this check's own, so it stays (see WIRESHARK)."""
    if not result.ran:
        said = [step("network_capture", "skipped: tshark isn't installed"), tools.skipped("tshark", "network_capture")]
    elif result.timed_out:
        said = [step("network_capture", f"stopped after {seconds} seconds (see below)"),
                tools.stopped("tshark", "network_capture", seconds)]
    elif result.code is None:   # it couldn't be started at all
        said = [step("network_capture", "skipped: tshark couldn't be started (see below)"),
                Finding(Kind.WARNING, f"tshark couldn't be started: {result.output}", check="network_capture")]
    else:
        return None
    return said + [Finding(Kind.NEXT, line, check="network_capture") for line in WIRESHARK]


def _errors(result, name):
    """The lines tshark wrote to its error output, with the capture's own name in place of the copy's."""
    printed = result.stdout.decode("utf-8", "replace")
    errors = result.output[len(printed):] if result.output.startswith(printed) else result.output
    return [line.strip().removeprefix("tshark: ").replace(f'"{CAPTURE}"', f'"{name}"')
            for line in errors.splitlines() if line.strip()]


def _listing(files, seconds):
    """(the listing run, whether it holds the sizes of HTTP bodies: see capture.BODY)."""
    args = ["-n", "-r", CAPTURE, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=l"]
    result = tools.run("tshark", args + _fields(capture.FIELDS + (capture.BODY,)), files, seconds)
    if result.ran and not result.timed_out and result.code and "aren't valid" in result.output:   # an older tshark
        return tools.run("tshark", args + _fields(capture.FIELDS), files, seconds), False
    return result, True


@check("network_capture", about="Conversations and files sent in a network capture, each scanned (needs tshark)",
       types=("pcap",), needs=("tshark",), title="Network capture")
def network_capture(target, context):
    seconds = tools.seconds_from(context)
    files = {CAPTURE: target.data}
    listing, with_body = _listing(files, seconds)
    trouble = _trouble(listing, seconds)
    if trouble:
        return trouble
    conversations, others, messages = capture.read_packets(listing.stdout.decode("utf-8", "replace"), with_body)
    errors = _errors(listing, target.name)
    if not conversations and not others:
        if listing.code:
            said = " ".join(errors) or f"it stopped with code {listing.code}"
            return [step("network_capture", "couldn't read the capture (see below)"),
                    Finding(Kind.NOTE, f"tshark couldn't read the capture: {said}", check="network_capture")]
        return [step("network_capture", "no packets in it")]
    findings = []
    if any(CUT_SHORT in line for line in errors):
        findings.append(Finding(Kind.WARNING, f"the capture is {CUT_SHORT}: the packets before it were read",
                                check="network_capture"))

    limits = context.config.get("limits", {})
    cap = int(limits.get("unpack_mb", DEFAULT_UNPACK_MB) * 1024 * 1024)
    most = int(limits.get("capture_streams", DEFAULT_STREAMS))
    most_files = int(limits.get("capture_files", DEFAULT_FILES))
    talking = [conversation for conversation in conversations if any(conversation.sent)]
    lookups = [conversation for conversation in talking if conversation.lookup]
    listed = [conversation for conversation in talking if not conversation.lookup]
    readable = [conversation for conversation in listed if not conversation.encrypted]
    chosen = [conversation for conversation in readable if sum(conversation.sent) <= cap][:max(most, 0)]

    status = {}
    for conversation in listed:
        if conversation.encrypted:
            status[conversation.name] = "not followed: encrypted"
        elif sum(conversation.sent) > cap:
            status[conversation.name] = f"not followed: over {_megabytes(cap)}"
        else:
            status[conversation.name] = "not followed: over the limit"
    sides, exported, ran = {}, {}, False
    if readable:   # files are only sent over conversations that can be read
        args = ["-n", "-r", CAPTURE, "-q"]
        for conversation in chosen:
            args += ["-z", f"follow,{conversation.protocol.lower()},raw,{conversation.number}"]
        for kind, folder, _ in EXPORTS:
            args += ["--export-objects", f"{kind},{folder}"]
        second = tools.run("tshark", args, files, seconds)
        why = ""
        if second.timed_out:
            findings.append(tools.stopped("tshark", "network_capture", seconds))
            why = "not followed: tshark was stopped"
        elif second.code is None:
            findings.append(Finding(Kind.WARNING, f"tshark couldn't be started: {second.output}", check="network_capture"))
            why = "not followed: tshark couldn't be started"
        else:
            ran = True
            sides = capture.read_follow(second.stdout.decode("ascii", "replace"))
            exported = second.files
        for conversation in chosen:
            status[conversation.name] = "followed" if ran else why

    sent = _sent_files(exported, capture.name_files(messages))
    fitting = [item for item in sent if len(item[3]) <= cap]
    too_big = [item for item in sent if len(item[3]) > cap]
    files_chosen, files_left = fitting[:max(most_files, 0)], fitting[max(most_files, 0):]
    handed = {hashlib.sha1(data).digest(): name for _, _, name, data, _ in files_chosen}

    side_findings = []
    for conversation in chosen if ran else []:
        got = sides.get((conversation.protocol, conversation.number))
        if got is None:
            status[conversation.name] = "not followed: tshark gave nothing back"
            continue
        same = []
        for number, (end, data) in enumerate(got):
            if not data:
                continue
            if hashlib.sha1(data).digest() in handed:   # an FTP download: the file is handed over, by its name
                same.append(handed[hashlib.sha1(data).digest()])
                continue
            other = got[1 - number][0]
            extension = EXTENSIONS.get(identify(data)[0], ("bin",))[0]
            name = f"{conversation.protocol.lower()}{conversation.number}_from_{_safe(end)}.{extension}"
            origin = f"{target.name}, {conversation.protocol} conversation {conversation.number}, sent by {end} to {other}"
            side_findings.append(Finding(Kind.DATA, f"what {end} sent in {conversation.name}: {name}",
                                         check="network_capture", data=Target(name=name, data=data, origin=origin)))
        if same:
            status[conversation.name] += f" (the file {', '.join(same)})"

    findings += _conversation_note(listed, status, lookups, len(conversations) - len(talking), most)
    if others:
        counts = others.most_common()
        shown = ", ".join(f"{capture.shown(name)} {count:,}" for name, count in counts[:8])
        shown += f" and {_plural(len(counts) - 8, 'more protocol')}" if len(counts) > 8 else ""
        findings.append(Finding(Kind.NOTE, f"{_plural(sum(others.values()), 'packet')} outside any TCP or UDP "
                                f"conversation: {shown}", check="network_capture"))
    findings += side_findings
    for _, folder, name, data, message in files_chosen:
        how = f"sent {SENT[folder]}"
        about = f", {message.about()}" if message else ""
        # its own name, for its footprint (Step 50): tshark numbers a repeated one, and writes / as %2f
        own_name = unquote(capture.basename(message.uri) if message else name)
        findings.append(Finding(Kind.DATA, f"{how}: {name} ({_plural(len(data), 'byte')}){about}", check="network_capture",
                                data=Target(name=name, data=data, origin=f"{target.name}, {how}{about}", own_name=own_name)))
    if too_big:
        listed_big = ", ".join(f"{name} ({_megabytes(len(data))})" for _, _, name, data, _ in too_big[:10])
        listed_big += f" and {len(too_big) - 10:,} more" if len(too_big) > 10 else ""
        findings.append(Finding(Kind.NOTE, f"{_plural(len(too_big), 'file')} over {_megabytes(cap)} not scanned "
                                f"('unpack_mb' under [limits] in flagscan.toml): {listed_big}", check="network_capture"))
    if files_left:
        names = ", ".join(name for _, _, name, _, _ in files_left[:10])
        names += f" and {len(files_left) - 10:,} more" if len(files_left) > 10 else ""
        findings.append(Finding(Kind.NOTE, f"{_plural(len(files_left), 'more file')} sent, not scanned (the limit is "
                                f"{most_files}: 'capture_files' under [limits] in flagscan.toml): {names}",
                                check="network_capture"))
    findings += _advice(target, listed, status, lookups, files_left)
    if readable and not ran:   # the second run didn't finish: no file came out
        findings.append(Finding(Kind.NEXT, WIRESHARK[1], check="network_capture"))

    followed = sum(1 for conversation in listed if status[conversation.name].startswith("followed"))
    if listed:
        outcome = f"{followed} of {_plural(len(listed), 'conversation')} followed"
    else:
        outcome = "no conversations to follow" if talking or conversations else "no TCP or UDP conversations"
    if ran:
        outcome += f", {_plural(len(sent), 'file')} sent" if sent else ", no files sent"
        if len(files_chosen) < len(sent):
            outcome += f", {len(files_chosen):,} scanned"
    return [step("network_capture", outcome)] + findings


def _megabytes(count):
    megabytes = count / 1024 / 1024
    return f"{megabytes:,.0f} MB" if megabytes >= 10 else f"{megabytes:.1f} MB".replace(".0 MB", " MB")


def _sent_files(exported, named):
    """[(the order to scan them in, folder, name, bytes, the HTTP Message or None)] for the files
    tshark exported: those sent over HTTP in the order they were sent (when the request they came
    from is known), then the others by kind and name."""
    found = []
    for path, data in exported.items():
        folder, _, name = path.partition("/")
        if folder not in SENT or not name or "/" in name:
            continue
        message = named.get(name) if folder == "http" else None
        key = (0, message.frame, "") if message else (1 + ORDER[folder], 0, name)
        found.append((key, folder, name, data, message))
    return sorted(found, key=lambda item: item[0])


def _conversation_note(listed, status, lookups, silent, most):
    """The note listing the conversations: every one followed, and the first LISTED of the others,
    in the order they started; then the rest, the name lookups and those with no data, counted."""
    tail = []
    if lookups:
        kinds = Counter(capture.LOOKUPS[conversation.known[0]] for conversation in lookups)
        if len(kinds) == 1:
            tail.append(f"{_plural(len(lookups), f'{next(iter(kinds))} lookup')}, not followed")
        else:
            tail.append(f"{_plural(len(lookups), 'name lookup')} ({', '.join(f'{kind} {count:,}' for kind, count in kinds.most_common())}), "
                        "not followed")
    if silent:
        tail.append(f"{silent:,} {'more ' if listed else ''}with no data")
    if not listed:
        return [Finding(Kind.NOTE, "no conversations to follow: " + "; ".join(tail), check="network_capture")] if tail else []
    followed = [conversation for conversation in listed if status[conversation.name].startswith("followed")]
    rest = [conversation for conversation in listed if not status[conversation.name].startswith("followed")]
    shown = sorted(followed + rest[:LISTED], key=lambda conversation: conversation.first)
    rows = [[conversation.name, f"{conversation.ends[0]} → {conversation.ends[1]}",
             f"{conversation.sent[0]:,} / {conversation.sent[1]:,}", conversation.label, status[conversation.name]]
            for conversation in shown]
    if not any(row[3] for row in rows):   # tshark named none of them: no column for the names
        rows = [row[:3] + row[4:] for row in rows]
    widths = [max(len(row[column]) for row in rows) for column in range(len(rows[0]) - 1)]
    lines = ["  " + "  ".join(f"{cell:<{width}}" for cell, width in zip(row, widths)) + "  " + row[-1] for row in rows]
    if len(rest) > LISTED:
        reasons = Counter(status[conversation.name].removeprefix("not followed: ") for conversation in rest[LISTED:])
        lines.append(f"  {len(rest) - LISTED:,} more not followed: "
                     + ", ".join(f"{count:,} {reason}" for reason, count in reasons.most_common()))
    if any(status[conversation.name] == "not followed: over the limit" for conversation in listed):
        lines.append(f"  (at most {most:,} are followed: 'capture_streams' under [limits] in flagscan.toml)")
    lines += [f"  {line}" for line in tail]
    head = f"{_plural(len(listed), 'conversation')}, in the order they started (bytes sent each way):"
    return [Finding(Kind.NOTE, "\n".join([head] + lines), check="network_capture")]


def _advice(target, listed, status, lookups, files_left):
    """Next actions for what the check didn't do itself."""
    advice = []
    left = next((conversation for conversation in listed
                 if not conversation.encrypted and not status[conversation.name].startswith("followed")), None)
    if left is not None:
        advice.append(f"Read a conversation that wasn't followed, such as {left.name}: "
                      f"tshark -r {target.name} -q -z follow,{left.protocol.lower()},ascii,{left.number}")
    if any(conversation.encrypted == "TLS" for conversation in listed):
        advice.append(TLS_KEYS)
    if any(capture.LOOKUPS.get(conversation.known[0]) in ("DNS", "mDNS", "LLMNR") for conversation in lookups):
        advice.append(f"List the names looked up: tshark -r {target.name} -Y dns.flags.response==0 -T fields -e dns.qry.name")
    if files_left:
        kind = next(kind for kind, folder, _ in EXPORTS if folder == files_left[0][1])
        advice.append(f"Export every file sent: tshark -r {target.name} --export-objects {kind},files")
    return [Finding(Kind.NEXT, line, check="network_capture") for line in advice]
