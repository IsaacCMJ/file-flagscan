"""Reading tshark's answers about a network capture (Step 29): the conversations it holds, what each
side of a conversation sent, and which request each file sent over HTTP came from.

How a capture holds a conversation
----------------------------------
A capture is a list of packets, each saved as it crossed the network: first the headers that say
where it is going (54 bytes for TCP over Ethernet and IPv4: 14 for Ethernet, 20 for IP, 20 for
TCP; the capture file adds 16 of its own, the time it was seen), then the data the programs sent.
A message can be cut into several packets, with the other side's packets in between, so a flag
sent in two packets has the headers of every packet in between in its middle (140 bytes in the
sample), where the flag search can't see it.

TCP numbers every byte it sends, so the receiver can put the packets back in order and drop the
repeats. tshark does what Wireshark's Follow TCP Stream does: `-z follow,tcp,raw,N` prints
conversation N's data in order, headers gone, in hex, one line per packet, with a tab in front of
a line when the second side is talking. UDP has no such numbers: its datagrams are taken in the
order they were captured. tshark numbers the conversations itself (tcp.stream, udp.stream) in the
order they started, the numbers Wireshark shows, so "TCP 3" in the report is `tcp.stream eq 3` in
Wireshark.
"""
import re
from collections import Counter
from dataclasses import dataclass, field

# What tshark is asked about each packet (-T fields -e ...), in this order: which conversation it is
# in, between which addresses and ports, how much data it carries, what tshark called it, whether
# tshark read encrypted records in it, and for HTTP which request it is or answers. A field a packet
# doesn't have comes out empty.
FIELDS = ("frame.number", "tcp.stream", "udp.stream", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
          "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "tcp.len", "udp.length", "frame.protocols",
          "tls.record.content_type", "dtls.record.content_type", "ssh.protocol",
          "http.request.method", "http.request.uri", "http.request_in")
# The size of an HTTP message's body, which says which messages tshark exports as files. It is a
# calculation rather than a field, which older versions of tshark don't take: there the listing is
# made without it, and the files sent over HTTP keep their names without the request they came from.
BODY = "len(http.file_data)"
# what tshark calls a packet when it only knows it carries data, or nothing more about it
GENERIC = {"data", "data-text-lines", "media", "_ws.malformed", "_ws.short", "_ws.unreassembled", "_ws.expert"}
# name lookups over UDP: counted, never followed (DNS over TCP, a zone transfer, is followed)
LOOKUPS = {"dns": "DNS", "mdns": "mDNS", "llmnr": "LLMNR", "nbns": "NetBIOS name"}
# protocols that are always encrypted; TLS, DTLS and SSH are known by the records tshark read
ALWAYS_ENCRYPTED = {"quic": "QUIC", "wg": "WireGuard"}
# how the report writes the names tshark gives protocols; any other is written in capitals
NAMES = {"ftp-data": "FTP data", "telnet": "Telnet", "icmpv6": "ICMPv6", "usb": "USB", "usbhid": "USB HID",
         "bittorrent": "BitTorrent", "mysql": "MySQL", "pgsql": "PostgreSQL", "websocket": "WebSocket"}
FILTER = re.compile(r"Filter: (tcp|udp)\.stream eq (\d+)")
NODE = re.compile(r"Node ([01]): (.*)")
HEX = re.compile(r"(?:[0-9a-fA-F]{2})+")
# characters tshark writes as %xx in an exported file's name: those Windows refuses, and control characters
REJECT = set('<>:"/\\|?*') | {chr(code) for code in range(1, 32)}


def shown(name):
    """How the report writes a protocol's name: "http" -> "HTTP", "ftp-data" -> "FTP data"."""
    return NAMES.get(name, name.upper())


def endpoint(address, port):
    """One end of a conversation as tshark writes it: "10.0.0.2:51000", "[2001:db8::2]:53000"."""
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


@dataclass
class Conversation:
    """One TCP or UDP conversation, as the listing tells it."""
    protocol: str     # "TCP" or "UDP"
    number: int       # tshark's own number for it (tcp.stream, udp.stream), as Wireshark shows it
    first: int        # the frame it started in
    ends: tuple       # (the end that sent its first packet, the other end): "10.0.0.2:51000"
    sent: list = field(default_factory=lambda: [0, 0])   # the bytes of data each end sent
    labels: Counter = field(default_factory=Counter)      # the bytes of data under each name tshark gave
    encrypted: str = ""   # "TLS", "SSH"...: tshark read encrypted records in it

    @property
    def name(self):
        return f"{self.protocol} {self.number}"

    @property
    def known(self):
        """The names tshark gave its data, leaving out "data" and the like, the most bytes first."""
        return [name for name, _ in self.labels.most_common() if name not in GENERIC]

    @property
    def label(self):
        """What the report calls it: its encryption, else what most of its data is, else nothing."""
        if self.encrypted:
            return self.encrypted
        known = self.known
        return shown(known[0]) if known else ""

    @property
    def lookup(self):
        """Name lookups over UDP (DNS and the like): only counted."""
        return self.protocol == "UDP" and bool(self.known) and all(name in LOOKUPS for name in self.known)


@dataclass
class Message:
    """An HTTP message, a request or an answer."""
    frame: int
    method: str        # the request's method, "GET"; for an answer, that of the request it answers
    uri: str           # the address asked for, as sent: "/files/secret.txt"
    answer: bool       # True for an answer, False for a request
    body: int | None   # the size of its body; None when tshark wasn't asked (see BODY)

    def about(self):
        """"the answer to GET /files/secret.txt", "sent with POST /upload"."""
        asked = " ".join(part for part in (self.method, self.uri[:200]) if part)
        return f"the answer to {asked}" if self.answer else f"sent with {asked}"


def _number(text):
    return int(text) if text.isdigit() else None


def _last_protocol(chain):
    """The last protocol named in a packet that is more than "data": "eth:ethertype:ip:icmp:data" -> "icmp"."""
    return next((name for name in reversed(chain) if name not in GENERIC), "")


def read_packets(output, with_body=True):
    """(conversations in the order they started, {protocol: packets} for the packets outside any TCP
    or UDP conversation, HTTP messages in the order sent) from the listing: a line per packet, the
    FIELDS (then BODY when `with_body`) separated by tabs."""
    width = len(FIELDS) + (1 if with_body else 0)
    conversations, others, messages, methods = {}, Counter(), [], {}
    for line in output.splitlines():
        values = line.split("\t")
        if len(values) < width:
            continue
        (frame, tcp, udp, ip_src, ip6_src, ip_dst, ip6_dst, tcp_src, tcp_dst, udp_src, udp_dst, tcp_len, udp_len,
         chain, tls, dtls, ssh, method, uri, request_in) = values[:len(FIELDS)]
        frame = _number(frame)
        if frame is None:
            continue
        chain = chain.split(":")
        if _number(tcp) is not None:
            key, ports, size = ("TCP", _number(tcp)), (tcp_src, tcp_dst), _number(tcp_len) or 0
            at = max(index for index, name in enumerate(chain) if name == "tcp") if "tcp" in chain else len(chain)
        elif _number(udp) is not None:
            key, ports, size = ("UDP", _number(udp)), (udp_src, udp_dst), max((_number(udp_len) or 8) - 8, 0)
            at = max(index for index, name in enumerate(chain) if name == "udp") if "udp" in chain else len(chain)
        else:
            name = _last_protocol(chain)
            if name:
                others[name] += 1
            continue
        source = endpoint(ip_src or ip6_src, ports[0])
        conversation = conversations.get(key)
        if conversation is None:
            conversation = conversations[key] = Conversation(*key, frame, (source, endpoint(ip_dst or ip6_dst, ports[1])))
        side = 0 if source == conversation.ends[0] else 1
        conversation.sent[side] += size
        label = chain[at + 1] if at + 1 < len(chain) else ""
        if size and label:
            conversation.labels[label] += size
        encrypted = ("TLS" if tls else "DTLS" if dtls else "SSH" if ssh else
                     next((ALWAYS_ENCRYPTED[name] for name in chain if name in ALWAYS_ENCRYPTED), ""))
        if encrypted and not conversation.encrypted:
            conversation.encrypted = encrypted
        if method or request_in:   # an HTTP request, or an answer to one
            body = _number(values[len(FIELDS)]) if with_body else None
            if method:
                methods[frame] = method
            messages.append(Message(frame, method or methods.get(_number(request_in), ""), uri, not method,
                                    body if with_body else None))
    return sorted(conversations.values(), key=lambda conversation: conversation.first), others, messages


def read_follow(output):
    """{("TCP", 3): [(an end, the bytes it sent), (the other end, the bytes it sent)]} from tshark's
    answers to -z follow,tcp,raw,N and -z follow,udp,raw,N: the first end is tshark's "Node 0",
    whose lines have no tab in front."""
    found, current = {}, None
    for line in output.splitlines():
        text = line.strip()
        match = FILTER.fullmatch(text)
        if match:
            current = (["", ""], [bytearray(), bytearray()])
            found[(match.group(1).upper(), int(match.group(2)))] = current
        elif current is not None and (node := NODE.fullmatch(text)):
            current[0][int(node.group(1))] = node.group(2)
        elif current is not None and HEX.fullmatch(text):
            current[1][1 if line.startswith("\t") else 0].extend(bytes.fromhex(text))
        elif text.startswith("====="):
            current = None
    return {key: [(ends[0], bytes(data[0])), (ends[1], bytes(data[1]))] for key, (ends, data) in found.items()}


def basename(path):
    """The last part of an address, the way tshark takes it for an exported file's name (GLib's
    g_path_get_basename): "/files/secret.txt" -> "secret.txt", "/files/" -> "files", "/" -> "/"."""
    if not path:
        return "."
    trimmed = path.rstrip("/")
    return trimmed.rsplit("/", 1)[-1] if trimmed else "/"


def export_name(name, repeat=0):
    """The name tshark gives an exported file: characters a file name can't hold written as %xx, and
    a name used before numbered in front of its extension: secret.txt, then secret(1).txt."""
    safe = "".join(f"%{ord(char):02x}" if char in REJECT else char for char in name)
    if not repeat:
        return safe
    stem, dot, extension = safe.rpartition(".")
    return f"{stem}({repeat}).{extension}" if dot else f"{safe}({repeat})"


def name_files(messages):
    """{the name tshark gives a file sent over HTTP: the Message whose body it is}, worked out the way
    tshark names them: every message with a body, in the order sent, gets the last part of its
    request's address, numbered when an earlier one took that name. Empty when the bodies' sizes
    are unknown (see BODY): without them, which messages became files can't be told."""
    named, used = {}, set()
    for message in messages:
        if not message.body or not message.uri:
            continue
        base, repeat = basename(message.uri), 0
        name = export_name(base)
        while name in used:
            repeat += 1
            name = export_name(base, repeat)
        used.add(name)
        named[name] = message
    return named
