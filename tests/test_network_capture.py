"""Tests for Step 29: network captures, read with tshark (Wireshark's command-line tool).

The listing lines and the follow answers below are what the real tshark 4.6.4 said about the
sample capture_traffic.pcapng. Most tests stand in a fake tshark (FakeTshark below), so they give
the same answer on any machine. RealTshark runs the real program on the samples and is skipped
where tshark isn't installed.
"""
import unittest
from unittest import mock

import make_samples
from tests.helpers import INSTALLED, blocks, run, sample
from toolkit import capture, checks, tools
from toolkit.checks.network_capture import TLS_KEYS, WIRESHARK
from toolkit.config import load_config
from toolkit.model import Context, Kind, Target
from toolkit.tools import Result

PREFIX = make_samples.PREFIX
CHECK = checks.load_checks()["network_capture"]
CAPTURE = make_samples.pcap_bytes(make_samples.ipv6_traffic())   # any capture will do: the fake answers for it

# what the real tshark listed for some packets of capture_traffic.pcapng (the check's -T fields run)
REAL_REQUEST = "16\t1\t\t10.0.0.2\t\t10.0.0.1\t\t51001\t80\t\t\t74\t\teth:ethertype:ip:tcp:http\t\t\t\tGET\t/files/secret.txt\t\t"
REAL_ANSWER = ("20\t1\t\t10.0.0.1\t\t10.0.0.2\t\t80\t51001\t\t\t28\t\teth:ethertype:ip:tcp:http:data-text-lines\t\t\t\t\t"
               "/files/secret.txt\t16\t38")
REAL_TLS = "172\t5\t\t10.0.0.2\t\t10.0.0.7\t\t51005\t443\t\t\t52\t\teth:ethertype:ip:tcp:tls\t22\t\t\t\t\t\t"
REAL_DNS = "181\t\t1\t10.0.0.2\t\t10.0.0.53\t\t\t\t53000\t53\t\t43\teth:ethertype:ip:udp:dns\t\t\t\t\t\t\t"
REAL_PING = "185\t\t\t10.0.0.2\t\t10.0.0.66\t\t\t\t\t\t\t\teth:ethertype:ip:icmp:data\t\t\t\t\t\t\t"
# what the real tshark answered to -z follow,tcp,raw,2 for the telnet conversation (cut short here)
REAL_FOLLOW = """
===================================================================
Follow: tcp,raw
Filter: tcp.stream eq 2
Node 0: 10.0.0.2:52102
Node 1: 10.0.0.5:23
\t7361793a20
73
\t73
61
\t61
===================================================================
"""


def packet(frame, conversation, ends, size=0, protocols="", tls="", ssh="", method="", uri="", request_in="", body=""):
    """One line of the check's listing run, the way tshark 4.6 writes it. conversation: ("TCP", 3);
    None for a packet outside any. ends: ("10.0.0.2:51000", "10.0.0.9:4444"), or just addresses
    for a packet outside any conversation."""
    kind, number = conversation or ("", "")
    source, destination = ends
    if conversation:
        (source, source_port), (destination, destination_port) = (end.rsplit(":", 1) for end in ends)
        source, destination = source.strip("[]"), destination.strip("[]")
    else:
        source_port = destination_port = ""
    six = ":" in source
    chain = protocols or f"eth:ethertype:{'ipv6' if six else 'ip'}:{kind.lower()}" + (":data" if size else "")
    values = [frame, number if kind == "TCP" else "", number if kind == "UDP" else "",
              "" if six else source, source if six else "", "" if six else destination, destination if six else "",
              source_port if kind == "TCP" else "", destination_port if kind == "TCP" else "",
              source_port if kind == "UDP" else "", destination_port if kind == "UDP" else "",
              size if kind == "TCP" else "", size + 8 if kind == "UDP" else "", chain, tls, "", ssh,
              method, uri, request_in, body]
    return "\t".join(str(value) for value in values)


def listing(*lines):
    return "\n".join(lines) + "\n"


def talk(protocol, number, client, server, sent=(), first=1, label="", **more):
    """Listing lines for a conversation: sent is [(">" from client or "<" from server, size)]."""
    lines, frame = [], first
    for way, size in sent or [(">", 0)]:
        ends = (client, server) if way == ">" else (server, client)
        chain = f"eth:ethertype:ip:{protocol.lower()}" + (f":{label}" if label and size else ":data" if size else "")
        lines.append(packet(frame, (protocol, number), ends, size, chain, **more))
        frame += 1
    return lines


def follow_answer(protocol, number, ends, chunks):
    """tshark's answer to -z follow,<protocol>,raw,<number>: chunks are (0 or 1, the bytes) in order."""
    data = "".join(("\t" if side else "") + piece.hex() + "\n" for side, piece in chunks)
    return (f"\n{'=' * 67}\nFollow: {protocol.lower()},raw\nFilter: {protocol.lower()}.stream eq {number}\n"
            f"Node 0: {ends[0]}\nNode 1: {ends[1]}\n{data}{'=' * 67}\n")


class FakeTshark:
    """Stands in for tools.run. The listing run (-T fields) answers `listing`, with `errors` after it
    and exit code `code`. The second run answers, for each -z follow it was given, the chunks in
    `streams` ({("TCP", 0): (ends, [(side, bytes)])}), and writes the files in `files`
    ({"http/secret.txt": bytes}). `old`: a tshark that doesn't take len(http.file_data). `second`:
    a fixed Result for the second run. It remembers every command; any other program looks missing."""

    def __init__(self, listing="", streams=None, files=None, errors="", code=0, old=False, second=None):
        self.listing, self.streams, self.files = listing, streams or {}, files or {}
        self.errors, self.code, self.old, self.second = errors, code, old, second
        self.commands = []

    def __call__(self, name, args, files=None, seconds=tools.DEFAULT_SECONDS):
        if name != "tshark":
            return Result(name)
        self.commands.append(list(args))
        if "-T" in args:
            if self.old and capture.BODY in args:
                return Result("tshark", ran=True, code=1, output="tshark: Some fields aren't valid:\n\tlen(http.file_data)\n")
            return Result("tshark", ran=True, code=self.code, output=self.listing + self.errors,
                          stdout=self.listing.encode(), where="WSL")
        if self.second is not None:
            return self.second
        answer = ""
        for index, arg in enumerate(args):
            if arg == "-z":
                protocol, _, number = args[index + 1].removeprefix("follow,").split(",")
                key = (protocol.upper(), int(number))
                if key in self.streams:
                    answer += follow_answer(*key, *self.streams[key])
        return Result("tshark", ran=True, code=0, output=answer, stdout=answer.encode(), files=dict(self.files), where="WSL")

    def followed(self):
        """The conversations the second run was asked to follow: ["tcp,0", "udp,1"]."""
        second = next((command for command in self.commands if "-T" not in command), [])
        asked = [second[index + 1].split(",") for index, arg in enumerate(second) if arg == "-z"]
        return [f"{protocol},{number}" for _, protocol, _, number in asked]


def check_with(fake, data=CAPTURE, name="evidence/traffic.pcapng", **limits):
    """Run the check alone on one target, with the fake in place of tshark. `limits` change the ones
    under [limits] in flagscan.toml."""
    config = load_config()
    config = {**config, "limits": {**config.get("limits", {}), **limits}}
    with mock.patch.object(tools, "run", fake):
        return CHECK.run(Target(name, data), Context(PREFIX, config))


def scan_with(fake, *args):
    """Scan through the command line with the fake in place of the real programs."""
    with mock.patch.object(tools, "run", fake):
        _, out, _ = run(PREFIX, *args)
    return out


def of_kind(findings, kind):
    return [finding.message for finding in findings if finding.kind is kind]


def handed(findings):
    """{name: (data, origin)} of the new data the check handed over."""
    return {finding.data.name: (finding.data.data, finding.data.origin) for finding in findings if finding.kind is Kind.DATA}


def flags_in(block):
    return [text.strip()[4:] for text in block.splitlines() if text.strip().startswith("[+] ")]


A, B, C = "10.0.0.2:51000", "10.0.0.9:4444", "10.0.0.1:80"


class ReadPackets(unittest.TestCase):
    def test_the_helper_writes_lines_as_tshark_does(self):
        self.assertEqual(packet(172, ("TCP", 5), ("10.0.0.2:51005", "10.0.0.7:443"), 52, "eth:ethertype:ip:tcp:tls", tls=22),
                         REAL_TLS)
        self.assertEqual(packet(181, ("UDP", 1), ("10.0.0.2:53000", "10.0.0.53:53"), 35, "eth:ethertype:ip:udp:dns"), REAL_DNS)
        self.assertEqual(packet(185, None, ("10.0.0.2", "10.0.0.66"), protocols="eth:ethertype:ip:icmp:data"), REAL_PING)

    def test_a_conversation_counts_the_bytes_each_end_sent(self):
        found, _, _ = capture.read_packets(listing(*talk("TCP", 0, A, B, [(">", 0), ("<", 0), (">", 35), ("<", 7), (">", 16)])))
        conversation, = found
        self.assertEqual((conversation.name, conversation.ends, conversation.sent), ("TCP 0", (A, B), [51, 7]))

    def test_the_first_packet_decides_which_end_comes_first(self):
        found, _, _ = capture.read_packets(listing(*talk("TCP", 0, A, B, [("<", 7), (">", 5)])))
        self.assertEqual((found[0].ends, found[0].sent), ((B, A), [7, 5]))

    def test_conversations_come_in_the_order_they_started(self):
        lines = talk("UDP", 0, A, B, [(">", 5)], first=5) + talk("TCP", 0, A, C, [(">", 5)], first=1) + \
                talk("TCP", 1, A, B, [(">", 5)], first=9)
        found, _, _ = capture.read_packets(listing(*lines))
        self.assertEqual([conversation.name for conversation in found], ["TCP 0", "UDP 0", "TCP 1"])

    def test_udp_counts_the_data_without_its_8_byte_header(self):
        found, _, _ = capture.read_packets(listing(REAL_DNS))
        self.assertEqual(found[0].sent, [35, 0])

    def test_what_most_of_the_data_is_names_the_conversation(self):
        lines = talk("TCP", 1, A, C, [(">", 74), ("<", 60)], label="http") + [
            packet(9, ("TCP", 1), (C, A), 117, "eth:ethertype:ip:tcp"),             # a piece tshark put together later
            packet(10, ("TCP", 1), (C, A), 28, "eth:ethertype:ip:tcp:http:data-text-lines")]
        found, _, _ = capture.read_packets(listing(*lines))
        self.assertEqual(found[0].label, "HTTP")
        found, _, _ = capture.read_packets(listing(*talk("TCP", 0, A, B, [(">", 5)])))
        self.assertEqual(found[0].label, "", "data tshark knows nothing about has no name")
        found, _, _ = capture.read_packets(listing(*talk("TCP", 0, A, B, [(">", 5)], label="ftp-data")))
        self.assertEqual(found[0].label, "FTP data")

    def test_tls_records_make_a_conversation_encrypted(self):
        found, _, _ = capture.read_packets(listing(REAL_TLS))
        self.assertEqual((found[0].encrypted, found[0].label), ("TLS", "TLS"))

    def test_an_ssh_greeting_quic_and_dtls_do_too(self):
        ssh = talk("TCP", 0, A, B, [("<", 21)], label="ssh", ssh="SSH-2.0-OpenSSH_9.6")
        quic = [packet(5, ("UDP", 0), (A, "10.0.0.7:443"), 1200, "eth:ethertype:ip:udp:quic")]
        found, _, _ = capture.read_packets(listing(*ssh, *quic))
        self.assertEqual([conversation.encrypted for conversation in found], ["SSH", "QUIC"])
        line = packet(1, ("UDP", 0), (A, B), 40, "eth:ethertype:ip:udp:dtls").split("\t")
        line[15] = "22"   # dtls.record.content_type
        found, _, _ = capture.read_packets(listing("\t".join(line)))
        self.assertEqual(found[0].encrypted, "DTLS")

    def test_a_plain_shell_on_port_443_is_not_encrypted(self):
        # what tshark said about a plain conversation on port 443: no TLS record it could read
        lines = talk("TCP", 0, A, "10.0.0.7:443", [(">", 3), ("<", 24)])
        found, _, _ = capture.read_packets(listing(*lines))
        self.assertEqual(found[0].encrypted, "")

    def test_dns_over_udp_is_a_lookup_and_dns_over_tcp_is_not(self):
        tcp = talk("TCP", 0, A, "10.0.0.53:53", [(">", 30), ("<", 900)], label="dns")
        found, _, _ = capture.read_packets(listing(REAL_DNS, *tcp))
        self.assertEqual([(conversation.name, conversation.lookup) for conversation in found],
                         [("TCP 0", False), ("UDP 1", True)])

    def test_packets_outside_any_conversation_are_counted_by_their_protocol(self):
        arp = packet(2, None, ("", ""), protocols="eth:ethertype:arp")
        _, others, _ = capture.read_packets(listing(REAL_PING, REAL_PING, arp))
        self.assertEqual(others, {"icmp": 2, "arp": 1})

    def test_ipv6_ends_are_written_in_brackets(self):
        found, _, _ = capture.read_packets(listing(*talk("TCP", 0, "[2001:db8::2]:53000", "[2001:db8::9]:7777", [(">", 22)])))
        self.assertEqual(found[0].ends, ("[2001:db8::2]:53000", "[2001:db8::9]:7777"))

    def test_http_messages_know_their_request(self):
        _, _, messages = capture.read_packets(listing(REAL_REQUEST, REAL_ANSWER))
        self.assertEqual([(message.frame, message.about(), message.body) for message in messages],
                         [(16, "sent with GET /files/secret.txt", None), (20, "the answer to GET /files/secret.txt", 38)])

    def test_without_the_body_sizes_they_are_unknown(self):
        old = [line.rsplit("\t", 1)[0] for line in (REAL_REQUEST, REAL_ANSWER)]
        _, _, messages = capture.read_packets(listing(*old), with_body=False)
        self.assertEqual([message.body for message in messages], [None, None])

    def test_a_line_that_is_not_a_packet_is_left_out(self):
        found, others, messages = capture.read_packets("Running as user \"root\"\n\t\t\n" + listing(REAL_PING))
        self.assertEqual((found, others, messages), ([], {"icmp": 1}, []))


class ReadFollow(unittest.TestCase):
    def test_each_end_gets_the_bytes_it_sent(self):
        self.assertEqual(capture.read_follow(REAL_FOLLOW),
                         {("TCP", 2): [("10.0.0.2:52102", b"sa"), ("10.0.0.5:23", b"say: sa")]})

    def test_several_answers_at_once_in_any_order(self):
        answer = follow_answer("UDP", 0, (A, B), [(0, b"sample{udp_"), (0, b"in_pieces}")]) + \
                 follow_answer("TCP", 3, ("[2001:db8::2]:53000", "[2001:db8::9]:7777"), [(0, b"hi"), (1, b"ok")])
        self.assertEqual(capture.read_follow(answer),
                         {("UDP", 0): [(A, b"sample{udp_in_pieces}"), (B, b"")],
                          ("TCP", 3): [("[2001:db8::2]:53000", b"hi"), ("[2001:db8::9]:7777", b"ok")]})

    def test_lines_that_are_not_data_are_left_out(self):
        answer = follow_answer("TCP", 0, (A, B), [(0, b"one")]).replace("Follow: tcp,raw\n", "Follow: tcp,raw\nzz not hex\n")
        self.assertEqual(capture.read_follow(answer)[("TCP", 0)][0], (A, b"one"))


class ExportNames(unittest.TestCase):
    def test_the_last_part_of_the_address(self):
        for path, expected in (("/files/secret.txt", "secret.txt"), ("/files/", "files"), ("/", "/"), ("", "."),
                               ("/download?id=7&name=x", "download?id=7&name=x"), ("/get?u=http://x/y.png", "y.png")):
            with self.subTest(path=path):
                self.assertEqual(capture.basename(path), expected)

    def test_names_as_tshark_writes_them(self):
        self.assertEqual(capture.export_name("etc:passwd"), "etc%3apasswd")
        self.assertEqual(capture.export_name("secret.txt", 1), "secret(1).txt")
        self.assertEqual(capture.export_name("upload", 2), "upload(2)")

    def test_files_are_named_as_tshark_named_them(self):
        # eight requests to the real tshark 4.6.4, and the names it gave the files it exported
        asked = [("GET", "/files/secret.txt"), ("GET", "/files/secret.txt"), ("GET", "/download?id=7&name=x"),
                 ("GET", "/"), ("GET", "/a%20b.txt"), ("GET", "/dl"), ("POST", "/upload"), ("GET", "/x/y/../../etc:passwd")]
        messages = []
        for number, (method, uri) in enumerate(asked):
            if method == "POST":   # the body it sent is exported too, before the answer
                messages.append(capture.Message(10 * number, method, uri, False, 26))
            messages.append(capture.Message(10 * number + 1, method, uri, True, 15))
        named = capture.name_files([capture.Message(1, "GET", "/files/secret.txt", False, 0)] + messages)
        self.assertEqual(sorted(named), ["%2f", "a%20b.txt", "dl", "download%3fid=7&name=x", "etc%3apasswd",
                                         "secret(1).txt", "secret.txt", "upload", "upload(1)"])
        self.assertEqual(named["secret(1).txt"].frame, 11)
        self.assertEqual((named["upload"].about(), named["upload(1)"].about()),
                         ("sent with POST /upload", "the answer to POST /upload"))

    def test_without_the_body_sizes_nothing_is_named(self):
        self.assertEqual(capture.name_files([capture.Message(20, "GET", "/a.txt", True, None)]), {})


TRAFFIC = listing(*talk("TCP", 0, A, B, [(">", 35), (">", 16), ("<", 7)], first=1),
                  REAL_REQUEST, REAL_ANSWER.replace("\t28\t", "\t145\t"),
                  *talk("UDP", 0, "10.0.0.2:40000", "10.0.0.9:9999", [(">", 11), (">", 11)], first=30),
                  REAL_TLS, REAL_DNS, *talk("TCP", 6, "10.0.0.2:51006", "10.0.0.9:8080", first=200), REAL_PING)
TRAFFIC_STREAMS = {("TCP", 0): ((A, B), [(0, b"hello: sample{split_"), (0, b"across}\n"), (1, b"thanks\n")]),
                   ("TCP", 1): (("10.0.0.2:51001", C), [(0, b"GET /files/secret.txt HTTP/1.1\r\n\r\n"),
                                                        (1, b"HTTP/1.1 200 OK\r\n\r\nthe note")]),
                   ("UDP", 0): (("10.0.0.2:40000", "10.0.0.9:9999"), [(0, b"sample{udp_"), (0, b"in_pieces}\n")])}
TRAFFIC_FILES = {"http/secret.txt": b"the note says: sample{sent_over_http}\n"}


class TheCheck(unittest.TestCase):
    def traffic(self, **limits):
        fake = FakeTshark(TRAFFIC, TRAFFIC_STREAMS, TRAFFIC_FILES)
        return fake, check_with(fake, **limits)

    def test_each_end_of_each_conversation_is_handed_over(self):
        fake, findings = self.traffic()
        self.assertEqual(fake.followed(), ["tcp,0", "tcp,1", "udp,0"])
        self.assertEqual(handed(findings), {
            "tcp0_from_10.0.0.2_51000.txt": (b"hello: sample{split_across}\n",
                                             "evidence/traffic.pcapng, TCP conversation 0, sent by 10.0.0.2:51000 to 10.0.0.9:4444"),
            "tcp0_from_10.0.0.9_4444.txt": (b"thanks\n",
                                            "evidence/traffic.pcapng, TCP conversation 0, sent by 10.0.0.9:4444 to 10.0.0.2:51000"),
            "tcp1_from_10.0.0.2_51001.txt": (b"GET /files/secret.txt HTTP/1.1\r\n\r\n",
                                             "evidence/traffic.pcapng, TCP conversation 1, sent by 10.0.0.2:51001 to 10.0.0.1:80"),
            "tcp1_from_10.0.0.1_80.txt": (b"HTTP/1.1 200 OK\r\n\r\nthe note",
                                          "evidence/traffic.pcapng, TCP conversation 1, sent by 10.0.0.1:80 to 10.0.0.2:51001"),
            "udp0_from_10.0.0.2_40000.txt": (b"sample{udp_in_pieces}\n",
                                             "evidence/traffic.pcapng, UDP conversation 0, sent by 10.0.0.2:40000 to 10.0.0.9:9999"),
            "secret.txt": (b"the note says: sample{sent_over_http}\n",
                           "evidence/traffic.pcapng, sent over HTTP, the answer to GET /files/secret.txt")})

    def test_the_report_lines(self):
        _, findings = self.traffic()
        self.assertEqual(of_kind(findings, Kind.STEP), ["Network capture: 3 of 4 conversations followed, 1 file sent"])
        self.assertEqual(of_kind(findings, Kind.NOTE), [
            "4 conversations, in the order they started (bytes sent each way):\n"
            "  TCP 0  10.0.0.2:51000 → 10.0.0.9:4444  51 / 7          followed\n"
            "  TCP 1  10.0.0.2:51001 → 10.0.0.1:80    74 / 145  HTTP  followed\n"
            "  UDP 0  10.0.0.2:40000 → 10.0.0.9:9999  22 / 0          followed\n"
            "  TCP 5  10.0.0.2:51005 → 10.0.0.7:443   52 / 0    TLS   not followed: encrypted\n"
            "  1 DNS lookup, not followed\n"
            "  1 more with no data",
            "1 packet outside any TCP or UDP conversation: ICMP 1"])
        data = of_kind(findings, Kind.DATA)
        self.assertEqual(data[0], "what 10.0.0.2:51000 sent in TCP 0: tcp0_from_10.0.0.2_51000.txt")
        self.assertEqual(data[-1], "sent over HTTP: secret.txt (38 bytes), the answer to GET /files/secret.txt")
        self.assertEqual(of_kind(findings, Kind.NEXT), [
            TLS_KEYS,
            "List the names looked up: tshark -r evidence/traffic.pcapng -Y dns.flags.response==0 -T fields -e dns.qry.name"])

    def test_encrypted_conversations_and_lookups_are_never_followed(self):
        fake, _ = self.traffic()
        self.assertNotIn("tcp,5", fake.followed())
        self.assertNotIn("udp,1", fake.followed())

    def test_the_second_run_exports_five_kinds_of_files(self):
        fake, _ = self.traffic()
        second = fake.commands[1]
        self.assertEqual([second[index + 1] for index, arg in enumerate(second) if arg == "--export-objects"],
                         ["http,http", "ftp-data,ftp", "tftp,tftp", "smb,smb", "imf,email"])
        self.assertEqual(second[:4], ["-n", "-r", "in.pcap", "-q"])

    def test_an_end_that_sent_nothing_gets_no_block(self):
        _, findings = self.traffic()
        self.assertNotIn("udp0_from_10.0.0.9_9999.txt", handed(findings))

    def test_the_extension_says_what_an_end_sent(self):
        streams = {("TCP", 0): ((A, B), [(0, b"\x89PNG\r\n\x1a\n" + bytes(40)), (1, bytes(range(256)))])}
        findings = check_with(FakeTshark(listing(*talk("TCP", 0, A, B, [(">", 48), ("<", 256)])), streams))
        self.assertEqual(sorted(handed(findings)), ["tcp0_from_10.0.0.2_51000.png", "tcp0_from_10.0.0.9_4444.bin"])

    def test_an_ipv6_end_in_a_file_name(self):
        ends = ("[2001:db8::2]:53000", "[2001:db8::9]:7777")
        streams = {("TCP", 0): (ends, [(0, b"over ipv6")])}
        findings = check_with(FakeTshark(listing(*talk("TCP", 0, *ends, [(">", 9)])), streams))
        self.assertEqual(list(handed(findings)), ["tcp0_from_2001-db8--2_53000.txt"])

    def test_an_end_that_is_exactly_an_exported_file_is_handed_over_once_by_its_name(self):
        ends = ("10.0.0.2:51004", "10.0.0.21:50000")
        streams = {("TCP", 4): (ends, [(1, b"the plan: sample{over_"), (1, b"ftp}\n")])}
        fake = FakeTshark(listing(*talk("TCP", 4, *ends, [("<", 22), ("<", 5)], label="ftp-data")), streams,
                          {"ftp/notes%2fplan.txt": b"the plan: sample{over_ftp}\n"})
        findings = check_with(fake)
        self.assertEqual(list(handed(findings)), ["notes%2fplan.txt"])
        self.assertIn("followed (the file notes%2fplan.txt)", of_kind(findings, Kind.NOTE)[0])
        self.assertIn("sent over FTP: notes%2fplan.txt (27 bytes)", of_kind(findings, Kind.DATA))

    def test_files_sent_over_http_come_first_in_the_order_sent(self):
        lines = [REAL_REQUEST, REAL_ANSWER,
                 packet(30, ("TCP", 2), ("10.0.0.2:51007", C), 40, "eth:ethertype:ip:tcp:http", method="GET", uri="/b.txt"),
                 packet(31, ("TCP", 2), (C, "10.0.0.2:51007"), 40, "eth:ethertype:ip:tcp:http", uri="/b.txt",
                        request_in=30, body=5)]
        files = {"ftp/a.txt": b"one", "http/secret.txt": b"two", "http/b.txt": b"three", "http/zz": b"four",
                 "email/mail.eml": b"five"}
        findings = check_with(FakeTshark(listing(*lines), {}, files))
        self.assertEqual([message.split(":")[1].split("(")[0].strip() for message in of_kind(findings, Kind.DATA)],
                         ["secret.txt", "b.txt", "zz", "a.txt", "mail.eml"])
        self.assertIn("sent by email: mail.eml (4 bytes)", of_kind(findings, Kind.DATA))

    def test_anything_else_tshark_writes_is_left_out(self):
        files = {"http/secret.txt": b"two", "stray.txt": b"x", "http/deep/a.txt": b"y", "other/b.txt": b"z"}
        findings = check_with(FakeTshark(listing(REAL_REQUEST, REAL_ANSWER), {}, files))
        self.assertEqual(list(handed(findings)), ["secret.txt"])

    def test_an_older_tshark_is_asked_again_without_the_body_sizes(self):
        fake = FakeTshark(listing(*(line.rsplit("\t", 1)[0] for line in (REAL_REQUEST, REAL_ANSWER))), {},
                          {"http/secret.txt": b"two"}, old=True)
        findings = check_with(fake)
        self.assertEqual(len(fake.commands), 3)
        self.assertIn(capture.BODY, fake.commands[0])
        self.assertNotIn(capture.BODY, fake.commands[1])
        self.assertIn("sent over HTTP: secret.txt (3 bytes)", of_kind(findings, Kind.DATA),
                      "the file is still scanned, without the request it came from")


class Limits(unittest.TestCase):
    def many(self, count, **limits):
        lines = [line for number in range(count)
                 for line in talk("TCP", number, f"10.0.0.2:{51000 + number}", B, [(">", 5)], first=10 * number + 1)]
        streams = {("TCP", number): ((f"10.0.0.2:{51000 + number}", B), [(0, f"talk {number}".encode())])
                   for number in range(count)}
        fake = FakeTshark(listing(*lines), streams)
        return fake, check_with(fake, **limits)

    def test_at_most_capture_streams_are_followed_the_first_ones(self):
        fake, findings = self.many(4, capture_streams=2)
        self.assertEqual(fake.followed(), ["tcp,0", "tcp,1"])
        self.assertEqual(of_kind(findings, Kind.STEP), ["Network capture: 2 of 4 conversations followed, no files sent"])
        note = of_kind(findings, Kind.NOTE)[0]
        self.assertIn("TCP 2  10.0.0.2:51002 → 10.0.0.9:4444  5 / 0  not followed: over the limit", note)
        self.assertIn("(at most 2 are followed: 'capture_streams' under [limits] in flagscan.toml)", note)
        self.assertEqual(of_kind(findings, Kind.NEXT), [
            "Read a conversation that wasn't followed, such as TCP 2: tshark -r evidence/traffic.pcapng -q -z follow,tcp,ascii,2"])

    def test_a_limit_of_0_follows_none(self):
        fake, findings = self.many(2, capture_streams=0)
        self.assertEqual(fake.followed(), [])
        self.assertEqual(of_kind(findings, Kind.STEP), ["Network capture: 0 of 2 conversations followed, no files sent"])

    def test_after_20_lines_of_conversations_not_followed_the_rest_are_counted(self):
        _, findings = self.many(30, capture_streams=5)
        note = of_kind(findings, Kind.NOTE)[0].split("\n")
        self.assertEqual(len(note), 1 + 5 + 20 + 2)
        self.assertEqual(note[-2:], ["  5 more not followed: 5 over the limit",
                                     "  (at most 5 are followed: 'capture_streams' under [limits] in flagscan.toml)"])

    def test_a_conversation_over_unpack_mb_is_not_followed(self):
        lines = talk("TCP", 0, A, B, [("<", 2_000_000)]) + talk("TCP", 1, A, C, [(">", 5)], first=5)
        fake = FakeTshark(listing(*lines), {("TCP", 1): ((A, C), [(0, b"small")])})
        findings = check_with(fake, unpack_mb=1)
        self.assertEqual(fake.followed(), ["tcp,1"])
        self.assertIn("not followed: over 1 MB", of_kind(findings, Kind.NOTE)[0])

    def test_at_most_capture_files_are_scanned(self):
        files = {f"http/file{number}.txt": f"file {number}".encode() for number in range(4)}
        findings = check_with(FakeTshark(listing(*talk("TCP", 0, A, C, [(">", 5)])), {}, files), capture_files=2)
        self.assertEqual([name for name in handed(findings)], ["file0.txt", "file1.txt"])
        self.assertIn("2 more files sent, not scanned (the limit is 2: 'capture_files' under [limits] in flagscan.toml): "
                      "file2.txt, file3.txt", of_kind(findings, Kind.NOTE))
        self.assertIn("Export every file sent: tshark -r evidence/traffic.pcapng --export-objects http,files",
                      of_kind(findings, Kind.NEXT))
        self.assertTrue(of_kind(findings, Kind.STEP)[0].endswith("4 files sent, 2 scanned"))

    def test_a_file_over_unpack_mb_is_listed_not_scanned(self):
        files = {"http/big.bin": bytes(2 * 1024 * 1024), "http/small.txt": b"small"}
        findings = check_with(FakeTshark(listing(*talk("TCP", 0, A, C, [(">", 5)])), {}, files), unpack_mb=1)
        self.assertEqual(list(handed(findings)), ["small.txt"])
        self.assertIn("1 file over 1 MB not scanned ('unpack_mb' under [limits] in flagscan.toml): big.bin (2 MB)",
                      of_kind(findings, Kind.NOTE))


class WhenThingsGoWrong(unittest.TestCase):
    def test_without_tshark_the_check_says_skipped(self):
        findings = check_with(lambda name, args, files=None, seconds=0: Result(name))
        self.assertEqual(of_kind(findings, Kind.STEP), ["Network capture: skipped: tshark isn't installed"])
        self.assertEqual(of_kind(findings, Kind.NOTE),
                         ["network_capture skipped: tshark isn't installed. To install it in Ubuntu: sudo apt install tshark"])
        self.assertEqual(of_kind(findings, Kind.NEXT), list(WIRESHARK), "Wireshark's advice stays, as the check's own")

    def test_a_capture_tshark_cant_read_gets_a_note(self):
        errors = ('tshark: The file "in.pcap" contains record data that TShark doesn\'t support.\n'
                  "(pcap: network type reserved field not zero (0x026f0000))\n")
        findings = check_with(FakeTshark(errors=errors, code=3), name="capture.pcap")
        self.assertEqual(of_kind(findings, Kind.STEP), ["Network capture: couldn't read the capture (see below)"])
        self.assertEqual(of_kind(findings, Kind.NOTE), [
            "tshark couldn't read the capture: The file \"capture.pcap\" contains record data that TShark doesn't "
            "support. (pcap: network type reserved field not zero (0x026f0000))"])

    def test_a_capture_cut_short_warns_and_carries_on(self):
        errors = 'tshark: The file "in.pcap" appears to have been cut short in the middle of a packet.\n'
        fake = FakeTshark(listing(*talk("TCP", 0, A, B, [(">", 5)])), {("TCP", 0): ((A, B), [(0, b"hello")])},
                          errors=errors, code=14)
        findings = check_with(fake)
        self.assertEqual(of_kind(findings, Kind.WARNING),
                         ["the capture is cut short in the middle of a packet: the packets before it were read"])
        self.assertEqual(list(handed(findings)), ["tcp0_from_10.0.0.2_51000.txt"])

    def test_an_empty_capture(self):
        findings = check_with(FakeTshark())
        self.assertEqual(of_kind(findings, Kind.STEP), ["Network capture: no packets in it"])

    def test_a_capture_without_tcp_or_udp(self):
        usb = packet(1, None, ("", ""), protocols="usb:usbhid")
        fake = FakeTshark(listing(usb, usb, usb))
        findings = check_with(fake)
        self.assertEqual(of_kind(findings, Kind.STEP), ["Network capture: no TCP or UDP conversations"])
        self.assertEqual(of_kind(findings, Kind.NOTE), ["3 packets outside any TCP or UDP conversation: USB HID 3"])
        self.assertEqual(len(fake.commands), 1, "nothing to follow, so no second run")

    def test_only_encrypted_conversations_need_no_second_run(self):
        fake = FakeTshark(listing(REAL_TLS))
        findings = check_with(fake)
        self.assertEqual(len(fake.commands), 1)
        self.assertEqual(of_kind(findings, Kind.STEP), ["Network capture: 0 of 1 conversation followed"])

    def test_only_lookups_and_silence(self):
        findings = check_with(FakeTshark(listing(REAL_DNS, *talk("TCP", 0, A, B))))
        self.assertEqual(of_kind(findings, Kind.STEP), ["Network capture: no conversations to follow"])
        self.assertEqual(of_kind(findings, Kind.NOTE), ["no conversations to follow: 1 DNS lookup, not followed; "
                                                        "1 with no data"])

    def test_a_second_run_stopped_by_the_time_limit(self):
        fake = FakeTshark(listing(*talk("TCP", 0, A, B, [(">", 5)])), second=Result("tshark", ran=True, timed_out=True))
        findings = check_with(fake, tool_seconds=7)
        self.assertEqual(of_kind(findings, Kind.WARNING), [
            "tshark was stopped after 7 seconds: raise 'tool_seconds' under [limits] in flagscan.toml to give it longer"])
        self.assertIn("not followed: tshark was stopped", of_kind(findings, Kind.NOTE)[0])
        self.assertEqual(of_kind(findings, Kind.STEP), ["Network capture: 0 of 1 conversation followed"])
        self.assertEqual(handed(findings), {})
        self.assertEqual(of_kind(findings, Kind.NEXT), [
            "Read a conversation that wasn't followed, such as TCP 0: tshark -r evidence/traffic.pcapng -q -z follow,tcp,ascii,0",
            WIRESHARK[1]])



class InTheReport(unittest.TestCase):
    def test_the_wireshark_advice_goes_once_the_check_ran(self):
        fake = FakeTshark(listing(*talk("TCP", 0, A, B, [(">", 5)])), {("TCP", 0): ((A, B), [(0, b"hello")])})
        out = scan_with(fake, sample("capture_ipv6.pcap"))
        self.assertIn("Network capture: 1 of 1 conversation followed, no files sent", out)
        self.assertNotIn("Follow > TCP Stream", out)
        self.assertNotIn("Export Objects", out)

    def test_without_tshark_the_wireshark_advice_stays(self):
        out = scan_with(lambda name, args, files=None, seconds=0: Result(name), sample("capture_ipv6.pcap"))
        self.assertIn("Network capture: skipped: tshark isn't installed", out)
        self.assertIn("Open it in Wireshark and use Follow > TCP Stream on the conversations", out)
        self.assertIn("Export any files that were transferred: File > Export Objects > HTTP", out)

    def test_each_end_gets_a_block_of_its_own(self):
        fake = FakeTshark(listing(*talk("TCP", 0, A, B, [(">", 5)])),
                          {("TCP", 0): ((A, B), [(0, b"over to you: sample{"), (1, b"ok"), (0, b"in_its_own_block}")])})
        report = blocks(scan_with(fake, sample("capture_ipv6.pcap")))
        self.assertEqual(flags_in(report["tcp0_from_10.0.0.2_51000.txt"]), ["sample{in_its_own_block}"])
        self.assertIn(f"found inside: {sample('capture_ipv6.pcap')}, TCP conversation 0, sent by 10.0.0.2:51000 to "
                      "10.0.0.9:4444", report["tcp0_from_10.0.0.2_51000.txt"])
        self.assertEqual(flags_in(report["capture_ipv6.pcap"]), [])


@unittest.skipUnless(INSTALLED["tshark"], "tshark isn't installed")
class RealTshark(unittest.TestCase):
    """The real tshark on the samples (made packet by packet in make_samples.py)."""

    def test_done_when_a_file_sent_and_a_flag_split_across_packets(self):
        # Step 29's "done when": a capture where a file was sent over the network gives the flag inside
        # that file, and a flag split across packets is found
        _, out, _ = run(PREFIX, sample("capture_traffic.pcapng"))
        report = blocks(out)
        self.assertEqual(flags_in(report["secret.txt"]), ["sample{sent_over_http}"])
        self.assertIn(f"found inside: {sample('capture_traffic.pcapng')}, sent over HTTP, the answer to GET "
                      "/files/secret.txt", report["secret.txt"])
        self.assertEqual(flags_in(report["tcp0_from_10.0.0.2_51000.txt"]), ["sample{split_across_packets}"])
        self.assertEqual(flags_in(report["capture_traffic.pcapng"]), [], "no flag is whole in a single packet")
        self.assertIn("Network capture: 6 of 7 conversations followed, 2 files sent", out)

    def test_the_conversations_listed(self):
        _, out, _ = run(PREFIX, sample("capture_traffic.pcapng"))
        block = blocks(out)["capture_traffic.pcapng"]
        for line in ("TCP 0  10.0.0.2:51000 → 10.0.0.9:4444    51 / 7              followed",
                     "TCP 2  10.0.0.2:51002 → 10.0.0.5:23      25 / 30   Telnet    followed",
                     "TCP 4  10.0.0.2:51004 → 10.0.0.21:50000  0 / 27    FTP data  followed (the file notes%2fplan.txt)",
                     "TCP 5  10.0.0.2:51005 → 10.0.0.7:443     105 / 69  TLS       not followed: encrypted",
                     "2 DNS lookups, not followed", "1 more with no data",
                     "[*] 2 packets outside any TCP or UDP conversation: ICMP 2"):
            with self.subTest(line=line):
                self.assertIn(line, block)

    def test_ipv6_in_the_classic_pcap_format(self):
        _, out, _ = run(PREFIX, sample("capture_ipv6.pcap"))
        self.assertEqual(flags_in(blocks(out)["tcp0_from_2001-db8--2_53000.txt"]), ["sample{six_in_two}"])

    def test_a_capture_tshark_cant_read(self):
        _, out, _ = run(PREFIX, sample("capture.pcap"))
        self.assertIn("Network capture: couldn't read the capture (see below)", out)
        self.assertIn(f'[*] tshark couldn\'t read the capture: The file "{sample("capture.pcap")}" contains record data', out)


if __name__ == "__main__":
    unittest.main()
