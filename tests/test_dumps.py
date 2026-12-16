"""Tests for Step 32: dumps back into files (--rebuild, and the dumps check in a scan), and --encode.

The dumps in stored_samples/ were made from dumped.zip by the real tools (xxd, hexdump, base64, and
Windows PowerShell's Format-Hex), and each must rebuild it byte for byte. The short listings below
are copied as the tools wrote them (xxd and od in Ubuntu, tshark 4 on a sample capture).
"""
import base64
import gzip
import os
import random
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import blocks, run, sample
from toolkit import convert, decoding, dumps, encode

ZIP = make_samples.stored("dumped.zip")
XXD = make_samples.stored("dump_xxd.txt")
FORMAT_HEX = make_samples.stored("dump_format_hex.txt").decode("utf-16")
SHORT = b"sample{od_listing}\x01\x02\x03"      # what the short listings below were made from
ZEROS = b"start" + bytes(64) + b"end"           # and the one with a * line


def only(data):
    """The single dump in a text, which must be all the text holds."""
    reading = dumps.read(data)
    assert len(reading.dumps) == 1 and not reading.unread, (reading.dumps, reading.unread)
    return reading.dumps[0]


def refused(data):
    """What a text holds that looks like a dump but wasn't read: (what, reason). Nothing may be read."""
    reading = dumps.read(data)
    assert not reading.dumps and len(reading.unread) == 1, (reading.dumps, reading.unread)
    return reading.unread[0].what, reading.unread[0].reason


def lines(text):
    return "\n".join(text) + "\n"


def format_hex(data, label="Path", path=r"C:\ctf\file.bin"):
    """Bytes laid out the way Windows PowerShell's Format-Hex writes them (as UTF-16 with Windows line
    ends, as > saves it), for the cases no stored sample covers."""
    rows = ["", "", f"           {label}: {path}", "", "           " + " ".join(f"{n:02X}" for n in range(16)), ""]
    for start in range(0, len(data), 16):
        chunk = data[start:start + 16]
        text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        rows.append(f"{start:08X}   {' '.join(f'{byte:02X}' for byte in chunk).ljust(47)}  {text.ljust(16)}")
    return "\r\n".join(rows + ["", ""]).encode("utf-16")


class DoneWhen(unittest.TestCase):
    """A pasted hex dump rebuilds the original file byte for byte."""

    def test_every_stored_dump_rebuilds_the_zip(self):
        for name in [*make_samples.DUMPS, make_samples.FORMAT_HEX]:
            if name in ("dump_swapped.txt", "dump_xxd_e.txt"):
                continue
            with self.subTest(dump=name):
                dump = only(make_samples.stored(name))
                self.assertEqual(dump.data, ZIP)
                self.assertTrue(dump.whole)

    def test_rebuild_writes_the_file_beside_the_dump(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "dump.txt"
            path.write_bytes(XXD)
            code, out, err = run("--rebuild", path)
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(out, f"read {path} as an xxd dump: 26 lines, 401 bytes, a ZIP archive\n"
                                  f"written to {Path(folder) / 'dump.zip'}\n")
            self.assertEqual((Path(folder) / "dump.zip").read_bytes(), ZIP)

    def test_a_scan_rebuilds_the_zip_and_finds_the_flag_in_it(self):
        _, out, _ = run("sample", sample("dump_xxd.txt"))
        report = blocks(out)
        self.assertEqual(list(report), ["dump_xxd.txt", "dump_xxd.zip", "flag.txt", "blank.bin"])
        self.assertIn("  Dumps: rebuilt a ZIP archive (401 bytes) from an xxd dump\n", report["dump_xxd.txt"])
        self.assertIn("found inside: " + sample("dump_xxd.txt") + ", rebuilt from an xxd dump on lines 1 to 26",
                      report["dump_xxd.zip"])
        self.assertIn("[+] sample{rebuilt_from_a_dump}", report["flag.txt"])


class Listings(unittest.TestCase):
    """Hex listings: the offsets on the left and the text column on the right are left out, and the
    offsets are checked."""

    def test_layouts_written_by_the_tools(self):
        cases = {
            "od -A x -t x1z": (["000000 73 61 6d 70 6c 65 7b 6f 64 5f 6c 69 73 74 69 6e  >sample{od_listin<",
                                "000010 67 7d 01 02 03                                   >g}...<", "000015"],
                               "an od listing"),
            "od -t x1 (octal offsets)": (["0000000 73 61 6d 70 6c 65 7b 6f 64 5f 6c 69 73 74 69 6e",
                                          "0000020 67 7d 01 02 03", "0000025"], "a hex listing"),
            "xxd -b": (["00000000: 01110011 01100001 01101101 01110000 01101100 01100101  sample",
                        "00000006: 01111011 01101111 01100100 01011111 01101100 01101001  {od_li",
                        "0000000c: 01110011 01110100 01101001 01101110 01100111 01111101  sting}",
                        "00000012: 00000001 00000010 00000011                             ..."], "an xxd -b dump"),
            "xxd -u -g1": (["00000000: 73 61 6D 70 6C 65 7B 6F 64 5F 6C 69 73 74 69 6E  sample{od_listin",
                            "00000010: 67 7D 01 02 03                                   g}..."], "an xxd dump"),
            "xxd -g4 -c 32": (["00000000: 73616d70 6c657b6f 645f6c69 7374696e 677d0102 03"
                               "                          sample{od_listing}..."], "an xxd dump"),
        }
        for tool, (text, kind) in cases.items():
            with self.subTest(tool=tool):
                dump = only(lines(text).encode())
                self.assertEqual((dump.data, dump.kind, dump.whole), (SHORT, kind, True))

    def test_a_star_line_stands_for_copies_of_the_line_before(self):
        dump = only(lines(["00000000: 7374 6172 7400 0000 0000 0000 0000 0000  start...........",
                           "00000010: 0000 0000 0000 0000 0000 0000 0000 0000  ................", "*",
                           "00000040: 0000 0000 0065 6e64                      .....end"]).encode())   # xxd -a
        self.assertEqual(dump.data, ZEROS)
        self.assertEqual(dump.notes, ("the * on line 3 stands for 2 more copies of line 2 (32 bytes)",))

    def test_tshark_gives_a_listing_for_each_packet(self):
        text = lines(["0000  02 00 00 00 00 01 02 00 00 00 00 02 86 dd 60 00   ..............`.",
                      "0010  00 00 00 14 06 40 20 01 0d b8 00 00 00 00 00 00   .....@ .........",
                      "0020  00 00 00 00 00 02 20 01 0d b8 00 00 00 00 00 00   ...... .........",
                      "0030  00 00 00 00 00 09 cf 08 1e 61 00 00 03 e8 00 00   .........a......",
                      "0040  00 00 50 02 ff ff 63 14 00 00                     ..P...c...", "",
                      "0000  02 00 00 00 00 01 02 00 00 00 00 02 86 dd 60 00   ..............`.",
                      "0010  00 00 00 14 06 40 20 01 0d b8 00 00 00 00 00 00   .....@ .........",
                      "0020  00 00 00 00 00 09 20 01 0d b8 00 00 00 00 00 00   ...... .........",
                      "0030  00 00 00 00 00 02 1e 61 cf 08 00 00 13 88 00 00   .......a........",
                      "0040  03 e9 50 12 ff ff 4f 7b 00 00                     ..P...O{.."])
        capture = next(s.data for s in make_samples.SAMPLES if s.name == "capture_ipv6.pcap")
        packets, at = [], 24
        while at < len(capture):   # each packet: a 16-byte header, its length at bytes 8 to 12
            length = struct.unpack("<I", capture[at + 8:at + 12])[0]
            packets.append(capture[at + 16:at + 16 + length])
            at += 16 + length
        reading = dumps.read(text.encode())
        self.assertEqual([dump.data for dump in reading.dumps], packets[:2])
        self.assertEqual({dump.kind for dump in reading.dumps}, {"a Wireshark hex dump"})

    def test_cyberchef_to_hexdump(self):
        rows = [f"{start:08x}  {''.join(f'{byte:02x} ' for byte in ZIP[start:start + 16]).ljust(48)} |"
                f"{''.join(chr(b) if 32 <= b < 127 else '.' for b in ZIP[start:start + 16])}|"
                for start in range(0, len(ZIP), 16)]   # as CyberChef's To Hexdump writes it
        dump = only(lines(rows).encode())
        self.assertEqual((dump.data, dump.kind), (ZIP, "a hexdump -C listing"))

    def test_pasted_and_edited_copies(self):
        text = XXD.decode()
        copies = {
            "spaces squeezed (a web page)": re.sub(" +", " ", text),
            "ends of lines trimmed (an editor)": "\n".join(line.rstrip() for line in text.split("\n")),
            "Windows line ends": text.replace("\n", "\r\n"),
            "saved as UTF-16": "\ufeff" + text,
        }
        for how, copy in copies.items():
            with self.subTest(how=how):
                self.assertEqual(only(copy.encode("utf-16" if "UTF-16" in how else "utf-8")).data, ZIP)

    def test_text_around_the_dump_is_left_out_and_counted(self):
        reading = dumps.read(b"Here is what I captured:\n\n" + XXD + b"\nGood luck!\n")
        self.assertEqual([(dump.data, dump.first, dump.last) for dump in reading.dumps], [(ZIP, 3, 28)])
        self.assertEqual(reading.left_out, 2)
        self.assertFalse(reading.dumps[0].whole)

    def test_two_dumps_in_one_text(self):
        reading = dumps.read(XXD + b"\n" + b"00000000: 6361 6665                                cafe\n")
        self.assertEqual([(dump.data, dump.first) for dump in reading.dumps], [(ZIP, 1), (b"cafe", 28)])

    def test_a_dump_that_starts_part_way(self):
        dump = only(lines(XXD.decode().split("\n")[2:6]).encode())   # as xxd -s 0x20 -l 64 writes it
        self.assertEqual(dump.data, ZIP[0x20:0x60])
        self.assertEqual(dump.notes, ("it starts at offset 0x20: the bytes before that aren't in the dump",))

    def test_a_text_column_that_disagrees_is_noted(self):
        rows = XXD.decode().split("\n")
        rows[2] = rows[2][:-4] + "XXXX"
        dump = only(lines(rows[:-1]).encode())
        self.assertEqual(dump.data, ZIP)
        self.assertEqual(dump.notes, ("the text column doesn't match the hex on line 3: the hex was used",))

    def test_a_listing_that_doesnt_add_up_is_an_error_naming_the_line(self):
        rows = XXD.decode().split("\n")
        cases = {
            "line 5 missing": (rows[:4] + rows[5:], "line 4 holds 16 bytes, but the next offset is 32 bytes on: "
                                                    "a line is missing"),
            "line 5 twice": (rows[:5] + rows[4:], "the offset after line 5 doesn't move on: a line is doubled "
                                                  "or out of place"),
            "a digit lost on line 3": (rows[:2] + [rows[2].replace(" 2b4e ", " 2b4 ", 1)] + rows[3:],
                                       "line 3 doesn't read as hex"),
        }
        for how, (text, reason) in cases.items():
            with self.subTest(how=how):
                what, why = refused(lines(text).encode())
                self.assertEqual((what, why), ("a hex listing", "it doesn't add up: " + reason))

    def test_a_star_that_isnt_whole_lines(self):
        what, why = refused(lines(["00000000  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|",
                                   "*", "00000028"]).encode())
        self.assertEqual(why, "it doesn't add up: the * on line 2 doesn't stand for whole lines: "
                              "the next offset is 0x28")


class SwappedBytes(unittest.TestCase):
    """Isaac's choice: dumps that show each pair (or group) of bytes swapped are refused with a message
    saying what they are, and never read wrong."""

    def test_plain_hexdump_and_od(self):
        for name, text in (("plain hexdump", make_samples.stored("dump_swapped.txt")),
                           ("od -x", lines(["0000000 6173 706d 656c 6f7b 5f64 696c 7473 6e69",
                                            "0000020 7d67 0201 0003", "0000025"]).encode())):
            with self.subTest(dump=name):
                self.assertEqual(refused(text), ("a dump of 2-byte words (plain hexdump, or od -x)",
                                                 "on a PC it shows each pair of bytes swapped (4b50 for the bytes 50 4b)"))

    def test_xxd_e(self):
        for text in (make_samples.stored("dump_xxd_e.txt"),
                     lines(["00000000: 706d6173 6f7b656c 696c5f64 6e697473  sample{od_listin",
                            "00000010: 02017d67       03                    g}..."]).encode()):
            self.assertEqual(refused(text), ("an xxd -e dump", "its text column shows each group's bytes in reverse "
                                                               "order, as xxd -e writes them on a PC"))


class FormatHex(unittest.TestCase):
    """PowerShell's Format-Hex: a header above the listing, in the language PowerShell is set to."""

    def test_header_in_english_or_any_language(self):
        self.assertIn("路徑:C:\\ctf\\dumped.zip", FORMAT_HEX)   # the stored one: Windows set to Traditional Chinese
        for label in ("路徑:", "Path: "):
            with self.subTest(label=label):
                dump = only(FORMAT_HEX.replace("路徑:", label).encode("utf-16"))
                self.assertEqual((dump.data, dump.kind, dump.whole), (ZIP, "a Format-Hex listing", True))

    def test_a_long_path_wrapped_onto_two_lines(self):
        long_path = "C:\\Users\\someone\\Downloads\\" + "challenge_files\\" * 5 + "dumped.zip"
        text = FORMAT_HEX.replace("C:\\ctf\\dumped.zip", long_path[:60] + "\r\n" + long_path[60:])
        self.assertTrue(only(text.encode("utf-16")).whole)

    def test_piped_through_windows_powershell(self):
        # Windows PowerShell sends text down a pipe as ASCII: every other character becomes ?
        piped = "".join(char if ord(char) < 128 else "?" for char in FORMAT_HEX)
        self.assertEqual(only(piped.encode("ascii")).data, ZIP)

    def test_lost_zero_byte_put_back(self):
        # Windows PowerShell's Format-Hex -Path leaves out a last line holding a single 00 byte; the stored
        # dump shows it (dumped.zip is 401 bytes). A zip or gzip file that is whole only with it gets it back.
        self.assertEqual(len(ZIP) % 16, 1)
        self.assertNotIn("00000190", FORMAT_HEX)
        self.assertIn("a 00 byte was put back at the end", only(FORMAT_HEX.encode("utf-16")).notes[0])
        size = next(size for size in range(1, 400) if len(gzip.compress(bytes(range(256)) * size, mtime=0)) % 16 == 1)
        packed = gzip.compress(bytes(range(256)) * size, mtime=0)
        self.assertEqual(packed[-1], 0)
        dump = only(format_hex(packed[:-1]))
        self.assertEqual(dump.data, packed)
        self.assertEqual(dump.notes, ("a 00 byte was put back at the end (Windows PowerShell's Format-Hex leaves "
                                      "out a last line that holds a single 00 byte), which makes the gz file whole",))

    def test_lost_zero_byte_mentioned_when_the_end_tells_nothing(self):
        data = random.Random(4).randbytes(64)
        self.assertEqual(only(format_hex(data)).notes,
                         ("if the file seems a byte short: Windows PowerShell's Format-Hex leaves out a last line "
                          "that holds a single 00 byte",))
        self.assertEqual(only(format_hex(b"plain text, 32 bytes long......")).notes, ())   # 31: not a multiple of 16
        self.assertEqual(only(format_hex(b"plain text, thirty-two bytes...")).notes, ())   # text never ends that way


class PlainDumps(unittest.TestCase):
    """Hex, base64, binary digits and decimal numbers, on lines of their own."""

    def test_hex_written_every_way(self):
        cases = {
            "pairs, 16 a line": "\n".join(ZIP[i:i + 16].hex(" ") for i in range(0, len(ZIP), 16)),
            "one line": ZIP.hex(),
            "capitals and dashes": "-".join(f"{b:02X}" for b in ZIP),
            "colons": ":".join(f"{b:02x}" for b in ZIP),
            "\\x before each byte": "".join(f"\\x{b:02x}" for b in ZIP),
            "0x and commas, 8 a line": ",\n".join(", ".join(f"0x{b:02x}" for b in ZIP[i:i + 8])
                                                   for i in range(0, len(ZIP), 8)),
        }
        for how, text in cases.items():
            with self.subTest(how=how):
                self.assertEqual(only(text.encode()).data, ZIP)

    def test_c_array_from_xxd_i(self):
        dump = only(make_samples.stored("dump_xxd_c_array.txt"))
        self.assertEqual((dump.kind, dump.first, dump.notes), ("a C array of hex bytes", 1,
                                                               ("its length line says 401 bytes",)))

    def test_base64_every_way(self):
        pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(ZIP) + b"-----END CERTIFICATE-----\n"
        cases = {
            "wrapped at 76": (base64.encodebytes(ZIP), "base64"),
            "between -----BEGIN and -----END lines": (pem, "base64 between -----BEGIN CERTIFICATE----- lines"),
            "URL-safe, padding cut off": (base64.urlsafe_b64encode(ZIP).rstrip(b"="), "base64 (URL-safe)"),
            "in a data: URL in CSS": (b".logo { background: url(data:image/png;base64," + base64.b64encode(ZIP)
                                      + b"); }", "base64 in a data: URL (image/png)"),
        }
        for how, (text, kind) in cases.items():
            with self.subTest(how=how):
                dump = only(text)
                self.assertEqual((dump.data, dump.kind, dump.whole), (ZIP, kind, True))

    def test_base64_in_an_email(self):
        reading = dumps.read(b"Content-Type: application/zip\nContent-Transfer-Encoding: base64\n\n"
                             + base64.encodebytes(ZIP) + b"\n--boundary--\n")
        self.assertEqual([dump.data for dump in reading.dumps], [ZIP])
        self.assertEqual(reading.left_out, 3)

    def test_two_pieces_of_base64_stuck_together(self):
        self.assertEqual(dumps.decode_base64("YQ==Yg=="), b"ab")

    def test_binary_digits_and_decimal_numbers(self):
        bits = "".join(f"{b:08b}" for b in ZIP)
        cases = {
            "binary, groups of 8": (" ".join(f"{b:08b}" for b in ZIP), "binary digits"),
            "binary, one run": (bits, "binary digits"),
            "binary, wrapped at 76": ("\n".join(bits[i:i + 76] for i in range(0, len(bits), 76)), "binary digits"),
            "decimal, a list": (str(list(ZIP)), "decimal numbers"),
            "decimal, 20 a line": ("\n".join(" ".join(map(str, ZIP[i:i + 20])) for i in range(0, len(ZIP), 20)),
                                   "decimal numbers"),
        }
        for how, (text, kind) in cases.items():
            with self.subTest(how=how):
                dump = only(text.encode())
                self.assertEqual((dump.data, dump.kind), (ZIP, kind))

    def test_a_dump_that_doesnt_decode_is_reported(self):
        self.assertEqual(refused(ZIP.hex()[:-1].encode()),
                         ("hex", "an odd number of hex digits (801): one is missing or extra"))


class NotDumps(unittest.TestCase):
    """Ordinary text must not read as a dump."""

    def test_ordinary_text(self):
        texts = {
            "prose with numbers": b"The meeting is at 10 20 30 and then a bad cafe.\nRemember 2026-12-15 12:30.\n",
            "a word list": b"\n".join([b"password", b"iloveyou", b"princess", b"1234567", b"deadbeef",
                                       b"Supercalifragilisticexpialidocious", b"0101010101", b"abc123"]),
            "a hash in a note": b"sha1: da39a3ee5e6b4b0d3255bfef95601890afd80709\n",
            "a web log": b"2026-12-01 10:00:01 GET /index.php?id=42 200 5120\n" * 20,
            "hex in a line of code": b'data = "' + "".join(f"\\x{b:02x}" for b in ZIP[:40]).encode() + b'"\n',
            "base32, not a dump format flagscan reads": base64.b32encode(ZIP) + b"\n",   # its letters are base64's too
        }
        for what, text in texts.items():
            with self.subTest(text=what):
                self.assertEqual(dumps.read(text).dumps, [])

    def test_a_short_hex_word_counts_only_as_the_whole_text(self):
        self.assertEqual(dumps.read(b"the key:\ncafebabe\n").dumps, [])
        self.assertEqual(only(b"cafebabe\n").data, bytes.fromhex("cafebabe"))

    def test_a_dump_inside_a_big_word_list(self):
        rng = random.Random(9)
        words = [("".join(rng.choice("abcdefghij0123456789") for _ in range(rng.randint(5, 12)))) for _ in range(150_000)]
        text = "\n".join(words[:70_000] + XXD.decode().split("\n")[:-1] + words[70_000:]) + "\n"
        self.assertGreater(len(text), dumps.WHOLE_TEXT_BELOW)   # so only the likely lines are read line by line
        reading = dumps.read(text.encode())
        self.assertEqual([(dump.data, dump.first, dump.last) for dump in reading.dumps], [(ZIP, 70_001, 70_026)])


class Rebuild(unittest.TestCase):
    """--rebuild writes each dump's file beside it, named after it, never over a file."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="flagscan-rebuild-")
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def rebuild(self, *names):
        return run("--rebuild", *(self.folder / name for name in names))

    def test_never_overwrites(self):
        (self.folder / "dump.txt").write_bytes(XXD)
        (self.folder / "dump.zip").write_bytes(b"an older zip")
        code, out, err = self.rebuild("dump.txt")
        self.assertEqual(code, 0, err)
        self.assertIn(f"written to {self.folder / 'dump (1).zip'}, as {self.folder / 'dump.zip'} already exists", out)
        self.assertEqual((self.folder / "dump.zip").read_bytes(), b"an older zip")
        self.assertEqual((self.folder / "dump (1).zip").read_bytes(), ZIP)

    def test_several_dumps_in_one_text(self):
        (self.folder / "two.txt").write_bytes(XXD + b"\n" + b"00000000: 6361 6665                                cafe\n")
        code, out, err = self.rebuild("two.txt")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "read {0}: 2 dumps\n"
                              "  lines 1 to 26: an xxd dump, 401 bytes, a ZIP archive\n"
                              "    written to {1}\n"
                              "  line 28: an xxd dump, 4 bytes, text\n"
                              "    written to {2}\n"
                              "2 files rebuilt\n".format(self.folder / "two.txt", self.folder / "two_line1.zip",
                                                         self.folder / "two_line28.txt"))
        self.assertEqual((self.folder / "two_line28.txt").read_bytes(), b"cafe")

    def test_notes_and_lines_left_out(self):
        (self.folder / "notes.txt").write_bytes(b"Look:\n" + make_samples.stored("dump_hexdump_c.txt"))
        code, out, err = self.rebuild("notes.txt")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines()[1:3], ["  the * on line 10 stands for 8 more copies of line 9 (128 bytes)",
                                                 "  1 line that isn't part of the dump was left out"])

    def test_nothing_to_rebuild(self):
        (self.folder / "words.txt").write_bytes(b"just words\nand more words\n")
        (self.folder / "swapped.txt").write_bytes(make_samples.stored("dump_swapped.txt"))
        code, out, err = self.rebuild("words.txt", "swapped.txt")
        self.assertEqual(code, 2)
        self.assertEqual(out, f"read {self.folder / 'swapped.txt'}: no dump that could be read in its 20 lines\n"
                              "  lines 1 to 20: a dump of 2-byte words (plain hexdump, or od -x), not read: on a PC it "
                              "shows each pair of bytes swapped (4b50 for the bytes 50 4b)\n"
                              f"read {self.folder / 'words.txt'}: no dump found in its 2 lines\n")
        self.assertIn("error: nothing was rebuilt", err)
        self.assertEqual(sorted(path.name for path in self.folder.iterdir()), ["swapped.txt", "words.txt"])

    def test_piped_text(self):
        here = os.getcwd()
        os.chdir(self.folder)
        self.addCleanup(os.chdir, here)
        said = []
        self.assertEqual(convert.rebuild(["-"], said.append, piped=lambda: base64.encodebytes(ZIP)), 0)
        self.assertEqual(said, ["read the piped text as base64: 8 lines, 401 bytes, a ZIP archive",
                                "written to pasted.zip"])
        self.assertEqual((self.folder / "pasted.zip").read_bytes(), ZIP)

    def test_dash_with_nothing_piped(self):
        typing = mock.Mock()
        typing.isatty.return_value = True
        with mock.patch.object(sys, "stdin", typing):
            code, out, err = run("--rebuild", "-")
        self.assertEqual(code, 2)
        self.assertIn("error: - reads piped text, as in: Get-Clipboard | python flagscan.py --rebuild -", err)


class Options(unittest.TestCase):
    """--rebuild and --encode are converters: no flag prefix, one converter at a time."""

    def assert_rejected(self, args, message):
        code, out, err = run(*args)
        self.assertEqual((code, out), (2, ""))
        self.assertIn(message, err)
        self.assertIn("usage:", err)

    def test_mistakes(self):
        self.assert_rejected(["--rebuild"], "no dumps were given: --rebuild dump.txt, or - for piped text")
        self.assert_rejected(["--rebuild", "--text", "abc"], "--text is for scanning: the converters take files "
                                                             "(--rebuild - reads piped text)")
        self.assert_rejected(["--rebuild", "--encode", "x", "a.txt"], "use one converter at a time, not --rebuild and "
                                                                      "--encode")
        self.assert_rejected(["--encode", "hello", "world"], '--encode takes one text: put it in quotes, as in '
                                                             '--encode "hello world"')
        self.assert_rejected(["--encode", ""], "--encode was given nothing to encode")

    def test_help(self):
        _, out, _ = run("--help")
        self.assertIn("--rebuild dump.txt", out)
        self.assertIn('--encode "academy{"', out)


class Encode(unittest.TestCase):
    """--encode shows a text in each encoding flagscan's decoders read."""

    def rows(self, text):
        return [(name, encoded, more) for name, encoded, more in encode.encodings(text.encode())]

    def test_the_three_base64_forms(self):
        rows = self.rows("academy{")
        self.assertEqual(rows[:4], [("base64", "YWNhZGVteXs=", ""), ("", "YWNhZGVteX", "at the start of a group"),
                                    ("", "FjYWRlbXl7", "1 byte later"), ("", "hY2FkZW15e", "2 bytes later")])

    def test_each_form_turns_up_inside_longer_text(self):
        flag = b"academy{s0me_fl4g}"
        for name, group, encoder in (("base64", 3, base64.b64encode), ("base32", 5, base64.b32encode)):
            forms = encode.shifted(flag, group, 6 if name == "base64" else 5, encoder)
            for before in range(12):
                with self.subTest(encoding=name, before=before):
                    longer = encoder(random.Random(before).randbytes(before) + flag + b" and more").decode()
                    self.assertIn(forms[before % group], longer)

    def test_flagscans_decoders_read_each_one_back(self):
        data = b"sample{read back}"
        decoders = {"base64": "base64", "base32": "base32", "hex": "hex", "binary": "binary", "decimal": "numbers",
                    "octal": "numbers", "URL": "url", "ROT13": "caesar", "ROT47": "rot47", "Atbash": "atbash",
                    "reversed": "reverse"}
        rows = encode.encodings(data)
        named = {name: text for name, text, _ in rows if name}
        named["URL, every byte"] = next(text for name, text, more in rows if more == "every byte")
        for name, text in named.items():
            if name == "Morse":
                continue
            with self.subTest(encoding=name):
                item = next(d for d in decoding.DECODERS if d.name == decoders[name.split(",")[0]])
                self.assertIn(data, [decoded for _, decoded in item.decode(text.encode())])
        morse = next(d for d in decoding.DECODERS if d.name == "morse")
        self.assertEqual([decoded for _, decoded in morse.decode(named["Morse"].encode())], [b"SAMPLE READ BACK"])
        # a character with no Morse code splits words, so the braces don't run sample and read together
        self.assertEqual(encode.morse("sample{read back}"),
                         ("... .- -- .--. .-.. . / .-. . .- -.. / -... .- -.-. -.-", ["{", "}"]))

    def test_output(self):
        code, out, _ = run("--encode", "academy{")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("academy{ (8 bytes) in each encoding flagscan's decoders read.\n"))
        self.assertIn("\nbase64     YWNhZGVteXs=\n             YWNhZGVteX   (at the start of a group)\n", out)
        self.assertIn("\nMorse      .- -.-. .- -.. . -- -.--   (no Morse code for {, so left out)\n", out)
        self.assertIn("\nROT47      24256>JL\n", out)


class Scan(unittest.TestCase):
    """The dumps check: a listing is always rebuilt; a plain dump only when it gives a file flagscan
    knows, since the decode check reads the rest."""

    def step(self, name):
        _, out, _ = run("sample", sample(name))
        return next(line.strip() for line in blocks(out)[name].splitlines() if line.strip().startswith("Dumps:"))

    def test_step_lines(self):
        self.assertEqual(self.step("dump_binary.txt"), "Dumps: rebuilt a gzip archive (54 bytes) from binary digits")
        self.assertEqual(self.step("base64.txt"), "Dumps: nothing rebuilt: line 1 (base64) gives text, "
                                                  "which Decode reads")
        self.assertEqual(self.step("plain_flag.txt"), "Dumps: no dump found")
        self.assertEqual(self.step("dump_swapped.txt"), "Dumps: found a dump it couldn't read (see below)")

    def test_a_listing_of_text_is_rebuilt_too(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "listing.txt"
            path.write_bytes(lines(["00000000: 7361 6d70 6c65 7b6c 6973 7465 645f 7465  sample{listed_te",
                                    "00000010: 7874 7d0a                                xt}."]).encode())
            _, out, _ = run("sample", path)
        report = blocks(out)
        self.assertIn("Dumps: rebuilt text (20 bytes) from an xxd dump", report["listing.txt"])
        self.assertIn("[+] sample{listed_text}", report["listing_rebuilt.txt"])   # not listing.txt: that is the dump

    def test_a_listing_that_doesnt_add_up_is_a_warning(self):
        rows = XXD.decode().split("\n")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "broken.txt"
            path.write_bytes(lines(rows[:4] + rows[5:]).encode())
            _, out, _ = run("sample", path)
        self.assertIn("[!] a hex listing, not read: it doesn't add up: line 4 holds 16 bytes, but the next offset "
                      "is 32 bytes on: a line is missing", out)
