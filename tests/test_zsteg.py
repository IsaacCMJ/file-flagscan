"""Tests for Step 27b: the zsteg check, which runs zsteg -a -v on PNG and BMP pictures in --profile full
and keeps only the flags, files, zlib data and real text the other checks missed.

Most tests stand in a fake zsteg that prints what the real one (0.2.14) prints, so they give the
same answer on any machine. RealZsteg runs the real program and is skipped where it isn't installed.
"""
import struct
import unittest
import zipfile
import zlib
from unittest import mock

import make_samples
from tests.helpers import HAS_PILLOW, INSTALLED, blocks, run, sample
from tests.test_tools import fake_tools
from toolkit import advisor, checks, tools
from toolkit.checks.zsteg import read_answer, read_dump, ruby_string, unpack_zlib
from toolkit.config import load_config
from toolkit.model import Context, Finding, Kind, Target
from toolkit.tools import Result

PREFIX = make_samples.PREFIX
CHECK = checks.load_checks()["zsteg"]
PNG = make_samples.png_bytes()
NOISE = make_samples.noise(256)   # never holds a flag, a file signature or a zlib stream by chance
NOTE = zlib.compress(b"a note packed with zlib: sample{packed_note}\n", 9)
ZIP = make_samples.zip_bytes({"inner.txt": make_samples.squeezed(b"sample{zipped}")}, zipfile.ZIP_DEFLATED)

# Real zsteg -a -v output (0.2.14) for a picture with "sample{rows_of_zeros}", 120 zero bytes and
# "and the rest of the note" in b1,rgb,lsb,xy: the rows of zeros are written once, as "*".
REAL_DUMP = ("\rb1,b,msb,xy         .. \rb1,rgb,lsb,xy       .. text: \"sample{rows_of_zeros}\"\n"
             "    00000000: 73 61 6d 70 6c 65 7b 72  6f 77 73 5f 6f 66 5f 7a  |sample{rows_of_z|\n"
             "    00000010: 65 72 6f 73 7d 00 00 00  00 00 00 00 00 00 00 00  |eros}...........|\n"
             "    00000020: 00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|\n"
             "    *\n"
             "    00000080: 00 00 00 00 00 00 00 00  00 00 00 00 00 61 6e 64  |.............and|\n"
             "    00000090: 20 74 68 65 20 72 65 73  74 20 6f 66 20 74 68 65  | the rest of the|\n"
             "    000000a0: 20 6e 6f 74 65 fc d2 21  50 64 00 06 5c 1e 0f c3  | note..!Pd..\\...|\n"
             "\rb1,rgb,msb,xy       .. \rb1,bgr,lsb,xy       .. file: OpenPGP Secret Key\n")
# Real zsteg output for a file its picture reader can't read: a Ruby error, exit code 1
REAL_ERROR = ("/var/lib/gems/3.3.0/gems/zpng-0.4.6/lib/zpng/bmp/reader.rb:167:in `_read_bmp': dib_hdr_size 346468292 "
              "unsupported, want 40 (RuntimeError)\n"
              "\tfrom /var/lib/gems/3.3.0/gems/zpng-0.4.6/lib/zpng/image.rb:178:in `_from_io'\n"
              "\tfrom /var/lib/gems/3.3.0/gems/zpng-0.4.6/lib/zpng/image.rb:44:in `initialize'\n")
EMPTY = "\rb1,r,lsb,xy         .. \rb1,r,msb,xy         .. \r                    \r"   # readings, nothing found


def hexdump(data):
    """`data` as zpng writes it under a find (zsteg -v): 16 bytes a row, 4 spaces in. A row the same as
    the one before is written once as "*", and the dump then ends with the offset where the data ends."""
    rows, previous, repeating = [], None, False
    for offset in range(0, len(data), 16):
        piece = data[offset:offset + 16]
        values = "".join((" " if i == 8 else "") + (f"{piece[i]:02x} " if i < len(piece) else "   ") for i in range(16))
        if values == previous:
            if not repeating:
                rows.append("*")
            repeating = True
            continue
        text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in piece).ljust(16)
        rows.append(f"{offset:08x}: {values} |{text}|")
        previous, repeating = values, False
    if repeating:
        rows.append(f"{len(data) + -len(data) % 16:08x}: ")
    return "".join(f"    {row}\n" for row in rows)


def answer(*finds, code=0):
    """zsteg -a -v's answer: each find is (reading, what it said, the bytes it shows, or b"" for none),
    after a reading that found nothing, as zsteg writes them over each other."""
    output = "".join(f"\rb1,r,lsb,xy         .. \r{reading:<20}.. {said}\n" + (hexdump(shown) if shown else "")
                     for reading, said, shown in finds)
    return Result("zsteg", ran=True, code=code, output=output + "\rb8,bgr,msb,YX,prime .. \r" + " " * 20 + "\r")


class Fake:
    """Stands in for tools.run: zsteg -a gives `result`, and zsteg -E <reading> the bytes in `readings`."""

    def __init__(self, result, readings=None):
        self.result, self.readings, self.calls = result, readings or {}, []

    def __call__(self, name, args, files=None, seconds=tools.DEFAULT_SECONDS):
        self.calls.append((name, list(args), dict(files or {})))
        if args[0] == "-E":
            return Result("zsteg", ran=True, code=0, stdout=self.readings[args[1]])
        return self.result


def check_with(result, readings=None, found=(), name="picture.png", data=PNG, config=None):
    """Run the check alone on one target with a fake zsteg. `found` are the findings the checks
    before it made on this same target. Returns (the findings, the fake, to see what it was asked)."""
    target = Target(name, data)
    fake = Fake(result, readings)
    with mock.patch.object(tools, "run", fake):
        findings = CHECK.run(target, Context(PREFIX, config or load_config(), (),
                                             tuple((target, finding) for finding in found)))
    return findings, fake


def the_step(findings):
    return next(finding.message for finding in findings if finding.kind is Kind.STEP)


def of_kind(findings, kind):
    return [finding.message for finding in findings if finding.kind is kind]


def copies(fake):
    """The readings the check asked zsteg to copy out."""
    return [args[1] for _, args, _ in fake.calls if args[0] == "-E"]


class ReadingTheAnswer(unittest.TestCase):
    def test_only_the_last_name_on_a_line_has_a_find(self):
        output = '\rb1,r,lsb,xy         .. \rb1,rgb,lsb,xy       .. text: "sample{x}"\n'
        self.assertEqual(read_answer(output), [("b1,rgb,lsb,xy", 'text: "sample{x}"', b"")])

    def test_a_long_name_runs_into_the_dots(self):
        self.assertEqual(read_answer("\rb6p,bgr,msb,YX,prime.. file: zlib compressed data\n"),
                         [("b6p,bgr,msb,YX,prime", "file: zlib compressed data", b"")])

    def test_the_bytes_under_a_find_with_a_row_written_once(self):
        [first, second] = read_answer(REAL_DUMP)
        self.assertEqual(first[:2], ("b1,rgb,lsb,xy", 'text: "sample{rows_of_zeros}"'))
        self.assertEqual(first[2], b"sample{rows_of_zeros}" + bytes(120) + b"and the rest of the note"
                         + bytes.fromhex("fcd221506400065c1e0fc3"))
        self.assertEqual(second, ("b1,bgr,lsb,xy", "file: OpenPGP Secret Key", b""))

    def test_this_files_hexdump_writes_what_zpng_writes(self):
        real = [line for line in REAL_DUMP.split("\n") if line.startswith("    ")]
        self.assertEqual(hexdump(read_answer(REAL_DUMP)[0][2]).splitlines(), real)

    def test_a_dump_that_ends_in_repeated_rows(self):
        # then the last row holds only the offset where the data ends (here 0x50)
        data = b"x" * 5 + bytes(75)
        self.assertTrue(hexdump(data).endswith("    *\n    00000050: \n"))
        self.assertEqual(read_dump(hexdump(data).splitlines()), data)

    def test_a_dump_without_a_find(self):
        # extradata:imagedata (pixel rows past the picture's height) shows its bytes but says nothing
        output = "\rextradata:imagedata .. \n" + hexdump(b"\x00sample{extra_row}!!!")
        self.assertEqual(read_answer(output), [("extradata:imagedata", "", b"\x00sample{extra_row}!!!")])

    def test_notes_and_errors_are_not_finds(self):
        self.assertEqual(read_answer("[?] 24 bytes of extra data after zlib stream\n" + REAL_ERROR), [])

    def test_a_reading_that_found_nothing(self):
        self.assertEqual(read_answer(EMPTY), [])


class RubyStrings(unittest.TestCase):
    """zsteg prints texts and zlib data the way Ruby writes a string."""

    def test_escapes(self):
        self.assertEqual(ruby_string(r'"\x00B!\e\xB7\xF6\x04\x81\xAF\f", offset=241, size=10'),
                         (b"\x00B!\x1b\xb7\xf6\x04\x81\xaf\x0c", ", offset=241, size=10"))
        self.assertEqual(ruby_string(r'"say \"hi\" \\ \#{x} #y\n\t"')[0], b'say "hi" \\ #{x} #y\n\t')

    def test_unicode(self):
        self.assertEqual(ruby_string(r'"café \u{1F600}"')[0], "café \U0001f600".encode("utf-8"))

    def test_not_a_string(self):
        self.assertEqual(ruby_string('["A" repeated 20 times]'), (None, '["A" repeated 20 times]'))

    def test_cut_short(self):
        self.assertEqual(ruby_string('"no end'), (b"no end", ""))
        self.assertEqual(ruby_string('"ends in \\'), (b"ends in ", ""))


class Flags(unittest.TestCase):
    def test_a_flag_only_zsteg_found(self):
        findings, _ = check_with(answer(("b1,rgb,lsb,xy,prime", 'text: "sample{prime}"', b"")))
        self.assertEqual(the_step(findings), "zsteg: 1 find the other checks missed (see below)")
        [flag] = [finding for finding in findings if finding.kind is Kind.FLAG]
        self.assertEqual((flag.message, flag.where, flag.how),
                         ("sample{prime}", "zsteg's reading b1,rgb,lsb,xy,prime", "zsteg"))
        self.assertEqual(of_kind(findings, Kind.NOTE), [], "a text that is only a flag isn't shown again as text")

    def test_a_flag_another_check_found_is_left_out(self):
        found = [Finding(Kind.FLAG, "sample{prime}", check="pixel_bits")]
        findings, _ = check_with(answer(("b1,rgb,lsb,xy", 'text: "sample{prime}"', b"")), found=found)
        self.assertEqual(findings, [Finding(Kind.STEP, "zsteg: nothing new in its 1 find", check="zsteg")])

    def test_a_flag_in_the_bytes_shown_after_another_text(self):
        shown = b"\x01\x02junk text\x00\x00sample{later_on}\x00" + NOISE[:100]
        findings, _ = check_with(answer(("b2,g,msb,Yx", 'text: "junk text"', shown)))
        self.assertEqual(of_kind(findings, Kind.FLAG), ["sample{later_on}"])

    def test_one_flag_in_two_readings_is_one_flag(self):
        findings, _ = check_with(answer(("b1,r,lsb,xy", 'text: "sample{twice}"', b""),
                                        ("b1,r,lsb,yx", 'text: "sample{twice}"', b"")))
        self.assertEqual(of_kind(findings, Kind.FLAG), ["sample{twice}"])


class Texts(unittest.TestCase):
    HINT = "the password is in the second file"

    def test_text_that_reads_as_language(self):
        findings, _ = check_with(answer(("b1,rgb,lsb,xy", f'text: "{self.HINT}"', b"")))
        self.assertEqual(of_kind(findings, Kind.NOTE), [f"text in zsteg's reading b1,rgb,lsb,xy: {self.HINT}"])

    def test_text_a_pixel_check_showed_already_is_left_out(self):
        found = [Finding(Kind.NOTE, f"the pixel bits (RGB, MSB-first) start with text: {self.HINT}", check="pixel_bits")]
        findings, _ = check_with(answer(("b1,rgb,lsb,xy", f'text: "{self.HINT}"', b"")), found=found)
        self.assertEqual(of_kind(findings, Kind.NOTE), [])

    def test_the_same_text_in_two_readings_is_shown_once(self):
        findings, _ = check_with(answer(("b1,rgb,lsb,xy", f'text: "{self.HINT}"', b""),
                                        ("b1,rgb,lsb,xy,prime", f'text: "{self.HINT}"', b"")))
        self.assertEqual(len(of_kind(findings, Kind.NOTE)), 1)

    def test_chance_text_is_left_out(self):
        # real chance finds from a picture with nothing hidden
        findings, _ = check_with(answer(("b1,rgb,lsb,XY", 'text: "~I$1PDj-"', NOISE),
                                        ("b2,r,msb,xy", 'text: "AT]WEw@|"', NOISE),
                                        ("b1,r,lsb,xy", 'text: ["\\xFF" repeated 22 times]', NOISE)))
        self.assertEqual(the_step(findings), "zsteg: nothing new in its 3 finds")
        self.assertEqual(len(findings), 1)


class Files(unittest.TestCase):
    def test_chance_files_are_left_out_without_copying_them(self):
        findings, fake = check_with(answer(("b1,bgr,lsb,xy", "file: OpenPGP Secret Key", NOISE),
                                           ("b3,g,msb,yx", "file: MPEG ADTS, layer I, v2", NOISE),
                                           ("b1,r,msb,xy", "file: DOS/MBR boot sector", NOISE)))
        self.assertEqual(the_step(findings), "zsteg: nothing new in its 3 finds")
        self.assertEqual(copies(fake), [])

    def test_a_file_flagscan_opens_is_copied_out_and_cut_at_its_end(self):
        reading = "b1,rgb,lsb,xy,prime"
        findings, fake = check_with(answer((reading, "file: Zip archive data, at least v2.0 to extract", ZIP[:256])),
                                    readings={reading: ZIP + NOISE})
        self.assertEqual(copies(fake), [reading])
        self.assertEqual(the_step(findings), "zsteg: 1 find the other checks missed (see below)")
        self.assertEqual(of_kind(findings, Kind.WARNING), ["a ZIP archive is hidden in zsteg's reading b1,rgb,lsb,xy,prime"])
        [data] = [finding for finding in findings if finding.kind is Kind.DATA]
        self.assertEqual(data.message, "the hidden file: picture.zsteg_b1_rgb_lsb_xy_prime.zip")
        self.assertEqual(data.data.data, ZIP)
        self.assertEqual(data.data.origin, "picture.png, zsteg's reading b1,rgb,lsb,xy,prime")

    def test_a_file_a_pixel_check_copied_out_is_left_out(self):
        copied = Finding(Kind.DATA, "the hidden file: picture.lsb_RGB_msb.zip", check="pixel_bits",
                         data=Target("picture.lsb_RGB_msb.zip", ZIP))
        findings, _ = check_with(answer(("b1,rgb,lsb,xy", "file: Zip archive data", ZIP[:256])),
                                 readings={"b1,rgb,lsb,xy": ZIP + NOISE}, found=[copied])
        self.assertEqual(the_step(findings), "zsteg: nothing new in its 1 find")

    def test_a_copy_zsteg_cant_give_is_left_out(self):
        findings, _ = check_with(answer(("b1,rgb,lsb,xy", "file: Zip archive data", ZIP[:256])),
                                 readings={"b1,rgb,lsb,xy": b""})
        self.assertEqual(the_step(findings), "zsteg: nothing new in its 1 find")


class Zlib(unittest.TestCase):
    def test_libmagics_zlib_is_unpacked_from_the_bytes_shown(self):
        findings, fake = check_with(answer(("b1,rgb,lsb,xy", "file: zlib compressed data", NOTE + NOISE[:100])))
        self.assertEqual(copies(fake), [], "the whole stream was in the bytes zsteg showed")
        self.assertEqual(of_kind(findings, Kind.WARNING), ["zlib-packed data is hidden in zsteg's reading b1,rgb,lsb,xy, "
                                                           "from byte 0: it unpacks to 45 bytes"])
        [data] = [finding for finding in findings if finding.kind is Kind.DATA]
        self.assertEqual(data.message, "the unpacked data: picture.zsteg_b1_rgb_lsb_xy.txt")
        self.assertEqual(data.data.data, b"a note packed with zlib: sample{packed_note}\n")

    def test_zstegs_own_zlib_find_a_few_bytes_in(self):
        said = 'zlib: data="a note packed with zlib: sample{packed_note}\\n", offset=4, size=45'
        findings, fake = check_with(answer(("b1,rgb,lsb,xy", said, struct.pack(">I", len(NOTE)) + NOTE + NOISE[:50])))
        self.assertEqual(copies(fake), [])
        self.assertEqual(of_kind(findings, Kind.FLAG), [], "its flag shows in the unpacked block, not twice")
        [data] = [finding for finding in findings if finding.kind is Kind.DATA]
        self.assertEqual(data.data.data, b"a note packed with zlib: sample{packed_note}\n")

    def test_a_stream_longer_than_the_bytes_shown_is_copied_out(self):
        note = make_samples.long_note(b"sample{at_the_end}")
        packed = zlib.compress(note, 9)
        self.assertGreater(len(packed), 256)
        findings, fake = check_with(answer(("b1,rgb,lsb,xy", "file: zlib compressed data", packed[:256])),
                                    readings={"b1,rgb,lsb,xy": packed + NOISE})
        self.assertEqual(copies(fake), ["b1,rgb,lsb,xy"])
        [data] = [finding for finding in findings if finding.kind is Kind.DATA]
        self.assertEqual(data.data.data, note)

    def test_chance_zlib_is_left_out_without_copying(self):
        # a real chance find from a picture with nothing hidden, and libmagic's chance "zlib" on noise
        chance = 'zlib: data="\\x00B!\\e\\xB7\\xF6\\x04\\x81\\xAF\\f", offset=241, size=10'
        findings, fake = check_with(answer(("b6,g,msb,XY", chance, NOISE),
                                           ("b3p,g,msb,xY,prime", "file: zlib compressed data", b"\x78\x9c" + NOISE)))
        self.assertEqual(the_step(findings), "zsteg: nothing new in its 2 finds")
        self.assertEqual(copies(fake), [])

    def test_how_unpacking_stops(self):
        self.assertEqual(unpack_zlib(NOTE + b"after", 1000)[1], "end")
        self.assertEqual(unpack_zlib(NOTE[:20], 1000)[1], "cut")
        self.assertEqual(unpack_zlib(b"\x78\x9c\xff\xff\xff\xff", 1000), (b"", "broken"))
        self.assertEqual(unpack_zlib(NOTE, 10), (b"a note pac", "cut"))

    def test_the_limit_on_what_is_looked_into(self):
        config = load_config()
        config["limits"]["hidden"] = 1
        findings, fake = check_with(answer(("b1,rgb,lsb,xy", "file: zlib compressed data", NOTE),
                                           ("b1,bgr,lsb,xy", "file: zlib compressed data", NOTE)), config=config)
        self.assertEqual(len(of_kind(findings, Kind.DATA)), 1)
        self.assertIn("1 more of zsteg's finds were not looked into (the limit is 1: 'hidden' under [limits] in "
                      "flagscan.toml)", of_kind(findings, Kind.NOTE))


class HowItRuns(unittest.TestCase):
    def test_missing_says_skipped_and_gives_its_own_advice(self):
        findings, _ = check_with(Result("zsteg"))
        self.assertEqual(the_step(findings), "zsteg: skipped: zsteg isn't installed")
        self.assertIn("sudo gem install zsteg", of_kind(findings, Kind.NOTE)[0])
        self.assertEqual(of_kind(findings, Kind.NEXT), ["Check the pixel bits for hidden data: zsteg -a picture.png"])

    def test_stopped_at_the_time_limit(self):
        findings, _ = check_with(Result("zsteg", ran=True, timed_out=True))
        self.assertEqual(the_step(findings), "zsteg: stopped after 120 seconds (see below)")
        self.assertIn("zsteg was stopped after 120 seconds", of_kind(findings, Kind.WARNING)[0])

    def test_couldnt_be_started(self):
        findings, _ = check_with(Result("zsteg", ran=True, output="could not start it: [WinError 2] not found"))
        self.assertEqual(the_step(findings), "zsteg: skipped: zsteg couldn't be started (see below)")
        self.assertEqual(of_kind(findings, Kind.WARNING), ["zsteg couldn't be started: could not start it: [WinError 2] "
                                                           "not found"])

    def test_a_picture_its_reader_cant_read(self):
        findings, _ = check_with(Result("zsteg", ran=True, code=1, output=REAL_ERROR))
        self.assertEqual(the_step(findings), "zsteg: couldn't read the picture (see below)")
        self.assertEqual(of_kind(findings, Kind.NOTE), ["zsteg couldn't read the picture: dib_hdr_size 346468292 "
                                                        "unsupported, want 40"])

    def test_stopped_partway_keeps_what_it_found(self):
        result = answer(("b1,rgb,lsb,xy", 'text: "sample{before_the_error}"', b""))
        result.code, result.output = 1, result.output + REAL_ERROR
        findings, _ = check_with(result)
        self.assertEqual(of_kind(findings, Kind.FLAG), ["sample{before_the_error}"])
        self.assertIn("zsteg stopped partway: dib_hdr_size 346468292 unsupported, want 40", of_kind(findings, Kind.NOTE))

    def test_an_answer_it_cant_read(self):
        findings, _ = check_with(Result("zsteg", ran=True, code=0, output="zsteg 9: a new way of answering\n"))
        self.assertEqual(the_step(findings), "zsteg: couldn't read its answer (see below)")
        self.assertEqual(of_kind(findings, Kind.WARNING), ["zsteg gave an answer flagscan can't read: zsteg 9: a new way "
                                                           "of answering"])

    def test_nothing_found(self):
        findings, _ = check_with(Result("zsteg", ran=True, code=0, output=EMPTY))
        self.assertEqual(findings, [Finding(Kind.STEP, "zsteg: nothing found", check="zsteg")])

    def test_the_copy_is_called_in_png_or_in_bmp(self):
        bmp = make_samples.bmp_from_pixels(2, 2, bytes(12))
        for data, name in ((PNG, "in.png"), (bmp, "in.bmp")):
            with self.subTest(name=name):
                _, fake = check_with(Result("zsteg", ran=True, code=0, output=EMPTY), name="my picture (1).x", data=data)
                self.assertEqual(fake.calls, [("zsteg", ["-a", "-v", name], {name: data})])


class WhereItRuns(unittest.TestCase):
    def test_png_and_bmp_only(self):
        self.assertEqual(CHECK.types, ("png", "bmp"))

    def test_full_profile_only_after_the_checks_whose_finds_it_leaves_out(self):
        sequences = load_config()["sequence"]["default"]
        self.assertNotIn("zsteg", sequences["quick"])
        for earlier in ("pixel_bits", "pixel_bits_wide", "pixel_directions", "bit_planes", "hidden_files", "binwalk"):
            self.assertLess(sequences["full"].index(earlier), sequences["full"].index("zsteg"), earlier)

    def test_listed_as_a_check(self):
        _, out, _ = run("--list")
        self.assertIn("zsteg", out)

    def test_other_files_dont_run_it(self):
        _, out, _ = run(PREFIX, sample("whole.jpg"), "--profile", "full")
        self.assertNotIn("zsteg:", out)

    def test_a_quick_scan_keeps_the_advice_to_run_it(self):
        _, out, _ = run(PREFIX, sample("whole.png"))
        block = blocks(out)["whole.png"]
        self.assertNotIn("zsteg:", block)
        self.assertIn("Check the pixel bits for hidden data: zsteg -a", block)

    def test_without_zsteg_a_full_scan_says_skipped_and_gives_one_piece_of_zsteg_advice(self):
        with mock.patch.object(tools, "locate_all", lambda: fake_tools()):
            _, out, _ = run(PREFIX, sample("whole.png"), "--profile", "full")
        block = blocks(out)["whole.png"]
        self.assertIn("zsteg: skipped: zsteg isn't installed", block)
        advice = [line for line in block.splitlines() if "zsteg -a" in line]
        self.assertEqual(len(advice), 1, advice)


class Advice(unittest.TestCase):
    ADVICE = [Finding(Kind.NEXT, "Check the pixel bits for hidden data: zsteg -a f.png", check="file_type"),
              Finding(Kind.NEXT, "Check the chunks and checksums: pngcheck -v f.png", check="file_type")]
    CONTEXT = Context(prefix="sample", config={})

    def test_dropped_when_the_zsteg_check_ran(self):
        target = Target("f.png", b"x", checks_run=("pixel_bits", "zsteg"))
        kept = advisor.already_done(target, list(self.ADVICE), self.CONTEXT)
        self.assertEqual([f.message for f in kept], ["Check the chunks and checksums: pngcheck -v f.png"])

    def test_kept_when_only_the_pixel_checks_ran(self):
        target = Target("f.png", b"x", checks_run=("pixel_bits", "pixel_bits_wide"))
        self.assertEqual(advisor.already_done(target, list(self.ADVICE), self.CONTEXT), self.ADVICE)


@unittest.skipUnless(INSTALLED["zsteg"], "needs zsteg installed (here or in WSL)")
class RealZsteg(unittest.TestCase):
    """The real program, here or inside WSL, on the samples made for it and two it can't read."""

    @classmethod
    def setUpClass(cls):
        names = ("zsteg_prime.png", "zsteg_zip_prime.png", "zsteg_zlib.png", "zsteg_zlib_offset.png", "picture.png",
                 "bitmap.bmp")
        cls.report = blocks(run(PREFIX, *(sample(name) for name in names), "--profile", "full")[1])

    def test_a_flag_at_the_prime_pixels(self):
        block = self.report["zsteg_prime.png"]
        self.assertIn("zsteg: 1 find the other checks missed (see below)", block)
        self.assertIn("[+] sample{only_at_the_prime_pixels}\n      found in: zsteg's reading b1,rgb,lsb,xy,prime, "
                      "via zsteg", block)

    def test_a_zip_at_the_prime_pixels_is_copied_out_and_opened(self):
        self.assertIn("[!] a ZIP archive is hidden in zsteg's reading b1,rgb,lsb,xy,prime", self.report["zsteg_zip_prime.png"])
        self.assertIn("[+] sample{a_zip_at_the_prime_pixels}", self.report["prime_note.txt"])

    def test_a_long_zlib_stream_is_copied_out_and_unpacked(self):
        self.assertIn("[!] zlib-packed data is hidden in zsteg's reading b1,rgb,lsb,xy, from byte 0: it unpacks to "
                      "2,070 bytes", self.report["zsteg_zlib.png"])
        self.assertIn("[+] sample{zlib_packed_in_the_pixels}", self.report["zsteg_zlib.zsteg_b1_rgb_lsb_xy.txt"])

    def test_zstegs_own_zlib_find(self):
        self.assertIn("from byte 4: it unpacks to 56 bytes", self.report["zsteg_zlib_offset.png"])
        self.assertIn("[+] sample{zlib_after_its_length}", self.report["zsteg_zlib_offset.zsteg_b1_rgb_lsb_xy.txt"])

    def test_pictures_its_reader_cant_read(self):
        self.assertIn("[*] zsteg couldn't read the picture: comparison of Integer with nil failed",
                      self.report["picture.png"])
        self.assertIn("[*] zsteg couldn't read the picture: dib_hdr_size", self.report["bitmap.bmp"])

    def test_no_advice_to_run_it_by_hand(self):
        for name in ("zsteg_prime.png", "picture.png"):
            with self.subTest(name=name):
                self.assertNotIn("zsteg -a", self.report[name])


@unittest.skipUnless(INSTALLED["zsteg"] and HAS_PILLOW, "needs zsteg installed and Pillow")
class RealZstegLeavesOutThePixelChecksFinds(unittest.TestCase):
    """What the pixel checks found (with Pillow) zsteg finds again, and leaves out."""

    @classmethod
    def setUpClass(cls):
        names = ("lsb_rgb.png", "lsb_hint.png", "lsb_zip.png", "lsb_file_order.bmp")
        cls.report = blocks(run(PREFIX, *(sample(name) for name in names), "--profile", "full")[1])

    def test_nothing_new(self):
        for name in ("lsb_rgb.png", "lsb_hint.png", "lsb_zip.png", "lsb_file_order.bmp"):
            with self.subTest(name=name):
                self.assertRegex(self.report[name], r"zsteg: nothing new in its \d+ finds\n")

    def test_each_flag_once(self):
        self.assertEqual(self.report["lsb_rgb.png"].count("[+] sample{hidden_in_the_last_bits}"), 1)
        self.assertEqual(self.report["lsb_file_order.bmp"].count("[+] sample{in_bmp_file_order}"), 1)


if __name__ == "__main__":
    unittest.main()
