# flagscan

A first-pass helper for CTF challenge files. Give it the flag prefix and a file (or some text), and it runs
the checks you would otherwise start with by hand:
- what the file really is;
- readable strings and the common encodings;
- files hidden inside files;
- picture tricks and metadata;
- archives, disk images and network captures;
- a passphrase written in one file, tried on the pictures of the others.

It shows every step as it goes, every flag it finds, and what to try next.

It is a first pass, not a solver: it catches the usual tricks and points you at the rest.

```powershell
python flagscan.py hkcert26 chall.png
```

Here it is on one of the sample files (`python make_samples.py` makes them), `python flagscan.py sample samples/base64.txt`:

```text
flag prefix: sample  (flags look like sample{...})
tools: steghide, zsteg, pngcheck, exiftool, binwalk, mmls, fls, icat, tshark (WSL); missing: stegseek, node  (see --tools)

[samples/base64.txt] 33 bytes
  File type: text
  Extension check: the name matches the content
  Flag search: nothing spotted
  Strings: skipped: the file is text, which Decode reads whole
  Base64 Decode: flag found
  Base32 Decode: not base32
  ... 14 more lines: the other decoders, UTF-16, Dumps, XOR and Crypto numbers
  Hidden files: nothing spotted
  ExifTool: no metadata
  Binwalk: nothing found

  [+] sample{one_layer_base64}
      found in: the whole text, via base64
  [>] Suggested next actions:
      1. Submit sample{one_layer_base64}. If it is rejected it may be a decoy, so carry on with the steps below
      2. Read it: look for anything that seems encoded (base64, hex, binary)
      3. Try likely encodings: paste the text into CyberChef and use Magic

1 file scanned, 1 flag
```

## Contents

- [How a scan works](#how-a-scan-works)
- [What it covers](#what-it-covers)
- [Commands](#commands)
- [Reading the report](#reading-the-report)
- [Setting it up](#setting-it-up)
- [Changing what it does: flagscan.toml](#changing-what-it-does-flagscantoml)
- [Samples and tests](#samples-and-tests)

## How a scan works

1. **The real file type** comes from the content (the first bytes), not the name. A name that says otherwise
   is pointed out.
2. **The checks for that type run in order.** Each one prints a line when it finishes (`Name: outcome`), so
   "checked, nothing there" never looks like "never tried". Which checks run, and in what order, is a list in
   `flagscan.toml` called a *profile*: the usual one, unless you ask for a brief scan (`--brief`) or a
   detailed one (`--detailed`).
3. **Whatever turns up inside is scanned the same way**, in its own block. That includes:
   - a file from a zip;
   - decoded data;
   - a file carved out of another;
   - the files on a disk image;
   - the files sent in a network capture.

   Limits on depth (10 levels) and on how many things one file's scan examines (200) keep a scan from running forever.
4. **Clues from every file.** Once the last file has been read, the passphrases written anywhere in the run
   are tried on the pictures steghide couldn't open, the likeliest first (see [Linking files](#linking-files)).
5. **The report** gives each file's flags, warnings, notes and new data, then the next actions for it, and
   ends with a count.

A check that can't run says why, such as `skipped: steghide isn't installed`, and gives the command that
installs it. A check that crashes shows `crashed (see below)` with the error, and the scan carries on.

## What it covers

### Text and encodings

- **Flags in plain sight**, in the raw bytes of any file, and in a UTF-16 text file read as text.
- **Strings**: readable text pulled out of a binary file (plain and UTF-16), then run through the decoders.
- **Decoders**:
  - base64, base32, hex and binary;
  - decimal and octal character codes;
  - URL encoding (`%41`) and Morse;
  - reversed text;
  - Caesar and ROT13 (all 25 shifts), ROT47 and Atbash;
  - XOR: every 1-byte key, and keys worked out from the flag's known start;
  - UTF-16 text in what they decode (a PDF's text in hex, PowerShell's `-EncodedCommand`), read as text.

  Layers are followed up to 6 deep (base64 of hex of ...). Readable messages that aren't flags are shown too.
- **XOR on a whole file** of up to 64 KB.
- **Crypto numbers**: a text file of `name = number` lines is recognised as Diffie-Hellman (g, p, A, B) or RSA
  (n, e, c). The report says what gives it away (a private key in the file, the factors of n, a small e, n or
  p) and the formula that uses it. It doesn't do the calculation.
- **Dumps**: a file written out as text is rebuilt and scanned. It reads:
  - hex listings from xxd, `hexdump -C`, `od -A x -t x1z`, PowerShell's Format-Hex, CyberChef's To Hexdump and `tshark -x`;
  - plain hex: any spacing, `0x` or `\x` before each byte, or a C array from `xxd -i`;
  - base64: wrapped or not, URL-safe, between `-----BEGIN` and `-----END` lines, or in a `data:` URL;
  - binary digits and decimal numbers.

### Files inside files

- **File types**, told apart by their first bytes:
  - pictures: PNG, JPEG, GIF, BMP;
  - documents and data: PDF, SQLite, text;
  - archives: ZIP, gzip, bzip2, xz, 7-Zip, RAR, tar;
  - programs: Linux and Windows;
  - sound: MP3, WAV;
  - network captures (pcap and pcapng) and disk images.
- **Wrong extension**: a name that says one type while the content is another.
- **Broken header**: a PNG or JPEG whose first bytes were overwritten is repaired, saved and scanned.
- **Hidden files**: files inside other files, and data added after a file's official end, carved out and
  scanned. A carved PNG, JPEG, GIF, zip, gzip, bzip2, xz, tar, 7-Zip, Linux program (ELF) or SQLite database
  stops where it really ends (a gzip has no end marker, so it is unpacked to find it; a damaged one stops
  where unpacking stopped, and a GIF, program or database where its own lengths stop adding up). A photo's
  own thumbnail is saved apart, because an edited photo can keep its old thumbnail.
- **Archives**: zip, gzip, bzip2, xz and tar, opened in memory, archives inside archives too. A
  password-protected zip is reported, never guessed at.
- **binwalk**, for the kinds of hidden file flagscan doesn't know itself (file systems and more). binwalk
  and exiftool take longer to start than to read a small file, so the files waiting in one scan (a disk
  image's files, an archive's members) share their runs, up to 100 at a time.

### Pictures

- **PNG**:
  - every chunk: text comments, made-up chunks, and checksums that show editing;
  - the real width and height, recovered from the IHDR checksum, with a repaired copy saved;
  - `pngcheck`, for damage the other checks don't report.
- **JPEG**: every segment, including comments (decoded), APP segments that no known program writes, bytes
  between segments, and damage.
- **Metadata**: every EXIF field by name, the XMP fields, and a GPS position with a map link. `exiftool`
  reads the rest: IPTC, maker notes, and the fields of PDFs, sounds and programs.
- **Pixel bits (LSB)**, in PNG and BMP:
  - the last bit of every colour value;
  - then the lowest 1 to 4 bits, in every channel order;
  - with `--detailed`, 7 more reading directions and zsteg's thousands of readings.
- **Bit planes**: all 8 planes of every colour, saved as pictures as Stegsolve shows them. The ones that look
  drawn on are pointed out.
- **steghide**, on JPEG, BMP and WAV, tried with:
  - an empty passphrase;
  - the ones you give with `--passphrase`;
  - short texts found earlier in the same file;
  - at the end of the run, the clues found in the other files (see [Linking files](#linking-files)).

### Disk images and network captures

- **Disk images** (Sleuth Kit): the partitions and their files, deleted ones too. Up to 100 files are scanned,
  chosen in this order:
  1. deleted files;
  2. shell histories and system logs;
  3. files outside the system's own folders;
  4. the rest.

  Only the files that are needed are copied out, with one `icat` run per partition, from one copy of the
  image (inside WSL when Sleuth Kit is there). Hidden files and binwalk don't carve the scanned files out a
  second time, so each is scanned once; the rest of the disk, free space included, is still carved. A
  timeline of the disk's activity is shown and saved.
- **Network captures** (tshark): up to 50 conversations, and up to 50 files sent over HTTP, FTP, TFTP, SMB
  and email, each one scanned. Encrypted conversations (TLS, SSH) are listed, not followed.

### Linking files

A challenge often leaves a picture's passphrase in another file: a `hint.txt` beside it, a comment in a second
picture, a note in the same zip. Once the last file has been read, flagscan tries the clues found anywhere in
the run on each picture steghide read but couldn't open:
- **The clues:** the ones steghide tries in a picture (a comment, a metadata field, a decoded line), a PNG's
  text chunk, a zip's comment, and in a text file every value after `password`, `passphrase`, `pass`, `key`
  or `secret`, and the whole text when it holds 40 characters or fewer. The label may say what it is for:
  "the password for cat.jpg is milk" gives `milk`. Each is tried exactly as written: nothing is guessed.
- **The order:** by how near the clue's file is to the picture, near meaning that the one helps to open the
  other. Each sign of that is worth points (the table below), and the clue and picture with the most points
  always go next. So a password on a line that names `cat.jpg` is tried on `cat.jpg` first. Coming out of a
  picture is worth points too, so a chain of files (a hint, a picture, a password inside it, a second picture)
  is followed at once, unless something better is waiting.
- **How many:** up to 20 more clues a picture and 100 tries in a run (50 and 500 with `--detailed`). No
  passphrase is tried twice on a picture.
- **What comes out** is saved beside the file it came from and scanned like any file found inside. Its clues
  join the list, and so does a picture in it, which also gets the clues tried before it was found.
- **What stays closed:** flagscan can't try a password on a zip, and a long hint isn't tried whole. So each
  picture, and each zip with files locked inside it, that is still closed at the end gets a line with the files
  nearest to it, for you to read: `Nearest files: hint.txt (names it, same folder)`. The line is left out when
  more than 3 files are equally near.

| Sign that a file helps to open another | Points |
|---|---|
| The clue stands after a label (`password`, `key`...) | 4 |
| The clue is in a place a person writes (a comment, a title), or is a short file's whole text | 2 |
| The clue's line names the closed file, or its file's text does when the line names no file | 6 |
| Its file came out of a picture that opened | 5 |
| Its file's text says the closed file's name without the ending: "the cat one" | 3 |
| The two names share a word or a number that few others have: `cat.jpg` and `cat_note.txt` | 3 |
| They are in the same folder, or the same zip | 3 |
| One is a folder further | 1 |
| They were changed within 5 minutes of each other, and few other files were | 1 |
| It names another file of the run instead | -3 |
| Its file offers more than 5 clues, as a settings file does | -4 |

The points are set by hand (in `flagscan.toml`, under `[nearness]`), not measured, so they aren't a chance in
percent. They only decide what goes first: no clue is left out for having few.

The order the files are given in doesn't matter. The report shows all this in a Links section after the last
file (see [Reading the report](#reading-the-report)).

### Next actions

For each file you get up to 5 things to try next:
- advice for its file type;
- advice a check gave because of what it saw.

A flag found comes first. Advice for something flagscan already did is left out.

### What it doesn't do

It doesn't:
- crack passwords;
- open 7-Zip or RAR archives itself;
- decrypt traffic;
- draw a sound's spectrogram;
- take programs apart.

What changed since v1.0, and the ideas waiting to be built, are in [UPDATE.md](UPDATE.md).

## Commands

### Scan files or text

```powershell
python flagscan.py <flag prefix> <file> [more files]
python flagscan.py hkcert26 chall.png notes.txt
python flagscan.py hkcert26 --text 'aGtjZXJ0MjZ7...'
```

The **flag prefix** is the part of a flag before the braces: for `hkcert26{...}`, type `hkcert26`. Leave
the braces out, because PowerShell reads `{...}` as its own syntax. `--text` scans text you paste, with no
file needed.

### Type nothing: it asks

Typed alone, `python flagscan.py` asks for the prefix, then for one file or text after another:

```text
Flag prefix (the part before the braces: hkcert26 for hkcert26{...}): hkcert26
Drag a file into this window, or paste text, then press Enter (an empty line stops):
> "C:\Users\you\Downloads\chall.png"
  ... the report ...

Next file or text (an empty line stops):
>
```

- Dragging a file into the window types its path. flagscan takes the quotes off.
- Several files dragged at once are scanned together. A folder is refused: drag in the files inside it.
- Anything that isn't a file is scanned as text. It says `not a file: scanning it as text` first, so a
  mistyped path shows.
- It keeps the prefix and asks for the next one, until an empty line or Ctrl+C.
- Options typed with it apply to every scan: `python flagscan.py --no-tools`.

### Options

| Option | What it does |
|---|---|
| `--brief` | a first look in seconds: flagscan's own quick checks, no outside program (one named, as in `--brief --steghide`, still runs), and smaller limits: 5 files inside followed, 100 strings decoded, 50 things examined. Over the samples it took 4 seconds where the usual scan took 4 minutes, and missed only what outside programs find |
| `--detailed` | everything, as deep as it goes: the slow checks too (pixel bits in 7 more directions, and zsteg), every file inside followed, up to 1,000 things examined, and 10 minutes for each outside program. The same as `--profile full`. It can take a long time |
| `--quiet`, `-q` | shows only the findings, not each step |
| `--passphrase sunset` | also tries this steghide passphrase; give it again for more |
| `--save` | keeps every file found inside, at any depth, in a folder beside the file (`chall_extracted` for `chall.zip`) |
| `--json report.json` | also writes the whole report as data, with a [footprint](#footprints-in-the-json-report) for each file |
| `--no-tools` | runs no outside program, only flagscan's own checks. Much quicker, but it finds less |
| `--binwalk --zsteg` | runs only the outside tools named, even one the profile leaves out. The names are `--steghide`, `--zsteg`, `--pngcheck`, `--exiftool`, `--binwalk`, `--sleuthkit` and `--tshark` |
| `--list` | lists every check (what it does, on which file types, what it needs) and the next-move rules |
| `--tools` | shows which outside tools are installed, and how to install the missing ones |
| `--help`, `-h` | shows the usage |

Options combine: `python flagscan.py hkcert26 chall.zip --save --json report.json`.

### Converters

These make files instead of scanning, and take no flag prefix.

| Command | What it does |
|---|---|
| `python flagscan.py --pdf notes.pdf page1.png page2.png` | puts pictures into one PDF, a page each, in name order (`page2` before `page10`). A folder (`scans\`) or a wildcard (`"scans\*.jpg"`) works too |
| `python flagscan.py --convert png photo.webp` | saves a copy of a picture in another format: `png`, `jpg`, `bmp`, `gif`, `webp` or `tif` |
| `python flagscan.py --rebuild dump.txt` | writes the file a hex dump or base64 text was made from (`dump.zip` if it is a zip) |
| `Get-Clipboard \| python flagscan.py --rebuild -` | the same, from text you copied |
| `python flagscan.py --encode "hkcert26{"` | shows the text in each encoding the decoders read. This helps you recognise a flag's start in a challenge (`aGtjZXJ0MjZ7` is `hkcert26{` in base64) |

## Reading the report

Each file gets a block: its name and size, a line for each step, then what was found.

| Mark | Meaning |
|---|---|
| `[+]` | a flag, in green |
| `[!]` | a warning: something looks wrong or hidden, in yellow |
| `[*]` | a note |
| `[~]` | data found inside, scanned in its own block below |
| `[>]` | the suggested next actions |

The colours show only in a terminal. A file found inside another gets its own block after it, starting with
`found inside:`. Here is `python flagscan.py sample samples/bundle.zip --no-tools --quiet`:

```text
flag prefix: sample  (flags look like sample{...})
tools: off for this scan (--no-tools)

[samples/bundle.zip] 121 bytes
  [*] ZIP archive
  [*] 2 readable strings
  [*] 1 file inside: hello.txt
  [~] inside: hello.txt
  [>] Suggested next actions:
      1. Read the archive comment: unzip -z samples/bundle.zip

[hello.txt] 5 bytes
  found inside: samples/bundle.zip, inside the zip
  [*] text
  [>] Suggested next actions:
      1. Read it: look for anything that seems encoded (base64, hex, binary)
      2. Try likely encodings: paste the text into CyberChef and use Magic

1 file scanned, no flags
1 file found inside: add --save to keep them
```

When a picture steghide couldn't open waits for a clue from another file (see [Linking files](#linking-files)),
a Links section comes after the last file: a line saying what it will try, a block for each picture it
tried, and each hidden file's own block after its picture. The blocks above it stay as they were. The words in
brackets after a clue say what spoke for its file. Here is the end of
`python flagscan.py sample samples/steghide_hint.txt samples/steghide_passphrase.jpg`:

```text
Links: 2 clues from the other files to try on 1 picture

[samples/steghide_passphrase.jpg] 4,105 bytes
  Steghide, with clues from the other files: a hidden file came out with "old pier" (see below)

  [!] steghide: a hidden file "flag.txt" (34 bytes) came out with "old pier", a clue from samples/steghide_hint.txt, after "password" (names match, same folder)
  [~] the hidden file: steghide_passphrase.steghide.flag.txt
  [*] saved: samples/steghide_passphrase.steghide.flag.txt

[steghide_passphrase.steghide.flag.txt] 34 bytes
  found inside: samples/steghide_passphrase.jpg, steghide (passphrase "old pier")
  File type: text
  ... 22 more lines: the rest of a text file's checks

  [+] sample{typed_on_the_command_line}
      found in: offset 0x0, via plain sight
  [>] Suggested next actions:
      1. Submit sample{typed_on_the_command_line}. If it is rejected it may be a decoy, so carry on with the steps below
      2. Read it: look for anything that seems encoded (base64, hex, binary)
      3. Try likely encodings: paste the text into CyberChef and use Magic

2 files scanned, 1 flag
```

A picture or a locked zip that stays closed is shown there as well, when a file stands out as near to it. Here a
long letter names a zip that needs a password:

```text
Links: the files nearest to 1 locked zip

[vault.zip] 214 bytes
  [*] Nearest files: letter.txt (names it, same folder)
```

### Footprints in the JSON report

`--json` also gives every file of a run a footprint: a small record of the traces it carries, written the same
way for each. The clue round compares them to say how near two files are (see [Linking files](#linking-files));
the screen doesn't show them. Here is the one for `hint.txt` from
`python flagscan.py sample samples/footprints.zip --json footprints.json`, spread over more lines than the
report uses:

```json
{"number": 2, "name": "hint.txt",
 "places": [{"inside": 1, "how": "zip", "name": "hint.txt",
             "times": [{"what": "modified", "when": "2026-12-01 14:02:00", "source": "zip", "clock": "local"}]}],
 "made_by": {"camera": [], "author": [], "program": []}, "times": [],
 "mentions": [{"name": "photo.jpg", "whole": true, "files": [3], "locked_in": [], "where": "its text"}],
 "more_mentions": false, "locked": [], "late": false, "problem": null}
```

It was found in file 1 (the zip), which says it was last changed at 14:02, and its text names file 3.

| Key | What it holds |
|---|---|
| `number`, `name` | the file's number in the run, and what the report calls it. Names repeat, so every link between files is a number; each block under `files` has it too |
| `places` | where the file was found: inside which file (`null` for one you gave), how, the name it has there (`null` if it has none, and flagscan made one up for the report), and the times kept for it there. The same bytes found twice in one file you gave have one footprint, with both places |
| `made_by` | the camera, author and program that the file's own fields name |
| `times` | the times written inside the file itself, such as when a photo was taken |
| `mentions` | the other files its text names, in full (`photo.jpg`) or without the ending (`photo`, with `"whole": false`). The second is a weaker sign, so it is looked for only in texts of 1,000 characters or fewer. `locked_in` gives the zips that hold a file of that name behind a password |
| `more_mentions` | `true` when there may be more: only the first 1 MB of a text file, and the first 100 characters of a comment or a field, are looked through, and 100 names are kept |
| `locked` | the names of the files locked inside it |
| `late` | `true` for a file the clue round got out of a picture (see [Linking files](#linking-files)) |
| `problem` | what went wrong, if a file's traces couldn't be read |

A time is kept as it was written, and `clock` says which clock that is: `UTC`, a time zone (`+08:00`), or
`local`, the time of day wherever it was written. A zip keeps local time and often UTC too; then both are there.
A footprint never says what opened a picture, and it leaves out where a photo was taken.

What the clue round did with them is in two other lists. `links` has each picture that a clue opened, with the
clue, the file it came from, and its points, sign by sign. `closed` has each picture and locked zip that stayed
closed and got a line, with the files nearest to it and their points.

### What a scan saves

Some checks save a file beside the one scanned, named after it, in every scan:

| Saved file | What it is |
|---|---|
| `chall.repaired.png` | a copy with its broken header repaired |
| `chall.fixed_size.png` | a copy with the PNG's real width and height |
| `photo.thumbnail.jpg` | a JPEG's thumbnail |
| `photo.steghide.<its name>` | the file steghide pulled out |
| `chall_planes` folder | the bit planes |
| `disk_deleted` folder | a disk image's deleted files |
| `disk_timeline.csv` | a disk image's timeline |

Nothing is ever written over:
- **Scanned before:** a file that is there already, with exactly the same contents, stays as it is, and its
  line ends with `(there already)`. So ten scans leave one copy.
- **Name taken:** when something else has the name, a file of yours or one saved from another scan, the new file
  gets a number. The line says so, and the next actions name the file really saved:
  `saved: chall.fixed_size (1).png (chall.fixed_size.png is another file)`.
- **Folders** get their number as a whole (`chall_planes (1)`), so the bit planes of two pictures never mix.

`--save` and `--json` number a taken name too (`chall_extracted (1)`, `report (1).json`), but make a new one in
every scan.

## Setting it up

**Python**: tested on 3.13 (Windows) and 3.14 (WSL, Ubuntu). Python 3.10 and older can't run it, because it
reads `flagscan.toml` with `tomllib`, which is new in 3.11. Nothing else is needed for most checks.

**Pillow** is needed for the pixel checks, the bit planes, `--pdf` and `--convert`. Without it, the checks say
`skipped` and the converters stop, each with the install command:

```powershell
python -m pip install pillow
```

**Outside tools**, for the checks that use them:
- On Windows, flagscan looks for each tool on Windows first, then inside WSL (Ubuntu), so installing them in
  Ubuntu is enough.
- Only programs in the folders on your PATH are run, never one that just lies in the folder you are in. Windows
  would start that one first, and a challenge can bring its own `exiftool.exe`. When there is such a file, the top
  of the report says so: `[!] exiftool.exe in this folder was not run: ...`. To use a tool from a folder of your
  own, add that folder to your PATH.
- A missing tool is skipped with its install command, and never stops a scan.
- `python flagscan.py --tools` shows what it found. It also lists stegseek and node, which no check runs.

| Tool | Used on | Install in Ubuntu |
|---|---|---|
| steghide | JPEG, BMP, WAV | `sudo apt install steghide` |
| zsteg | PNG, BMP (`--detailed`) | `sudo apt install ruby`, then `sudo gem install zsteg` |
| pngcheck | PNG | `sudo apt install pngcheck` |
| exiftool | every file | `sudo apt install libimage-exiftool-perl` |
| binwalk | every file | `sudo apt install binwalk` |
| Sleuth Kit (mmls, fls, icat) | disk images | `sudo apt install sleuthkit` |
| tshark | network captures | `sudo apt install tshark` |

From Windows the tools cost time. Measured from Windows:
- exiftool and binwalk together: about 2 seconds a file, less for the files inside a file, which share
  their runs;
- tshark: about 15 seconds a capture;
- zsteg: 2 to 21 seconds a picture.

`--no-tools` leaves them all out. On four samples (a zip, a JPEG, a capture and a disk image) a scan took
1.3 seconds instead of 32.6, and found 2 of the 9 flags.

### Install as a command

This makes `flagscan hkcert26 chall.png` work from any folder. Nothing is downloaded: `bin\flagscan.cmd`
(Windows) and `bin/flagscan` (WSL) run `flagscan.py` with whatever is typed after them. Run this once, from
this folder, then open a new terminal.

Windows (PowerShell):

```powershell
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$PWD\bin", "User")
```

WSL (Ubuntu):

```sh
mkdir -p ~/.local/bin && ln -s "$PWD/bin/flagscan" ~/.local/bin/flagscan
```

On Windows the launcher goes through cmd.exe, which treats `&`, `|`, `<`, `>` and `^` as its own. Text that
holds them doesn't survive `--text`: type `flagscan` alone and paste the text into the question instead.

Use PowerShell, not Command Prompt, in a challenge's folder. Command Prompt looks for everything you type in the
current folder first, so a `flagscan.bat` in there would run instead of this one.

## Changing what it does: flagscan.toml

Everything flagscan decides by itself is plain text in `flagscan.toml`, so changing it needs no code. The file
explains each setting beside it.

- **`[sequence.default]`, the profiles**: each profile is a list of checks, in the order they run.
  - `quick` is used unless the command says `--brief` (the `brief` list) or `--detailed` (the `full` list).
  - A line of your own, such as `mine = ["file_type", "flag_search", "decode"]`, is used with `--profile mine`.
  - A file type can have lists of its own, under `[sequence.png]` for example.
- **`[limits]`**, which include:
  - how deep to follow data found inside data (10);
  - how many things one file's scan may examine (200);
  - the longest chain of decodings (6);
  - how long one outside tool may run (120 seconds);
  - how many files from a disk image or a capture are scanned;
  - how many clues steghide tries: 20 a picture (`clues`), and 100 from the other files in a run (`clue_tries`).
- **`[limits.brief]` and `[limits.full]`**: a profile's own limits, put on top of `[limits]` for its scans.
- **`[nearness]`**: how many points each sign is worth that one file helps to open another (see
  [Linking files](#linking-files)). Changing them changes the order in which clues are tried.
- **`[next_actions]`**: the advice for each file type, where `{file}` stands for the file's name.

## Samples and tests

```powershell
python make_samples.py
python -m unittest discover -s tests
```

`make_samples.py` writes a sample file for each trick into `samples/`, each with a known answer. Their flags
start with `sample`, so `python flagscan.py sample samples/base64.txt` shows a check at work. The tests make
their own fresh copy of the samples and check what flagscan says about each one.

The whole suite has 1,313 tests. It takes about 15 minutes on Windows and 6 in WSL, most of it spent in the
outside tools. Without Pillow, the 62 tests that need it are skipped.

[UPDATE.md](UPDATE.md) logs every change since v1.0 and lists the ideas waiting to be built.
