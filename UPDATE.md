# Updates after v1.0

flagscan v1.0 was finished on 2026-12-18. This file logs every change made since then, and lists everything
waiting to be built: the ideas and rough edges collected while v1.0 was being made. Each change is a step of
its own, with its own branch and pull request; when one is built, its lines move from "Waiting" to "Done".

## Done

| Step | What changed |
|---|---|
| 36. Faster disk images | A disk's files are copied out once, by one `icat` run per partition, from one copy of the image, and each byte of the disk is scanned once |
| 37. Archive pieces stop at their end | A gzip, bzip2, xz, tar or 7-Zip found inside another file is cut out where it ends, not at the end of the file it's in |
| 38. A brief and a detailed scan | `--brief` takes a first look in seconds with flagscan's own checks; `--detailed` runs every check with bigger limits and follows every file inside |
| 39. One long line | A text written on one long line is split into lines at once: a 1.6 MB one took 5.7 hours |
| 40. Faster signature search | Hidden files finds files inside about 25 times faster |
| 41. GIF pieces stop at their end | A GIF found inside another file is cut out where it ends: a disk scan examines 212 MB, not 677 |
| 42. ELF and SQLite pieces stop at their end | A program or a database found inside another file is cut out where its own header says it ends |
| 43. Faster decoding | Decode takes about a third less time on ordinary text, and finds the same |
| 38b. Brief scans try steghide's clues | `--brief --steghide` tries the passphrases written in the file (a comment, a metadata field), as the usual scan does |
| 44. UTF-16 text | What a decoder gives that is UTF-16 text (the hex of a PDF's text, PowerShell's `-EncodedCommand`) is read as text, and a flag written plainly in a UTF-16 text file is found |
| 45. Binwalk reads files together | The files waiting in one scan share binwalk's runs: on the 210 MB test disk binwalk started 3 times, not 162, and the scan took 111 seconds, not 202 |
| 46. Exiftool reads files together | The files waiting in one scan share exiftool's runs too: on the test disk exiftool started 4 times, not 200, and the scan took 86 seconds (202 before Step 45) |
| 47. Decode does less repeated work | Decode took 21.8 seconds instead of 33.1 over the test disk's files, and found the same in every one |
| 48. Strings on big files | Strings took 4.3 seconds instead of 13.0 on the test disk image, and found the same |
| 49. Clues from every file | A passphrase written in one file (a `hint.txt`, a comment, a PNG text chunk) is tried, at the end of the run, on the pictures steghide couldn't open, and the report shows it in a Links section |
| 50. Footprints | `--json` gives every file of a run a footprint: a small record of where it was found, its name, its times, what made it, and which other files its text names. The groundwork for saying which files help each other |
| 49b. Fewer clue tries in the tests | The tests that scan every sample together make 5 tries in the clue round, not 100 or 500: a full test run starts steghide 146 times instead of 656 |
| 51. Nearness scoring | The clues of the other files are tried best bet first: signs that a file helps to open another (it names it, their names match, they share a folder) are worth points. The report says what spoke for a clue, and which files are nearest to a picture or a locked zip that stays closed |
| 25b. Tool folders are removed | On Windows, every run of an outside tool in WSL left an empty folder in the temp folder (51 in a scan of four samples); now none stays |
| 52. Saved files never replace others | What a scan saves beside a file (a repaired copy, steghide's file, bit planes, a disk's deleted files) was written over whatever had that name, a file of yours included. Now a taken name gets a number, and a copy that is there already stays |
| 53. Only programs from your PATH run | On Windows, flagscan used from a challenge's folder could start a program that came with the challenge: a fake `exiftool.exe`, `wsl.exe` or `python.bat`. Now only the folders on your PATH count, and the report says when such a file is there |
| 56. Crypto files are recognised | A text file of numbers is named as Diffie-Hellman or RSA, and the report says what gives it away (a private key, the factors of n, a number that is too small) and the formula to use |

### Step 36: faster disk images

- One copy of the image for every Sleuth Kit run, inside WSL's own `/tmp` when Sleuth Kit is there; it is
  removed when the scan ends. Before, each program got its own copy, read from a Windows folder through WSL.
- Only the files that are needed are copied out (`icat`, one run per partition): the files that get scanned,
  every deleted file, and shell histories and logs. Before, `tsk_recover` copied every file on the disk.
- Hidden files and binwalk don't cut out the files the disk check scans itself; one note names them.
- A PNG, JPEG or zip cut out of another file stops where it really ends, in every kind of file.
- On a 210 MB Linux disk of 8,098 files, the disk check takes 4.2 s and scans 100 files. Before, it ran out
  of time and scanned none.

### Step 37: archive pieces stop at their end

- A gzip has no end marker, so a gzip found inside another file ran on to the end of that file: on a disk,
  every gzip piece was nearly the whole disk. Now it is unpacked, up to 1 GB, to find where it ends, and the
  output is thrown away. bzip2 and xz work the same way; a tar stops after its last member, a 7-Zip where
  its own header says.
- A piece whose end isn't found stops where unpacking stopped: where the damage showed, where 1 GB had
  come out, or the end of the data for one cut short. A chance gzip signature in random data now gives a
  piece of a few bytes.
- Measured on the same 210 MB disk: its 35 gzip pieces were 5,877 MB, and are now 0.15 MB. The whole scan
  took 8.3 minutes in WSL (12.6 before) and examined 677 MB (6.55 GB before).

### Step 38: a brief and a detailed scan

- `--brief`: flagscan's own quick checks, no outside program (one named, as in `--brief --steghide`, still
  runs), and smaller limits: 5 files inside followed, 100 strings decoded, 50 things examined. On Windows it
  doesn't start WSL at all.
- `--detailed`: the slow checks too (pixel bits in 7 more directions, and zsteg), every file inside followed
  (up to 1,000), more strings and pieces of text decoded, and 10 minutes for each outside program. The same as
  `--profile full`.
- Each one's limits are in `flagscan.toml`, under `[limits.brief]` and `[limits.full]`. The report says which
  kind of scan it was.
- Measured over the 173 samples in WSL: a brief scan spent 3.7 s in its checks where the usual one spent
  246.5 s, and found 96 of its 112 flags. The 16 it missed are found by outside programs (steghide, tshark,
  exiftool, binwalk, Sleuth Kit).

### Step 39: one long line

- Decode splits a big text (1 MB or more) into lines one at a time. It matched each line with a pattern, which
  on a line with no break read the rest of the text again from every place in it: a 40 KB line took 12 s, a
  1.6 MB log written on one line 5.7 hours. It now looks for each line break: the same log takes 5.4 s.

### Step 40: faster signature search

- Hidden files looked for every signature at once with one pattern, about 7 MB a second. Each signature's first
  bytes never change, so they are now found with a plain byte search, one signature at a time, and the rest of
  the signature is checked where they are: the 210 MB test disk takes 1.2 s, not 32, and the same 1,204
  signatures are found.

### Step 41: GIF pieces stop at their end

- A GIF has no length anywhere, but each of its blocks says how long it is, so walking them finds the trailer
  byte that ends it. A GIF found inside another file is now cut out there, by hidden files and by binwalk.
- A piece whose blocks stop adding up stops just after the byte where they did, as an archive piece stops
  where unpacking stopped. On the 210 MB test disk, binwalk took "GIF87a" and "GIF89a" in documentation for
  three GIFs, and each piece ran 155 MB, to the end of the disk. A GIF that is only cut short still runs to
  the end.
- The scan of that disk now examines 212 MB, not 677, and takes 6.9 minutes in WSL, not 8.3. The three pieces
  are 14 bytes each.

### Step 42: ELF and SQLite pieces stop at their end

- A Linux program (ELF) says in its header where its tables are, and they say where each part of it is, so
  its end is the furthest of them. An SQLite database's header gives its page size and how many pages it
  has. Both are now cut out there, by hidden files and by binwalk; before, each ran to the end of the file it
  was found in, which on a Linux disk image is most of the disk, for every program in a file the disk check
  didn't scan.

### Step 43: faster decoding

- Decode reads look-alike digits and symbols as letters (`f1@g` as `flag`) only in the words that change, and
  no longer hands every word to a Python function. It also works out which one-byte XOR keys could make a flag
  from the bytes a result holds, once, instead of searching the result twice for each of the 255 keys.
- Over 60 documentation texts in WSL (701 KB), decode took 29.3 s, not 45.2, and found the same in every one.

### Step 38b: brief scans try steghide's clues

- A fix to Step 38, built after Step 43. `--brief --steghide` ran steghide with only the empty passphrase and
  any typed with `--passphrase`. The passphrases written in the file (in a comment, a metadata field, a decoded
  line) are listed by a check of their own, which a brief scan leaves out, and naming steghide didn't bring it
  in. Now a check says which checks it builds on, and naming its tool brings those in too.
- Of the 16 flags a brief scan of the samples misses, 14 came back with their program named; now all 16 do.
  The last two are in pictures whose passphrase is written in their comment and in their EXIF Artist field.

### Step 44: UTF-16 text

- In UTF-16 a letter is two bytes, its own and a zero (`73 00` for `s`), so the flag search walks past it.
  What a decoder gives that is UTF-16 text is now read as text too, one step further on (`via hex -> utf-16`):
  searched for flags, shown when it reads like a message, and decoded further. That finds the hex of a PDF's
  text strings (`<FEFF0073...>`) and the base64 of PowerShell's `-EncodedCommand`. Decode's report has a line
  for it, `UTF-16 (on decoded bytes): ...`, after the XOR line.
- A flag written plainly in a UTF-16 text file (as Windows PowerShell 5.1's `>` saves one) was missed even
  with every program; Flag search now reads such a file as text.
- A brief scan finds the flag in `pdf_author.pdf`'s Author field, so it misses 15 of the samples' flags, not 16.
  Over 60 documentation texts, decode takes as long as before and finds the same.

### Step 45: binwalk reads files together

- binwalk takes about 0.6 seconds to start in WSL and 1.5 from Windows (it loads its modules and their
  plugins every time), and reads ten small files in one run as fast as one. When it is about to read a file,
  the files waiting in the same scan that it will read too now share the run, up to 100 files and 16 MB in
  all. Each gets exactly what a run on it alone prints: given several files, binwalk adds a few lines naming
  each, and those are taken out. A shared run that goes wrong isn't used; its files run alone, as before.
- In WSL, on the 210 MB test disk: binwalk started 3 times instead of 162 and took 32.5 seconds instead of
  123.3, and the whole scan took 111 seconds instead of 202. Over the samples, most of which hold nothing
  to share with, it started 242 times instead of 279. Every file examined gave the same findings.

### Step 46: exiftool reads files together

- exiftool now shares its runs the same way, and the rule for which files share a run is written once, in
  the tool adapter, for both programs. Given several files, exiftool answers with one JSON object for each,
  the same as a run on that file alone gives but for the copy's name, which is put back.
- In WSL, on the 210 MB test disk: exiftool started 4 times instead of 200 and took 1.1 seconds instead of
  21.8, and the whole scan took 86 seconds instead of 107 (202 before Step 45). Over the samples: 257 starts
  instead of 301. Every file examined gave the same findings.

### Step 47: decode does less repeated work

- On the text files of a disk image, decode spent its time on each decoded result, and some of that work was
  done twice, or for nothing. The English score now finds the words that its look-alike readings change once
  for both readings, and scores a reading only when it differs from the text. The hex decoder refuses a text
  that can't be hex before rewriting all of it. XOR tries a one-byte key only when it can make the end of a
  flag's start (such as `e{`), worked out for every key at once.
- In WSL, on the 210 MB test disk: decode took 21.8 seconds instead of 33.1, and the whole scan 78 seconds
  instead of 86. Over the samples: 0.9 seconds instead of 1.5. Every file examined gave the same findings.

### Step 48: strings on big files

- On a big file, Strings did work that changed nothing. It searched every one of its strings for the
  interesting words, though only the first 8 are listed; it tried the pattern for UTF-16 text at every
  readable byte; and it wrote out the place of every string, though only the first 500 are decoded. Now it
  reads the strings until the 8 are found, finds UTF-16 text by each byte's class (readable, zero, other)
  with a plain search, and writes out a place only when it is used.
- In WSL, on the 210 MB test disk image: Strings took 4.3 seconds instead of 13.0, and the whole scan
  65 seconds instead of 75. Every file examined gave the same findings.

### Step 49: clues from every file

- The first step of Phase 10, linking files. Each file given was scanned on its own, and steghide tried only
  the clues found in the picture itself, before it ran. So `the password is old pier` in a `hint.txt` given
  beside `photo.jpg` was never tried on it, and nor was a clue read later in the same scan (a hint after the
  picture in the same zip). Now, once the last file has been read, a clue round tries the clues found
  anywhere in the run on each picture steghide read but couldn't open. The order of the files doesn't matter.
- A clue is what steghide's own clues are (a comment, a metadata field, a decoded line), and now also a PNG's
  text chunk, a zip's comment, and a text file's own text: every value after `password`, `passphrase`,
  `pass`, `key` or `secret`, and the whole text when it holds 40 characters or fewer. The round is a
  depth-first search (Isaac's choice, over a weighted search that would need a weighting system): the clues
  from the files given go first — labelled values, then places a person writes, then the rest, the best on
  every picture before the next — and when a picture opens, the clues in what came out are tried on the
  pictures still closed before the search goes back, so a chain is followed to its end first. A picture gets
  up to 20 more (the `clues` limit, 50 with `--detailed`), and a run makes at most 100 tries (`clue_tries`
  under `[limits]`, 500 with `--detailed`). No passphrase is tried twice on a picture, and nothing is
  guessed: only the texts found, as they are written.
- The report has a Links section after the last file: a line saying what it will try, a short block for each
  picture it tried, and each hidden file's own block after its picture. The scan's blocks stay as they were.
  What comes out is saved beside the file it came from and scanned, and its clues join the search, so a chain
  (a hint, a picture, a password inside it, a second picture) goes on. A picture that comes out joins too, and
  also gets the clues tried before it was found. `--json` marks the section's blocks (`in_links`) and lists
  what opened what (`links`).
- A clue with a zero byte in it is left out, as no program can be given one. A try that crashes is a warning in
  its picture's block, and the round goes on.
- A try takes 4 ms in WSL on the 4 KB sample and 80 ms on a 2 MB photo; from Windows about half a second, as
  each starts WSL. Over the samples, where 25 pictures wait, the round's 100 tries took 0.6 seconds in WSL.

### Step 50: footprints

- The groundwork for saying how near two files of a run are, near meaning that one helps to open or solve the
  other. That can only be worked out from traces that were written down, and most were thrown away: a zip's
  time for each file was never read, and two zips that each held an `inner.zip` gave two different `hint.txt`
  files with the same line, "inner.zip, inside the zip". Now every file gets a footprint, a small record of
  its traces, in the `--json` report. Nothing is scored yet, no clue is tried in a different order, and the
  screen is the same as before.
- What it holds: the file's number in the run (every link between files is a number, as names repeat); each
  place it was found in, with the name and the times it has there; the camera, author and program that made it;
  the times written inside it; the other files its text names; and the names locked inside it.
- Each time is kept as it was written, with what kept it and on which clock: a zip's local time, and the exact
  UTC time many zip programs add; a tar's, a gzip's and a PNG's UTC; a camera's local time, with its time zone
  if the camera said it. FAT disks and CDs keep local time, the other disks UTC. For a file you give, it is the
  time your own disk has. GPS positions are left out.
- A file is named by its whole name (`photo.jpg`), or by its name without the ending (`photo`), a weaker sign
  that is kept apart and looked for only in texts of 1,000 characters or fewer. Capitals don't matter, a name
  can hold spaces or stand among Chinese characters, and a name that is part of a longer one doesn't count. The
  first 1 MB of a text file is looked through, and the comments, fields and decoded texts of any file.
- A footprint holds only what is known before a clue is tried: it is finished before the clue round starts, and
  never says what opened a picture. Otherwise a model trained on footprints would learn to read the answer. A
  file that comes out during the round gets its own, marked `late`, and changes none of the others.
- In WSL it costs about half a millisecond for a small file, 40 for a megabyte of ordinary text, and 300 for a
  megabyte of nothing but file names. Until the last file has been read the texts wait in memory, packed to
  about a third of their size.

### Step 49b: fewer clue tries in the tests

- A change to the tests only, built after Step 50. Since Step 49, scanning all the samples in one run also tries
  the clues of each on the pictures of the others. Six tests do that, though none of them is about the clue round,
  so a full test run started steghide 656 times instead of 112, at about 0.45 seconds each from Windows. Those six
  now make 5 tries, enough for the round to run, and a full test run starts steghide 146 times: about 4 minutes
  less on Windows.

### Step 51: nearness scoring

- The clue round judged each clue alone: a word after `password` went before any other, whatever file it came
  from. So 30 values in a settings file, read first, used up both pictures' 20 tries, and the hint beside each
  picture never got one. Now a clue and a picture are judged together, by how near their files are, near meaning
  that the one helps to open the other. Each sign of that is worth points: the clue's line names the picture
  (6), its file came out of a picture that opened (5), the two names share a word few others have (3), the files
  are in the same folder (3). Naming another file (-3) and offering more than 5 clues (-4) take points off. In
  the new sample, `nearness.zip`, both pictures open with the first clue tried on them; before, neither did.
- There is one list of every clue and every picture, and the pair with the most points always goes next (Isaac's
  choice). This is the weighted search that Step 49 did without, as there was no weighting system yet, and it
  replaces the depth-first one: coming out of a picture is now a sign, not a rule. A clue's own kind is worth
  points like any other sign. When points are equal, the kind decides, then what was found first.
- The points are set by hand and are in `flagscan.toml`, under `[nearness]`. They only decide the order: no clue
  is left out for having few, and the limits are the same. A run that never reached a limit opens what it did.
- A hint that says what its password is for gives a clue now: "the password for cat.jpg is milk", "password
  (cat.jpg): milk". Between the label and the value there may be up to 40 characters that start with "for", "of"
  or "to", or stand in brackets.
- The report says what spoke for a clue that opened a picture: `a clue from photo_hint.txt, after "password"
  (names match, same folder)`. A picture or a locked zip that stays closed gets a line with the files nearest to
  it, unless more than 3 are equally near: where to look yourself, as flagscan can't try a password on a zip, and
  a long hint isn't tried whole. `--json` has the points of both, sign by sign (`links` and `closed`).
- Tried on 19 kinds of made-up challenge, 12 to 40 random ones of each, with a stand-in for steghide: every
  picture that could be opened was opened in all 19, and in 10 with Step 49's order. They were made up to find
  the design's mistakes, so they don't say how often it helps on real ones.
- In one run over all 179 samples, 3 of the 28 pictures that steghide couldn't open at first were opened
  within the 100 tries: both in `nearness.zip`, and `steghide_passphrase.jpg`, with a clue from another
  picture's comment. 3 others got a line with their nearest file: 1 is right, and 2 only share a common word
  with it ("in", "after"), as the samples have nothing to do with each other.
- Working out the points takes 0.03 seconds for 100 texts and 50 pictures, and about 7 seconds for 5,000 texts
  and 300 pictures (on Windows). Only the clues are kept until the round, not the files they came from.

### Step 25b: tool folders are removed

- A fix to Step 25, built after Step 51. An outside tool runs in a folder of its own in the computer's temp
  folder, which flagscan deletes when the tool is done. On Windows only the files in it went: WSL holds on to the
  folder for 4 to 15 milliseconds after its program has ended, Windows doesn't delete a folder in use, and
  flagscan tried once and ignored the error. So every run of a tool in WSL left an empty folder behind: 51 in a
  scan of four samples, and about 55,000 on one computer in five weeks.
- flagscan now tries again until the folder is gone, for 2 seconds at most. That adds about 12 milliseconds to a
  run of a tool, which itself takes about 400. The report is the same.
- The empty folders left by earlier versions stay until you delete them. They are in `%TEMP%`, and their names
  start with `flagscan-tool-`.

### Step 52: saved files never replace others

- Every scan saves some results beside the file it scans: a repaired copy, the file steghide pulled out, a
  thumbnail, the bit planes, a disk's deleted files and timeline. Each went under a name made from the scanned
  file's, over whatever had that name. So a file of your own called `pic.fixed_size.png` was gone after a scan of
  `pic.png`, and two results of one run could replace each other: `a/pic.png` and `b/pic.png` in a zip left one
  repaired copy, and scanning `photo.png` and `photo.bmp` left one set of bit planes.
- Now a name that something else has gets a number, and the line says why:
  `saved: pic.fixed_size (1).png (pic.fixed_size.png is another file)`. The copy goes by that name in the rest of
  the report too: in the next actions, its own block, and the `--json` report.
- A file that is there already, byte for byte, isn't written again, and its line ends with `(there already)`. So
  scanning a file ten times still leaves one copy.
- A folder (bit planes, a disk's deleted files) is numbered as a whole. It is used again only when it holds all
  of the files to save, or nothing but some of them, so two pictures never share one, and nothing is added to a
  folder of yours.
- Two deleted files that Windows can't keep side by side, such as `Flag.txt` and `flag.txt`, or `notes` and a file
  in a folder called `notes`, are both saved, one with a number. One of them was lost before.
- A link with the name isn't followed. A challenge's archive can hold a link that leads to a file of yours, and
  saving wrote through it.
- `--save`, `--json` and the converters already numbered their names, and don't change.

### Step 53: only programs from your PATH run

- A program can be started by its full path, or by its bare name. For a bare name, Windows looks in the folder
  you are in before the folders on your PATH, so in a challenge's folder the challenge's own files were asked
  first. With harmless stand-ins, flagscan started all of these: an `exiftool.exe` in place of the real exiftool,
  a `wsl.exe` in place of WSL, a `python.bat` as soon as `flagscan` was typed, and, for `--convert` and `--pdf`, a
  `gswin64c.exe` (the picture library Pillow looks for Ghostscript when a picture is really an EPS file).
- Now flagscan looks for its tools itself, in the folders on the PATH only, and starts them by their full path.
  `wsl.exe` is started the same way. For Python and for what Pillow starts, it turns on Windows' own switch for
  this, `NoDefaultCurrentDirectoryInExePath`, only while flagscan runs.
- A folder counts only when the PATH has it written in full. A `.` or an empty entry means "wherever I am", which
  is the same hole.
- When such a file is there, the top of the report says so, and so does the `--json` report, under `warnings`:
  `[!] exiftool.exe in this folder was not run: flagscan only runs programs from the folders on your PATH`. It may
  be a trap, part of the challenge, or a tool you put there yourself.
- A tool kept beside your challenges is no longer used: add its folder to your PATH. Where the tools are on the
  PATH or in WSL, every scan is as before.

### Step 56: crypto files are recognised

- Many crypto challenges hand over a text file of lines such as `n = 1234...`. The new check, Crypto numbers, reads
  the names (`name = number` or `name: number`, decimal or hex after `0x`) and says which system they belong to:
  Diffie-Hellman (g, p and A or B) or RSA (n, c and e or d).
- It warns about what gives the challenge away: a private key in the file (a, b, d), phi, the factors p and q, or an
  e, n or p that is too small. The first next action is the formula that uses it, such as `pow(A, b, p)`.
- With nothing wrong to see, it names the system and one thing to try, such as looking n up on factordb.com.
- It speaks only when a whole set of names is there and p or n has 64 bits or more, so a settings file with `n = 5`
  isn't called RSA. p and q count as factors only when they divide n.
- It doesn't do the calculation, and it doesn't read a challenge's script, only its numbers.

## Next

The next step is picked from Waiting.

## Waiting

### Speed

- **Big disks:** carve only the parts of a disk no file in its listing holds (Sleuth Kit's `blkls`), and cap
  the size of a piece of a kind with no end marker (a PDF or RAR piece still runs to the end of the file
  it's in).
- **binwalk on big files:** about 0.3 s per MB, so a file of about 400 MB or more reaches the 120-second limit.
- **binwalk on text:** on the 210 MB test disk binwalk read 118 text files and found nothing new; what it
  noted there was "eCos RTOS string reference" for every "ecos" in a changelog. In text its useful finds are
  keys and certificates, uuencoded data and encoded Windows scripts, so flagscan could look for those itself
  and skip binwalk on a file that is text all the way through. (Tried on 2026-12-25 and set aside: skipping
  binwalk alone would lose those notes. Since Step 45 such files share binwalk's runs, so it would save less.)
- **Files inside files inside files:** a file inside another is only known once that file's checks have run,
  so a chain (five zips, each inside the next) still starts binwalk and exiftool once for each. What a file's
  own checks find before those run (an archive's members) could join its runs, if the engine works out which
  of them will join the queue.
- **Many files on one command line:** each file given is a scan of its own, so binwalk and exiftool start at
  least once for each. The small ones could share runs too.
- **Strings:** a faster decoder search for programs with thousands of strings.
- **Search big texts for the encoded flag prefix:** encode the prefix in every encoding flagscan knows and
  look for those forms directly, instead of decoding everything (base64 gives three forms, by position).
- **Very large files:** a file is held whole in memory, which won't suit a disk image of many gigabytes.
- **Archives have no cap on the total unpacked:** each member under 50 MB is unpacked, so a zip of many 40 MB
  members can use gigabytes of memory.
- **The test suite is slow:** each of the roughly 250 files it scans meets binwalk and exiftool. Their
  answers could be remembered between runs.
- **Outside tools make some scans slower** (a disk image, a network capture); `--no-tools` and `--brief`
  leave them out.

### Fixes and rough edges

- **The bit-planes check crashed** on two PNGs cut out of a disk image.
- **Chance signatures:** a gzip or zip signature turns up by luck about once per 130 MB of random or
  compressed data, and is reported as a file inside.
- **Data after a gzip, bzip2 or xz stream** is ignored by the archives check (binwalk names a file stuck on
  there, but other bytes go unmentioned).
- **Network captures:** their raw packets are carved too, which gives a noisy extra block (the gzip a capture
  downloaded, broken up by packet headers).
- **One "not followed" warning per item** over the limit of 200: a zip of 300 files printed 101 lines.
- **Limits read as problems:** the 500-strings limit and the 50 MB unpack cap show as "something looks wrong".
- **`--text "-QUJD"`** (text starting with `-`) is taken for an option; `--text=-QUJD` works.
- **Long text is cut at 100 characters** wherever it is shown: comments, metadata, strings, decoded results.
- **XMP written in UTF-16** shows its field names as full addresses.
- **Advice order when a tool is missing:** the "run it by hand" line ranks above advice a check gave.
- **Readable junk in hex dumps:** ROT47 of `0x00,` reads as a message.
- **Progress report:** a slow step shows nothing while it runs; zsteg's line is lowercase; `.img` isn't known
  as a disk image's extension.
- **Tests:** one uses Pillow's `getdata()`, which Pillow 14 removes (2027-10-15); two timing tests can fail on
  a busy machine.
- **binwalk 3** (Kali's) is untried; only binwalk 2.4.3 was.

### Finding more

**Text and decoding**
- Compressed data inside a chain of decodings (base64 of gzip or zlib).
- An encoded word inside a decoded sentence ("the key is aGVsbG8...") is only caught at the first level.
- Vigenère, when the flag's start is known.
- Text that looks like the inside of a flag (`r0t_th1rteen`) when the prefix is missing (not wanted for now).
- A file with its bytes reversed in groups of 2, 4 or 8 (a JPEG with every 4 bytes reversed), or end to end.
- Dumps: swapped-pair listings (`hexdump`, `od -x`, `xxd -e`), dumps inside code or JSON, dumps in other
  kinds of file, and uuencode, base85, base58, Intel HEX, S-records and `od -c`. PowerShell 7's Format-Hex is
  untried.

**Files inside files**
- PDF: compressed streams, and page text split into pieces.
- SQLite: list the tables and search the rows.
- What binwalk finds and flagscan can't open (SquashFS, LZMA, firmware), with `binwalk -e`.
- bzip2 and xz inside other files are found only by binwalk, so a scan without outside programs misses them;
  hidden files could look for their signatures too.
- AU sound files (`.snd`), which steghide reads but flagscan doesn't recognise.
- CyberChef's own operations (Magic, From Binary) through its Node.js package.

**Pictures**
- Data hidden in a PNG's compressed pixel stream (rows past the height, bytes after the stream, a second
  stream): only zsteg finds two of them, with `--profile full`.
- A PNG mangled by text conversion (`\r\n` turned into `\n`): recognise it and put it back.
- pngcheck stops at its first problem: run it again on a repaired copy.
- zsteg reads only the first 256 bytes of each reading, and its texts don't go through the decoders.
- OpenStego's signature in the pixel bits; passphrase-based PNG tools (OpenStego, Stegosuite).
- A JPEG whose height was lowered in its frame header: save a taller copy to look at.
- Metadata flagscan's own reader skips: IPTC, extended XMP, EXIF in TIFF, WebP and HEIC (exiftool reads them).
- aCropalypse: rebuild the cut-off part of a cropped screenshot.
- Audio: save a spectrogram picture.

**Disk images**
- NTFS, exFAT, HFS+ and ISO 9660 have no sample; APFS isn't recognised. NTFS alternate data streams are untried.
- Logs and login records flagscan doesn't read: Windows `.evtx`, Linux `wtmp`, `btmp`, `lastlog`, the systemd journal.
- Other programs' histories: `.python_history`, `.mysql_history`, `.viminfo`, browser histories.
- A log's times beside the timeline (the time zone and the year), a folder changed apart from the rest, and
  logs on a partition of their own.

**Network captures**
- DNS names carrying data, a piece per lookup; ping data; USB keyboard and mouse captures; Wi-Fi with its password.
- TLS with a key log file (`SSLKEYLOGFILE`); logins sent in the open (FTP, telnet, HTTP basic auth).

**Passwords and passphrases**
- Passphrase clues: leave out a clue that is really a flag. (Step 49 tries the clues found anywhere in the
  run, later in the same scan too.)
- Try the clues as zip passwords, once flagscan can test one.
- An opt-in word list (`--wordlist`, rockyou) for locked zips and steghide.

**Linking files together (the long-term goal):** what one file reveals (a password, a key, a hint) is tried
on the others. Step 49 does it for steghide: every file's clues are tried on the pictures it couldn't open.
Step 51 tries the likeliest first. Still waiting: the same clues as zip passwords, a decoded message that
mentions a password pointed out for the other files, and points learned from real tries instead of set by hand.

### Output and comfort

- Remember the last flag prefix; more than one prefix in one run.
- Wildcards (`*.png`) when scanning: PowerShell passes them on as typed.
- `--no-binwalk` and the like, to leave out one tool.
- An HTML report; the JSON on the screen (`--json -`).
- A confidence mark (sure or maybe) on flags reached by guessing, and placeholder flags (`academy{...}`) marked as doubtful.
- Pasting several lines into the questions scans each line on its own; dropping a file onto flagscan in
  Explorer is refused for want of a prefix.
- Long paths on Windows: a file found deep inside nested archives can't be saved with `--save`.
- A second program, `decoder.py`, that only decodes what is typed and shows each result.

### Converters

- `--pdf`: keep a picture's colour profile, put in a cut-short picture as far as it reads, read HEIC
  pictures (with `pillow-heif`), and fit pictures on A4 or Letter pages.
