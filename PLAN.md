# CTF Toolkit: build plan

> **Status:** Steps 26 (steghide) and 26b (passphrase clues) are built and waiting for Isaac's merge — 26 first, then 26b on top of it. Step 27 (exiftool and binwalk) is built too, on top of 26b: merge 26, then 26b, then 27 · **Version:** v0.5 on main (2026-12-03: Steps 23 and 24 and both reviews' fixes merged) · **Last updated:** 2026-12-06
>
> This is a draft until Isaac says it's theirs. Anything here can be changed.

## 1. What we're building

A command-line helper for CTFs. You give it the CTF's flag prefix, then one or more files:

```
python flagscan.py hkcert26 chall.png notes.txt
```

It scans each file on its own and gives each one its own report: what the file really is, any flag
it finds and how it found it, and what could be done next. The point is to save time on the basic
stuff, so your time goes to the real puzzle. It also carries a few converters (the original idea
was images to PDF).

It is a first pass, not a solver. Anything that needs a secret key, a password or reverse
engineering is out of scope. For those, the tool's job is to rule out the easy tricks quickly.

**Long-term goal, not built yet:** link the files together. What one file reveals (a password, a
key, a hint) gets tried on the others, and the tool draws its own conclusions.

**What makes it different (2026-12-02, at Isaac's request):** CyberChef is a workbench: you pick
each operation yourself and feed it one piece of data at a time. flagscan is a first pass: it takes
whole files, several at once, digs out everything inside them (files in files, comments, pixel bits,
strings), checks every result against the flag prefix, and says what to try next. Its value is in
what a workbench doesn't do: reading file structure, following files inside files, running outside
tools, the next-move advice, and later, linking files together. Decoding stays good enough for the
basics; the long tail of encodings is CyberChef's job. Every new step is checked against this: does
it help find, dig out or link things, or is it a decoder CyberChef already has?

## 2. How we work

**Roles.** Isaac designs: what each step does, the names, how the output looks, the order.
Claude explains, builds exactly what was decided, tests it, and keeps this file up to date.

**The loop for every step:**

1. **Pick.** Isaac names the step, or says "next".
2. **Brief.** Claude explains the idea in plain words, points to how the old build did it, and lists
   the decisions that are Isaac's, each with a recommended default. Then Claude stops.
3. **Decide.** Isaac answers, or replaces the design with their own. No code is written before this.
4. **Build.** Claude builds only that step. From the Samples-and-tests step onward, every step
   comes with a sample file and a test.
5. **Prove.** Claude runs the whole test suite and shows the real output. Isaac runs the step's
   "done when" command, and can say in a sentence what the step does. If not, Claude explains again
   before we move on.
6. **Record.** Claude ticks the step and logs the decisions on the step's own branch
   (`step-<number>-<name>`), pushes it, and prepares a pull request. Isaac opens and merges it on
   GitHub. Merging is the sign-off.

**Rules:**

- One step at a time. Nothing is built ahead. Good ideas go to the Backlog (section 7).
- A step is done only when every test passes, including the old ones.
- The plan changes before the code does (see below).
- If Claude thinks a decision will cause trouble, it says so once, with the reason. Then it follows Isaac's call.
- A step should fit in one sitting. If it won't, split it.
- Isaac plays the CTFs. Claude doesn't solve challenges unless asked. A trick the tool missed becomes a Backlog line.
- Claude may edit this file without asking only to tick steps, log decisions already made, and add Backlog lines.

**Changing the plan.** Any step can be reordered, split, merged, dropped or rewritten. Isaac says
what should change. Claude updates this file first, notes it in the change log (section 10), and then
work continues. Three things keep changes cheap:

- **Only Phase 1 has a fixed order.** Every later phase depends on Phase 1 alone (exceptions are
  marked "needs"), so later phases can be done in any order, or skipped.
- **Detail is filled in late.** Phase 1 is detailed now. Later phases are one line per step and get
  their detail in the Brief when we reach them. Detailed plans for far-off steps go stale, so we
  don't write them early.
- **A step done early keeps its number.** A number is the step's place in the plan, not when it was
  built, and branches are merged in the order they were built. Steps 25 and 33 were built before
  22 to 24, so they merge as 20, 21, 25, 33, and main's gaps fill in later (Isaac's choice, 2026-11-27).

**End of each phase:** run the tool on a few real challenge files you've already played. Anything
it missed goes to the Backlog. Then the version number goes up.

## 3. How the tool is put together (proposed)

Each part has one job and a fixed shape. As long as the shapes stay the same, any part can be
changed or added to without touching the others. That is what makes upgrades safe.

```
flag prefix + files --> Target --> Engine --> Sequence (from config) --> Checks --> Findings --> Reporter
                                     ^                                                 |
                                     +---- new data found inside (files, decoded text) +
```

| Part | Its one job | What this makes easy later |
|---|---|---|
| **Target** | The thing being examined: its bytes, a name, and how we got to it. A file you passed in and a file found inside another file are both Targets | New kinds of input |
| **Check** | One trick per file in `checks/`. Takes a Target (plus the run's context: flag prefix, config, since Step 26 any passphrases typed with `--passphrase`, and since Step 26b what earlier checks found in the same scan), returns Findings. Doesn't print, doesn't write files, doesn't call other checks. May declare a title, its name in the progress report (since Step 33) | Adding a trick means adding one file |
| **Finding** | What a check reports: a flag, a note, a warning, a next action, new data to examine, a file to save without examining it (since Step 21), or a step: what one step of the scan did, shown as progress (since Step 33) | New output formats; following data inside data |
| **Sequence** | A list in the config file: which checks run for which kind of file, in what order, per profile (quick / full) | Changing the search order without touching code |
| **Engine** | The only loop. Takes Targets from a queue, runs their sequence, queues any new data, skips repeats, enforces limits. If a check crashes, it reports that and carries on | A broken new check can't break a scan |
| **Reporter** | Turns Findings into output, one block per file: a line for each step as it finishes (since Step 33), then the findings, then the next actions | Terminal now; JSON or HTML later |
| **Tool adapter** | The only place that runs outside programs (steghide, zsteg, Sleuth Kit). Knows whether a tool is installed and how to call it. If it's missing, the check reports "skipped" | Windows or WSL becomes one small file, and can change later |
| **Config** (`flagscan.toml`) | Next actions for each file type, sequences, limits. (The flag prefix comes from the command line) | Changing the advice or the search order is a text edit |
| **Samples + tests** | Every check has a sample file with a known flag, and a test that says "this sample must give this flag" | Every change is checked against everything built before |

What the config could look like (decided in Steps 3 and 7):

```toml
[next_actions]
png = ["Look at the chunks: pngcheck -v", "Check the pixel bits: zsteg -a", "Look for files inside: binwalk"]
jpg = ["Read the metadata: exiftool", "Try steghide with an empty passphrase"]

[sequence.png]
quick = ["file_type", "flag_search", "png_chunks"]
full  = ["file_type", "flag_search", "png_chunks", "png_size", "pixel_bits", "strings", "hidden_files"]
```

These are proposals. Steps 2 to 7 are where each one gets confirmed or changed.

## 4. Step 0: decisions before any code

| # | Decision | Options | Claude's recommendation | Isaac's choice |
|---|---|---|---|---|
| D1 | Where the tool runs | (a) Plain Python on Windows; outside Linux tools are optional and go through the adapter. (b) Everything inside WSL | (a). Nothing to install to start. The WSL question waits until Phase 6, where it only affects the adapter | Both (2026-11-26, Step 25): flagscan runs on Windows or in Ubuntu, and outside tools are looked for on the same system first, then inside WSL |
| D2 | Project and command name | `ctf-toolkit` and `python ctf.py`, or your own | Your call | Command: `flagscan.py` (2026-11-10). The folder stays `ctf-toolkit`. The GitHub repository is `file-flagscan` (renamed from `ctf-file-flagscan` on 2026-12-02) |
| D3 | Flag formats | Built into the config, or given each run | | Given on the command line each run, as the first input, prefix only: `hkcert26`, `academy`. No built-in list (2026-11-10) |
| D4 | Git | Commit after each finished step, or no git | Yes, local only. Each step becomes a point you can go back to | Yes, on GitHub (2026-11-10): repository `file-flagscan` (named `ctf-file-flagscan` until 2026-12-02), one branch and pull request per step, opened on the website |
| D5 | Order of phases | The default order below, or your own | Text decoding after Phase 1: other phases reuse it | Phase 1 first (2026-11-10). The order after that is open |
| D6 | Installs | Core needs only Python. Pillow only for image pixels, and optional | Keep the core install-free | Open. Phase 1 needs no installs |

Machine notes (checked 2026-11-10): Python 3.13.14 and git 2.56 are installed. Pillow is not.
WSL is present with no Linux distribution. steghide, Sleuth Kit and zsteg are not installed.
The terminal is Windows PowerShell 5.1 (PowerShell 7 is not installed). GitHub's `gh` tool is not installed;
`git push` signs in through Git Credential Manager, which opens a browser window.

Repository: https://github.com/IsaacCMJ/file-flagscan (private; named `ctf-file-flagscan` until 2026-12-02). Commits use Isaac's GitHub name and
GitHub's noreply address, set for this project only.

## 5. Steps

☐ not started · ◐ in progress · ☑ done

### Phase 1: Foundation (fixed order) → v0.1

#### ☑ Step 1: Skeleton and command line
- **Goal:** `python flagscan.py <flag prefix> <file> [more files]` runs, shows the prefix it understood, and lists each file with its size.
- **Decided (2026-11-10):** the command is `flagscan.py`. The flag format is typed as the prefix only (`hkcert26`). Wrong input gives an error plus the right way to type it, and nothing is scanned. Git: on GitHub, a branch and pull request per step.
- **Claude builds:** the folder layout, the entry script, argument handling, a README stub, `git init`.
- **Done when:** `python flagscan.py hkcert26 PLAN.md PROMPT.md` shows the prefix and both files with their sizes. Each kind of wrong input (nothing typed, the prefix left out, braces typed, a file that doesn't exist) gives an error that says what to type.
- **Idea to learn:** how a command-line program receives its arguments, and why PowerShell rejects `{...}` before the program even starts.

Proposed layout (yours to change in this step):

```
ctf-toolkit/
  PLAN.md  PROMPT.md  README.md
  flagscan.py     the command
  flagscan.toml   next actions, sequences, limits (arrives in Step 3)
  toolkit/        command line, Target and Finding, reporter, engine, tool adapter
    checks/       one file per check (arrives in Step 6)
  samples/        generated challenge files with known flags (arrives in Step 5)
  tests/          (arrives in Step 5)
```

#### ☑ Step 2: Target, Finding and the per-file report
- **Goal:** fix the two shapes everything else passes around, and print one report block per file.
- **Decided (2026-11-11):** the look is symbols (`[+]` flag, `[!]` warning, `[*]` note, `[~]` new data), in the order found, then the next actions as a numbered to-do list under `[>] Suggested next actions`. Five kinds of Finding: flag, note, warning, next action, new data. A Finding records six things: kind, message, check, where, how, data. Colour: flags green, warnings yellow, switched off when the output is piped or saved.
- **Claude builds:** the two small data classes (`toolkit/model.py`) and a terminal reporter (`toolkit/report.py`).
- **Done when:** scanning two files prints two separate blocks, each showing hand-made test findings the way you designed them. `--demo` adds one hand-made finding of each kind to every file.
- **Idea to learn:** keeping "finding things" separate from "showing things".
- **Notes:** `[~]` for new data was Claude's pick, since the previews didn't show one. A file that exists but can't be read gets a warning in its own block, and the other files are still scanned. No real checks exist yet, so without `--demo` each block carries one note saying so.

#### ☑ Step 3: File type and next actions
- **Goal:** for each file, say what it really is (from its first bytes, not its extension) and list what could be done next.
- **Decided (2026-11-11):** a small start: PNG, JPEG, zip, PDF and text; anything else is "unknown data". The signature table lives in the code (`toolkit/filetype.py`). The next actions live in `flagscan.toml`, each worded as what to do plus the command, with `{file}` replaced by the file's name.
- **Notes:** a file with no known signature counts as text when at least 95% of its first 4,096 bytes are readable characters. A missing or broken `flagscan.toml` stops the run with an error. More types are added as Isaac meets them.
- **Claude builds:** the type detector; `flagscan.toml` with a next-actions table; both shown in the file's report.
- **Done when:** a PNG, a JPEG, a zip and a text file each report their real type and their own next actions. A PNG renamed to `.txt` is still reported as a PNG. Editing a next action in the config changes the output with no code change.
- **Idea to learn:** magic bytes, and why the first bytes identify a file when the extension doesn't.

#### ☑ Step 4: Flag search
- **Goal:** search each file's raw bytes for flags that start with the prefix given on the command line.
- **Decided (2026-11-11, Claude's recommended choices while Isaac was away; change any of them):** inside the braces, 1 to 200 printable characters with no spaces and no braces. The prefix matches in upper or lower case. Each different flag is shown once per file as `[+]`, with the offset where it first appears.
- **Notes:** the search is on raw bytes only. A flag that is encoded, compressed or stored as UTF-16 is not found yet; those belong to later steps. A prefix also matches at the end of a longer word (`xacademy{...}` reports `academy{...}`).
- **Claude builds:** the matcher built from the command-line prefix; the search; flags in the report.
- **Done when:** a file containing `hkcert26{test_flag}` reports it when run with `hkcert26`, and reports nothing when run with `academy`.
- **Idea to learn:** regular expressions; why the search runs on bytes; the trade-off between missing flags and reporting fake ones.

#### ☑ Step 5: Samples and tests
- **Goal:** one command that proves everything still works.
- **Decided (2026-11-11, Claude's recommended choices while Isaac was away; change any of them):** Python's built-in `unittest`, so nothing is installed. The test command is `python -m unittest`, run from the project folder. Samples are made by `make_samples.py`, which lists each sample once together with what the tool must say about it; the tests read that same list. Sample flags use the prefix `sample`. The `samples/` folder is not kept in git, because the script rebuilds it.
- **Notes:** to add a sample, add one `Sample(...)` line to `make_samples.py`; the type and flag tests pick it up by themselves. `python make_samples.py` writes the files into `samples/` if you want to look at them or scan them by hand.
- **Claude builds:** `make_samples.py` (creates challenge files with known flags), the list of expected results, the test runner, and tests for everything built in Steps 1 to 4.
- **Done when:** the test command reports all passed. Breaking the flag search on purpose makes it fail.
- **Idea to learn:** regression tests, and why "it worked when I tried it" stops being enough once there are 20 checks.

#### ☑ Step 6: Check registry
- **Goal:** the plug-in system. Dropping a file into `checks/` adds a check. Nothing else is edited. File type and flag search become the first two checks.
- **Decided (2026-11-11, Claude's recommended choices while Isaac was away; change any of them):** a check declares its name, one line about what it looks for, the file types it applies to (none means any file), fast or slow, and what it needs installed. `python flagscan.py --list` shows every check.
- **Notes:** a check is a function that takes `(target, context)` and returns Findings. The context is new: it carries the flag prefix and the config, which checks need and a Target doesn't hold. `toolkit/filetype.py` keeps the signature table, because the engine in Step 7 needs the file type too. Until Step 7, every check runs on every file, in name order.
- **Claude builds:** the registry; moves the file type and flag search code into check files; the listing.
- **Done when:** the listing shows both checks. A throwaway third check file appears in it without editing any other file. Tests still pass.
- **Idea to learn:** why "add a file" scales and "edit the main loop" doesn't.

#### ☑ Step 7: Sequences and the engine
- **Goal:** the pre-programmed search sequence. The config says which checks run for which kind of file and in what order. The engine runs them and follows any new data they find.
- **Decided (2026-11-11, Claude's recommended choices while Isaac was away; change any of them):** two profiles, `quick` (used unless you say otherwise) and `full` (`--profile full`). Limits: follow data inside data 3 levels deep, and examine at most 200 things per file; both are in `flagscan.toml`. A check that crashes, or a name in the config that matches no check, shows as a `[!]` warning and the scan carries on. Whether a next action disappears once the tool can do it itself is left to the advisor in Step 8.
- **Notes:** the sequence is `[sequence.default]` in `flagscan.toml`; a file type can have its own lists under `[sequence.<type>]`. Both profiles hold the same two checks for now. A new check runs only once its name is in a sequence. Something found inside a file gets its own block with a `found inside:` line, and the summary counts only the files you passed in.
- **Claude builds:** the sequence section of the config; the engine (queue, repeat-skipping, limits, crash handling).
- **Done when:** swapping two checks in the config swaps their run order with no code change. A test check that returns "new data" gets that data scanned too. A test check that crashes shows a warning and the scan still finishes. Tests still pass.
- **Idea to learn:** queue-based search, and why skipping repeats and setting limits prevents endless loops.

#### ☑ Step 8: Next-move advisor
- **Goal:** logic that decides the right next move. After all the checks have run on a file, the advisor looks at everything found and decides which next actions to show, and in what order.
- **Decided (2026-11-11, Claude's recommended choices while Isaac was away; change any of them):** five first rules, applied in this order. `empty_file`: an empty file gets one fitting action. `flag_found`: when a flag was found, submitting it comes first, with a reminder that it may be a decoy. `specific_first`: advice a check gave because of what it saw goes above the general list for the file type. `no_repeats`: the same advice is shown once. `not_too_many`: at most 5 actions are shown (`actions` under `[limits]` in `flagscan.toml`).
- **Notes:** the rules live in `toolkit/advisor.py`, one function each, and `--list` shows them. "Drop advice the tool already carried out" is not built: no check does any of the advised things yet, so there is nothing for it to drop. It becomes worth adding with the first check that does (strings, chunks, hidden files).
- **Claude builds:** the advisor, with each rule as one small Python function so rules can be added as we go.
- **Done when:** an empty file no longer gets advice that needs content. Each rule has a sample that shows it firing. Tests still pass.
- **Idea to learn:** rules that reason over findings, and why the per-type list stays as the fallback.
- **Also, from now on:** every check may return its own next actions that fit what it saw. That is the other half of the logic, and it grows with each check.

After Step 8 the tool is small but complete: for each file it gives the real type, any flag in plain
sight, and next actions chosen by logic. Every later step is "add a check and its sample", plus any
rules that go with it.

### Phase 2: Text decoding → v0.2

The command takes files only for now. How pasted text gets in is decided at the start of this phase.

| | Step | Goal | Your main decisions | Done when |
|---|---|---|---|---|
| ☑ | 9. Single decoders | Decode one layer: base64, hex, binary, decimal... | Which encodings; how strict each one is | Each one-layer sample gives its flag |
| ☑ | 10. Decoder chains | Handle stacked layers (base64 of hex of...) | Longest chain; what counts as garbage; chains through the engine's queue, or a search inside one check | A 3-layer sample is solved and the output shows the path |
| ☑ | 11. Brute decoders | Caesar/ROT13, ROT47, Atbash, reverse | Which ones; the rule that stops them multiplying | A ROT13 + base64 sample is solved. Random text gives no flag |
| ☑ | 12. XOR | Single-byte keys; short repeating keys from the known flag start | How much proof before a key is trusted | XOR samples are solved. Noise samples give no fake flags |
| ☑ | 13. Readable results | With no flag, show the most English-looking results | How to score; how many to show | Morse and ROT13-sentence samples show the right text first |

- **Step 9 decided (2026-11-11, Claude's recommended choices while Isaac was away; change any of them):** pasted text gets in through a new option, `--text '...'`, which works with or without files. Encodings: base64 (normal and URL-safe, missing `=` padding accepted), base32, hex (also `0x41`, `41 42`, `41:42`), binary in groups of eight, decimal and octal character codes, URL percent-encoding, and morse. Every decoder is strict: it refuses input that isn't its kind, and nothing shorter than 8 characters is tried. The tool tries the whole text, each line, and each long unbroken word, because encoded text usually sits inside ordinary writing.
  **Notes:** the decoders live in `toolkit/decoding.py`, one function each with `@decoder("name")` on it. The check is `decode` and runs on text only; the engine now skips a check for file types it doesn't declare, so one sequence list serves every file. This step decodes one layer; stacked layers are Step 10.

- **Step 10 decided (2026-11-11, Claude's recommended choices while Isaac was away; change any of them):** chains are a search inside the `decode` check, not something passed through the engine's queue. The longest chain is 6 decodings (`chain` under `[limits]` in `flagscan.toml`). A result that is less than 90% readable characters is garbage: it is still checked for a flag, but nothing is decoded on top of it. One search stops after 5,000 decoded results.
  **Notes:** the search goes level by level, so the shortest chain that reaches a flag is the one reported, and the report shows it (`via base32 -> base64 -> hex`). The engine's queue stays for files found inside files; using it for every decoding step would print one report block per intermediate result.

- **Step 11 decided (2026-11-11, Claude's recommended choices while Isaac was away; change any of them):** the brute decoders are Caesar with all 25 shifts (shown as `rot1` to `rot25`, so `rot13` is the usual one), ROT47, Atbash and reverse. The rule that stops them multiplying: a rotation (Caesar, ROT47, Atbash) is never tried straight after another rotation. Reverse may come anywhere. Brute decoders only run on readable text of up to 20,000 characters.
  **Notes:** a Caesar shift of 3 is reported as `rot23`, the shift that undoes it. Atbash followed by rot13 needs two rotations in a row, so it is deliberately not found. With a short prefix such as `ctf`, a Caesar shift can turn three unrelated letters before a `{` into the prefix and report a fake flag; a longer prefix makes that very unlikely.

- **Step 12 decided (2026-11-11, by Isaac):** both XOR methods: every single-byte key is tried, and a repeating key is worked out from the flag's known start. A repeating key is trusted once it has been seen repeating for 1 byte. XOR is tried on bytes that come out of hex or base64 decoding, and on whole files of up to 64 KB. XOR is allowed after a letter-rotation step.
  **Notes:** Claude recommended 2 bytes of proof and skipping XOR after a rotation, because that pairing produced a believable fake flag in the old build; Isaac chose otherwise, so an occasional wrong flag from XOR is expected. The report always shows the key and the path (`via base64 -> xor key 'KEY'`) so each one can be judged. With 1 byte of proof, the longest key found is one byte shorter than the known start: 6 for `sample{`, 7 for `academy{`, 8 for `hkcert26{`. The repeating-key method only works when the data starts with the flag. Each search tries XOR on at most 60 results, nearest first. Worst case measured: a 60 KB text of 1,000 random base64 lines takes about 6.5 seconds. The whole-file check is `xor_file` and runs on text and unknown data.

- **Step 13 decided (2026-11-11, by Isaac):** a decoded result counts as readable by two signals added together: how English-like its letters are, and what share of it is made of common words. The best 5 are shown for each file (`readable` under `[limits]` in `flagscan.toml`). They are always shown, even when the file also gave a flag. Each one is a `[*]` note that starts with `readable:` and has its path underneath.
  **Notes:** a result needs a quarter of its letters in common words to count at all; that is what keeps out wrong Caesar shifts and English written backwards. There are two word lists in `toolkit/decoding.py`: `COMMON_WORDS` for everyday English and `CTF_WORDS` for CTF vocabulary (flag, key, cipher, decrypt, xor...). Both count. Words written with look-alike digits and symbols are read as letters first (0 as o, 1 as i or l, 3 as e, 4 as a, 5 as s, 7 as t, 8 as b, @ as a, $ as s, ! as i), so `th3 p@ssw0rd 1s h1dd3n` counts; this applies only inside words of 3 or more characters that hold a real letter, so plain numbers stay numbers. A result needs at least two known words. A message made only of unlisted words won't be shown, so when a hint is missed, add its key words to `CTF_WORDS`. A result that contains a flag is reported as the flag, not also as a readable message. A longer chain costs a little score, so a direct decoding ranks above a coincidence several layers deep.

### Phase 3: File basics → v0.3

| | Step | Goal | Your main decisions | Done when |
|---|---|---|---|---|
| ☑ | 14. File type, deeper | Call out wrong extensions; recognise and repair broken headers; more types | Repair broken headers or only report | A PNG named `.txt` gets a wrong-extension warning. A PNG with a damaged header is still recognised |
| ☑ | 15. Strings | Pull out readable text (plain and UTF-16); send encoded-looking pieces to the decoders (better after Phase 2) | Shortest string kept; what "encoded-looking" means | A base64 flag inside a binary file is found |
| ☑ | 16. Hidden files | Files inside files, and data after a file's end | Which signatures to trust; keep in memory or save to disk | A zip stuck on the end of a PNG gives its flag |
| ☑ | 17. Archives | Open zip, gzip and tar in memory and scan what's inside | Depth and size limits; what to say about password-protected files | A zip in a tar in a gzip gives its flag |

- **Step 14 decided (2026-11-11, by Isaac):** a broken header is reported, repaired, and the repaired copy is saved beside the original as `<name>.repaired.png` or `.jpg`; the copy is also scanned as its own block. Twelve more file types are recognised: GIF, BMP, gzip, bzip2, 7-Zip, RAR, tar, Linux programs (ELF), Windows programs, WAV, MP3, network captures and SQLite, each with its own next actions in `flagscan.toml`. A wrong extension gets a `[!]` warning plus a next action to make a correctly named copy.
  **Notes:** this is the first step where the tool writes a file. Checks still never write: a check hands back the data with a file name (the new `save_as` on a Finding), and the command line does the saving and adds a `saved:` note. A broken PNG is recognised by `IHDR` at byte 12, a broken JPEG by `JFIF` or `Exif` at byte 6. Short signatures need a second piece of evidence, so text that starts with `BM` or `MZ` is still text. An extension the tool doesn't know (`.dat`, `.bin`) never triggers a warning. Saving overwrites an older repaired copy of the same name.

- **Step 15 decided (2026-11-11, by Isaac):** a string is a run of 6 or more readable characters, plain or UTF-16. Every string goes through the full decoder search (Caesar and XOR included). The report shows a count line, then up to 8 strings that mention a CTF word (flag, password, passphrase, secret, hidden, hint, clue, or `key` as a word of its own), each with its position. The advice to run `strings` is dropped once the tool has done it, by a new next-move rule, `already_done`.
  **Notes:** sending every string through the decoders is slow: 3 to 15 milliseconds per string, so about 40 seconds for 2,000 strings. Claude added a limit for that reason: `strings` under `[limits]` in `flagscan.toml`, 500 by default, with a `[!]` warning when a file has more. A flag stored as UTF-16 is reported `via utf-16`. A decoded piece that is part of a flag already found is not also listed as a readable message. The check skips text files, which the `decode` check handles. `already_done` is the rule left unbuilt in Step 8; its table `ALREADY_DONE_BY` in `toolkit/advisor.py` gets a line whenever a new check carries out something the per-type advice still suggests. The engine now records which checks ran on each target so the rule can tell.

- **Step 16 decided (2026-11-11, by Isaac):** inside a file, only distinctive signatures of 4 bytes or more count: PNG, JPEG, GIF, PDF, zip, gzip, 7-Zip, RAR, ELF and SQLite. A file that is found is reported and scanned in memory as its own block; nothing is saved to disk. Data after the end is looked for in PNG, JPEG, PDF and zip files.
  **Notes:** **the PDF check can give false alarms**, because a PDF that was edited and re-saved can carry harmless data after its last `%%EOF`. Isaac chose to include it knowing that, and it may be changed or dropped later; it is one line, `"pdf": pdf_end`, in `END_FINDERS` in `toolkit/checks/hidden_files.py`. A file found inside is cut from its signature to the end of the outer file, and is not searched for hidden files again, since the outer scan already covered those bytes; without that, one file with several signatures would be reported over and over. Archives (zip, gzip, tar and the rest) are not searched for signatures, because every member of a zip starts with one; opening them is Step 17. Padding of zero bytes after an end marker is ignored. At most 20 files inside are followed (`hidden` under `[limits]`). The summary now counts each different flag once, because the same flag can show in the outer file's block and in the hidden file's block. A PDF with ordinary pictures in it will report JPEGs inside, which is true but not suspicious.

- **Step 17 decided (2026-11-14, by Isaac):** the tool opens zip, gzip, bzip2, xz and tar archives in memory; all five are built into Python. Files inside files are followed 10 levels deep (`depth` under `[limits]`). No single file larger than 50 MB is unpacked (`unpack_mb`). A password-protected zip has its file names listed and gets advice to look for the password elsewhere; nothing is guessed.
  **Notes:** every file inside an archive goes back to the engine and gets every check, so a zip in a tar in a gzip is opened level by level, and a zip stuck on the end of a PNG (Step 16) now gives up its flag. 7-Zip and RAR are recognised but not opened; they need outside programs, so they wait for Phase 6. A zip's comment is shown as a note. A damaged archive is a warning, not a crash. A gzip, bzip2 or xz file holds one file, named by dropping the last extension (`flag.txt.gz` gives `flag.txt`; `x.tgz` gives `x.tar`). Advice to list or unpack an archive is dropped once the tool has done it. A tar holds its files uncompressed, so text in it can be reported twice: by the tar's own strings check and by the file inside. The cap on 200 items per scan still applies, so an archive with hundreds of files stops with a warning; raise `targets` for those.

### Phase 4: PNG → v0.4

| | Step | Goal | Your main decisions | Done when |
|---|---|---|---|---|
| ☑ | 18. Chunks | List chunks, read text chunks, verify checksums, spot data after the end | What to print and what to keep quiet | A text-chunk sample gives its flag. An edited chunk is reported |
| ☑ | 19. Edited size | Recover the real width and height from the checksum; write a repaired copy | Where repaired files go | A cropped-height sample reports its real size |
| ☑ | 20. Pixel bits as bytes | Read the lowest bit of each colour value (needs Pillow) | Which channels and orders | The LSB sample gives its flag. Without Pillow the check says "skipped" |
| ☑ | 21. Bit planes as pictures | Save each bit plane as an image you can look at (needs Pillow) | Which planes; output folder | Text drawn into one plane is readable in the exported image |
| ☑ | 22. Wider pixel scan | More bits and orders, zsteg-style | Build it, or wrap zsteg (wrapping needs Step 25) | A sample hidden in bit 2, BGR order is found |

- **Step 18 decided (2026-11-15, by Isaac):** a PNG gets one summary line with its size and chunks (`16 x 16 pixels, chunks: IHDR, IDAT x3, IEND`), then only what is odd. Text chunks (tEXt, zTXt, iTXt) are shown as `text chunk <keyword>: <text>` and run through the decoder search. A chunk whose name PNG doesn't define gets a warning, and its contents are scanned as their own block.
  **Notes:** a chunk whose checksum doesn't match is reported as edited by hand; on the IHDR chunk that means the width or height was probably changed, which Step 19 will recover. A PNG whose chunks can't be followed gets a `cut short or damaged` warning. A flag in a compressed text chunk (zTXt) is reported `via compressed text`, since the plain flag search can't see it. Claude made three additions: the `pngcheck` advice is dropped once the tool has walked the chunks; when two checks reach the same flag or note in one file (a PNG comment is also a readable string), it is shown once, from the check listed first in the sequence; and the decoder search is now one shared function, `decode_findings`, that any check can call for text it has dug out. Data after the end of a PNG was already covered in Step 16.

- **Step 19 decided (2026-11-17, by Isaac):** the repaired PNG is saved beside the original as `<name>.fixed_size.png`, the same way Step 14 saves a repaired header. The search tries every height up to 10,000 with the width kept, then every width up to 10,000 with the height kept. When no size fits the checksum, the tool only reports it.
  **Notes:** the repaired copy is also scanned as its own block, so the chunk check confirms its checksum now fits. A PNG where both the width and the height were changed is not repaired; that would need millions of tries. When no size fits, the checksum itself was probably overwritten, and the tool suggests trying heights by hand (the height is the 4 bytes at offset 0x14). Step 18's "fix the size by hand" advice is dropped once the tool has repaired the file: the `already_done` rule now also drops advice from another check, not only the per-type list, and a check's own advice is never dropped by its own entry.

- **Step 20 decided (2026-11-21, by Isaac):** pixels are read with Pillow, which Claude installed into Isaac's Python (`python -m pip install --user pillow`, version 13.0.0). Readings: red, green and blue together, then each alone, plus alpha alone and red-green-blue-alpha when the picture has transparency; each in both bit orders (MSB-first and LSB-first). So a normal picture gets 8 readings and one with transparency 12. Besides flags, a reading that starts with a file signature hands that file on to be scanned, and one that starts with readable text is shown and run through the decoders.
  **Notes:** the check is `pixel_bits` and runs on PNG and BMP; JPEG compression wipes the last bits, so JPEGs are left out. It reads at most the first 3,000,000 colour values (`pixel_values` under `[limits]`), about 1,000 x 1,000 pixels, which takes about 0.14 seconds. Text is only shown when the hidden bytes start with at least 12 readable characters in a row, at least 75% of them letters, digits or spaces, and not just the flag again. The 75% rule was added after a test run: reading only the red values of a picture that really holds a message picks every third bit of that message, which is far from random and once came out as the junk `!U[sB9s;:5|f`. A hidden file is cut at its own end when its format says where (PNG, JPEG, PDF, zip), so the noise after it isn't reported as extra data. A PNG whose IHDR checksum is wrong is read on the repaired copy from Step 19; Pillow refuses to open the original. If no size fits the checksum, the checksum is put right in memory so the visible part can still be read. Grey pictures get readings of their one grey channel. Palette pictures are read by their colours, not by their palette numbers. Without Pillow the check says it was skipped and how to install it; samples and tests that need Pillow are marked `needs="Pillow"` and skipped on a machine without it, so the suite passes there (11 tests skipped). The `zsteg -a` advice stays, because zsteg tries many more combinations (other bits, column order), which is Step 22.

- **Step 21 decided (2026-11-26, by Isaac):** all 8 bit planes of every channel are saved: 24 pictures for red, green and blue, 32 with alpha, 8 for a grey picture. They are saved for every PNG and BMP, in a folder `<name>_planes` beside the scanned file, named like `red_bit0.png`. The tool points out any low plane (bits 0 to 2) that looks drawn on, with a `[!]` warning and advice naming the file to open. Saved planes are handed back with a new sixth kind of Finding, "saved file", which the command line writes but nothing examines; the report shows one line per folder (`saved 24 pictures in chall_planes`).
  **Notes:** the check is `bit_planes`. A plane is pointed out when at least 85% of neighbouring pixels agree (static is about 50%) and either it is at least 20 points smoother than the plane above it, the opposite of a normal picture, or every plane above it is one solid colour. Claude tightened the second test while building: "the plane above is one solid colour" alone flagged flat two-colour pictures, so it now needs every plane above to be solid, which catches a drawing in the alpha channel of an opaque picture. Tested without false alarms on a flat two-colour picture, a smooth gradient, a grainy photo-like gradient, the same after JPEG compression, and pictures with bytes hidden in their last bits. Planes of pictures smaller than 256 pixels are scaled up (the 64 x 24 sample by 11x); pictures over 16 million pixels are drawn from their top rows (`plane_pixels` under `[limits]`). A 1000 x 1000 picture takes about 0.33 seconds and writes about 3 MB of planes; saving overwrites an older folder of the same name, and `a.png` and `a.bmp` in one folder would share `a_planes`. A PNG whose size was edited gets its planes from the repaired copy. The samples draw the word FLAG with a 5 x 7 pixel font in `make_samples.py`, so they need no Pillow to build; the test shrinks the saved plane back and compares it with the drawing. Without Pillow the check says it was skipped (22 tests are skipped in all, in WSL too). The "saved file" kind was committed on its own first, since it changes one of the basic shapes.

- **Step 22 decided (2026-11-28, by Isaac):** the wider pixel scan is built into flagscan, not wrapped; wrapping zsteg stays in Step 27. It reads the lowest 1, 2, 3 and 4 bits of each colour value, the highest of them first (zsteg's b1 to b4), so "bit 2" in the done-when means the lowest 2 bits. Every channel order is read: each channel alone, all 6 orders of red, green and blue, and with transparency all 24 orders of red, green, blue and alpha, each packed both ways. Every scan reads rows from the top-left; `--profile full` also reads the 7 other directions (rows and columns from each corner).
  **Notes:** two new checks, `pixel_bits_wide` ("Wider pixel scan", in every scan) and `pixel_directions` ("Pixel directions", in the full profile's sequence only); Step 20's `pixel_bits` is unchanged, and the wider scan leaves out the readings Step 20 already makes. A picture gets 64 more readings in every scan (260 with transparency) and 504 more with `--profile full` (1,904). Readings are named in Step 20's style, `pixel bits (lowest 2 bits, BGR, MSB-first)`, with the direction added in the other directions (`..., columns from the top-left`). Claude's additions while building: text at the start of a reading is shown only when it reads as language, or when the decoders turn it into a new flag or readable text, because a real message read in another channel order comes out shuffled (`aspmelf{uo_ribsta_plahf_rits`) and is still mostly letters, so Step 20's 75% rule let ten such lines through on one sample; in the other directions, a result that only reads once reversed is left out, because rows from the right read `the password` as `drowssap eht`. Bits are packed into bytes with lookup tables a column of values at a time (`pack_bits`), tested against the plain bit-by-bit way for every shape. "Every order that includes alpha" was read as alpha alone plus all 24 orders of the four channels. Time on a 1000 x 1000 picture (the most the `pixel_values` limit reads): every scan adds 1.9 s for RGB and 7.4 s for RGBA on Windows (0.4 s and 1.4 s in WSL); `--profile full` adds 14 s and 51 s more (2.5 s and 10.6 s in WSL). Most of the RGBA time is the 24 orders of the four channels, and Windows' Python is about 5 times slower than WSL's here. A BMP hidden in its own byte order (bottom row first) is only read with `--profile full`. Samples now say which profile finds their flags (`profile="full"`: a quick scan must find nothing), and the suite also scans every sample with `--profile full`. Pillow 12.1.1 is now installed in WSL, so WSL runs every test. When comparing with zsteg: by its code, zsteg's `lsb` label packs the first bit as the byte's top bit, which this tool calls MSB-first. The `zsteg -a` advice stays.

### Phase 5: JPEG and metadata → v0.5

| | Step | Goal | Your main decisions | Done when |
|---|---|---|---|---|
| ☑ | 23. JPEG structure | Comments; data after the end marker | What to print | Comment and after-end samples give their flags |
| ☑ | 24. Metadata | EXIF fields; a notice when GPS data is present | Pillow, or exiftool (needs Step 25) | The EXIF sample gives its flag |

- **Step 23 decided (2026-12-02, by Isaac):** a new check, `jpeg_segments` ("JPEG segments"), the JPEG twin of the PNG chunks check. Every JPEG gets one summary line (`640 x 480 pixels, baseline, segments: APP0 JFIF, COM x2, DQT, SOF0, SOS, EOI`), then every comment, shown and run through the decoders (`found in: JPEG comment`), then any problem: a damaged structure, a segment cut short, or no end marker. An APP segment whose name the tool doesn't know gets a note, and its contents are scanned as their own block. A picture after the end marker that a phone's MPF index lists, exactly where and as big as the index says, gets a note instead of the warning and is scanned as its own JPEG; anything else after the end still warns.
  **Notes:** earlier steps had already met the plan's done-when: a flag in a comment was found (plain by the flag search, base64 by the strings check), and so was a flag after the end marker (hidden files, Step 16). Step 23 shows comments as comments, shows the structure, and stops the false alarm on phone photos. Known APP names: JFIF, JFXX, Exif, XMP (and its extension), ICC_PROFILE, MPF, FlashPix, Ducky, Photoshop 3.0 and Adobe. The MPF index is read like EXIF (a TIFF header and tagged entries, in either byte order); an index that points outside the file is ignored, and the first picture that isn't exactly where the index says ends the trust. MPF pictures get a full scan of their own, hidden files included, so a thumbnail inside one reads as a thumbnail. Claude's additions: the `binwalk -e` advice now comes only when something suspicious was found, not for a lone thumbnail or MPF picture; the copy of an unknown APP segment skips the hidden-files check, since the outer file's already covered those bytes; and `photo.jpg` (Step 3's sample, a JPEG start plus random bytes) is now rightly called damaged, so the old test that wanted no warning at all on it checks only for a wrong-extension warning. Tried on JPEGs a real encoder wrote (Pillow: baseline, progressive with 10 scans, restart markers, a comment): no false problems. A progressive JPEG's summary line lists every scan (`SOS, DHT, SOS, ...`): long, but accurate. Not in this step: EXIF fields and GPS (Step 24), and the lowered-height trick (Backlog).

- **Step 24 decided (2026-12-02, by Isaac):** the tool reads EXIF with a small reader of its own (`toolkit/exif.py`), so nothing needs installing. Every EXIF field is shown by name (`EXIF Artist: Kt5`), from IFD0, the Exif and GPS directories, the interoperability directory and the thumbnail's (IFD1), after one summary line (`EXIF: 11 fields, little-endian; camera Canon EOS 5D; taken 2024:05:01 10:12:33`). Every text value goes through the decoders (`found in: EXIF ImageDescription, via base64`). A GPS position is worked out in plain degrees, with its altitude and GPS time, and a next action gives a map link. XMP's fields are shown by name too (`XMP dc:creator: Kt5`) and decoded.
  **Notes:** the check is `metadata` ("Metadata") and runs on JPEG and PNG. EXIF is found in a JPEG's APP1 Exif segment or a PNG's eXIf chunk; XMP in a JPEG's APP1 XMP segment, a PNG's text chunk `XML:com.adobe.xmp`, or the EXIF's own XMLPacket field. Both byte orders are read. Text values: plain text, Windows' XP fields (UTF-16), and UserComment and two GPS fields, which start with 8 bytes naming their character set. Numbers are shown readably (`ExposureTime: 1/120`, `FNumber: 1.8`, `GPSLatitude: 22° 16' 45.6"`), raw bytes as text when readable and as hex otherwise; a maker note is only sized, since every camera maker has its own format (exiftool reads those). A damaged entry is skipped with a note saying what couldn't be read, and directories that loop are read once. XMP holding a DTD or entities is refused: XMP never needs them, and entities can expand into something huge. Claude recommended showing only text fields, dates, camera and GPS; Isaac chose every field, so a phone photo's block gets 40 to 80 lines. A test checks the reader against Pillow's own reading of the same EXIF. Earlier checks already found flags in EXIF (plain by the flag search, base64 by strings, even in UTF-16), so the plan's done-when held before this step; what's new is the field names, short values (strings skips anything under 6 characters, so a 3-letter hint stayed hidden) and the GPS position. Found while building: base64 of any flag starting `sample{e` gives a second, fake flag through Step 12's 1-byte XOR proof, so that sample's flag is `sample{in_the_description}`. Not in this step (Backlog): IPTC, extended XMP, and EXIF in other formats. The exiftool advice stays.

- **v0.5 review fixes 1 to 11 built (2026-12-03, on `fix-v0.5-review`; each decision is in section 9):** the four segment walks (jpeg_segments, metadata, and the end, thumbnail and MPF finders in hidden_files) are now one, `walk` in `toolkit/jpeg.py`, which steps over fill bytes and junk; the table of known APP segments moved there with it. The metadata check shares one decoding budget over all values, survives fields of any type, reads XMP values kept in attributes, nested structures and zero-padded packets, and says "couldn't be read" instead of "no EXIF or XMP". A big text (1 MB or more) stops choosing pieces early.
  **Notes:** measured back to back against Step 24: rockyou.txt in WSL went from 63.5 s and 58.2 s to 30.8 s and 30.1 s (quicker than v0.4 before the review), and 1,200 XMP fields from 25 s to 9 s (500 of the 1,200 values decoded, with a step line saying so). New samples, one per fix: `exif_odd_gps.jpg`, `photoshop_thumbs.jpg`, `xmp_history.jpg` (also zero-padded), `jpeg_junk.jpg`, `jpeg_fill.jpg` and `jpeg_device_apps.jpg`; 43 tests in `tests/test_review_v05.py`, 369 in the suite, passing on Windows, without Pillow (39 skipped) and in WSL. The review's fuzz script ran 18,000 calls on broken JPEGs and PNGs with no crash and no call over 2 s. Two Step 23 tests changed: 2 stray bytes after the JFIF header are now junk that's stepped over, not damage, and the unknown-APP note carries its offset. Found while building: two patches of junk swallowed the segment between them (handled, see section 9); XMP written in UTF-16 shows its field names as full addresses (Improvements); and chance fake flags through XOR, twice: a test flag starting `sample{e` gave the known one (so the test uses `sample{decoded_first}`), and the junk sample's first flag, `sample{between_segments}`, gave `sample{f_}` through rot9, base64 and a 6-byte XOR key taken from the flag's start (so the sample uses `sample{skipped_by_viewers}`). Guessed flags like these are what the Backlog's confidence mark (sure / maybe) is for. Numbered thumbnails follow file order, so when Photoshop's segment comes first, its thumbnail is `<name>.thumbnail.jpg`.

### Phase 6: Outside tools → v0.6

| | Step | Goal | Your main decisions | Done when |
|---|---|---|---|---|
| ☑ | 25. Tool adapter | One place that finds and runs outside programs; a way to list what's installed | D1 again: native Windows builds, or WSL | The listing shows each tool as found or missing. A missing tool never crashes a scan |
| ☑ | 26. steghide | Try an empty passphrase, then passphrases you type with `--passphrase` (needs Step 25) | Which files; a passphrase option; what to call the hidden file | The steghide sample gives its flag. Without steghide: "skipped" |
| ☑ | 26b. Passphrases found in the scan | steghide also tries passphrases that earlier checks found in the same scan (needs Step 26). This changes what the engine hands a check, one of the shapes in section 3, so it is a step of its own | Where candidates come from; how checks hand them on | A steghide sample whose passphrase is written somewhere else in the same scan gives its flag |
| ☑ | 27. exiftool and binwalk | Wrap the two tools already installed in WSL: exiftool (metadata of almost any file) and binwalk (files inside files, by hundreds of signatures) (needs Step 25) | Which tools; when both a built check and a wrapped tool exist, which runs; how often they run; what binwalk's finds become | Each wrapped tool's results show up as findings |
| ☐ | 27b. zsteg and pngcheck | Wrap the other two PNG tools, once Isaac has installed them in WSL (`sudo apt install pngcheck`; `sudo apt install ruby`, then `sudo gem install zsteg`). Split from Step 27 on 2026-12-06 (needs Step 27) | What each adds beyond Steps 18 to 22; when they run | Each wrapped tool's results show up as findings |
| ◐ | 28. Disk images | Sleuth Kit: partitions, file list, export files (deleted too), scan each (needs Step 25) | Count and size limits; which filesystems to test | A disk image with a deleted file gives its flag |
| ☐ | 28b. Disk images without the manual work | Isaac's idea of 2026-12-03 (it was a Backlog line): a timeline that points out the events that don't fit, shell history (`.ash_history`, `.bash_history`) and system logs (`/var/log/messages`) shown without being asked, and what `$OrphanFiles` holds. Split from Step 28 on 2026-12-07 (needs Step 28) | What counts as an event that doesn't fit; which history and log files, and how much of each to show | A disk image's shell history is shown in its report, and a file changed apart from the rest is pointed out |
| ☐ | 29. Network captures | Wireshark's command-line tool, tshark: rebuild each conversation in a pcap or pcapng, pull out the files that were transferred, and scan each (needs Step 25) | Which kinds of traffic to rebuild first (web, FTP, plain TCP); count and size limits | A capture where a file was sent over the network gives the flag inside that file. A flag split across packets is found. Without tshark: "skipped" |

Samples that need an outside tool to create (a steghide JPEG, a disk image, a network capture) are made once and stored.

Network captures are already recognised (Step 14), and the flag search and strings checks already run on a capture's raw bytes, so a flag sent as plain text is found today. Step 29 is for what that misses: flags split across packets, files sent over the network, and compressed traffic.

Step 30 (CyberChef) moved to the Improvements list (section 8) on 2026-12-02; the other numbers stay as they are.

- **Step 25 decided (2026-11-26, by Isaac):** D1 is settled: outside tools are looked for on the same system first, then, on Windows, inside WSL (Ubuntu), so flagscan works whether it is started on Windows or in Ubuntu. Installed tools are shown both by `python flagscan.py --tools` and on a `tools:` line at the top of every scan. The adapter knows all eight tools the plan names (steghide, stegseek, zsteg, pngcheck, exiftool, binwalk, tshark, node), each still getting its own check in its own step. One outside program may run for at most 2 minutes (`tool_seconds` under `[limits]`).
  **Notes:** the adapter is `toolkit/tools.py`; no check uses it yet, steghide (Step 26) will be the first. A program runs inside a fresh temporary folder that holds the data as files (flagscan itself keeps everything in memory), is started with a list of arguments and never through a shell (tested with spaces, quotes, `;`, `$HOME` and `x.jpg; rm -rf ~`, which all arrive as plain text), and the folder is deleted afterwards. New files the program writes come back to the check. Inside WSL, Linux's own `timeout` stops a program that runs too long, with Python's limit as a backstop. Each call into WSL costs about 0.3 seconds, so all tools are looked for in one call, once per run; on Windows every scan now starts with that call. A missing tool gives the check a "skipped" note with the install command, which is for Ubuntu (zsteg comes through Ruby's gem; Ubuntu's Node.js is 22, too old for CyberChef). Found on 2026-11-26: steghide and exiftool, in WSL Ubuntu. Tests that run real tools are skipped where steghide and exiftool aren't installed.

- **Step 26 decided (2026-12-03, by Isaac):** steghide tries an empty passphrase, then each passphrase typed with the new `--passphrase` option (give it again for more), in the order typed and each once, and stops at the first one that works. It runs on JPEG, BMP and WAV files in every scan, files found inside other files included. A file that comes out gets a `[!]` warning with its stored name and size (`steghide: a hidden file "note.txt" (41 bytes) came out with an empty passphrase`), is scanned as its own block, and is saved beside the picture as `<name>.steghide.<its stored name>`. Passphrases found elsewhere in the same scan are Step 26b.
  **Notes:** the check is `steghide` ("Steghide"), the first to use Step 25's adapter. steghide gives the same answer for a wrong passphrase and for a file with nothing hidden, so when nothing comes out the step line says just that (`nothing came out with 3 passphrases (empty, "sunset", "old pier")`), and a next action suggests scanning again with a passphrase from the challenge; it replaces the general "Try steghide" advice, which `already_done` now drops. A file steghide can't read gets a note in steghide's own words: Step 3's `photo.jpg` (a JPEG start plus random bytes) gives `Unsupported marker type 0x7d`, and 32-bit BMPs aren't supported. One try costs about 0.33 s from Windows (about 0.5 s while the test suite runs) and about 5 ms inside WSL; a file that comes out costs one more run, for its stored name. Samples: `steghide_empty.jpg`, `steghide_passphrase.jpg` (passphrase `old pier`), `steghide_bitmap.bmp` and `steghide_sound.wav`, made once with steghide and kept in `stored_samples/` (`python make_samples.py --steghide` makes them again); the JPEG cover comes from Pillow, because the hand-made JPEG skeletons hold no real picture data for steghide. 25 tests in `tests/test_steghide.py`: most stand in a fake steghide, so they give the same answer anywhere, and 4 run the real one (skipped where it isn't installed). 395 tests in the suite, passing on Windows, without Pillow (39 skipped) and in WSL. The suite ran steghide 295 times, only 43 of them different, which took the Windows suite from 112 s to 276 s; the test helpers now remember steghide's answers (section 9), and it takes 103 s. Tried by hand: a passphrase with non-English letters (`café 海`), set inside WSL, comes out from Windows; quotes, `;` and `$HOME` reach steghide as typed. A console that can't show such letters prints them as `?`, as for any other text.

- **Step 26b decided (2026-12-04, by Isaac):** steghide also tries the passphrases the scan has already found in the same picture. Clues are **every short text** (40 characters or fewer): every comment, every readable decoded message, every string, every short metadata value, and the value pulled out of a labelled line like "the passphrase is sunset". A **new check lists them** (no working check changes); steghide reads its list and tries each. Clues reach only the picture they were **found in, before it was tried** (a clue in another file, or found after the picture, is in the Backlog). At most **20 per picture**.
  **Notes:** the new check is `passphrase_clues` ("Passphrase clues"), placed just before `steghide` in both profiles. It never parses the file: it reads what earlier checks on the same picture reported (the engine hands each check that list in its context's `found`, the shape change committed on its own) and copies out the short texts, listing each as a `[*] possible passphrase: "..."` note that names where it came from. steghide reads those notes back and tries each clue after the empty and typed ones, stopping at the first that works; a match says which clue it was (`came out with "old pier", a clue from the comment`), and when nothing comes out the clues are counted (`nothing came out with 4 passphrases (empty, "typed", 2 clues from the file)`). Order tried: labelled values first, then places a person usually writes (a comment, a title, EXIF Artist and the like), then everywhere else; duplicates are listed once. A clue is tried exactly as written, with only wrapping quotes and a trailing full stop trimmed — nothing is varied or guessed (wordlists stay in the Backlog). Samples: `steghide_clue_comment.jpg` (the passphrase in a comment) and `steghide_clue_artist.jpg` (in the EXIF Artist field), each the stored `old pier` sample with one segment added in Python (steghide reads the hidden file by content, so an added segment leaves it untouched); both give `sample{typed_on_the_command_line}` with nothing typed. Tests: `tests/test_passphrase_clues.py` (the check, fed findings, plus a real-scan check that needs no tool) and a `Clues` class in `tests/test_steghide.py` (steghide reading the clue notes, with a fake steghide). 433 tests in the suite, passing on Windows (~73 s warm; a cold first run is slower while WSL starts), without Pillow (39 skipped) and in WSL. The suite now runs steghide 725 times, 107 of them different (was 295 and 43): the extra different runs are clues tried on the 24-bit BMP samples, whose pixel-bit readings are themselves short texts; the memo (section 9) keeps the warm Windows time close to Step 26's.

- **Step 27 decided (2026-12-06, by Isaac):** Step 27 wraps **exiftool and binwalk**; zsteg and pngcheck wait for Step 27b (Isaac picked all four, and those two need installing first). Where a wrapped tool and a built check do the same job, **both run and the tool fills the gaps**: it shows only what flagscan's own checks didn't. Both run **in every scan, on every file**, files found inside other files included. binwalk's new finds each get a **note, and the ones flagscan can open are cut out and scanned** as their own block, at most 20 per file (`hidden` under [limits]).
  **Notes:** the checks are `exiftool` ("ExifTool") and `binwalk` ("Binwalk"), after `archives` and before `passphrase_clues` in both profiles. exiftool's JSON answer is sorted into three piles. Left out: the System group (it describes the temporary copy: its name and today's dates would be false clues), the File group except its Comment (where exiftool keeps a GIF's comment), Composite and ExifTool, what another check already shows for that file type (EXIF and XMP in JPEG and PNG, a PNG's chunks, a JPEG's comment, JFIF and MPF, a zip's headers and comment), numbers, raw bytes, all-zero dates, and the same text again under a language ending (a font names everything twice: `Copyright` and `Copyright-en-US`). Searched but not listed: the colour profile and version fields, and every field of a text file (a JSON key, an HTML title, an SVG attribute: pieces of the text the other checks read whole). Searching those still pays, because exiftool undoes the text's own escaping: `&#115;ample{...}` in HTML and `\u0073ample{...}` in JSON come out as flags. Listed: every other text field by group and name (`IPTC Caption-Abstract: ...`, `PDF Author: ...`), at most 50 per file, each through the flag search and the decoders (dates are listed, not decoded). A flag an earlier check already reported (a caption in plain text) isn't reported again, so the step line counts only what exiftool added. exiftool's warnings and errors become notes, except in JPEG, PNG and zip files, whose structure flagscan's checks already walk, and in text files ("Invalid HTML data"). The copy is always `in.bin`: named `in.pcap`, a good capture got "File format error". binwalk's finds are left out when they are the file itself, at an offset hidden-files already reported, a known part of a known file (a PNG's compressed pixels and EXIF, a JPEG's EXIF, a PDF's compressed pages, a zip's own records; anything inside an archive, up to where it really ends: worked out for gzip, bzip2 and xz by unpacking them, for tar and 7z from their headers, while a RAR counts to the end of the file), not a file at all (a copyright line, a Unix path, a table of constants, or text that only describes text: an HTML page, an XML document, a script's first line), or, inside a program, anything flagscan can't open: binwalk found over a dozen made-up "ESP32 images" in WSL's `/bin/ls`. A piece cut out of a file binwalk already read isn't read again, and two signatures at one offset give one piece. An answer without binwalk's table is reported as unreadable, never as "nothing found". exiftool's listed fields count as passphrase clues (an IPTC caption or a PDF author first). Without a tool, its check says "skipped" with the install command and keeps the advice to run it by hand. New samples: `iptc_caption.jpg`, `pdf_author.pdf` (the Author as UTF-16 in hex, which only exiftool reads: "found in: PDF Author, via exiftool") `bzip2_inside.dat` (binwalk finds the stream at 0x190, cuts it out, and the archives check unpacks it), `html_entity.html` (a description whose flag starts `&#115;`, found via exiftool) and `bzip2_after_gzip.gz` (a bzip2 stream stuck on after a gzip's end). 517 tests, passing on Windows (546 s, was 73 s), without Pillow (39 skipped) and in WSL (215 s, was 44.1 s): the suite scans about 250 different files, and each now meets binwalk and exiftool once.

### Phase 7: Converters → v0.7

| | Step | Goal | Your main decisions | Done when |
|---|---|---|---|---|
| ☐ | 31. Images to PDF | The original idea, plus changing image format (needs Pillow) | How converters are called, since the main command is flag prefix + files; page order rule; what happens to transparency | 3 images become one PDF with page2 before page10 |
| ☐ | 32. Dumps to files | Hex dump or base64 text to a real file; show text in every encoding | Which dump formats to accept | A pasted hex dump rebuilds the original file byte for byte |

### Phase 8: Output and comfort → v1.0

| | Step | Goal | Your main decisions | Done when |
|---|---|---|---|---|
| ☑ | 33. Progress report | Report every step the tool takes on each file, with its outcome, like a progress bar: `Base64 Decode: Nothing spotted`, `Hex Decode: Nothing spotted`. Silence today can mean "checked, nothing there" or "never tried"; this makes the difference visible | How it looks; live or at the end; each check or also each decoder; how outcomes are worded | A text file shows a line for each decoder tried, including the ones that found nothing. A slow scan shows how far it has got |
| ☐ | 34. Save and export | An option that saves extracted files; a JSON report | Folder layout; what the report holds | The option produces the files. The JSON lists every finding |
| ☐ | 35. Ease of use | No-argument mode (paste or drag a file in); install as a `flagscan` command | What the no-argument mode asks | `flagscan hkcert26 file.png` works from any folder |

- **Step 33 decided (2026-11-26, by Isaac):** every step of the scan gets a plain line, `Name: outcome`, between the file's name and its findings. Each line appears live, the moment its step finishes. Every check gets a line, and the decode check gets one for each decoder, plus one for XOR on what the decoders produced. The wording says why: `not base64` (the text isn't), `decoded, nothing spotted` (it was, and nothing came of it), `skipped: <reason>` (it never ran, and why).
  **Notes:** checks meant for another file type get no line. A check that doesn't write its own line gets one worked out from what it found: `flag found` (or `2 flags found`), `something looks wrong (see below)`, `found something inside (see below)`, `readable text found (see below)`, `nothing spotted (details below)` or `nothing spotted`. A check that skips writes its own reason: strings on a text file, XOR on a file over 64 KB or an empty one, the pixel checks without Pillow, the slow decoders (Reverse, Caesar / ROT13, ROT47, Atbash) on text over 20,000 characters, and a check already done on the file a piece came from. A crashed check's line says `crashed (see below)`. Flag lines are green and trouble yellow, like the findings. A file found inside another still gets its block after the whole parent block. The file type is now the first line (`File type: PNG image`) instead of the note `[*] PNG image`, and `--quiet` (`-q`) gives the old report, findings only. The decoders' lines arrive together when the decode check finishes, because the decoders work as one search (base64, then hex on the result, and so on), not one after another. On a 1.5 MB text file that is a single line (1.3 s in WSL), the report now shows that the four slow decoders and both XORs were skipped, which the old report never said.

## 6. Upgrade recipes

**Add a next-move rule:** say the rule in one sentence ("when X was found, suggest Y"). Add a sample
where it should fire. Write it as one function in the advisor, or inside the check that notices X.
Run all tests.

**Add a new trick (a check):**
1. Say the trick in one sentence.
2. Add a sample that hides a flag with it. The test fails. That's the starting point.
3. Write the check as one new file in `checks/`.
4. Add its name to the sequence in the config.
5. Its progress line is worked out from what it finds (`Title: flag found`, `Title: nothing spotted`). When it skips, or can say something more exact, it returns its own: `step("name", "skipped: <why>")`.
6. Run all tests. Tick and log.

**Wrap a new outside tool:** the recipe above, plus one adapter entry (how to detect the tool, how
to call it). The check must report "skipped" when the tool is missing (a step line saying so, as well as the adapter's note with the install command), and its test is marked
"needs <tool>" so the suite still passes on a machine without it.

**Change the search order, or add a profile:** edit the config only. Run the tests.

**Change the advice for a file type:** edit the next actions in the config only.

**Change a design decision:** write the new decision and the reason in the decision log. List the
steps it affects. Do the change as its own step. All tests pass before anything else continues.

**Change one of the shapes in section 3:** allowed, but it is its own step. Every existing check is
moved to the new shape in that same step, and all tests pass at the end.

**After playing a real CTF:** one Backlog line per trick the tool missed ("missed: ..."). Later each
one becomes a sample and a check.

**Something broke after an update (Python, a library, a tool):** run the tests. The failing sample
names the check. Fix it, or pin the older version.

## 7. Backlog

Ideas that aren't scheduled. Anyone can add a line. Isaac decides when one becomes a step.

- **Link files together (the long-term goal):** what one file reveals gets tried on the others, and the tool draws its own conclusions
- Remember the last flag prefix, so it needn't be typed on every run
- Wildcards like `*.png`: PowerShell and cmd don't expand them for programs, so the tool would have to
- More than one flag prefix in one run
- Text input: paste text instead of giving a file (decided at the start of Phase 2)
- PDF: compressed streams; page text that was split into pieces
- SQLite files: list tables, search rows
- Audio: save a spectrogram picture
- aCropalypse: rebuild the lost part of a cropped screenshot
- Vigenère when the flag's start is known
- Passphrase-based PNG tools (OpenStego, Stegosuite)
- HTML report
- A placeholder such as `academy{...}` in a README is reported as a flag. Seen on this project's own README; a rule could mark such flags as doubtful
- A confidence mark (sure / maybe) on flags reached by guessing, such as XOR or Caesar
- Very large files: a Target holds the whole file in memory, which won't suit a multi-gigabyte disk image
- Decoding: compressed data inside a chain (base64 of gzip or zlib)
- Decoding: an encoded word inside a decoded sentence ("the key is aGVsbG8...") is only caught at the first level
- A next-move rule for readable messages: when a decoded message mentions a password or key, suggest trying it on the other files (a first small piece of linking files together)
- Report text that looks like the inside of a flag (symbol-words joined by underscores, such as `r0t_th1rteen`) as a possible flag when the prefix and braces are missing. Offered in Step 13; Isaac chose not to for now
- Strings: a faster decoder search for binaries with thousands of strings (most of the time goes on XOR tries after rotations, which Isaac allowed in Step 12)
- **Isaac's planned update (asked for on 2026-11-26; remind Isaac after Step 26):** besides decoding, encode the flag prefix in every encoding the tool knows and search a very large text for those encoded forms directly. That's much faster than decoding everything, like searching for known words. One thing to know when building it: base64 turns the same prefix into three different strings, depending on where in the text it starts, because base64 works in groups of 3 bytes
- **Password wordlists such as rockyou (Isaac raised it on 2026-12-02):** when a scan meets a locked zip (Step 17) or a steghide file (Step 26), optionally try passwords from a wordlist like `rockyou.txt`. The design so far deliberately guesses nothing beyond passwords found in the same scan, so this would be a separate opt-in (a `--wordlist` option, say). Ties into stegseek, which does exactly this for steghide
- **Passphrase clues, the wider reaches (from Step 26b's "this file, found first"):** (a) try a picture's clues again at the end of the scan, once every file has been read, so a passphrase found *after* the picture still gets used; (b) try clues found in *other* files of the same run (a hint.txt beside a photo.jpg). Both need the engine to hold the clues until the scan ends and to re-run steghide, so they are their own step, not a tweak. Reach (b) is also when a PNG text chunk or a zip comment becomes a clue source (they can't reach a picture under "this file", since those checks run only on PNGs and archives), so `passphrase_clues._source` would grow those two cases then
- **Passphrase clues that are really flags:** a clue can be a flag the scan already found (a flag drawn into a BMP's pixel bits comes back as a "possible passphrase" and is tried on steghide). Harmless but noisy, and a wasted steghide run. Decide whether `passphrase_clues` should skip a text that matches the flag prefix. Left in for now, because Isaac's rule is "every short text"
- **Passphrase clues for locked zips (Step 17):** the clues `passphrase_clues` finds could also be tried as zip passwords, once flagscan can test a zip password (it only reads the "encrypted" bit today, and Python can't open a real encrypted zip)
- **Isaac's idea (2026-11-27): files with lots of files inside.** A concern for scans of such files. Isaac's idea, optional and to be worked out later: an option the user can switch on for a more detailed search on every subfile. What happens today, seen on `disko-1.dd.gz` (a 50 MB disk image): the hidden files check copies each file it finds from its signature to the end of the parent (`target.data[offset:]` in `checks/hidden_files.py`), not to that file's own end. The disk holds 631 signatures (439 PNG, 185 ELF, 3 zip, 3 gzip, 1 JPEG) and the first 20 are followed; the PNGs are 106 bytes to 15 KB, but each copy was about 47 MB, so the same stretch of disk was scanned 19 times (956 MB of copies in memory, 1 min 40 s in WSL). For later: `END_FINDERS` (used for data after the end, and by pixel bits) knows where PNG, JPEG, PDF and zip files end; ELF, gzip, 7-Zip, RAR, SQLite and GIF have no end marker. binwalk's cut-outs (Step 27) are made the same way, to the end of the file; `ARCHIVE_ENDS` in `checks/binwalk.py` now works out where a gzip, bzip2, xz, tar or 7z ends (it unpacks a stream to find its end)
- Wider pixel scan: zsteg also looks for zlib data inside each reading, for OpenStego's signature, and at "prime" pixels only. Not built; wrapping zsteg in Step 27b would cover them
- JPEG lowered-height trick: a challenge can lower the height in the frame header (SOF) so viewers show only the top of the picture. Unlike a PNG (Step 19) there is no checksum to prove the real height, so the tool would have to save a taller copy for you to look at
- Metadata not read yet: IPTC (Photoshop's APP13 segment: caption, keywords, by-line), extended XMP spread over several APP1 segments, and EXIF in TIFF, WebP and HEIC pictures (the tool doesn't recognise those types yet). exiftool reads them all, and since Step 27 the exiftool check lists them when exiftool is installed; flagscan's own reader still doesn't
- binwalk finds flagscan can't open (filesystems such as SquashFS, LZMA streams, firmware) are only noted (Step 27). Unpacking them needs `binwalk -e` and extractor programs installed in WSL, and the tool adapter would have to collect the folder binwalk writes
- AU sound files (Sun's format, starting `.snd`): steghide reads them too, but flagscan doesn't recognise the type yet, so the steghide check (Step 26) never runs on them
- **Isaac's idea (2026-12-03): disk images without the manual work. Now Step 28b (2026-12-07).** Prompted by the `timeline-1-partition4.img` challenge (one Alpine Linux partition; unsolved, parked for this), where working through Sleuth Kit by hand (`fls`, `icat`, then `fls -m` and `mactime` for a timeline) was slow going. Isaac would build it into flagscan or as a new tool of its own; not decided. Step 28 already plans partitions, the file list and exporting files (deleted too). What this would add: a timeline that points out the events that don't fit (a day with a handful of events, against the thousands from installing the system), reading shell history (`.ash_history`, `.bash_history`) and system logs (`/var/log/messages`) without being asked, and listing what `$OrphanFiles` holds (deleted files whose folder is gone). To know when building it: a lone partition has no partition table, so `mmls` prints nothing and `fls` reads it directly; a whole disk needs the partition's start (`fls -o <sector>`)

## 8. Improvements

Things worth improving later: the tool works and gives the right answer, but these are rough edges
found along the way (slow spots, noisy output, limits worded poorly) and upgrades taken out of the
step list. Wrong answers are not here; those get fixed as they're found. Anyone can add a line;
Isaac decides when one becomes a step.

- **From the v0.4 review (2026-12-02), bugs 5 to 10** (Isaac fixed bugs 1 to 4 then):
  - Chance file signatures in big data: the gzip or zip signature turns up by luck about once per ~130 MB of random or compressed data, so a large binary "contains a broken archive". Could ask for more of the header, or not carve signatures out of high-entropy data
  - Archives have no cap on the total unpacked: each member under 50 MB is unpacked, so a zip of many 40 MB members can use gigabytes of memory (12 x 40 MB measured at 550 MB). Could cap the total, not just each member
  - One "not followed" warning per item over the 200-item limit: a 300-file zip printed 101 lines. Could collapse them into one line
  - The hidden-files signature scan is slow on big files (~5 s per 40 MB in WSL, about 5x on Windows). Could skip or sample it above some size
  - The 500-strings limit and the 50 MB unpack cap read as "something looks wrong" in the progress line, though they are the tool's limits, not problems with the file. Could word them as a plain note
  - `--text` with a value starting with "-" and no spaces (`--text "-QUJD"`) fails, because argparse reads it as an option; `--text=...` works
- **From the v0.5 review (2026-12-02), finding 12** (Isaac fixed findings 1 to 11 then): long text is cut at 100 characters wherever it is shown: EXIF and XMP values, JPEG and zip comments, PNG text chunks, strings and decoded results (`_preview` in `checks/decode.py`, `_line` in `checks/metadata.py`). A 150-character hint in ImageDescription lost its end, which appeared nowhere in the report. Older than v0.5, but Phase 5 shows far more human-written text. Changing it touches six checks, so it's a shape change for a step of its own. One idea: show human-written text (comments, text chunks, metadata) in full, wrapped, up to a high cap, and keep strings at 100
- **Found while building the v0.5 fixes (2026-12-03):** XMP written in UTF-16 is read, but its field names come out as full addresses (`http://ns.adobe.com/xap/1.0/:CreatorTool` instead of `xmp:CreatorTool`), because the short names are looked up in the raw bytes, which only works for UTF-8. The values are still shown and decoded, and almost every program writes XMP in UTF-8. A fix: collect the short names while the XML is read (ElementTree's `start-ns` events in `read_xmp`, `toolkit/exif.py`) instead of searching the bytes
- **CyberChef inside the tool (was Step 30; moved here on 2026-12-02, Isaac's choice):** run CyberChef's own operations through its Node.js package (`cyberchef`), for example Magic, which tries many recipes by itself. Results that are files (a picture, a zip) would go back to the engine to be scanned, so a picture written as binary digits (the `digits.bin` challenge) would come out as a picture. Isaac moved it out of the steps because the tool already does CyberChef's basic decoding itself, so the step would only add the long tail. If it's picked up: it needs Node.js 24 or newer (the `cyberchef` package, 11.6.0 of 2026-11-20, says so). Node.js isn't installed on Windows or in WSL yet (checked 2026-11-26), and Ubuntu's own package is Node.js 22, too old, so in WSL it would come from Node.js's own installer. CyberChef's Node.js version leaves out only flow control (Fork, Merge, Jump, Label, Comment) and a few JavaScript formatters; Magic and From Binary are included. The tool adapter (Step 25) already looks for `node`
- **The test suite is slow since Step 27 (2026-12-06):** 546 s on Windows (was 73 s) and 215 s in WSL (was 44.1 s). Each of the roughly 250 different files the suite scans meets binwalk (about 1.5 s from Windows) and exiftool (about 0.35 s) once per run; the test helpers already remember their answers within a run. Ideas: remember the answers on disk between runs (keyed by the tool, its arguments and the file's bytes), or run the tools for every sample in parallel before the tests start
- **binwalk on big files (Step 27):** about 0.3 s per MB in WSL (22 s for 50 MB of random bytes, 37 s for 133 MB of text), on every file in every scan, files unpacked from archives included. A file of about 400 MB or more reaches the 120-second limit (`tool_seconds`) and binwalk is stopped there, with a note. Could skip binwalk above some size, or give it its own time limit
- **Found while rechecking Step 27 (2026-12-06):** (a) the archives check ignores whatever follows a gzip, bzip2 or xz stream (`unused_data` in `open_compressed`): since Step 27 binwalk reports a file stuck on there, but other bytes after the end go unmentioned, where hidden-files would say "data after the end" for a PNG, JPEG, PDF or zip. (b) Only binwalk 2.4.3 (Ubuntu's) was tried. binwalk 3, a rewrite that Kali ships, may print its finds differently; if its table can't be read, the check says so instead of "nothing found"
- **Advice order when a tool is missing (since Step 26, more often since Step 27):** without steghide, exiftool or binwalk, the check keeps the general "run it by hand" line as its own advice, so the advisor ranks it as advice the check gave because of what it saw: above the general list, in check order. A JPEG scanned where steghide is installed but exiftool and binwalk aren't lists the exiftool line, then the binwalk line, then steghide's passphrase advice; before Step 27 the passphrase advice came first. A fix: `specific_first` (`toolkit/advisor.py`) could rank a line copied from the per-type list as general

## 9. Decision log

| Date | Decision | Why | Step |
|---|---|---|---|
| 2026-11-10 | The input is the flag format first, then one or more files | Isaac's design | 1 |
| 2026-11-10 | Each file is scanned on its own and gets its own report | Isaac's design | 1, 2 |
| 2026-11-10 | The first things the tool reports are the real file type and what could be done next | Isaac wants scanning and guidance first, before deeper checks | 3 |
| 2026-11-10 | Linking files together is the long-term goal and is not built yet | Isaac: "let's not go that far yet" | Backlog |
| 2026-11-10 | The flag format is typed as the prefix only (`hkcert26`, not `hkcert26{...}`). Braces get an error that shows the prefix to type | Isaac's choice. PowerShell also rejects an unquoted `{...}` before the tool starts | 1 |
| 2026-11-10 | The command is `flagscan.py` | Isaac's choice (D2) | 1 |
| 2026-11-10 | Git: a local commit after each finished step (replaced the same day by the pull-request rows below) | Isaac's choice (D4) | 1 |
| 2026-11-10 | Wrong input: report an error and show the right way to type it. The run stops and nothing is scanned | Isaac: "report an error and tell the user to type it in the format that should be". Claude read this as covering a missing file too | 1 |
| 2026-11-10 | The project goes on GitHub in Isaac's existing "unifile detection" repository, which Isaac renames to `ctf-file-flagscan` | Isaac's choice | 1 |
| 2026-11-10 | Every step arrives as its own branch and pull request. Merging it is Isaac's sign-off on the step | Isaac's choice | all |
| 2026-11-10 | GitHub work goes through the website and plain `git push`. GitHub's `gh` tool is not installed | Isaac's choice | all |
| 2026-11-11 | Report look: symbols, in the order found, then the next actions as a numbered to-do list | Isaac: "symbols actually looks like a security tool", with the suggested next actions as a to-do list | 2 |
| 2026-11-11 | Five kinds of Finding: flag, note, warning, next action, new data. "Skipped" and "crashed" wait for Step 7 | Isaac's choice. Adding a kind later is a small change | 2 |
| 2026-11-11 | A Finding records six things: kind, message, check, where, how, data | Isaac's choice. "Where" and "how" stay separate so they can be shown or exported on their own | 2 |
| 2026-11-11 | Colour: flags green, warnings yellow, off when the output is piped or saved | Isaac's choice | 2 |
| 2026-11-11 | File types to start: PNG, JPEG, zip, PDF, text | Isaac's choice: a small start, more added as they come up | 3 |
| 2026-11-11 | Signatures live in the code; next actions live in `flagscan.toml` | Isaac's choice. Signatures are raw bytes, awkward in a text file; advice is text and should be editable | 3 |
| 2026-11-11 | Each next action says what to do and gives the command, with the file's name filled in | Isaac's choice | 3 |
| 2026-11-11 | The tool gets logic for the right next move, added to over time: each check gives advice that fits what it saw, and an advisor runs after the checks | Isaac: "it is important to implement logic inside the tool like what's the correct next move and we can add on more about it on going" | 8, all checks |
| 2026-11-11 | Rules are written in code first (one small function each); simple ones can move to the config later | Isaac's choice | 8 |
| 2026-11-11 | From Step 4 on, Claude takes its own recommended choice at each decision and marks it as such | Isaac: "just take your recommend choice, don't ask for my input as i will be sleeping". Each step still gets its own pull request for Isaac to check and merge | 4 onward |
| 2026-11-11 | Flag search: printable characters inside the braces (no spaces or braces, up to 200); prefix case doesn't matter; each flag once per file with its offset | Claude's choice. Printable-only keeps binary noise from looking like a flag; ignoring case catches `FLAG{` vs `flag{` | 4 |
| 2026-11-11 | Tests use built-in `unittest`; samples are generated by `make_samples.py` and listed with their expected results in one place | Claude's choice. No install, and a sample can't drift apart from its expected answer | 5 |
| 2026-11-11 | A check declares name, about, file types, speed and needs; `--list` shows the checks; checks receive a context (flag prefix, config) beside the Target | Claude's choice. The context keeps checks from reaching into the command line or config themselves | 6 |
| 2026-11-11 | Profiles `quick` and `full`; limits of 3 levels deep and 200 things per file; a crashed or unknown check is a warning and the scan continues | Claude's choice. Two profiles are enough until slow checks exist; the limits are generous for CTF files and stop endless nesting | 7 |
| 2026-11-11 | First five next-move rules: empty_file, flag_found, specific_first, no_repeats, not_too_many (limit 5) | Claude's choice. Each fixes something seen in real output or keeps the list short and ordered | 8 |
| 2026-11-11 | Pasted text comes in through `--text` | Claude's choice. It keeps the command shape (prefix first) and needs no temporary file | 9 |
| 2026-11-11 | First decoders: base64, base32, hex, binary, decimal/octal, URL, morse; all strict; whole text, lines and long words are each tried | Claude's choice. These cover most beginner challenges, and strictness keeps ordinary writing from decoding into nonsense | 9 |
| 2026-11-11 | A check that declares file types is skipped for other types | Claude's choice. One default sequence can list every check without each file type needing its own list | 9 |
| 2026-11-11 | Decoder chains are searched inside the decode check; the engine's queue is kept for files inside files | Claude's choice. A chain should show as one line with its path, not as a block per intermediate result | 10 |
| 2026-11-11 | Chain limit 6; a result under 90% readable is a dead end; 5,000 results per search | Claude's choice. Real challenges rarely stack more than a few layers, and the limits keep a search fast | 10 |
| 2026-11-11 | Brute decoders: Caesar (25 shifts), ROT47, Atbash, reverse | Claude's choice. These are the ones beginner challenges actually use | 11 |
| 2026-11-11 | No rotation straight after another rotation; reverse is allowed anywhere | Claude's choice. rot3 then rot5 is just rot8, so chaining them adds only noise and time | 11 |
| 2026-11-11 | XOR: single-byte keys and repeating keys from the known flag start | Isaac's choice. Covers most beginner XOR challenges | 12 |
| 2026-11-11 | A repeating key needs 1 byte of proof | Isaac's choice. Finds keys one byte longer than the 2-byte rule would; Isaac accepts the occasional fake flag | 12 |
| 2026-11-11 | XOR is tried on decoded bytes and on whole files up to 64 KB | Isaac's choice. A challenge may hand over the XORed bytes as a file | 12 |
| 2026-11-11 | XOR is allowed after a rotation step | Isaac's choice. Isaac's call, against Claude's recommendation | 12 |
| 2026-11-11 | Readable results are scored by letter frequency plus common words | Isaac's choice. Letter frequency alone ranked gibberish above the real answer on short text in the old build | 13 |
| 2026-11-11 | The top 5 readable results are shown per file | Isaac's choice. More chances to include the right one | 13 |
| 2026-11-11 | Readable results are always shown, even beside a flag | Isaac's choice. A file can hold both a decoy flag and a real hint | 13 |
| 2026-11-11 | Readable results appear as `[*]` notes starting with `readable:` | Isaac's choice. No new symbol to learn | 13 |
| 2026-11-11 | CTF vocabulary gets its own list, `CTF_WORDS`, separate from the everyday words; the readable score counts both | Isaac: "make another variable just for ctf words". It makes the CTF list easy to find and grow | 13 |
| 2026-11-11 | The word search reads look-alike digits and symbols as letters (`f1@g`, `p@ssw0rd`, `h1dd3n`). Nothing new is reported as a flag | Isaac: flags and hints are written like `r0t_th1rteen` and `f1@g`. Isaac chose "read them as words" over reporting flag-looking text | 13 |
| 2026-11-11 | A broken header is reported, repaired, saved beside the original and scanned | Isaac's choice. Isaac wants the repaired file on disk so it can be opened straight away | 14 |
| 2026-11-11 | Twelve more file types, each with its own next actions | Isaac's choice. The CTF basics; more are added as they come up | 14 |
| 2026-11-11 | A wrong extension gets a warning plus advice to make a correctly named copy | Isaac's choice. The mismatch is often the clue itself | 14 |
| 2026-11-11 | Checks hand back data to save; only the command line writes files | Isaac's choice. Keeps the rule that checks never write, while still saving the repaired copy | 14 |
| 2026-11-11 | A string is 6 or more readable characters, plain or UTF-16 | Isaac's choice. Random bytes rarely form 6 readable characters in a row, so most junk stays out | 15 |
| 2026-11-11 | Every string goes through the full decoder search | Isaac's choice. Isaac's call over 'encoded-looking only': it also catches a rot13 or XOR string inside a binary, at a cost in speed | 15 |
| 2026-11-11 | The report shows a count plus up to 8 strings that mention a CTF word | Isaac's choice. A real binary can hold thousands of strings | 15 |
| 2026-11-11 | Advice the tool has already carried out is dropped (the `already_done` rule) | Isaac's choice. The to-do list should only hold things still worth doing | 15 |
| 2026-11-11 | At most 500 strings per file are decoded, adjustable in the config | Isaac's choice. Claude's addition: without a limit a large program takes minutes | 15 |
| 2026-11-11 | Network captures get their own step in Phase 6, by wrapping Wireshark's tshark | Isaac: "add wireshark into the phase 6". Understanding traffic is a big job that Wireshark already does well, so the tool wraps it once the adapter exists | 29 |
| 2026-11-11 | Only signatures of 4 bytes or more are trusted in the middle of a file | Isaac's choice. Short ones such as BM and MZ match by chance all through a large file | 16 |
| 2026-11-11 | A hidden file is reported and scanned in memory, not saved | Isaac's choice. A noisy file would otherwise leave many files in the folder | 16 |
| 2026-11-11 | Data after the end is checked for PNG, JPEG, PDF and zip | Isaac's choice. Isaac wanted the wider coverage, with a note that the PDF check can give false alarms and may be changed later | 16 |
| 2026-11-11 | The summary counts each different flag once | Isaac's choice. Claude's addition: the same flag now shows in two blocks when it sits in a hidden file | 16 |
| 2026-11-14 | Archives opened: zip, gzip, bzip2, xz, tar | Isaac's choice. All built into Python; 7-Zip and RAR wait for the outside-tools phase | 17 |
| 2026-11-14 | Files inside files are followed 10 levels deep (was 3) | Isaac's choice. Nested-archive challenges often go deeper than 3 | 17 |
| 2026-11-14 | No single file over 50 MB is unpacked | Isaac's choice. Protects against zip bombs while fitting almost any CTF file | 17 |
| 2026-11-14 | A password-protected zip: names listed, advice given, nothing guessed | Isaac's choice. Guessing passwords is left for later, when files can be linked together | 17 |
| 2026-11-15 | A PNG gets one summary line plus anything odd | Isaac's choice. A big image has hundreds of IDAT chunks, and listing them all buries what matters | 18 |
| 2026-11-15 | Text chunks are shown and run through the decoders | Isaac's choice. A base64 or rot13 flag in a comment is one of the most common beginner tricks | 18 |
| 2026-11-15 | A made-up chunk is warned about and its contents scanned | Isaac's choice. Viewers skip it, so it can carry a file or encoded text | 18 |
| 2026-11-15 | The same flag or note reached by two checks is shown once per file | Isaac's choice. Claude's addition: the PNG comment check and the strings check both reach a comment | 18 |
| 2026-11-17 | A repaired PNG is saved beside the original as `<name>.fixed_size.png` | Isaac's choice. Easy to find and open, and the same as Step 14's repaired headers | 19 |
| 2026-11-17 | Heights then widths are tried, up to 10,000 each | Isaac's choice. The usual trick changes one number, and 20,000 checksums take milliseconds | 19 |
| 2026-11-17 | When no size fits the checksum, the tool only reports it | Isaac's choice. A checksum that fits no size is a clue in itself | 19 |
| 2026-11-21 | Pixels are read with Pillow, installed now | Isaac's choice. It reads every PNG and BMP layout, and Step 21 needs it to save pictures | 20 |
| 2026-11-21 | Readings: RGB, each channel alone, plus alpha and RGBA when present | Isaac's choice. Covers the usual hiding tools; reversed BGR order is left for later | 20 |
| 2026-11-21 | Both bit orders are tried | Isaac's choice. Doubles the readings for very little time | 20 |
| 2026-11-21 | A reading without a flag is still checked for a hidden file and for readable text | Isaac's choice. A hidden hint or file is as useful as a flag | 20 |
| 2026-11-26 | CyberChef runs inside the tool, through its Node.js package, as a step after the tool adapter | Isaac solved a challenge (a picture written as binary digits) in CyberChef that flagscan missed, and chose to run CyberChef in the tool over two lighter options: teaching the tool to recognise decoded files, and printing CyberChef links | 30 |
| 2026-11-26 | A sixth kind of Finding, "saved file": a file the command line writes to disk but nothing examines, such as a bit-plane picture. The report shows one line per folder (`saved 24 pictures in chall_planes`), and a file name may include one folder. A name that would lead outside the scanned file's folder is refused | Isaac's choice for Step 21. It changes one of the basic shapes in section 3, so it was committed on its own, before the bit-planes code; no existing check had to change | 21 |
| 2026-11-26 | All 8 bit planes of every channel are saved | Isaac's choice. The full Stegsolve set, so nothing has to be redone in another tool | 21 |
| 2026-11-26 | Planes are saved for every PNG and BMP, in a `<name>_planes` folder | Isaac's choice. You can always flip through them, even when nothing is spotted | 21 |
| 2026-11-26 | The tool points out low planes that look drawn on | Isaac's choice. A drawing is easy to miss among 24 pictures | 21 |
| 2026-11-26 | D1 settled: outside tools are looked for on the same system first, then inside WSL | Isaac's choice. Works whether flagscan is started on Windows or in Ubuntu; steghide has no modern Windows build | 25 |
| 2026-11-26 | Installed tools are shown by `--tools` and on a line at the top of every scan | Isaac's choice. Isaac wanted both: the full list on request, and a reminder on every scan | 25 |
| 2026-11-26 | The adapter knows all eight tools the plan names | Isaac's choice. `--tools` shows the whole picture from the start; each tool still gets its own check in its own step | 25 |
| 2026-11-26 | One outside program may run for at most 2 minutes | Isaac's choice. Room for slow jobs such as stegseek working through a big word list | 25 |
| 2026-11-26 | A seventh kind of Finding, "step": what one step of the scan did (`Base64 Decode: not base64`), shown as progress and not among the findings. A check may also declare a title for the progress report (`PNG chunks`); without one, the title is made from its name | Needed for Isaac's progress report (Step 33): the decode check reports a line per decoder, and the reporter has to tell those lines from findings. It changes basic shapes, so it was committed on its own; no existing check had to change | 33 |
| 2026-11-26 | Every step of the scan gets a plain line, `Name: outcome`, above the findings | Isaac's choice. Isaac's design: until now, silence could mean "checked, nothing there" or "never tried" | 33 |
| 2026-11-26 | Each line appears live, the moment its step finishes | Isaac's choice. A slow scan shows how far it has got | 33 |
| 2026-11-26 | Every check gets a line, and the decode check one for each decoder | Isaac's choice. Isaac's example named decoders (`Base64 Decode`, `Hex Decode`) | 33 |
| 2026-11-26 | Outcomes say why: `not base64`, `decoded, nothing spotted`, `skipped: <reason>` | Isaac's choice. Tells "didn't apply" from "tried, nothing there" from "never ran" | 33 |
| 2026-11-26 | Checks meant for another file type get no line | Claude's choice. The list shows what was done; a PNG check has nothing to do with a text file | 33 |
| 2026-11-26 | A check without its own line gets one worked out from what it found; a check that skips writes its own reason | Claude's choice. Every existing check shows up without being rewritten, and a skip never reads as "nothing spotted" | 33 |
| 2026-11-26 | The file type is shown once, as the first line, not again as a note | Claude's choice. The same fact twice in one block is noise | 33 |
| 2026-11-26 | `--quiet` (`-q`) hides the step lines | Claude's choice. A text file now gets about 18 lines; the old short report stays one switch away. Easy to remove if Isaac doesn't want it | 33 |
| 2026-11-27 | Step numbers stay as they are: a step done early keeps its number, and branches merge in the order they were built | Isaac's choice. Isaac first said merging 20, 21, 25, 33 skips what's in the middle; offered renumbering to build order, Isaac kept the numbers | 20, 21, 25, 33 |
| 2026-11-27 | No fix now for found files being copied to the end of the file they're in (seen on a 50 MB disk image); the concern and an optional "detailed search on every subfile" option go to the Backlog | Isaac's choice. Optional, to be worked out later | 16 |
| 2026-11-28 | The wider pixel scan is built into the tool; wrapping zsteg stays in Step 27 | Isaac's choice. Works without zsteg, and every reading gets the flag search, file detection, decoders and a progress line | 22 |
| 2026-11-28 | It reads the lowest 1, 2, 3 and 4 bits of each value; "bit 2" means the lowest 2 bits (zsteg's b2) | Isaac's choice. 2 to 4 times the room for a message, and still invisible: a value changes by at most 15 | 22 |
| 2026-11-28 | Every channel order: each alone, all 6 orders of RGB, and with transparency all 24 orders of RGBA | Isaac's choice. Covers any tool's order, not only zsteg's default set (RGB, BGR, RGBA, ABGR) | 22 |
| 2026-11-28 | All 8 directions: rows from the top-left in every scan, the 7 others with --profile full only | Isaac's choice. The other directions are 7 times the work | 22 |
| 2026-11-28 | Two checks, pixel_bits_wide (every scan) and pixel_directions (full only); Step 20's check is unchanged | Claude's choice. A profile picks its checks in the config, and new tricks go in as new checks | 22 |
| 2026-11-28 | A reading's text is shown only when it reads as language or decodes into a new flag or readable text | Claude's choice. Hundreds of readings turn one real message into shuffled copies that are still mostly letters | 22 |
| 2026-11-28 | In the other directions, results that only read once reversed are left out | Claude's choice. A direction that runs backwards gives every normally hidden message backwards | 22 |
| 2026-11-28 | Bits are packed with lookup tables, a column of values at a time | Claude's choice. 1.4 to 5 times faster than building each reading as text; tested against the plain way | 22 |
| 2026-11-28 | Samples can be marked profile="full", and every sample is also scanned with --profile full | Claude's choice. A flag only the full profile finds needs its own expectation, and 2,000 readings must not invent flags | 22 |
| 2026-12-02 | Decoding a long text tries the whole text, then the encoded-looking lines and runs, then the rest in file order, up to 500 pieces (`pieces` under [limits]); a step line says how many were tried and left out | Isaac's choice (v0.4 fix 1). The old 300-piece cap silently missed a base64 flag on line 500 of a 1,000-line log; the encoded-looking pieces are now tried first and the limit is visible | 9, 10 |
| 2026-12-02 | Text in any language in UTF-8, and UTF-16, count as text (`text (UTF-8)`, `text (UTF-16)`); UTF-16 is turned into UTF-8 before decoding; plain English stays `text` | Isaac's choice (v0.4 fix 2). Chinese (UTF-8) and UTF-16 files were called "unknown data", got a false wrong-extension warning, and were never decoded | 3, 14 |
| 2026-12-02 | A JPEG inside a photo's own EXIF/APP header is the thumbnail: a note not a warning, cut at its own end, scanned, and saved as `<name>.thumbnail.jpg` | Isaac's choice (v0.4 fix 3). Almost every camera photo carries one, reported until now as a hidden JPEG and copied nearly whole. An edited photo can keep its old thumbnail, so it is still shown and saved to compare | 16 |
| 2026-12-02 | PNG chunks that real programs and newer standards write (Apple `iDOT`, ImageMagick `vpAg`, the 2025 HDR chunks `cLLI`/`mDCV`, registered extensions, C2PA, Android nine-patch) are trusted; a fixed-size chunk at the wrong size is still warned about | Isaac's choice (v0.4 fix 4). Every macOS screenshot carries `iDOT` and was being called "made-up" | 18 |
| 2026-12-02 | A new check, jpeg_segments: one summary line, every comment shown and decoded, then any problem | Isaac's choice. Isaac chose the PNG chunks check's look (Step 18): the structure at a glance, and comments are a classic hiding place | 23 |
| 2026-12-02 | An APP segment with a name the tool doesn't know gets a note, and its contents are scanned as their own block | Isaac's choice. Camera makers write their own APP segments, so a warning would go off on ordinary photos | 23 |
| 2026-12-02 | Pictures after the end marker are trusted only when a phone's MPF index lists them exactly where and as big as they are; anything else after the end still warns | Isaac's choice. Stops the false alarm on phone photos (depth maps, HDR gain maps, stereo pairs) without letting a made-up index hide data | 23 |
| 2026-12-02 | PLAN.md names the repository file-flagscan | Isaac's choice. Isaac renamed the GitHub repository on 2026-12-02 | 23 |
| 2026-12-02 | The `binwalk -e` advice comes only when something suspicious was found | Claude's choice. A thumbnail or an MPF picture alone is normal, so advice to dig was noise | 23 |
| 2026-12-02 | MPF pictures get a full scan of their own, hidden files included | Claude's choice. Nothing in the outer file's scan looks inside them, and a thumbnail inside one should read as a thumbnail | 23 |
| 2026-12-02 | The old test wanting no warning at all on photo.jpg now checks only for a wrong-extension warning | Claude's choice. photo.jpg is a JPEG start plus random bytes, which the new check rightly calls damaged | 23 |
| 2026-12-02 | Section 1 says what makes flagscan different from CyberChef, and every new step is checked against it | Isaac's choice. Isaac worried the tool would turn into a copy of CyberChef; its value is in finding, digging out and linking, not in having the most decoders | all |
| 2026-12-02 | CyberChef inside the tool (Step 30) moves out of the step list into Improvements; the other step numbers stay, so the list skips 30 | Isaac's choice. The tool already does CyberChef's basic decoding, so the step would only add the long tail. Numbers stay because a number is a step's place in the plan (2026-11-27), and renumbering would rename the finished Step 33 | 30 |
| 2026-12-02 | The tool reads EXIF with a small reader of its own | Isaac's choice. Nothing to install, and it works on Windows and in WSL; exiftool (Step 27) stays for the deep stuff such as maker notes | 24 |
| 2026-12-02 | Every EXIF field is shown, by name | Isaac's choice. Isaac's call over Claude's recommendation (text fields, dates, camera and GPS only): nothing is left out, at the cost of a long block for a phone photo | 24 |
| 2026-12-02 | A GPS position is shown in degrees, with a map link as a next action | Isaac's choice. In an OSINT challenge the place is usually the clue | 24 |
| 2026-12-02 | XMP's fields are shown and decoded too | Isaac's choice. A field edited with exiftool often lands in XMP as well as EXIF, or only there | 24 |
| 2026-12-02 | One summary line comes first: number of fields, byte order, camera and date | Claude's choice. A quick look before the long list of fields | 24 |
| 2026-12-02 | A damaged EXIF entry is a note, not a warning, and the rest is still read | Claude's choice. Cameras often write slightly wrong EXIF, so a warning would go off on ordinary photos | 24 |
| 2026-12-02 | XMP holding a DTD or entities is not read | Claude's choice. XMP never needs them, and entities can expand into something huge | 24 |
| 2026-12-02 | A second thumbnail is saved as `<name>.thumbnail2.jpg` (then 3, and so on); the first keeps `<name>.thumbnail.jpg`. Each note says what kept it: `EXIF thumbnail`, `Photoshop thumbnail`, `FlashPix preview`, or `thumbnail in the APPn segment` | Isaac's choice (v0.5 fix 2). A photo saved by Photoshop has two thumbnails, EXIF's and Photoshop's, and the second overwrote the first | 16 |
| 2026-12-02 | XMP values kept as attributes of list items, as parts of a structure, or in a nested `rdf:Description` each get a line of their own, named by field, item number and part (`XMP xmpMM:History 2 stEvt:softwareAgent`) | Isaac's choice (v0.5 fix 4), one line per value like every EXIF field. Photoshop keeps its edit history and the words on each text layer this way, and they were missed | 24 |
| 2026-12-02 | Bytes between JPEG segments that belong to none (junk) get a warning with their offset and size; 8 bytes or more are also scanned as their own block (`<name>_between_0x3a.txt`). Fill bytes (extra FF before a marker) are allowed without a word | Isaac's choice (v0.5 fix 5). Viewers skip junk, so it can hide data. It also stopped the segment walks: an EXIF segment after 2 junk bytes went unread, and one fill byte made a thumbnail look like a hidden JPEG | 16, 23, 24 |
| 2026-12-02 | A picture's metadata values share one decoding budget, the `pieces` setting the Decode check uses (500): EXIF first, then XMP. Every value is still listed; when the budget runs out, a step line says how many were decoded | Isaac's choice (v0.5 fix 3). Each value costs 10 to 40 ms to decode, so 1,200 XMP fields took 31 s. One setting instead of a new one | 24 |
| 2026-12-02 | GPS fields stored as whole numbers count like fractions; text or raw bytes give no position, and a note says why. XMLPacket is read as XMP only when it holds bytes. A field that can't be shown gets a note instead of stopping the check | Claude's choice (v0.5 fix 1). A GPS latitude stored as whole numbers crashed the whole metadata check | 24 |
| 2026-12-02 | The APP segments exiftool tells apart by their first bytes are known: named in the summary line, with no note and no block (Qualcomm, GoPro, Huawei, Samsung, DJI's debug data, C2PA's JUMBF and more). APP10 "UNICODE" is a comment, shown and decoded | Claude's choice (v0.5 fix 6), taken from exiftool 13.50's own table. Segments real phones and cameras write each got a note and a block of their own: 4 extra blocks on one test photo | 23 |
| 2026-12-02 | A big text (1 MB or more) stops choosing pieces once nothing later can make the cut; its step line then counts lines (`tried 500 pieces of a text with 14,344,391 lines`) | Claude's choice (v0.5 fix 7). v0.4's fix 1 made all 9.6 million pieces of rockyou.txt only to count them, which cost 20 s | 9, 10 |
| 2026-12-02 | More than 3 EXIF problems of one kind are counted, naming the first 3 (fix 8); the step line says `EXIF found, but it couldn't be read` instead of "no EXIF or XMP" (fix 9); zero bytes and spaces after an XMP packet are trimmed (fix 10); an unknown APP segment's note carries its offset, so segments that look alike get a note each (fix 11) | Claude's choice (v0.5 fixes 8 to 11) | 23, 24 |
| 2026-12-03 | After junk, the walk picks up at the very next segment when that segment is clearly real (an APP segment it knows by name, a plain-text comment, tables whose sizes add up) and more junk follows it, the way a viewer does. Otherwise it still waits for segments that run cleanly to the picture data | Claude's choice, found while building fix 5: with two patches of junk, the first swallowed the EXIF segment between them. In 200 runs of random 20 KB junk, none was split by chance | 23 |
| 2026-12-03 | The table of known APP segments moved from the jpeg_segments check into `toolkit/jpeg.py`, beside the shared walk | Claude's choice. The walk needs it to tell a real segment after junk | 23 |
| 2026-12-03 | Passphrases typed with `--passphrase` travel in the run's context, next to the flag prefix: `Context` gains a third field, `passphrases`, in the order typed | Isaac's choice. Both come from the command line, and the change only adds: no other check changes. Committed on its own, like Step 21's "saved file" kind | 26 |
| 2026-12-03 | steghide tries an empty passphrase first, then each passphrase typed with `--passphrase` (give it again for more) in the order typed, each once, and stops at the first that works | Isaac's choice. Beginner challenges often use an empty passphrase, and a passphrase spotted in the challenge text can be typed in. Each one costs about 0.33 s per file on Windows | 26 |
| 2026-12-03 | A file that comes out gets a warning with its stored name and size, is scanned as its own block, and is saved beside the picture as `<name>.steghide.<its stored name>` | Isaac's choice. The stored name can be a clue, and the prefix keeps the copy from overwriting a file of that name | 26 |
| 2026-12-03 | steghide runs on JPEG, BMP and WAV files in every scan, files found inside other files included | Isaac's choice. All three kinds steghide reads that flagscan recognises (AU files aren't recognised yet) | 26 |
| 2026-12-03 | The hidden file is always written as `out.bin`; its stored name comes from `steghide info` and is made safe before it names the copy: the last part only, no characters Windows refuses, at most 100 characters (`hidden` if nothing is left). On screen, control characters in it are written out | Claude's choice. A file made to trick the tool could store a name such as `../../x`, and steghide writes to the stored name | 26 |
| 2026-12-03 | When nothing comes out, the step line says `nothing came out with an empty passphrase` (or names every passphrase tried), and a next action says to try a passphrase from the challenge with `--passphrase`. The general "Try steghide" advice is dropped once the check has run (`already_done`) | Claude's choice. steghide gives the same answer for a wrong passphrase and for a file with nothing hidden, so "nothing is hidden" would be a guess | 26 |
| 2026-12-03 | A file steghide can't read (a 32-bit BMP, a JPEG too damaged to follow) gets a note in steghide's own words, and the other passphrases aren't tried; nor are they after a run is stopped at the time limit. Without steghide the check says "skipped" with the install command, and keeps the general advice as its own | Claude's choice. Another passphrase can't change either answer; the advice still helps whoever runs steghide elsewhere | 26 |
| 2026-12-03 | The steghide samples were made once with steghide and are kept in git, in `stored_samples/`; `python make_samples.py --steghide` makes them again | Claude's choice, as section 5 planned for samples that need an outside tool to create. steghide's way of hiding exists only inside steghide | 5, 26 |
| 2026-12-03 | In the tests, a steghide run made before with the same arguments and the same file contents gives its answer again without starting steghide (`tests/helpers.py`). flagscan itself still runs steghide every time | Claude's choice. The suite ran steghide 295 times, only 43 of them different, which took the Windows suite from 112 s to 276 s; it now takes 103 s. Every different run still reaches the real steghide | 26 |
| 2026-12-04 | Each check is told, in its context's `found`, what the scan found before it: in the things examined before, and in this one by the checks that ran before it, as (the Target, the Finding) pairs. Checks only read it, and a new scan starts with nothing | Isaac's choice (a clue check that reads what earlier checks found). No working check changes. Committed on its own, like Step 26's `passphrases` | 26b |
| 2026-12-04 | A new check, `passphrase_clues`, lists the clues (a `[*] possible passphrase` note each); steghide reads that list and tries each. steghide is not rewritten to dig the clues out itself | Isaac's choice ("a clue check"). Keeps the trick as its own file, the way every other trick is added, and leaves the working steghide check almost untouched | 26b |
| 2026-12-04 | A clue is every short text (40 characters or fewer) the scan already found in the picture: comments, readable decoded messages, strings, short metadata values, and the value after a label like "the passphrase is X". Tried exactly as written, with only wrapping quotes and a trailing full stop trimmed | Isaac's choice ("every short text"). The widest net short of guessing; nothing is invented or varied (wordlists stay in the Backlog). The cost was raised once and is the 20-per-picture cap below | 26b |
| 2026-12-04 | Clues reach only the picture they were found in, by the checks that ran before steghide on it. A clue in another file of the same run, or one found after the picture was tried, is not used | Isaac's choice ("this file, found first"). The simple, predictable rule; the two wider reaches are in the Backlog | 26b |
| 2026-12-04 | At most 20 clues are tried per picture (`clues` under `[limits]`); any more are listed but not tried, with a note counting them | Isaac's choice ("20 per picture"). Each clue is another steghide run (~0.33 s on Windows), so a picture full of strings stays bounded | 26b |
| 2026-12-05 | `passphrase_clues` runs on JPEG, BMP and WAV only (the files steghide opens) and never parses the file — it reads the earlier checks' findings from the context. Clues are tried labelled-value first, then places a person usually writes (comment, title, EXIF Artist and the like), then everywhere else; duplicates once. A match names the clue's source; nothing-came-out counts the clues apart from the empty and typed ones | Claude's choice. Running only where steghide can use the clues keeps other reports clean; the ranking tries the likeliest passphrase first within the 20-clue budget | 26b |
| 2026-12-06 | Step 27 wraps exiftool and binwalk; zsteg and pngcheck become Step 27b, for after Isaac has installed them | Isaac's choice (all four tools), split as the question said it would be | 27 |
| 2026-12-06 | When a wrapped tool and a built check do the same job, both run and the tool shows only what flagscan's own checks didn't | Isaac's choice ("Both; tool fills gaps"). No line appears twice, and every built check still works without the tool | 27 |
| 2026-12-06 | exiftool and binwalk run in every scan, on every file, files found inside other files included | Isaac's choice ("Both, every scan, every file"; Claude had recommended exiftool always and binwalk with --profile full only). Measured: about 1.9 s more per file from Windows (binwalk 1.5 s, exiftool 0.35 s), 1.3 s in WSL. On big files binwalk takes about 0.3 s per MB (22 s for 50 MB of random bytes, 37 s for 133 MB of text, in WSL) | 27 |
| 2026-12-06 | binwalk's new finds each get a note; the ones flagscan can open are cut out from where they start to the end of the file and scanned, at most 20 per file ('hidden') | Isaac's choice ("Note + scan what it opens"). So a flag in a bzip2 stream inside a file is found | 27 |
| 2026-12-06 | exiftool: JSON with each field's group (`-j -G1 -n -a -u`), the copy always named `in.bin`; left out: System, File (but its Comment), Composite, ExifTool, what another check shows for that file type, numbers, raw bytes, all-zero dates; searched but not listed: the colour profile and version fields; dates listed but not decoded; warnings as notes except in JPEG, PNG and zip | Claude's choice, from running exiftool on every sample, a Windows wallpaper, a PDF and a Linux program: the System fields describe the temporary copy; a PDF carried about 40 colour-profile fields; decoding the zeros of an empty gzip date gave nonsense "readable" lines; the zip comment and the PNG trailer warning repeated the archives and hidden-files checks; a `.pcap` name made exiftool expect a format and fail | 27 |
| 2026-12-06 | binwalk: a find is left out when it is the file itself, at an offset hidden-files reported, a known part of a known file (a PNG's zlib and EXIF, a JPEG's EXIF, a PDF's zlib, a zip's records, anything inside an archive flagscan opens), not a file (copyright lines, Unix paths, tables of constants), or, in a program, anything flagscan can't open. Pieces cut out of a file binwalk already read are not read again | Claude's choice, from running binwalk on every sample and real files: every PNG gave its own zlib, every EXIF photo its TIFF block, and `/bin/ls` over a dozen chance firmware matches. Re-reading a cut-out piece would only repeat the finds, the reason hidden-files skips them too | 27 |
| 2026-12-06 | exiftool's listed fields count as passphrase clues (one added case in `passphrase_clues`), fields a person writes first (an IPTC caption, a PDF author) | Claude's choice, stated in the brief: Isaac's 26b rule "every short metadata value" | 26b, 27 |
| 2026-12-06 | Once exiftool or binwalk has run, the advice to run it by hand is dropped; without the tool, its check keeps that advice as its own. binwalk's `binwalk -e` advice (save the finds to disk) stays either way | Claude's choice, the same as steghide's in Step 26 | 27 |
| 2026-12-06 | In the tests, exiftool and binwalk runs are remembered the way steghide's are (`tests/helpers.py`): the same arguments and file contents give the earlier answer. Each different file still reaches the real programs once | Claude's choice. The suite scans 243 different files, each now meeting both tools | 27 |
| 2026-12-06 | exiftool, on rechecking: in a text file every field is searched for flags but not listed or decoded, and exiftool's complaints about the text are left out; the same text under a language ending is listed once; at most 50 fields are listed per file, the rest still searched and decoded; a flag an earlier check already reported isn't reported again | Claude's choice, from running Step 27 on more kinds of file: a real JSON schema listed 28 of its own keys, an SVG its namespace, a binary plist 200 fields, and a font each of its names twice; `iptc_caption.jpg` said "ExifTool: flag found" for a flag the flag search had already shown. Searching a text's fields still found flags written as `&#115;` in HTML and `\u0073` in JSON | 27 |
| 2026-12-06 | binwalk, on rechecking: an archive counts only up to where it really ends (a gzip, bzip2 or xz stream unpacked a piece at a time, at most 'unpack_mb'; a tar's and a 7z's headers read); text that only describes text (HTML, XML, a script's first line) is not a file; two signatures at one offset give one piece; an answer without binwalk's table is unreadable, not "nothing found" | Claude's choice: a bzip2 stream stuck on after a gzip, a tar or an xz was missed, because the whole file counted as the archive; text files gave notes such as `XML document` | 27 |

## 10. Plan change log

| Date | Change |
|---|---|
| 2026-11-10 | First draft, written by Claude at Isaac's request |
| 2026-11-10 | Isaac's design input. The command is now flag format + files, with one report per file. File type and next actions moved into Phase 1 as the new Step 3, so Phase 1 has 7 steps and every later step moved up one number. The old "real file type" step became "File type, deeper" (Step 13). Linking files together went to the Backlog as the long-term goal |
| 2026-11-21 | Steps 17 to 19 had been recorded with the date 2026-11-11 by mistake; corrected to 2026-11-14, 2026-11-15 and 2026-11-17 |
| 2026-11-10 | The Record beat changed: each step now ends with a pull request on GitHub that Isaac merges, in place of a local commit |
| 2026-11-11 | New Step 8, "Next-move advisor", added at the end of Phase 1 at Isaac's request. Every later step moved up one number (the tool adapter is now Step 25). Step 3 is unchanged: its per-type list becomes the fallback |
| 2026-11-11 | New Step 29, "Network captures" (Wireshark / tshark), added to the end of Phase 6 at Isaac's request. The steps of Phases 7 and 8 moved up one number (Images to PDF is now Step 30) |
| 2026-11-26 | New Step 30, "CyberChef", added at the end of Phase 6 at Isaac's request. The steps of Phases 7 and 8 moved up one number (Images to PDF is now Step 31) |
| 2026-11-26 | Order change: after Step 21 comes Step 25 (tool adapter), then Step 26 (steghide), then back to Step 22. Isaac: steghide "should be rlly rlly useful for jpeg", and Step 22's choice between building a wider pixel scan and wrapping zsteg also depends on the adapter. Steghide 0.5.1 is already installed in Isaac's WSL Ubuntu; stegseek is in Ubuntu's package list but not installed |
| 2026-11-26 | New Step 33, "Progress report", at Isaac's request: the report shows every step taken and its outcome (Isaac's example: `Base64 Decode: Nothing spotted`). It sits in Phase 8 with the other output steps but is done now, before Step 26, because every later step will report itself through it. Phase 8's other steps moved up one number (Save and export is now Step 34) |
| 2026-11-27 | New rule under "Changing the plan": a step done early keeps its number, and branches merge in the order they were built (Isaac's choice), so main gets Steps 20, 21, 25, 33 in that order |
| 2026-11-28 | Order change: Step 22 (wider pixel scan) comes now, before Step 26 (steghide), at Isaac's pick ("Today: step 22"). Nothing else moves |
| 2026-12-02 | v0.4 review at Isaac's request ("revise v0.4, see if there is any bug"): ten bugs found. Isaac: fix the first four now. They change finished steps: decoding long texts (Steps 9 and 10), what counts as text (Steps 3 and 14), the EXIF thumbnail in photos (Step 16) and PNG chunks that real programs write (Step 18). Each fix gets Isaac's decisions first, a sample and a test, on the branch `fix-v0.4-review` |
| 2026-12-02 | New section 8, "Improvements", for later tidy-ups that aren't wrong answers (Isaac's choice); bugs 5 to 10 from the v0.4 review moved there from the Backlog. Decision log, Plan change log and the old-build map became sections 9, 10 and 11 |
| 2026-12-02 | Order change: Step 23 (JPEG structure) comes now, before Step 26 (steghide), at Isaac's pick ("continue on step 23"). Nothing else moves |
| 2026-12-02 | Isaac renamed the GitHub repository from `ctf-file-flagscan` to `file-flagscan`; D2, D4 and the Repository line now use the new name |
| 2026-12-02 | At Isaac's request: section 1 gained a note on what makes flagscan different from CyberChef, and Step 30 (CyberChef) moved from Phase 6 into the Improvements list (section 8), which now also holds upgrades taken out of the step list. Step numbers don't change, so the step list goes 29, 31 |
| 2026-12-02 | v0.5 review at Isaac's request ("check everything for v0.5"): twelve findings. Isaac: fix 1 to 11 now; 12 (long text cut at 100 characters) goes to Improvements. The fixes change finished steps: the metadata check (Step 24: wrongly typed GPS fields crash it, decoding has no overall limit, XMP values kept in nested attributes are missed, an XMP packet padded with zero bytes isn't read, a damaged EXIF floods one line, the step line says "no EXIF or XMP" when some couldn't be read), the JPEG walks (Steps 16 and 23: junk and fill bytes between segments, device-written APP segments counted as unknown, identical notes merged), the thumbnail (v0.4 fix 3: two thumbnails share one file name) and decoding long texts (v0.4 fix 1: rockyou.txt became 20 s slower). Each fix gets Isaac's decisions first, a sample and a test, on the branch `fix-v0.5-review`. The end-of-phase run on Isaac's challenge files found no pictures among them, so Phase 5 was tried on hand-made and Pillow-made pictures only |
| 2026-12-03 | Step 26 split at Isaac's pick: Step 26 tries an empty passphrase, then passphrases typed with a new `--passphrase` option; trying passphrases found earlier in the same scan becomes Step 26b, right after it, because it changes what the engine hands a check (a section-3 shape). The typed passphrases travel in the run's context next to the flag prefix, a small change to that shape that is committed on its own (Isaac's choice). The version is v0.5: Isaac merged Steps 23 and 24 and both reviews' fixes, and marked it with a `v0.5` branch |
| 2026-12-06 | Step 27 split at Isaac's pick (all four tools): Step 27 wraps exiftool and binwalk, which are already installed in WSL; zsteg and pngcheck become Step 27b, for after Isaac has installed them (Claude doesn't install programs). The brief said all four wouldn't fit one sitting. Nothing else moves |
| 2026-12-07 | New Step 28b, "Disk images without the manual work", right after Step 28, at Isaac's pick in Step 28's brief: Isaac's Backlog idea of 2026-12-03 (a timeline that points out odd events, shell history and system logs shown without being asked, `$OrphanFiles`) becomes its own step, so Step 28 stays as planned (partitions, the file list, files taken out, deleted ones too, and each scanned). Nothing else moves |

## 11. Where the old build did each thing

The old build is at `C:\Claude\ctf-toolkit-reference\`. It's for looking things up, not for copying in.

| Phase | Look in |
|---|---|
| 1 | `ctf.py` (command line), `ctfkit/flags.py` (flag matcher), `ctfkit/filetypes.py` (file types), `ctfkit/output.py` |
| 2 | `ctfkit/decoders.py`, `ctfkit/solver.py` |
| 3 | `repair_header` in `ctfkit/filetypes.py`; `scan_strings`, `scan_embedded`, `scan_zip` in `ctfkit/filescan.py` |
| 4 | `scan_png`, `png_ihdr`, `scan_lsb` in `ctfkit/filescan.py` |
| 5 | `scan_jpg`, `show_exif` in `ctfkit/filescan.py` |
| 6 | Nothing. The old build never called outside tools |
| 7 | `ctfkit/convert.py` |
| 8 | `Scanner.save` in `ctfkit/filescan.py`; interactive mode in `ctf.py` |
