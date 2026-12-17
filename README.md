# flagscan

A first-pass helper for CTF files. Work in progress: `PLAN.md` says what's built and what's next.

```
python flagscan.py <flag prefix> <file> [more files]
python flagscan.py academy chall.png notes.txt
```

The flag prefix is the part of a flag before the braces: for `academy{...}` type `academy`, for `hkcert26{...}` type `hkcert26`.

Typed alone, `python flagscan.py` asks for the flag prefix, then for a file (drag it into the window) or text
(paste it), and after each scan for the next one, until an empty line. Options still apply: `--save` with
nothing else saves what each scan finds inside.

## Install as a command

So that `flagscan academy chall.png` works from any folder. Nothing is downloaded: `bin\flagscan.cmd` (Windows)
and `bin/flagscan` (WSL) run `flagscan.py` with whatever is typed after them. Run once, from this folder:

- Windows (PowerShell), then open a new terminal:
  `[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$PWD\bin", "User")`
- WSL (Ubuntu), then open a new terminal: `mkdir -p ~/.local/bin && ln -s "$PWD/bin/flagscan" ~/.local/bin/flagscan`

On Windows the launcher goes through cmd.exe, which takes `&`, `|`, `<`, `>` and `^` as its own, so text holding
them doesn't survive `--text`: paste it into the questions instead.
