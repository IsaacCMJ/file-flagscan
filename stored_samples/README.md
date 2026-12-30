# Stored samples

Sample files that `make_samples.py` can't make by itself, so they are kept in git. The plan says
so in section 5: samples that need an outside tool to create are made once and stored.

The steghide samples (Step 26) need steghide itself: how it hides a file (in places picked by the
passphrase, compressed and encrypted) exists only inside steghide. `make_samples.py` lists them with
their expected answers like every other sample and copies them into `samples/`; `steghide_milk.jpg` and
`steghide_pier.jpg` go into `samples/nearness.zip` (Step 51), as its `cat.jpg` and `photo.jpg`.

To make them again (needs Pillow, and steghide on this system or in WSL):

    python make_samples.py --steghide

The ext4 file system (Step 28), `ext4_files.img`, needs Linux's own `mke2fs` and `debugfs`: an ext4
file system is too involved to build by hand, unlike the FAT one `make_samples.py` builds itself.
`make_samples.py` puts it inside an MBR partition table to make `disk_mbr_ext4.img`. One of its files,
`/tmp/gone.txt`, is deleted the way Linux does it: debugfs frees the file, then the list of its blocks
and its size are emptied by hand, which `rm` on a running Linux does by itself.

The second ext4 file system (Step 28b), `ext4_activity.img`, is made the same way, and its times tell
a story for the timeline: a small Linux system installed on 2026-11-30, worked on by hand on
2026-12-02, started again on 2026-12-04. `make_samples.py` lists each file's created, changed and
modified times, and debugfs sets every one of them (mke2fs stamps each file with the moment it runs).
`/tmp/key.bin` is deleted the way Linux does it, and the folder `/tmp/old` is deleted with a draft in
it, so the draft's name is gone: Sleuth Kit finds only its record (in `$OrphanFiles`), and its
contents still come back. `make_samples.py` copies it as `disk_activity.img`, a file system on its
own, with no partition table.

To make both again (needs `mke2fs` and `debugfs`, from e2fsprogs, on this system or in WSL):

    python make_samples.py --disk

The dumps (Step 32) are of `dumped.zip`, which is kept with them: each dump must rebuild it byte for
byte, and zlib can compress the same file differently on another machine, so the zip is stored, not
made. The real tools made them: xxd (`xxd`, `xxd -p`, `xxd -i` and `xxd -e`), hexdump (`hexdump -C`, and
plain `hexdump`), base64, and Windows PowerShell's `Format-Hex`, saved the way `>` saves it (UTF-16).
flagscan refuses plain `hexdump` and `xxd -e`: on a PC they show each group of bytes back to front.
Two things about the Format-Hex one:

- Its Path line is in the language Windows was set to when it was made (`路徑:` on a Windows set to
  Traditional Chinese), and the folder in it was changed to `C:\ctf`, so no one's own folders end up in git.
- It has no line for the zip's last byte. Windows PowerShell's `Format-Hex -Path` leaves out a last
  line that holds a single 00 byte, and the zip is 401 bytes long, so its last line is just that byte.
  flagscan puts the byte back.

To make them again (needs xxd and hexdump on this system or in WSL, and Windows PowerShell, so Windows):

    python make_samples.py --dumps
