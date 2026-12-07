# Stored samples

Sample files that `make_samples.py` can't make by itself, so they are kept in git. The plan says
so in section 5: samples that need an outside tool to create are made once and stored.

The steghide samples (Step 26) need steghide itself: how it hides a file (in places picked by the
passphrase, compressed and encrypted) exists only inside steghide. `make_samples.py` lists them with
their expected answers like every other sample and copies them into `samples/`.

To make them again (needs Pillow, and steghide on this system or in WSL):

    python make_samples.py --steghide

The ext4 file system (Step 28), `ext4_files.img`, needs Linux's own `mke2fs` and `debugfs`: an ext4
file system is too involved to build by hand, unlike the FAT one `make_samples.py` builds itself.
`make_samples.py` puts it inside an MBR partition table to make `disk_mbr_ext4.img`. One of its files,
`/tmp/gone.txt`, is deleted the way Linux does it: debugfs frees the file, then the list of its blocks
and its size are emptied by hand, which `rm` on a running Linux does by itself.

To make it again (needs `mke2fs` and `debugfs`, from e2fsprogs, on this system or in WSL):

    python make_samples.py --disk
