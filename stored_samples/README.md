# Stored samples

Sample files that `make_samples.py` can't make by itself, so they are kept in git. The plan says
so in section 5: samples that need an outside tool to create are made once and stored.

The steghide samples (Step 26) need steghide itself: how it hides a file (in places picked by the
passphrase, compressed and encrypted) exists only inside steghide. `make_samples.py` lists them with
their expected answers like every other sample and copies them into `samples/`.

To make them again (needs Pillow, and steghide on this system or in WSL):

    python make_samples.py --steghide
