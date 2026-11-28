"""Hand-made findings, one of each kind, for checking how the report looks (the --demo switch)."""
from .model import Finding, Kind, Target


def demo_findings(target, prefix):
    inside = Target(name="secret.txt", data=b"", origin=f"{target.name} > zip at 0x18f")
    return [
        Finding(Kind.STEP, "File type: PNG image", check="demo"),
        Finding(Kind.STEP, "Base64 Decode: flag found", check="demo"),
        Finding(Kind.FLAG, f"{prefix}{{example_flag}}", check="demo", where="text chunk 'Comment'", how="base64"),
        Finding(Kind.WARNING, "named .txt but the content is a PNG image", check="demo"),
        Finding(Kind.NOTE, "PNG image, 800 x 600 pixels", check="demo"),
        Finding(Kind.NEXT, f"Check the pixel bits: zsteg -a {target.name}", check="demo"),
        Finding(Kind.DATA, "zip archive found inside", check="demo", where="offset 0x18f", data=inside),
        Finding(Kind.NEXT, f"Look for files inside: binwalk {target.name}", check="demo"),
    ]
