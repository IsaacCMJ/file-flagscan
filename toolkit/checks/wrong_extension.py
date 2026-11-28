"""Check: the file's name says one type and its content says another."""
import os

from ..filetype import DESCRIPTIONS, EXTENSIONS, identify, type_for_extension
from ..model import Finding, Kind
from . import check, step
from .broken_header import repair


@check("wrong_extension", about="A file whose name says one type while its content is another",
       title="Extension check")
def wrong_extension(target, context):
    claimed = type_for_extension(target.name)
    actual, description = identify(target.data)
    if not target.data:
        return [step("wrong_extension", "skipped: the file is empty")]
    if claimed is None:
        return [step("wrong_extension", "skipped: the name has no extension it knows")]
    if claimed == actual:
        return [step("wrong_extension", "the name matches the content")]
    extension = target.name.rsplit(".", 1)[-1]
    if actual == "unknown":
        if repair(target.data):
            # the broken_header check explains this one in detail
            return [step("wrong_extension", "the start of the file is damaged (see Broken header)")]
        message = (f"named .{extension} but it doesn't start like a {DESCRIPTIONS[claimed]}: "
                   "the header may be damaged, or the name is a decoy")
        return [Finding(Kind.WARNING, message, check="wrong_extension")]
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    better_name = f"{stem}.{EXTENSIONS[actual][0]}"
    return [
        Finding(Kind.WARNING, f"named .{extension} but the content is: {description}", check="wrong_extension"),
        Finding(Kind.NEXT, f"Make a copy named {better_name} and open it as a {description}", check="wrong_extension"),
    ]
