"""Check: the file's name says one type and its content says another."""
import os

from ..filetype import DESCRIPTIONS, EXTENSIONS, identify, type_for_extension
from ..model import Finding, Kind
from . import check
from .broken_header import repair


@check("wrong_extension", about="A file whose name says one type while its content is another")
def wrong_extension(target, context):
    claimed = type_for_extension(target.name)
    actual, description = identify(target.data)
    if claimed is None or claimed == actual or not target.data:
        return []
    extension = target.name.rsplit(".", 1)[-1]
    if actual == "unknown":
        if repair(target.data):
            return []   # the broken_header check explains this one in detail
        message = (f"named .{extension} but it doesn't start like a {DESCRIPTIONS[claimed]}: "
                   "the header may be damaged, or the name is a decoy")
        return [Finding(Kind.WARNING, message, check="wrong_extension")]
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    better_name = f"{stem}.{EXTENSIONS[actual][0]}"
    return [
        Finding(Kind.WARNING, f"named .{extension} but the content is: {description}", check="wrong_extension"),
        Finding(Kind.NEXT, f"Make a copy named {better_name} and open it as a {description}", check="wrong_extension"),
    ]
