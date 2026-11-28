"""Check: the file's real type, and the next actions the config lists for that type."""
from ..filetype import identify
from ..model import Finding, Kind
from . import check, step


@check("file_type", about="The real file type from the first bytes, and the next actions for it")
def file_type(target, context):
    key, description = identify(target.data)
    # the step line shows the type during the scan; the note keeps it in the results (--quiet shows only those)
    findings = [step("file_type", description), Finding(Kind.NOTE, description, check="file_type")]
    for action in context.config.get("next_actions", {}).get(key, []):
        # replace, not str.format: an action may contain braces of its own
        findings.append(Finding(Kind.NEXT, action.replace("{file}", target.name), check="file_type"))
    return findings
