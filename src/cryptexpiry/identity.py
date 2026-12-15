"""The names a repository uses to talk to cryptexpiry, in one place.

A config file, an ignore file, an inline marker, a pyproject table, and how
cryptexpiry recognises its own reports (so it doesn't scan them). The file walker
and the config loader take everything from here; a sibling tool built on the
same core would only need its own copy of this module.

Names inside the output formats (the "cryptexpiry:" CBOM properties, SARIF's
"cryptexpiryFingerprint/v1", the JSON "tool" field) are part of formats that are
frozen, so they stay where they are, spelled out.
"""

TOOL = "cryptexpiry"
CONFIG_FILE = f"{TOOL}.toml"            # cryptexpiry.toml
PYPROJECT_TABLE = TOOL                  # [tool.cryptexpiry] in pyproject.toml
IGNORE_FILE = f".{TOOL}ignore"          # .cryptexpiryignore
IGNORE_MARKER = f"{TOOL}:ignore"        # "# cryptexpiry:ignore=PQ001" on a line
OWN_FILES = frozenset({IGNORE_FILE, CONFIG_FILE})  # settings name patterns on purpose

# How each report format cryptexpiry writes begins, so a report left in the
# repository isn't scanned again (it names every algorithm it found). A file
# counts as a report only if its extension fits AND it starts that way, so a
# marker pasted into source code or a key file can't hide it from the scan.
REPORT_EXTENSIONS = frozenset({"json", "sarif", "html", "htm", "md", "markdown", "txt",
                               "log", "out", ""})
HTML_START = b"<!doctype html>"
HTML_TITLE = f"<title>{TOOL} report</title>".encode()
MARKDOWN_START = f"# {TOOL} report\n".encode()
JSON_TOOL = f'"tool": "{TOOL}"'.encode()             # json report, baseline
JSON_KINDS = (b'"format": "cryptexpiry-report"', b'"kind": "baseline"')
TOOL_COMPONENT = f'"name": "{TOOL}"'.encode()        # sarif driver, cbom tools
