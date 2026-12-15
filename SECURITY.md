# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue: on the repository's
**Security** tab, choose **Report a vulnerability**. You'll get an answer within a week.
Once a fix is released, the advisory is published with credit to you (unless you'd rather
not be named).

Only the latest release gets security fixes.

## What cryptexpiry promises

cryptexpiry is built to be run on code you don't trust, such as a pull request from a
stranger in CI. With any repository as input, it should never:

- **run anything** from it: no code execution, no build tools, no plugins
- **use the network**: it makes no connections at all
- **read outside it**: symlinks inside the scanned folder are not followed
- **hang or crash**: FIFOs and devices are skipped, file sizes are capped, XML entity
  tricks are refused, deeply nested JSON is skipped, and the built-in patterns can't
  run on across lines
- **write anywhere but the output file you named**, and a symlink planted at that name
  is replaced, not followed
- **print key material**: reports describe keys (algorithm, size, dates), never contain them
- **let file contents control your terminal or reports**: control characters, Unicode
  direction overrides and invisible characters (zero-width, tag characters) are shown as
  escapes, Markdown and HTML reports escape everything that comes from the repository, and
  secret-looking values are hidden in code snippets
- **be told to skip a file** by anything written inside it: only a visible
  `cryptexpiry:ignore` comment, `.cryptexpiryignore` or the config can do that

Breaking any of these is a vulnerability: please report it.

**How you start it matters.** Use the `cryptexpiry` command. `python -m cryptexpiry` puts the
current folder first on Python's import path; cryptexpiry removes it before importing anything
else, which stops a planted `json.py` and the like, but if the scanned folder contains its
own `cryptexpiry/` folder, Python runs that instead and cryptexpiry never starts. Run from inside
code you don't trust, use `cryptexpiry` or `python -P -m cryptexpiry`.

## Not covered

- A repository's own `cryptexpiry.toml` is trusted to configure the scan: it can turn rules
  off or change severities, like any other change in a pull request. Review it like code.
  What it can ask for is limited, though: custom patterns that would make the regex engine
  backtrack for ages (`(a+)+`, `(a|ab)+`) are refused, `max-size` is at most 100 MB, and
  exclude lists are capped. A custom pattern can still be slow without being refused
  (`a.*b.*c` on long lines); lines over 5,000 characters are never searched, which bounds it.
- cryptexpiry finds crypto by reading text. A finding it misses is a gap in coverage, not a
  vulnerability: please open a regular issue ("missed crypto").
