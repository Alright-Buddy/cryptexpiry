# Contributing

Thanks for helping. The most useful contributions are small: a crypto library cryptexpiry
doesn't know yet, an API spelling it misses, or a false alarm with the line that caused it. Thanks :D

## Set up

```bash
git clone https://github.com/Alright-Buddy/cryptexpiry
cd cryptexpiry
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m unittest discover tests
```

cryptexpiry itself uses only the Python standard library (3.11 or newer). The `dev` extra adds
the CycloneDX schema validator and Hypothesis, used only by the tests.

## Common changes

**A crypto library it doesn't know.** Add one line to `DEPENDENCY_PACKAGES` in
`src/cryptexpiry/rules.py`, under the right rule (PQ101 quantum-breakable, PQ102 weak or
abandoned, PQ103 general toolbox, PQ190 post-quantum) and ecosystem. Names are written the
way that ecosystem compares them (lowercase for npm, Maven `group:artifact`...).

**An API spelling it misses.** Add the spelling to the rule's pattern in `rules.py` and a
line to the matching file in `tests/fixtures/api/` with an `@expect` comment naming the
rules that line must trigger. Lines without `@expect` must trigger nothing, so that file
catches false alarms too. Update the rule's `about=` text if it has one.

**A false alarm.** Add the line to `tests/fixtures/api/` with `@expect` (empty, or the
rules that *should* fire), then make the test pass.

**A rulebook changed.** Policies are data in `src/cryptexpiry/policies.py`, each with its
sources and an "as of" date. Update the date with the content.

## Guidelines

- Plain English in everything users read: findings, explanations, README. Technical
  detail stays, jargon doesn't.
- No new runtime dependencies.
- Anything read from a scanned repository is untrusted: read files through
  `safeio.py`, and keep new patterns on one line (`tests/test_safety.py` checks).
- Tests for every change, run on the oldest supported Python too.
- Security problems: see [SECURITY.md](SECURITY.md), not a public issue.
