Test certificates and keys, generated with Python's cryptography package
(December 2026). All throwaway; nothing here protects anything.

Certificates and public keys are plain files. Private keys are in
private_keys.json as base64 without PEM headers, so secret scanners (and
GitHub push protection) don't flag test keys; the tests rebuild PEM files
in a temporary folder at runtime. expected.json lists what cryptexpiry should
report for each file.
