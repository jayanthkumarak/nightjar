# Vendored Numbat schemas (0.5.0)

These seven JSON Schema files are vendored copies from
perplexityai/numbat at commit
`3cf9fadfaeb60e63c570f1448feedbeecb23d544`
(`docs/schema/v0.5.0/`), Apache-2.0. They are the validation
contract for `testdata/numbat/` fixtures (T0.6) and, later, the
ingest gateway's schema validators (T1.2 ships 0.4.0 and 0.5.0).

Do not edit these files in place. To update them for a newer
Numbat schema version, download that version's directory into a
new `vX.Y.Z/` folder beside this one and update the fixtures and
tests in the same change.
