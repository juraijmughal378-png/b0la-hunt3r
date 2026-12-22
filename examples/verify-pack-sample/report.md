# Example evidence pack (fixture, not a real finding)

Labelled sample for the `verify-pack` subcommand: the
`evidence-pack.json` beside this file is the proof-contract
fixture (synthetic `api.example.test` item, hash-only proof),
`replay.sh` performs no network request, and `manifest.json`
binds the three files by SHA-256 hash chain. The manifest is
unsigned — verification proves integrity against the sealed
bytes, not authenticity.
