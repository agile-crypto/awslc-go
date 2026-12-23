# Test vectors

Vendored unchanged from their sources; nothing here is generated or edited. Each family's step adds its own
directory and a section below with the source and its commit or download.

## cavp/: FIPS 180-4 (SHA-1, SHA-2) and FIPS 202 (SHA-3, SHAKE)

NIST CAVP response files, byte-oriented, downloaded 2026-12-23 from
`https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/`:

| Archive | sha256 | Files kept |
|---|---|---|
| `shs/shabytetestvectors.zip` | `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8` | `SHA1ShortMsg.rsp`, `SHA224ShortMsg.rsp`, `SHA256ShortMsg.rsp`, `SHA384ShortMsg.rsp`, `SHA512ShortMsg.rsp`, `SHA512_224ShortMsg.rsp`, `SHA512_256ShortMsg.rsp` |
| `sha3/sha-3bytetestvectors.zip` | `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c` | `SHA3_224ShortMsg.rsp`, `SHA3_256ShortMsg.rsp`, `SHA3_384ShortMsg.rsp`, `SHA3_512ShortMsg.rsp` |
| `sha3/shakebytetestvectors.zip` | `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7` | `SHAKE128ShortMsg.rsp`, `SHAKE128VariableOut.rsp`, `SHAKE256ShortMsg.rsp`, `SHAKE256VariableOut.rsp` |

The LongMsg and Monte Carlo files are left out (size); the ShortMsg files cover every message length from 0
to one block and more, and the VariableOut files every output length the CAVP tests.
