# Keys: WIF, mini keys, Base58 extended keys, Cash Schnorr

`fromWif` and `fromMiniKey` (`Crypto/Keys/Common.hs`), `xPrvImport` and
`xPubImport` (`Crypto/Keys/Extended.hs`), and `verifyCashSchnorr`
(`Crypto/Signature.hs`): what a test needs to reach each of their checks.

## A test that must reach a check

- `fromWif` bounds the text at 52 characters before it decodes. The
  compressed WIF is 52 characters, so a test with white space on it stops
  at the bound: use the uncompressed WIF (51). A payload of 34 bytes is 54
  characters with the prefix 0x80: test it on `zeroPrefixNet` of `KeysSpec.hs`.
- An extended key in Base58 is 111 characters and its bound is 112: one
  character of white space still reaches the decoder, two do not.
- `verifyCashSchnorr` reads `s` from every byte after the first 32. A check
  widened to `> 64` lets a test of a cut vector pass: only a valid signature
  whose `s` starts with a zero byte, cut to 63 bytes, verifies then. The one
  in `SignatureSpec.hs` was made outside the library with a picked nonce.
- A mini key of a wrong length for a test: `S`, the Base58 alphabet, and
  SHA-256 of the text and `?` starting with 0x00, one string in 256. Search
  the last three characters after a prefix of a wiki example.
