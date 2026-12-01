# BIP 324 transport

The encrypted transport (`Haskoin.Network.Transport`, `.Transport.Cipher`,
`Haskoin.Crypto.ChaCha20Poly1305`), its specs `TransportSpec`,
`ChaCha20Poly1305Spec` and `TransportCoreSpec` (Podman), and the ElligatorSwift
binding it needs in secp256k1-haskell.

## Dependencies

- ElligatorSwift is `Crypto.Secp256k1.EllSwift` of secp256k1-haskell 3.1.0
  (flag `ellswift`), pinned in `stack.yaml` by commit until its release. It
  needs libsecp256k1 0.4.0 or later: Ubuntu 24.04 has 0.2.0, Fedora 0.6.0.
  The vectors of ellswift itself are tested in that package, not here.
- crypton's ChaCha `State` buffers like Core's `ChaCha20`; `setCounter32` on a
  fresh state is Core's `Seek`, and its counter overflow carries into the
  first word of the nonce as Core's does (vector at block 0xffffffff).

## Tests

- Vectors: `data/bip324_packet_encoding_test_vectors.csv` (the BIP's file)
  and `data/core_chacha20poly1305_vectors.json`, made from `crypto_tests.cpp`
  by a script that parses the calls `TestChaCha20(...)` and the others.
- Random bytes of megabytes in a `Gen`: `vectorOf n arbitrary` takes seconds;
  `randBytes` of `TransportSpec` expands 32 random bytes with ChaCha20.
- `TransportCoreSpec`: the node connects out with
  `addconnection ADDR outbound-full-relay true` (the last argument asks for
  v2) to a `listenForNode` socket; after a v1 hang-up it reconnects to the
  same address with v1, and `meet` connects to the socket again.
