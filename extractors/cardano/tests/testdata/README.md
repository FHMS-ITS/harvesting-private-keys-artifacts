# Byron test fixtures

`byron2.block` — a genuine **mainnet Byron main block** (heavyweight-delegation
producer signature), hex-encoded CBOR. Vendored from the pallas project
(txpipe/pallas) `test_data/byron2.block`, which pallas uses in its own
`main_block_isomorphic_decoding_encoding` test. Vendored (not depended-on) because
these fixtures are excluded from the crates.io tarball.

Used by the Byron block-header signature extraction tests to empirically pin the
to-be-signed constructions: a synced node already verified this block, so any
Ed25519 verify failure against our reconstructed message is our bug.
