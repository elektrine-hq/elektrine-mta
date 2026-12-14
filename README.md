# elektrine-mta

Zero-disk Rust MTA, edge proxy, Monarch key-share oracle, and UKI tooling for
Elektrine.

## Workspace layout

- `crates/elektrine-core`: `#![no_std]` `#![forbid(unsafe_code)]` crypto library
  (X-Wing / ML-KEM-768 + X25519 sealing, AES-SIV aliases, MODP-4096 and
  Ristretto255 threshold VOPRF, Ristretto255 ECVRF for private Key Transparency,
  GF(256) Shamir secret sharing, RFC 9458 OHTTP + BHTTP, Privacy Pass blind RSA
  vouchers, Attested RLN STARKs, OPAQUE, and BLAKE3 franking).
- `crates/elektrine-edge`: RAM-only edge proxy (`elektrine-edge`) supporting
  `blind_l4` SNI TCP passthrough, HTTP/1.1 & WebSocket L7 proxying with SSRF
  blocking, Edge Rules, bounded RAM GET cache, Atomine PoW / Privacy Pass /
  Attested RLN gating, ECH config reload, Caddy on-demand TLS checks,
  `/dev/sev-guest` attestation, and RFC 9458 OHTTP relay/gateway.
- `crates/elektrine-dns-mirror`: Lightweight RAM-only authoritative DNS mirror
  for dedicated edge/Compute nodes.
- `crates/elektrine-node-apps`: Self-hosted node daemon for `arblarg_node`,
  `social_pds`, and `ap_relay` Compute roles.
- `crates/monarch`: Standalone RAM-locked threshold VOPRF and AES-SIV blind
  oracle daemon and CLI (`monarch`).
- `crates/mta-filter`: In-process pure-Rust mail filter (SPF/DKIM/DMARC/FCrDNS,
  DNSBL/URIBL, archive/magic-byte inspection, and static spam classifier) used
  by `mta-inbound` and `mta-outbound`.
- `crates/mta-inbound`: Port 25/587/465 SMTP receiver with `memfd_secret` RAM
  buffers, `mta-filter` scanning, edge sealing, signed delivery receipts, and
  AMD SEV-SNP attestation.
- `crates/mta-outbound`: Outbound HTTP relay API with Stealth Send batching and
  optional cover traffic, DANE TLSA / MTA-STS checks, SSRF filtering, encrypted
  RAM 4xx deferral ring, and embedded Monarch oracle endpoints.
- `crates/uki-seal`: AMD SEV-SNP `/dev/sev-guest` `ELKRAW01` raw block vault
  sealer/unsealer, attested RAM bootstrap agent, and network/WireGuard importer
  for [`elektrine-hq/elektrine-uki`](https://github.com/elektrine-hq/elektrine-uki).

## Build and test

```sh
cargo test --locked --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p elektrine-core --no-default-features
```

## Fuzzing

Fuzz targets live under `fuzz/` (`fuzz_shamir`, `fuzz_kt_vrf`,
`fuzz_mail_format`, `fuzz_mta_inbound_parsers`) and run with nightly
`cargo-fuzz`:

```sh
cargo +nightly fuzz run fuzz_shamir
cargo +nightly fuzz run fuzz_mta_inbound_parsers
```

## Reproducing release binaries

`Dockerfile` uses digest-pinned base images, `--locked`, fat LTO, single codegen
unit, `SOURCE_DATE_EPOCH=0`, and path prefix remapping so local builds can be
compared against the `binary_sha256` and AMD SEV-SNP reports published on
`/transparency`:

```sh
docker build --target mta-inbound -t elektrine-mta-inbound:repro .
docker run --rm --entrypoint sha256sum elektrine-mta-inbound:repro /usr/local/bin/mta-inbound

docker build --target mta-outbound -t elektrine-mta-outbound:repro .
docker run --rm --entrypoint sha256sum elektrine-mta-outbound:repro /usr/local/bin/mta-outbound /usr/local/bin/monarch
```

Note: bit-for-bit parity still requires matching the Debian Bookworm APT
toolchain packages installed in `deps-stub`.

### Verifying AMD SEV-SNP attestation

1. Run `node ../scripts/verify_attestation.mjs https://elektrine.com` to verify
   live `/api/attestations/log` reports against AMD's `ARK -> ASK -> VCEK` chain,
   TCB floors, `REPORT_DATA` bindings, and ML-DSA-65 signed UKI pins.
2. Or fetch `https://elektrine.com/api/mta/attestations`, match `binary_sha256`
   against a local build from the same `mta-<tree>` tag, and verify the
   1184-byte `sev_snp_report` against AMD KDS
   (`https://kdsintf.amd.com/vcek/v1/Milan/cert_chain`).

## Source

`https://github.com/elektrine-hq/elektrine-mta`

## License

Apache-2.0. See [LICENSE](LICENSE).
