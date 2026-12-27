# elektrine-mta

Zero-disk Rust MTA, edge proxy, Monarch key-share oracle, and UKI tooling for
Elektrine.

## Workspace layout

- `crates/elektrine-core`: `#![no_std]` `#![forbid(unsafe_code)]` crypto library
  (X-Wing / ML-KEM-768 + X25519 sealing, independent forward-secret chained
  epoch keys, AES-SIV aliases, MODP-4096 and
  Ristretto255 threshold VOPRF, Ristretto255 ECVRF for private Key Transparency,
  GF(256) Shamir secret sharing, RFC 9458 OHTTP + BHTTP, Privacy Pass blind RSA
  vouchers, Attested RLN STARKs, OPAQUE, and BLAKE3 franking).
- `crates/elektrine-edge`: RAM-only edge proxy (`elektrine-edge`) supporting
  `blind_l4` SNI TCP passthrough, HTTP/1.1 & WebSocket L7 proxying with SSRF
  blocking, Monarch 2-of-N Threshold TLS, Edge Rules, bounded RAM GET cache,
  Atomine PoW / Privacy Pass / Attested RLN gating, ECH config reload, Caddy
  on-demand TLS checks, `/dev/sev-guest` attestation, and RFC 9458 OHTTP
  relay/gateway.
- `crates/elektrine-dns-mirror`: Lightweight RAM-only authoritative DNS mirror
  for dedicated edge/Compute nodes.
- `crates/elektrine-node-apps`: Self-hosted node daemon for `arblarg_node`,
  `social_pds`, and `ap_relay` Compute roles.
- `crates/fission-origin`: Origin sidecar proxy and SRI shell builder for
  m-of-m XOR request splitting behind multiple edge PoPs.
- `crates/monarch`: Standalone RAM-locked blind oracle and threshold signing
  daemon/CLI (`monarch`) supporting threshold VOPRF, AES-SIV burner encoding,
  FROST Ed25519, and 2-of-N P-256 Threshold TLS.
- `crates/mta-filter`: In-process pure-Rust mail filter (SPF/DKIM/DMARC/FCrDNS,
  DNSBL/URIBL, archive/magic-byte inspection, static spam classifier, and
  TEE-sealed online hashed-feature Bayesian model) used by `mta-inbound` and
  `mta-outbound`.
- `crates/mta-inbound`: Port 25/587/465 SMTP receiver with `memfd_secret` RAM
  buffers, enclave-generated ECDSA P-256 MX TLS keys (`ELEKTRINE_MX_ENCLAVE_TLS`)
  attested for DANE `TLSA 3 1 1`, `mta-filter` scanning, authenticated local/mesh
  control API (`/api/v1/bayes/train`, `/api/v1/tlsa`), edge sealing, signed
  delivery receipts (including TEE-signed SPF/DKIM/DMARC verdicts, spam score,
  and Key Transparency epoch), and AMD SEV-SNP attestation.
- `crates/mta-outbound`: Outbound HTTP relay API with enclave-generated and
  XChaCha20-Poly1305 sealed DKIM keys (`POST /api/v1/dkim/domains/:domain/generate`,
  `ELEKTRINE_DKIM_SEAL_KEY_HEX`), Stealth Send batching and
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
unit, `SOURCE_DATE_EPOCH=0`, pinned `snapshot.debian.org` APT timestamps
(`MTA_DEBIAN_SNAPSHOT=20261201T000000Z`, fail-closed by default), and path prefix
remapping so local builds can be compared bit-for-bit against the `binary_sha256`
and AMD SEV-SNP reports published on `/transparency`:

```sh
docker build --target mta-inbound -t elektrine-mta-inbound:repro .
docker run --rm --entrypoint sha256sum elektrine-mta-inbound:repro /usr/local/bin/mta-inbound

docker build --target mta-outbound -t elektrine-mta-outbound:repro .
docker run --rm --entrypoint sha256sum elektrine-mta-outbound:repro /usr/local/bin/mta-outbound /usr/local/bin/monarch
```

### Verifying AMD SEV-SNP attestation

1. Run `elektrined verify` (from [`elektrine-hq/elektrine-suite`](https://github.com/elektrine-hq/elektrine-suite))
   or `python3 scripts/verify_attestations.py` (from [`elektrine-hq/maid-node`](https://github.com/elektrine-hq/maid-node))
   to check live `/api/attestations/log` reports against AMD's `ARK -> ASK -> VCEK`
   chain, TCB floors, `REPORT_DATA` bindings, and signed UKI pins.
2. Or fetch `https://elektrine.com/api/mta/attestations`, match `binary_sha256`
   against a local build from the same commit, and verify the 1184-byte
   `sev_snp_report` against AMD KDS
   (`https://kdsintf.amd.com/vcek/v1/Milan/cert_chain`).

## Source

`https://github.com/elektrine-hq/elektrine-mta`

## License

Apache-2.0. See [LICENSE](LICENSE).
