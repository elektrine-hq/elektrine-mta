# elektrine-mta

Zero-disk Rust MTA and cryptographic core powering Elektrine's inbound MX, outbound SMTP relay, and threshold key-share oracle.

## Workspace Layout

- `crates/elektrine-core`: `#![no_std]` `#![forbid(unsafe_code)]` cryptography library (X-Wing / ML-KEM-768 + X25519 hybrid sealing, AES-SIV stateless aliases, MODP-4096 and Ristretto255 threshold VOPRF, Ristretto255 ECVRF private Key Transparency (`kt_vrf`), constant-time GF(256) Shamir secret sharing (`shamir`), RFC 9458 OHTTP + RFC 9292 BHTTP (`ohttp`), Privacy Pass blind RSA vouchers, Attested RLN Goldilocks `Poseidon2-GL12` zero-knowledge DEEP-ALI FRI STARKs + Shamir slashing (`attested_rln`), OPAQUE, and BLAKE3 franking).
- `crates/elektrine-edge`: RAM-only Confidential Edge daemon (`elektrine-edge`): TLS SNI `blind_l4` zero-knowledge TCP passthrough, streaming HTTP/1.1 & WebSocket L7 reverse proxy with SSRF/edge-pool IP blocking, bounded concurrency & idle stream timeouts, native Edge Rules engine & opt-in bounded RAM GET cache, native SHA-256 Atomine PoW gate with offline Privacy Pass and Attested RLN (`Authorization: AttestedRLN`) verification + automatic RAM slashing, validated `EDGE_ECH_CONFIG_FILE` hot-reload, Caddy on-demand TLS ask hook, `edge-ram-attest-v1` + AMD SEV-SNP `/dev/sev-guest` attestation reporter, aggregate-only metrics, and RFC 9458 OHTTP Gateway + blind `/ohttp/relay` forwarder.
- `crates/monarch`: Standalone RAM-locked Monarch threshold VOPRF and AES-SIV blind oracle daemon and CLI (`monarch`).
- `crates/mta-filter`: Zero-disk pure-Rust spam, malware, archive (ZIP/TAR), magic-byte, DNSBL/URIBL, and SPF/DKIM/DMARC/FCrDNS filter (`mail-auth` + `hickory-resolver` + `elektrine-core::canary_trap` + deterministic static log-odds classifier) running in-process inside `mta-inbound` and `mta-outbound` (replacing Rspamd).
- `crates/mta-inbound`: Port 25 / 587 / 465 SMTP bridge (`SecretRamBuffer` backed by `memfd_secret`, in-process pure-Rust `mta-filter` scanning, RFC 2047 decoding, forged `Authentication-Results` stripping, edge sealing with blinded `delivery_token` delivery and bucketed `sealed_at` receipt signing, and `mta-ram-attest-v1` + AMD SEV-SNP `/dev/sev-guest` attestation).
- `crates/mta-outbound`: Outbound HTTP relay API, opt-in Stealth Send randomized delay/batching (`stealth_send` / `stealth_window_ms`) with UTC-quantized `Date:` and deferred RSA-SHA256 DKIM signing plus optional fixed-cadence cover/chaff pacing (`STEALTH_COVER_INTERVAL_SECS`, `STEALTH_COVER_SINK_ADDR`, `STEALTH_COVER_FROM_ADDR`), DNSSEC/DANE TLSA and MTA-STS verification, SSRF filtering, encrypted RAM 4xx deferral ring, and embedded Monarch oracle endpoints.
- `crates/uki-seal`: AMD SEV-SNP `/dev/sev-guest` `SNP_GET_DERIVED_KEY` (`VCEK` + `GUEST_POLICY | MEASUREMENT | TCB_VERSION`) userspace `ELKRAW01` raw block vault sealer, unsealer, hardware-attested RAM bootstrap agent, and network/WireGuard importer for zero-`ext4` Measured Boot UKIs ([elektrine-hq/elektrine-uki](https://github.com/elektrine-hq/elektrine-uki)).

## Build and Test

```sh
cargo test --locked --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p elektrine-core --no-default-features
```

## Fuzzing

Fuzz targets live under `fuzz/` (`fuzz_shamir`, `fuzz_kt_vrf`, `fuzz_mail_format`, and `fuzz_mta_inbound_parsers`) and run with nightly `cargo-fuzz`:

```sh
cargo +nightly fuzz run fuzz_shamir
cargo +nightly fuzz run fuzz_mta_inbound_parsers
```

## Reproducing Release Binaries

`Dockerfile` uses digest-pinned base images, `--locked`, fat LTO, single codegen unit, `SOURCE_DATE_EPOCH=0`, and path prefix remapping so independent builds can compare binary hashes against live attestation output (`binary_sha256` and AMD SEV-SNP reports published at `/transparency`):

```sh
docker build --target mta-inbound -t elektrine-mta-inbound:repro .
docker run --rm --entrypoint sha256sum elektrine-mta-inbound:repro /usr/local/bin/mta-inbound

docker build --target mta-outbound -t elektrine-mta-outbound:repro .
docker run --rm --entrypoint sha256sum elektrine-mta-outbound:repro /usr/local/bin/mta-outbound /usr/local/bin/monarch
```

Note: release parity still depends on matching the Debian Bookworm APT toolchain packages installed during `deps-stub`.

### Verifying AMD SEV-SNP Attestation

1. Run `node ../scripts/verify_attestation.mjs https://elektrine.com` (from `elektrine-mta/` or repo root via `scripts/verify_attestation.mjs`) to verify live `/api/attestations/log` reports against AMD's `ARK -> ASK -> VCEK` certificate chain, CVE-2024-56161 TCB floors, `REPORT_DATA` key bindings, and FIPS 204 ML-DSA-65 signed UKI pins in one command.
2. Or manually fetch `https://elektrine.com/api/mta/attestations`, inspect the relay entry (for example `mx.elektrine.com`), compare `binary_sha256` against `/usr/local/bin/mta-inbound` built from the matching `mta-<tree>` tag, and verify the 1184-byte `sev_snp_report` against AMD KDS (`https://kdsintf.amd.com/vcek/v1/Milan/cert_chain`).

## Source

`https://github.com/elektrine-hq/elektrine-mta`

## License

Apache-2.0. See [LICENSE](LICENSE).
