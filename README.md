# elektrine-mta

Zero-disk Rust MTA and cryptographic core powering Elektrine's inbound MX, outbound SMTP relay, and threshold key-share oracle.

## Workspace Layout

- `crates/elektrine-core`: `#![no_std]` `#![forbid(unsafe_code)]` cryptography library (X-Wing / ML-KEM-768 + X25519 hybrid sealing, AES-SIV stateless aliases, MODP-4096 and Ristretto255 threshold VOPRF, Privacy Pass blind RSA vouchers, OPAQUE, and BLAKE3 franking).
- `crates/monarch`: Standalone RAM-locked Monarch threshold VOPRF and AES-SIV blind oracle daemon and CLI (`monarch`).
- `crates/mta-inbound`: Port 25 / 587 / 465 SMTP bridge (`SecretRamBuffer` backed by `memfd_secret`, Rspamd IPC scanning, RFC 2047 decoding, forged `Authentication-Results` stripping, edge sealing, and `mta-ram-attest-v1` + AMD SEV-SNP `/dev/sev-guest` attestation).
- `crates/mta-outbound`: Outbound HTTP relay API, RSA-SHA256 DKIM signing, DNSSEC/DANE TLSA and MTA-STS verification, SSRF filtering, encrypted RAM 4xx deferral ring, and embedded Monarch oracle endpoints.
- `crates/uki-seal`: AMD SEV-SNP `/dev/sev-guest` `SNP_GET_DERIVED_KEY` (`VCEK` + `GUEST_POLICY | MEASUREMENT`) secret vault sealer, unsealer, and plaintext shredder for Measured Boot UKIs ([elektrine-hq/elektrine-uki](https://github.com/elektrine-hq/elektrine-uki)).

## Build and Test

```sh
cargo test --locked --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p elektrine-core --no-default-features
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

1. Fetch `https://elektrine.com/api/mta/attestations` and inspect the relay entry (for example `mx.elektrine.com`).
2. Compare `binary_sha256` against `/usr/local/bin/mta-inbound` built from the matching `mta-<tree>` tag.
3. Base64-decode `sev_snp_report` (1184 bytes), verify `POLICY.DEBUG == 0` and `REPORT_DATA == SHA-512(public_key)` (bytes `0x50..0x90`), and verify the ECDSA P-384 SHA-384 signature against AMD's `ARK -> ASK -> VCEK` certificate chain from `https://kdsintf.amd.com/vcek/v1/Milan/cert_chain`.

## Source

`https://github.com/elektrine-hq/elektrine-mta`

## License

Apache-2.0. See [LICENSE](LICENSE).
