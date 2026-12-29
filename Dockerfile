# syntax=docker/dockerfile:1

ARG RUST_IMAGE="rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c"
ARG DEBIAN_IMAGE="debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc"
ARG SOURCE_DATE_EPOCH=0
ARG MTA_DEBIAN_SNAPSHOT="20261201T000000Z"
ARG MTA_DEBIAN_SNAPSHOT_STRICT="1"

FROM ${RUST_IMAGE} AS deps-stub
ARG SOURCE_DATE_EPOCH=0
ARG MTA_DEBIAN_SNAPSHOT="20261201T000000Z"
ARG MTA_DEBIAN_SNAPSHOT_STRICT="1"
WORKDIR /build

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

RUN set -eux; \
    if [ -n "${MTA_DEBIAN_SNAPSHOT}" ]; then \
      echo "${MTA_DEBIAN_SNAPSHOT}" | grep -Eq '^[0-9]{8}T[0-9]{6}Z$' || { echo "ERROR: invalid MTA_DEBIAN_SNAPSHOT" >&2; exit 1; }; \
      rm -f /etc/apt/sources.list.d/debian.sources; \
      printf 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s bookworm main\ndeb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s bookworm-updates main\ndeb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' \
        "${MTA_DEBIAN_SNAPSHOT}" "${MTA_DEBIAN_SNAPSHOT}" "${MTA_DEBIAN_SNAPSHOT}" > /etc/apt/sources.list; \
      if ! apt-get -o Acquire::Check-Valid-Until=false -o Acquire::Retries=3 update; then \
        if [ "${MTA_DEBIAN_SNAPSHOT_STRICT}" = "0" ]; then \
          echo "WARN: snapshot ${MTA_DEBIAN_SNAPSHOT} unreachable; falling back to live bookworm" >&2; \
          printf 'deb http://deb.debian.org/debian bookworm main\ndeb http://deb.debian.org/debian bookworm-updates main\ndeb http://deb.debian.org/debian-security bookworm-security main\n' > /etc/apt/sources.list; \
          apt-get update; \
        else \
          echo "ERROR: pinned Debian snapshot ${MTA_DEBIAN_SNAPSHOT} failed (set MTA_DEBIAN_SNAPSHOT_STRICT=0 to opt out)" >&2; \
          exit 1; \
        fi; \
      fi; \
    else \
      apt-get update; \
    fi; \
    apt-get -o Acquire::Check-Valid-Until=false -o Acquire::Retries=3 install -y --no-install-recommends \
      build-essential \
      pkg-config; \
    rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates/elektrine-core/Cargo.toml crates/elektrine-core/
COPY crates/elektrine-dns-mirror/Cargo.toml crates/elektrine-dns-mirror/
COPY crates/elektrine-edge/Cargo.toml crates/elektrine-edge/
COPY crates/elektrine-node-apps/Cargo.toml crates/elektrine-node-apps/
COPY crates/elektrine-ra-peer/Cargo.toml crates/elektrine-ra-peer/
COPY crates/monarch/Cargo.toml crates/monarch/
COPY crates/mta-filter/Cargo.toml crates/mta-filter/
COPY crates/mta-inbound/Cargo.toml crates/mta-inbound/
COPY crates/mta-outbound/Cargo.toml crates/mta-outbound/
COPY crates/uki-seal/Cargo.toml crates/uki-seal/

RUN mkdir -p crates/elektrine-core/src \
             crates/elektrine-dns-mirror/src \
             crates/elektrine-edge/src \
             crates/elektrine-node-apps/src \
             crates/elektrine-ra-peer/src \
             crates/monarch/src \
             crates/mta-filter/src \
             crates/mta-inbound/src \
             crates/mta-outbound/src \
             crates/uki-seal/src \
 && touch crates/elektrine-core/src/lib.rs \
 && echo "fn main() {}" > crates/elektrine-dns-mirror/src/main.rs \
 && echo "pub fn dummy() {}" > crates/elektrine-edge/src/lib.rs \
 && echo "fn main() {}" > crates/elektrine-edge/src/main.rs \
 && echo "pub fn dummy() {}" > crates/elektrine-node-apps/src/lib.rs \
 && echo "fn main() {}" > crates/elektrine-node-apps/src/main.rs \
 && echo "pub fn dummy() {}" > crates/elektrine-ra-peer/src/lib.rs \
 && echo "pub fn dummy() {}" > crates/monarch/src/lib.rs \
 && echo "fn main() {}" > crates/monarch/src/main.rs \
 && echo "pub fn dummy() {}" > crates/mta-filter/src/lib.rs \
 && echo "pub fn dummy() {}" > crates/mta-inbound/src/lib.rs \
 && echo "fn main() {}" > crates/mta-inbound/src/main.rs \
 && echo "pub fn dummy() {}" > crates/mta-outbound/src/lib.rs \
 && echo "fn main() {}" > crates/mta-outbound/src/main.rs \
 && echo "pub fn dummy() {}" > crates/uki-seal/src/lib.rs \
 && echo "fn main() {}" > crates/uki-seal/src/main.rs

FROM deps-stub AS builder

RUN cargo build --locked --release --bin mta-inbound --bin mta-outbound --bin monarch \
 && cargo clean --release -p elektrine-core -p elektrine-dns-mirror -p elektrine-edge -p elektrine-node-apps -p elektrine-ra-peer -p monarch -p mta-filter -p mta-inbound -p mta-outbound -p uki-seal \
 && rm -rf crates/elektrine-core/src \
           crates/elektrine-dns-mirror/src \
           crates/elektrine-edge/src \
           crates/elektrine-node-apps/src \
           crates/elektrine-ra-peer/src \
           crates/monarch/src \
           crates/mta-filter/src \
           crates/mta-inbound/src \
           crates/mta-outbound/src \
           crates/uki-seal/src

COPY crates/ ./crates/

RUN find crates -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} + \
 && cargo build --locked --release --bin mta-inbound --bin mta-outbound --bin monarch

FROM deps-stub AS tester

RUN cargo test --locked --workspace --no-run \
 && cargo clean -p elektrine-core -p elektrine-dns-mirror -p elektrine-edge -p elektrine-node-apps -p elektrine-ra-peer -p monarch -p mta-filter -p mta-inbound -p mta-outbound -p uki-seal \
 && rm -rf crates/elektrine-core/src \
           crates/elektrine-dns-mirror/src \
           crates/elektrine-edge/src \
           crates/elektrine-node-apps/src \
           crates/elektrine-ra-peer/src \
           crates/monarch/src \
           crates/mta-filter/src \
           crates/mta-inbound/src \
           crates/mta-outbound/src \
           crates/uki-seal/src

COPY crates/ ./crates/

RUN find crates -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} + \
 && cargo test --locked --workspace

FROM ${DEBIAN_IMAGE} AS runtime-base
ARG MTA_DEBIAN_SNAPSHOT="20261201T000000Z"
ARG MTA_DEBIAN_SNAPSHOT_STRICT="1"

RUN set -eux; \
    if [ -n "${MTA_DEBIAN_SNAPSHOT}" ]; then \
      echo "${MTA_DEBIAN_SNAPSHOT}" | grep -Eq '^[0-9]{8}T[0-9]{6}Z$' || { echo "ERROR: invalid MTA_DEBIAN_SNAPSHOT" >&2; exit 1; }; \
      rm -f /etc/apt/sources.list.d/debian.sources; \
      printf 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s bookworm main\ndeb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s bookworm-updates main\ndeb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' \
        "${MTA_DEBIAN_SNAPSHOT}" "${MTA_DEBIAN_SNAPSHOT}" "${MTA_DEBIAN_SNAPSHOT}" > /etc/apt/sources.list; \
      if ! apt-get -o Acquire::Check-Valid-Until=false -o Acquire::Retries=3 update; then \
        if [ "${MTA_DEBIAN_SNAPSHOT_STRICT}" = "0" ]; then \
          echo "WARN: snapshot ${MTA_DEBIAN_SNAPSHOT} unreachable; falling back to live bookworm" >&2; \
          printf 'deb http://deb.debian.org/debian bookworm main\ndeb http://deb.debian.org/debian bookworm-updates main\ndeb http://deb.debian.org/debian-security bookworm-security main\n' > /etc/apt/sources.list; \
          apt-get update; \
        else \
          echo "ERROR: pinned Debian snapshot ${MTA_DEBIAN_SNAPSHOT} failed (set MTA_DEBIAN_SNAPSHOT_STRICT=0 to opt out)" >&2; \
          exit 1; \
        fi; \
      fi; \
    else \
      apt-get update; \
    fi; \
    apt-get -o Acquire::Check-Valid-Until=false -o Acquire::Retries=3 install -y --no-install-recommends \
      ca-certificates; \
    rm -rf /var/lib/apt/lists/*

RUN groupadd -g 10001 -r elektrine \
 && useradd -u 10001 -r -g elektrine -s /usr/sbin/nologin -d /nonexistent -M elektrine \
 && rm -f /usr/sbin/sshd /sbin/sshd /usr/bin/ssh /usr/sbin/dropbear /usr/bin/dropbear \
          /usr/sbin/telnetd /usr/sbin/in.telnetd /usr/sbin/rshd /usr/sbin/in.rshd \
          /usr/bin/sudo /bin/su /usr/bin/su /bin/login /usr/bin/login \
          /sbin/agetty /usr/sbin/agetty

FROM runtime-base AS mta-outbound

RUN mkdir -p /run/elektrine /etc/elektrine/dkim /var/lib/elektrine/dkim \
 && chown -R elektrine:elektrine /run/elektrine /etc/elektrine /var/lib/elektrine \
 && chmod 2770 /run/elektrine \
 && chmod 0750 /etc/elektrine/dkim /var/lib/elektrine/dkim

COPY --from=builder /build/target/release/mta-outbound /usr/local/bin/mta-outbound
COPY --from=builder /build/target/release/monarch /usr/local/bin/monarch

USER elektrine:elektrine

ENV ELEKTRINE_FILTER_MODE=builtin \
    ELEKTRINE_UNBOUND_ADDR=127.0.0.1:5353

ENTRYPOINT ["/usr/local/bin/mta-outbound"]

FROM runtime-base AS mta-inbound

RUN mkdir -p /run/elektrine /etc/elektrine/tls \
 && chown -R elektrine:elektrine /run/elektrine /etc/elektrine \
 && chmod 2770 /run/elektrine \
 && chmod 0750 /etc/elektrine/tls

COPY --from=builder /build/target/release/mta-inbound /usr/local/bin/mta-inbound

USER elektrine:elektrine

ENV ELEKTRINE_FILTER_MODE=builtin \
    ELEKTRINE_SMTP_LISTEN_V4=0.0.0.0:25 \
    ELEKTRINE_SMTP_LISTEN_V6=[::]:25 \
    ELEKTRINE_TLS_CERT=/etc/elektrine/tls/fullchain.pem \
    ELEKTRINE_TLS_KEY=/etc/elektrine/tls/privkey.pem

EXPOSE 25

ENTRYPOINT ["/usr/local/bin/mta-inbound"]

FROM runtime-base AS monarch

COPY --from=builder /build/target/release/monarch /usr/local/bin/monarch

USER elektrine:elektrine

ENV ELEKTRINE_ORACLE_ONLY=1 \
    MONARCH_LISTEN=127.0.0.1:18081 \
    MONARCH_LOCAL_ADDR=127.0.0.1:18081

ENTRYPOINT ["/usr/local/bin/monarch"]
CMD ["daemon"]
