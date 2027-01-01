//! Zero-disk, RAM-locked authoritative-only DNSSEC mirror for Elektrine Grid
//! `dns_secondary` co-op UKI nodes.
//!
//! Pulls Ed25519 + HMAC-SHA256 signed authoritative snapshots (RFC 1035 wire
//! AXFR messages with pre-signed DNSSEC `DNSKEY`/`NSEC`/`RRSIG` RRsets) from
//! `GET /_edge/dns/v1/snapshot` and serves UDP + TCP port 53 (`AA=1`, `RA=0`,
//! never recursive).

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, VerifyingKey};
use hickory_resolver::proto::dnssec::rdata::DNSSECRData;
use hickory_resolver::proto::op::{Edns, Message, MessageType, Metadata, OpCode, ResponseCode};
use hickory_resolver::proto::rr::rdata::HINFO;
use hickory_resolver::proto::rr::{LowerName, Name, RData, Record, RecordType};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

const MAX_UDP_PACKET: usize = 4096;
const DEFAULT_UDP_PAYLOAD: usize = 512;
const MAX_EDNS_UDP_PAYLOAD: usize = 1232;
const MAX_TCP_MSG_LEN: usize = 65_535;
const MAX_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;
const SYNC_TIMEOUT: Duration = Duration::from_secs(20);
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_CONN_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_UDP_TASKS: usize = 512;
const MAX_CONCURRENT_TCP_CONNS: usize = 256;
const MAX_TCP_CONNS_PER_IP: usize = 8;
const UDP_RRL_MAX_PER_SEC: u32 = 50;
const UDP_RRL_BUCKETS: usize = 32_768;
const UDP_RRL_WAYS: usize = 2;

#[derive(Debug, Clone)]
struct Config {
    control_plane_url: String,
    node_public_id: String,
    node_api_key: String,
    ed25519_pubkey_hex: Option<String>,
    listen_v4: Option<String>,
    listen_v6: Option<String>,
    poll_interval_secs: u64,
    require_signed: bool,
}

impl Config {
    fn from_env() -> Result<Self, String> {
        let control_plane_url = env_trimmed("DNS_MIRROR_CONTROL_PLANE_URL")
            .or_else(|| env_trimmed("ELEKTRINE_API_BASE_URL"))
            .unwrap_or_else(|| "https://elektrine.com".to_string());
        let node_public_id = env_trimmed("DNS_MIRROR_NODE_PUBLIC_ID")
            .or_else(|| env_trimmed("NODE_PUBLIC_ID"))
            .ok_or_else(|| "DNS_MIRROR_NODE_PUBLIC_ID is required".to_string())?;
        let node_api_key = env_trimmed("DNS_MIRROR_API_KEY")
            .or_else(|| env_trimmed("NODE_API_KEY"))
            .ok_or_else(|| "DNS_MIRROR_API_KEY is required".to_string())?;
        let ed25519_pubkey_hex = env_trimmed("DNS_MIRROR_ED25519_PUBKEY_HEX")
            .or_else(|| env_trimmed("EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX"));
        let listen_v4 = env_trimmed("DNS_MIRROR_LISTEN_V4");
        let listen_v6 = env_trimmed("DNS_MIRROR_LISTEN_V6");
        if listen_v4.is_none() && listen_v6.is_none() {
            return Err("At least one of DNS_MIRROR_LISTEN_V4 or DNS_MIRROR_LISTEN_V6 must be set".to_string());
        }
        let poll_interval_secs = env_trimmed("DNS_MIRROR_POLL_INTERVAL_SECS")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(30)
            .clamp(5, 600);
        let require_signed = env_bool("DNS_MIRROR_PRODUCTION", true)
            || env_bool("DNS_MIRROR_REQUIRE_SIGNED", false);

        Ok(Self {
            control_plane_url: control_plane_url.trim_end_matches('/').to_string(),
            node_public_id,
            node_api_key,
            ed25519_pubkey_hex,
            listen_v4,
            listen_v6,
            poll_interval_secs,
            require_signed,
        })
    }
}

#[derive(Debug, Deserialize)]
struct SnapshotPayload {
    version: String,
    etag: String,
    exp: String,
    zones: Vec<SnapshotZone>,
}

#[derive(Debug, Deserialize)]
struct SnapshotZone {
    domain: String,
    axfr_messages_b64: Vec<String>,
}

#[derive(Debug, Default)]
struct ZoneData {
    soa: Option<Record>,
    by_owner: HashMap<LowerName, Vec<Record>>,
    ent_names: HashSet<LowerName>,
    delegations: HashSet<LowerName>,
    nsec_records: Vec<Record>,
}

#[derive(Debug, Default)]
struct ZoneTable {
    etag: Option<String>,
    exp_unix: Option<u64>,
    zones: BTreeMap<LowerName, Arc<ZoneData>>,
}

impl ZoneTable {
    fn from_snapshot(snap: &SnapshotPayload) -> Result<Self, String> {
        if snap.version != "dns-mirror-snapshot-v1" {
            return Err(format!("unsupported snapshot version: {}", snap.version));
        }

        let mut zones = BTreeMap::new();
        for z in &snap.zones {
            let apex = parse_fqdn(&z.domain)?;
            let mut data = ZoneData::default();
            let mut seen_soa = false;

            for msg_b64 in &z.axfr_messages_b64 {
                let raw = BASE64
                    .decode(msg_b64.as_bytes())
                    .map_err(|e| format!("invalid base64 AXFR message for {}: {e}", z.domain))?;
                let msg = Message::from_bytes(&raw)
                    .map_err(|e| format!("invalid wire AXFR message for {}: {e}", z.domain))?;

                for rr in &msg.answers {
                    let rr_type = rr.record_type();
                    if rr_type == RecordType::SOA {
                        if seen_soa {
                            // AXFR closes with a duplicate trailing SOA.
                            continue;
                        }
                        seen_soa = true;
                        data.soa = Some(rr.clone());
                    }
                    if rr_type == RecordType::NSEC {
                        data.nsec_records.push(rr.clone());
                    }
                    let owner = LowerName::from(rr.name.clone());
                    data.by_owner.entry(owner).or_default().push(rr.clone());
                }
            }

            let apex_lower = LowerName::from(apex.clone());
            // Precompute Empty Non-Terminals (ancestors of existing owners up to apex)
            // so ENT and closest-encloser lookups run in O(1)/O(L) instead of O(N)/O(L*N).
            let mut ent_names = HashSet::new();
            for owner in data.by_owner.keys() {
                let mut cur = Name::from(owner.clone());
                while cur != apex && !cur.is_root() {
                    cur = cur.base_name();
                    let lower = LowerName::from(cur.clone());
                    if !data.by_owner.contains_key(&lower) {
                        ent_names.insert(lower);
                    }
                    if cur == apex {
                        break;
                    }
                }
            }
            data.ent_names = ent_names;
            let mut delegations = HashSet::new();
            for (owner, rrs) in &data.by_owner {
                if owner != &apex_lower
                    && rrs.iter().any(|r| r.record_type() == RecordType::NS)
                {
                    delegations.insert(owner.clone());
                }
            }
            data.delegations = delegations;
            data.nsec_records
                .sort_by(|a, b| canonical_dns_cmp(&a.name, &b.name));

            zones.insert(apex_lower, Arc::new(data));
        }

        Ok(Self {
            etag: Some(snap.etag.clone()),
            exp_unix: parse_exp_unix(&snap.exp),
            zones,
        })
    }

    fn verify_not_rolled_back(&self, candidate: &ZoneTable) -> Result<(), String> {
        if let (Some(prev_exp), Some(next_exp)) = (self.exp_unix, candidate.exp_unix)
            && next_exp < prev_exp
        {
            return Err(format!(
                "snapshot exp rolled back ({next_exp} < {prev_exp})"
            ));
        }
        for (zone_name, next_data) in &candidate.zones {
            if let Some(prev_data) = self.zones.get(zone_name)
                && let (Some(prev_serial), Some(next_serial)) =
                    (zone_soa_serial(prev_data), zone_soa_serial(next_data))
                && serial_is_older(next_serial, prev_serial)
            {
                return Err(format!(
                    "zone {zone_name} SOA serial rolled back ({next_serial} < {prev_serial})"
                ));
            }
        }
        Ok(())
    }

    fn find_zone(&self, qname: &LowerName) -> Option<(LowerName, Arc<ZoneData>)> {
        let mut candidate = Name::from(qname.clone());
        loop {
            let lower = LowerName::from(candidate.clone());
            if let Some(zone) = self.zones.get(&lower) {
                return Some((lower, Arc::clone(zone)));
            }
            if candidate.is_root() {
                return None;
            }
            candidate = candidate.base_name();
        }
    }

    #[cfg(test)]
    fn answer_query(&self, request: &Message) -> Message {
        self.answer_query_for_transport(request, false)
    }

    fn answer_query_for_transport(&self, request: &Message, is_udp: bool) -> Message {
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.message_type = MessageType::Response;
        metadata.recursion_available = false;
        metadata.authoritative = false;
        response.metadata = metadata;

        let Some(query) = request.queries.first().cloned() else {
            response.metadata.response_code = ResponseCode::FormErr;
            return response;
        };

        response.add_query(query.clone());

        if request.metadata.op_code != OpCode::Query {
            response.metadata.response_code = ResponseCode::NotImp;
            return response;
        }

        let want_dnssec = request
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);

        if let Some(req_edns) = &request.edns {
            let mut resp_edns = Edns::new();
            let capped = req_edns.max_payload().min(MAX_EDNS_UDP_PAYLOAD as u16).max(512);
            resp_edns.set_max_payload(capped);
            resp_edns.flags_mut().dnssec_ok = want_dnssec;
            response.set_edns(resp_edns);
        }

        let qname = LowerName::from(query.name().clone());
        let qtype = query.query_type();

        let Some((zone_apex, zone)) = self.find_zone(&qname) else {
            response.metadata.response_code = ResponseCode::Refused;
            return response;
        };

        response.metadata.authoritative = true;

        if matches!(qtype, RecordType::AXFR | RecordType::IXFR) {
            response.metadata.response_code = ResponseCode::Refused;
            return response;
        }

        // L-15: Emit AA=0 NS referrals for delegated subzones (RFC 1034 / RFC 4035).
        // Parent remains authoritative ONLY for DS queries directly at the delegation cut.
        if let Some(cut_owner) = find_delegation(&qname, &zone_apex, &zone)
            && !(cut_owner == qname && qtype == RecordType::DS)
        {
            response.metadata.authoritative = false;
            response.metadata.response_code = ResponseCode::NoError;

            if let Some(cut_rrs) = zone.by_owner.get(&cut_owner) {
                let mut ns_targets: Vec<LowerName> = Vec::new();
                let mut has_ds = false;
                for rr in cut_rrs {
                    match rr.record_type() {
                        RecordType::NS => {
                            if let RData::NS(ns) = &rr.data {
                                ns_targets.push(LowerName::from(ns.0.clone()));
                            }
                            response.authorities.push(rr.clone());
                        }
                        RecordType::DS if want_dnssec => {
                            has_ds = true;
                            response.authorities.push(rr.clone());
                        }
                        _ => {}
                    }
                }
                if want_dnssec {
                    if has_ds {
                        add_covering_rrsigs(
                            &mut response,
                            &zone,
                            &cut_owner,
                            RecordType::DS,
                            true,
                            None,
                        );
                    } else {
                        for rr in cut_rrs
                            .iter()
                            .filter(|r| r.record_type() == RecordType::NSEC)
                        {
                            response.authorities.push(rr.clone());
                            add_covering_rrsigs(
                                &mut response,
                                &zone,
                                &cut_owner,
                                RecordType::NSEC,
                                true,
                                None,
                            );
                        }
                    }
                }
                let mut emitted_glue = HashSet::new();
                for target in ns_targets {
                    if emitted_glue.insert(target.clone())
                        && let Some(glue_rrs) = zone.by_owner.get(&target)
                    {
                        for g in glue_rrs {
                            if matches!(g.record_type(), RecordType::A | RecordType::AAAA) {
                                response.additionals.push(g.clone());
                            }
                        }
                    }
                }
            }
            return response;
        }

        let exact_rrs = zone.by_owner.get(&qname);
        let wildcard_rrs = if exact_rrs.is_none() {
            find_wildcard(&qname, &zone_apex, &zone)
        } else {
            None
        };

        let matched_owner_rrs = exact_rrs.or(wildcard_rrs);

        match matched_owner_rrs {
            None => {
                // O(1) Empty Non-Terminal check using precomputed ENT set.
                let is_ent = zone.ent_names.contains(&qname);
                if is_ent {
                    response.metadata.response_code = ResponseCode::NoError;
                } else {
                    response.metadata.response_code = ResponseCode::NXDomain;
                }
                if let Some(soa) = &zone.soa {
                    response.authorities.push(soa.clone());
                    if want_dnssec {
                        add_covering_rrsigs(
                            &mut response,
                            &zone,
                            &LowerName::from(soa.name.clone()),
                            RecordType::SOA,
                            true,
                            None,
                        );
                        let mut emitted_nsec_owners: Vec<LowerName> = Vec::new();
                        if let Some(q_nsec) = find_covering_nsec(&qname, &zone.nsec_records) {
                            let owner = LowerName::from(q_nsec.name.clone());
                            emitted_nsec_owners.push(owner.clone());
                            response.authorities.push(q_nsec.clone());
                            add_covering_rrsigs(
                                &mut response,
                                &zone,
                                &owner,
                                RecordType::NSEC,
                                true,
                                None,
                            );
                        }
                        if !is_ent {
                            let ce = find_closest_encloser(&qname, &zone_apex, &zone);
                            if let Ok(wild_name) = Name::from_ascii(format!("*.{ce}")) {
                                let wild_lower = LowerName::from(wild_name);
                                if let Some(w_nsec) =
                                    find_covering_nsec(&wild_lower, &zone.nsec_records)
                                {
                                    let owner = LowerName::from(w_nsec.name.clone());
                                    if !emitted_nsec_owners.contains(&owner) {
                                        response.authorities.push(w_nsec.clone());
                                        add_covering_rrsigs(
                                            &mut response,
                                            &zone,
                                            &owner,
                                            RecordType::NSEC,
                                            true,
                                            None,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Some(owner_rrs) => {
                if is_udp && qtype == RecordType::ANY {
                    // RFC 8482 minimal-ANY response over UDP to prevent amplification.
                    response.metadata.response_code = ResponseCode::NoError;
                    response.add_answer(Record::from_rdata(
                        query.name().clone(),
                        300,
                        RData::HINFO(HINFO::new("RFC8482".to_string(), String::new())),
                    ));
                    return response;
                }
                let mut answers = Vec::new();
                let mut answered_types = Vec::new();
                let target_name = query.name().clone();

                for rr in owner_rrs {
                    let rt = rr.record_type();
                    if rt == RecordType::RRSIG {
                        continue;
                    }
                    let matches_qtype = qtype == RecordType::ANY || rt == qtype;
                    let is_cname = rt == RecordType::CNAME && qtype != RecordType::CNAME;
                    if matches_qtype || is_cname {
                        let mut out = rr.clone();
                        out.name = target_name.clone();
                        answers.push(out);
                        if !answered_types.contains(&rt) {
                            answered_types.push(rt);
                        }
                    }
                }

                if answers.is_empty() {
                    // NODATA
                    response.metadata.response_code = ResponseCode::NoError;
                    if let Some(soa) = &zone.soa {
                        response.authorities.push(soa.clone());
                        if want_dnssec {
                            add_covering_rrsigs(
                                &mut response,
                                &zone,
                                &LowerName::from(soa.name.clone()),
                                RecordType::SOA,
                                true,
                                None,
                            );
                            for rr in owner_rrs
                                .iter()
                                .filter(|r| r.record_type() == RecordType::NSEC)
                            {
                                response.authorities.push(rr.clone());
                                add_covering_rrsigs(
                                    &mut response,
                                    &zone,
                                    &LowerName::from(rr.name.clone()),
                                    RecordType::NSEC,
                                    true,
                                    None,
                                );
                            }
                        }
                    }
                } else {
                    response.metadata.response_code = ResponseCode::NoError;
                    for ans in answers {
                        response.add_answer(ans);
                    }
                    if want_dnssec {
                        let is_wildcard_synth = exact_rrs.is_none() && wildcard_rrs.is_some();
                        let sig_owner = owner_rrs
                            .first()
                            .map(|r| LowerName::from(r.name.clone()))
                            .unwrap_or_else(|| qname.clone());
                        let rewrite_name = is_wildcard_synth.then_some(&target_name);
                        for rt in answered_types {
                            add_covering_rrsigs(
                                &mut response,
                                &zone,
                                &sig_owner,
                                rt,
                                false,
                                rewrite_name,
                            );
                        }
                        if is_wildcard_synth
                            && let Some(q_nsec) = find_covering_nsec(&qname, &zone.nsec_records)
                        {
                            let nsec_owner = LowerName::from(q_nsec.name.clone());
                            response.authorities.push(q_nsec.clone());
                            add_covering_rrsigs(
                                &mut response,
                                &zone,
                                &nsec_owner,
                                RecordType::NSEC,
                                true,
                                None,
                            );
                        }
                    }
                }
            }
        }

        response
    }
}

/// Finds the highest (closest to `zone_apex`) non-apex delegation cut at or
/// above `qname`.
fn find_delegation(
    qname: &LowerName,
    zone_apex: &LowerName,
    zone: &ZoneData,
) -> Option<LowerName> {
    if zone.delegations.is_empty() || qname == zone_apex {
        return None;
    }
    let apex_name = Name::from(zone_apex.clone());
    let mut cur = Name::from(qname.clone());
    let mut highest_cut = None;
    while cur != apex_name && !cur.is_root() {
        let lower = LowerName::from(cur.clone());
        if zone.delegations.contains(&lower) {
            highest_cut = Some(lower);
        }
        cur = cur.base_name();
    }
    highest_cut
}

/// RFC 4592 wildcard matching strictly bounded to `zone_apex`:
/// never synthesizes over an existing owner or Empty Non-Terminal (ENT),
/// and stops immediately at the closest encloser so an intermediate owner
/// or ENT prevents falling through to a higher-level wildcard.
fn find_wildcard<'a>(
    qname: &LowerName,
    zone_apex: &LowerName,
    zone: &'a ZoneData,
) -> Option<&'a Vec<Record>> {
    if qname == zone_apex
        || zone.by_owner.contains_key(qname)
        || zone.ent_names.contains(qname)
    {
        return None;
    }

    let apex_name = Name::from(zone_apex.clone());
    let mut cur = Name::from(qname.clone());
    while cur != apex_name && !cur.is_root() {
        let parent = cur.base_name();
        let parent_lower = LowerName::from(parent.clone());
        let parent_exists = parent_lower == *zone_apex
            || zone.by_owner.contains_key(&parent_lower)
            || zone.ent_names.contains(&parent_lower);

        if parent_exists {
            if let Ok(wild) = Name::from_ascii(format!("*.{parent}")) {
                let key = LowerName::from(wild);
                return zone.by_owner.get(&key);
            }
            return None;
        }
        cur = parent;
    }
    None
}

/// RFC 4034 Section 6.1 canonical DNS name ordering: compare labels from
/// rightmost (TLD) to leftmost (leaf), ASCII-lowercasing bytes; shorter name
/// sorts before longer descendant (`example.com.` < `a.example.com.`).
fn canonical_dns_cmp(a: &Name, b: &Name) -> std::cmp::Ordering {
    let mut ia = a.iter().rev();
    let mut ib = b.iter().rev();
    loop {
        match (ia.next(), ib.next()) {
            (Some(ba), Some(bb)) => {
                for (&ca, &cb) in ba.iter().zip(bb.iter()) {
                    let ord = ca.to_ascii_lowercase().cmp(&cb.to_ascii_lowercase());
                    if ord != std::cmp::Ordering::Equal {
                        return ord;
                    }
                }
                let len_ord = ba.len().cmp(&bb.len());
                if len_ord != std::cmp::Ordering::Equal {
                    return len_ord;
                }
            }
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
        }
    }
}

fn nsec_covers_target(target_name: &Name, rr: &Record) -> bool {
    let RData::DNSSEC(DNSSECRData::NSEC(nsec)) = &rr.data else {
        return false;
    };
    let owner = &rr.name;
    let next = nsec.next_domain_name();
    let owner_vs_next = canonical_dns_cmp(owner, next);
    let owner_vs_target = canonical_dns_cmp(owner, target_name);
    let target_vs_next = canonical_dns_cmp(target_name, next);

    match owner_vs_next {
        std::cmp::Ordering::Less => {
            owner_vs_target == std::cmp::Ordering::Less
                && target_vs_next == std::cmp::Ordering::Less
        }
        // Wrap-around (last NSEC in zone points back to apex, or single-owner zone):
        // covers any name strictly after `owner` or strictly before `next`.
        std::cmp::Ordering::Greater => {
            owner_vs_target == std::cmp::Ordering::Less
                || target_vs_next == std::cmp::Ordering::Less
        }
        std::cmp::Ordering::Equal => owner_vs_target != std::cmp::Ordering::Equal,
    }
}

/// Finds the NSEC record whose `(owner, next_domain_name)` interval strictly covers
/// `target` in RFC 4034 Section 6.1 canonical DNS order in O(log N) using the
/// pre-sorted `nsecs` slice.
fn find_covering_nsec<'a>(target: &LowerName, nsecs: &'a [Record]) -> Option<&'a Record> {
    if nsecs.is_empty() {
        return None;
    }
    let target_name = Name::from(target.clone());
    let idx = nsecs.partition_point(|rr| {
        canonical_dns_cmp(&rr.name, &target_name) == std::cmp::Ordering::Less
    });
    let candidate = if idx > 0 {
        &nsecs[idx - 1]
    } else {
        nsecs.last()?
    };
    if nsec_covers_target(&target_name, candidate) {
        return Some(candidate);
    }
    None
}

/// Finds the longest existing ancestor (exact owner or ENT) of `qname` within `zone_apex`
/// in O(L) hash lookups.
fn find_closest_encloser(qname: &LowerName, zone_apex: &LowerName, zone: &ZoneData) -> Name {
    let mut cand = Name::from(qname.clone());
    let apex_name = Name::from(zone_apex.clone());
    while cand != apex_name && !cand.is_root() {
        cand = cand.base_name();
        let lower = LowerName::from(cand.clone());
        if zone.by_owner.contains_key(&lower) || zone.ent_names.contains(&lower) {
            return cand;
        }
    }
    apex_name
}

fn add_covering_rrsigs(
    response: &mut Message,
    zone: &ZoneData,
    owner: &LowerName,
    covered: RecordType,
    in_authority: bool,
    rewrite_owner: Option<&Name>,
) {
    let Some(rrs) = zone.by_owner.get(owner) else {
        return;
    };
    for rr in rrs {
        if rr.record_type() == RecordType::RRSIG
            && let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &rr.data
            && sig.input().type_covered == covered
        {
            let mut out = rr.clone();
            if let Some(new_name) = rewrite_owner {
                out.name = new_name.clone();
            }
            if in_authority {
                response.authorities.push(out);
            } else {
                response.add_answer(out);
            }
        }
    }
}

fn parse_fqdn(domain: &str) -> Result<Name, String> {
    let trimmed = domain.trim().trim_end_matches('.');
    Name::from_ascii(format!("{trimmed}.")).map_err(|e| format!("invalid domain {domain}: {e}"))
}

fn hmac_sha256_hex(secret: &[u8], payload: &[u8]) -> String {
    // RFC 2104 HMAC-SHA256 using sha2 directly (zero extra dependencies).
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(payload);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    HEXLOWER.encode(&outer.finalize())
}

fn zone_soa_serial(data: &ZoneData) -> Option<u32> {
    match data.soa.as_ref().map(|r| &r.data) {
        Some(RData::SOA(soa)) => Some(soa.serial),
        _ => None,
    }
}

/// RFC 1982 serial number arithmetic: returns true if `candidate` is strictly older than `current`.
fn serial_is_older(candidate: u32, current: u32) -> bool {
    candidate != current && (current.wrapping_sub(candidate) as i32) > 0
}

fn parse_exp_unix(exp: &str) -> Option<u64> {
    let trimmed = exp.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.parse::<u64>().ok();
    }
    let body = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .or_else(|| trimmed.strip_suffix("+00:00"))
        .or_else(|| trimmed.strip_suffix("-00:00"))?;
    let main_part = match body.split_once('.') {
        Some((lhs, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            lhs
        }
        None => body,
    };
    let (date_part, time_part) = main_part
        .split_once('T')
        .or_else(|| main_part.split_once('t'))?;
    let mut d = date_part.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=max_day).contains(&day) {
        return None;
    }
    let mut t = time_part.split(':');
    let hour: u64 = t.next()?.parse().ok()?;
    let minute: u64 = t.next()?.parse().ok()?;
    let second: u64 = t.next()?.parse().ok()?;
    if t.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + minute * 60 + second.min(59))
}

fn verify_snapshot_signatures(
    cfg: &Config,
    body: &[u8],
    snap: &SnapshotPayload,
    hmac_hdr: Option<&str>,
    ed25519_hdr: Option<&str>,
) -> Result<(), String> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_snapshot_signatures_at(cfg, body, snap, hmac_hdr, ed25519_hdr, now_unix)
}

fn verify_snapshot_signatures_at(
    cfg: &Config,
    body: &[u8],
    snap: &SnapshotPayload,
    hmac_hdr: Option<&str>,
    ed25519_hdr: Option<&str>,
    now_unix: u64,
) -> Result<(), String> {
    match parse_exp_unix(&snap.exp) {
        Some(exp_unix) if exp_unix > 0 && now_unix <= exp_unix => {}
        _ => {
            return Err(format!("snapshot expired or invalid exp ({})", snap.exp));
        }
    }

    let body_sha256 = HEXLOWER.encode(&Sha256::digest(body));
    let canonical = format!("dns-mirror-body-v1|{body_sha256}|{}|{}", snap.etag, snap.exp);

    if let Some(provided) = hmac_hdr {
        let expected = hmac_sha256_hex(cfg.node_api_key.as_bytes(), canonical.as_bytes());
        if !bool::from(expected.as_bytes().ct_eq(provided.trim().to_ascii_lowercase().as_bytes())) {
            return Err("invalid x-elektrine-dns-sig HMAC".to_string());
        }
    } else if cfg.require_signed {
        return Err("missing x-elektrine-dns-sig header".to_string());
    }

    if let Some(ref pub_hex) = cfg.ed25519_pubkey_hex {
        let sig_b64 = ed25519_hdr
            .ok_or_else(|| "missing x-elektrine-dns-ed25519-sig header".to_string())?;
        let pub_bytes = HEXLOWER
            .decode(pub_hex.trim().to_ascii_lowercase().as_bytes())
            .map_err(|_| "invalid DNS_MIRROR_ED25519_PUBKEY_HEX".to_string())?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| "DNS_MIRROR_ED25519_PUBKEY_HEX must be 32 bytes".to_string())?;
        let vk = VerifyingKey::from_bytes(&pub_arr)
            .map_err(|e| format!("invalid Ed25519 pubkey: {e}"))?;
        let sig_bytes = BASE64
            .decode(sig_b64.trim().as_bytes())
            .map_err(|_| "invalid base64 x-elektrine-dns-ed25519-sig".to_string())?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "x-elektrine-dns-ed25519-sig must be 64 bytes".to_string())?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(canonical.as_bytes(), &sig)
            .map_err(|e| format!("Ed25519 snapshot signature verification failed: {e}"))?;
    } else if cfg.require_signed {
        return Err("DNS_MIRROR_ED25519_PUBKEY_HEX is required when DNS_MIRROR_PRODUCTION/DNS_MIRROR_REQUIRE_SIGNED is enabled".to_string());
    }

    Ok(())
}

fn build_tls_connector() -> TlsConnector {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

async fn fetch_snapshot(
    cfg: &Config,
    tls: &TlsConnector,
    current_etag: Option<&str>,
) -> Result<Option<ZoneTable>, String> {
    let url = format!("{}/_edge/dns/v1/snapshot", cfg.control_plane_url);
    let (use_tls, host, port, path) = split_url(&url)?;
    let addr = format!("{host}:{port}");
    let tcp = tokio::time::timeout(SYNC_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("timeout connecting to {addr}"))?
        .map_err(|e| format!("connect {addr}: {e}"))?;

    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nX-Elektrine-Node-Id: {}\r\nAccept: application/json\r\nConnection: close\r\n",
        cfg.node_api_key, cfg.node_public_id
    );
    if let Some(etag) = current_etag {
        req.push_str(&format!("If-None-Match: \"{etag}\"\r\n"));
    }
    req.push_str("\r\n");

    let raw_resp = if use_tls {
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("invalid TLS SNI host: {host}"))?;
        let mut stream = tokio::time::timeout(SYNC_TIMEOUT, tls.connect(server_name, tcp))
            .await
            .map_err(|_| "TLS handshake timeout".to_string())?
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write request: {e}"))?;
        read_bounded(&mut stream, MAX_SNAPSHOT_BYTES).await?
    } else {
        let mut stream = tcp;
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write request: {e}"))?;
        read_bounded(&mut stream, MAX_SNAPSHOT_BYTES).await?
    };

    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut headers_buf);
    let body_offset = match parsed
        .parse(&raw_resp)
        .map_err(|e| format!("invalid HTTP response: {e}"))?
    {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => return Err("truncated HTTP response headers".to_string()),
    };

    let status = parsed.code.unwrap_or(0);
    if status == 304 {
        return Ok(None);
    }
    if status != 200 {
        return Err(format!("snapshot endpoint returned HTTP {status}"));
    }

    let mut hmac_hdr: Option<String> = None;
    let mut ed25519_hdr: Option<String> = None;
    let mut is_chunked = false;
    for h in parsed.headers.iter() {
        let name = h.name.to_ascii_lowercase();
        let val = String::from_utf8_lossy(h.value).trim().to_string();
        match name.as_str() {
            "x-elektrine-dns-sig" => hmac_hdr = Some(val),
            "x-elektrine-dns-ed25519-sig" => ed25519_hdr = Some(val),
            "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                is_chunked = true;
            }
            _ => {}
        }
    }

    let raw_body = &raw_resp[body_offset..];
    let body = if is_chunked {
        decode_chunked(raw_body)?
    } else {
        raw_body.to_vec()
    };

    let snap: SnapshotPayload =
        serde_json::from_slice(&body).map_err(|e| format!("invalid snapshot JSON: {e}"))?;
    verify_snapshot_signatures(
        cfg,
        &body,
        &snap,
        hmac_hdr.as_deref(),
        ed25519_hdr.as_deref(),
    )?;

    let table = ZoneTable::from_snapshot(&snap)?;
    Ok(Some(table))
}

async fn read_bounded<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16_384];
    loop {
        let n = tokio::time::timeout(SYNC_TIMEOUT, stream.read(&mut buf))
            .await
            .map_err(|_| "snapshot read timeout".to_string())?
            .map_err(|e| format!("snapshot read error: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len() + n > max_bytes {
            return Err("snapshot exceeded maximum size".to_string());
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("malformed chunked encoding".to_string());
        };
        let size_str = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| "invalid utf-8 chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid hex chunk size: {size_str}"));
        }
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("invalid hex chunk size: {size_str}"))?;
        pos = pos
            .checked_add(rel_end)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| "chunk header overflow".to_string())?;
        if chunk_len == 0 {
            break;
        }
        if chunk_len > MAX_SNAPSHOT_BYTES || out.len().saturating_add(chunk_len) > MAX_SNAPSHOT_BYTES
        {
            return Err("chunked snapshot exceeded maximum size".to_string());
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| "chunk overflow".to_string())?;
        let next = end
            .checked_add(2)
            .ok_or_else(|| "chunk overflow".to_string())?;
        if next > raw.len() || &raw[end..next] != b"\r\n" {
            return Err("truncated or malformed chunk body".to_string());
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = next;
    }
    Ok(out)
}

fn split_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported URL scheme: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(bracket_end) = authority.strip_prefix('[').and_then(|s| s.find(']')) {
        let h = authority[1..=bracket_end].to_string();
        let p = authority[bracket_end + 2..]
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(default_port);
        (h, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().map_err(|_| format!("invalid port in {url}"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    Ok((use_tls, host, port, path))
}

fn encode_udp_response(req: &Message, resp: Message) -> Option<Vec<u8>> {
    let max_udp = req
        .edns
        .as_ref()
        .map(|e| (e.max_payload() as usize).clamp(DEFAULT_UDP_PAYLOAD, MAX_EDNS_UDP_PAYLOAD))
        .unwrap_or(DEFAULT_UDP_PAYLOAD);

    let bytes = resp.to_bytes().ok()?;
    if bytes.len() <= max_udp {
        return Some(bytes);
    }

    // Truncate cleanly (TC=1) so resolvers retry over TCP.
    resp.truncate().to_bytes().ok()
}

fn should_drop_packet(req: &Message) -> bool {
    req.metadata.message_type != MessageType::Query || req.metadata.op_code != OpCode::Query
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RrlPrefix {
    V4([u8; 3]),
    V6([u8; 6]),
}

impl RrlPrefix {
    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    let o = mapped.octets();
                    Self::V4([o[0], o[1], o[2]])
                } else {
                    let o = v6.octets();
                    Self::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
                }
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct RrlSlot {
    prefix: Option<RrlPrefix>,
    window_sec: u64,
    count: u32,
}

/// Fixed-size, 2-way set-associative O(1) UDP response rate limiter.
/// Never runs linear scans and never fails globally closed when flooded with
/// spoofed distinct prefixes.
struct UdpRrl {
    max_per_sec: u32,
    hasher: RandomState,
    buckets: Mutex<Vec<[RrlSlot; UDP_RRL_WAYS]>>,
}

impl UdpRrl {
    fn new(max_per_sec: u32) -> Self {
        Self::with_buckets(max_per_sec, UDP_RRL_BUCKETS)
    }

    fn with_buckets(max_per_sec: u32, num_buckets: usize) -> Self {
        let cap = num_buckets.max(1).next_power_of_two();
        Self {
            max_per_sec: max_per_sec.max(1),
            hasher: RandomState::new(),
            buckets: Mutex::new(vec![[RrlSlot::default(); UDP_RRL_WAYS]; cap]),
        }
    }

    fn allow(&self, ip: IpAddr, now_secs: u64) -> bool {
        let prefix = RrlPrefix::from_ip(ip);
        let h = self.hasher.hash_one(prefix) as usize;
        let mut table = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let mask = table.len() - 1;
        let bucket = &mut table[h & mask];

        // 1. Existing matching slot.
        for slot in bucket.iter_mut() {
            if slot.prefix == Some(prefix) {
                if slot.window_sec != now_secs {
                    slot.window_sec = now_secs;
                    slot.count = 1;
                    return true;
                } else if slot.count < self.max_per_sec {
                    slot.count += 1;
                    return true;
                } else {
                    return false;
                }
            }
        }

        // 2. Empty or expired slot, otherwise evict the lowest-count slot so
        // heavy abusers stay throttled while unseen legitimate prefixes are not blocked.
        let mut victim_idx = 0usize;
        for (i, slot) in bucket.iter().enumerate() {
            if slot.prefix.is_none() || slot.window_sec != now_secs {
                victim_idx = i;
                break;
            }
            if slot.count < bucket[victim_idx].count {
                victim_idx = i;
            }
        }
        bucket[victim_idx] = RrlSlot {
            prefix: Some(prefix),
            window_sec: now_secs,
            count: 1,
        };
        true
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn serve_udp_socket(
    sock: Arc<UdpSocket>,
    table: Arc<RwLock<ZoneTable>>,
) -> Result<(), String> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_TASKS));
    let rrl = Arc::new(UdpRrl::new(UDP_RRL_MAX_PER_SEC));
    let mut buf = [0u8; MAX_UDP_PACKET];
    loop {
        let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            continue;
        };
        if !rrl.allow(peer.ip(), unix_now_secs()) {
            drop(permit);
            continue;
        }
        let packet = buf[..len].to_vec();
        let sock_c = Arc::clone(&sock);
        let table_c = Arc::clone(&table);
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(req) = Message::from_bytes(&packet) else {
                return;
            };
            if should_drop_packet(&req) {
                return;
            }
            let resp = {
                let guard = table_c.read().unwrap_or_else(|e| e.into_inner());
                guard.answer_query_for_transport(&req, true)
            };
            if let Some(wire) = encode_udp_response(&req, resp) {
                let _ = sock_c.send_to(&wire, peer).await;
            }
        });
    }
}

#[derive(Default)]
struct TcpIpLimiter {
    counts: Mutex<HashMap<IpAddr, usize>>,
}

struct TcpIpPermit {
    limiter: Arc<TcpIpLimiter>,
    ip: IpAddr,
}

impl TcpIpLimiter {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr, max_per_ip: usize) -> Option<TcpIpPermit> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = counts.entry(ip).or_insert(0);
        if *entry >= max_per_ip.max(1) {
            return None;
        }
        *entry += 1;
        Some(TcpIpPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for TcpIpPermit {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = counts.get_mut(&self.ip) {
            if *cnt <= 1 {
                counts.remove(&self.ip);
            } else {
                *cnt -= 1;
            }
        }
    }
}

async fn serve_tcp_listener(
    listener: TcpListener,
    table: Arc<RwLock<ZoneTable>>,
) -> Result<(), String> {
    serve_tcp_listener_with_limits(
        listener,
        table,
        MAX_CONCURRENT_TCP_CONNS,
        MAX_TCP_CONNS_PER_IP,
        TCP_IO_TIMEOUT,
        TCP_CONN_TOTAL_TIMEOUT,
    )
    .await
}

async fn serve_tcp_listener_with_limits(
    listener: TcpListener,
    table: Arc<RwLock<ZoneTable>>,
    max_conns: usize,
    max_per_ip: usize,
    io_timeout: Duration,
    total_timeout: Duration,
) -> Result<(), String> {
    let sem = Arc::new(Semaphore::new(max_conns.max(1)));
    let ip_limiter = Arc::new(TcpIpLimiter::default());
    loop {
        let Ok((mut stream, peer)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let Some(ip_permit) = ip_limiter.try_acquire(peer.ip(), max_per_ip) else {
            drop(permit);
            drop(stream);
            continue;
        };
        let table_c = Arc::clone(&table);
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_permit = ip_permit;
            let conn_deadline = tokio::time::Instant::now() + total_timeout;
            let mut len_buf = [0u8; 2];
            for _ in 0..16 {
                let step_deadline =
                    conn_deadline.min(tokio::time::Instant::now() + io_timeout);
                let read_res =
                    tokio::time::timeout_at(step_deadline, stream.read_exact(&mut len_buf)).await;
                if !matches!(read_res, Ok(Ok(_))) {
                    break;
                }
                let msg_len = u16::from_be_bytes(len_buf) as usize;
                if msg_len == 0 || msg_len > MAX_TCP_MSG_LEN {
                    break;
                }
                let mut packet = vec![0u8; msg_len];
                let body_deadline =
                    conn_deadline.min(tokio::time::Instant::now() + io_timeout);
                if !matches!(
                    tokio::time::timeout_at(body_deadline, stream.read_exact(&mut packet)).await,
                    Ok(Ok(_))
                ) {
                    break;
                }
                let Ok(req) = Message::from_bytes(&packet) else {
                    break;
                };
                if should_drop_packet(&req) {
                    break;
                }
                let resp = {
                    let guard = table_c.read().unwrap_or_else(|e| e.into_inner());
                    guard.answer_query_for_transport(&req, false)
                };
                let Ok(wire) = resp.to_bytes() else {
                    break;
                };
                if wire.len() > MAX_TCP_MSG_LEN {
                    break;
                }
                let frame_len = (wire.len() as u16).to_be_bytes();
                let write_deadline =
                    conn_deadline.min(tokio::time::Instant::now() + io_timeout);
                let write_res = tokio::time::timeout_at(write_deadline, async {
                    stream.write_all(&frame_len).await?;
                    stream.write_all(&wire).await
                })
                .await;
                if !matches!(write_res, Ok(Ok(()))) {
                    break;
                }
            }
        });
    }
}

#[cfg(target_os = "linux")]
fn harden_ram_only() -> Result<(), String> {
    if env_bool("ELEKTRINE_ALLOW_UNHARDENED_RAM", false) {
        return Ok(());
    }
    unsafe {
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &rlim) != 0 {
            return Err("setrlimit(RLIMIT_CORE=0) failed".to_string());
        }
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        if libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) != 0 {
            return Err("mlockall(MCL_CURRENT | MCL_FUTURE) failed".to_string());
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn harden_ram_only() -> Result<(), String> {
    Ok(())
}

fn env_trimmed(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn env_bool(name: &str, default: bool) -> bool {
    match env_trimmed(name) {
        Some(v) => matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"),
        None => default,
    }
}

async fn bind_dns_listeners(
    addrs: &[SocketAddr],
) -> Result<Vec<(SocketAddr, Arc<UdpSocket>, TcpListener)>, String> {
    if addrs.is_empty() {
        return Err("no DNS listen addresses configured".to_string());
    }
    let mut bound = Vec::with_capacity(addrs.len());
    for &bind_addr in addrs {
        let udp_sock = Arc::new(
            UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| format!("UDP bind {bind_addr}: {e}"))?,
        );
        let tcp_listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("TCP bind {bind_addr}: {e}"))?;
        let udp_local = udp_sock.local_addr().unwrap_or(bind_addr);
        let tcp_local = tcp_listener.local_addr().unwrap_or(bind_addr);
        eprintln!("elektrine-dns-mirror: UDP listening on {udp_local}");
        eprintln!("elektrine-dns-mirror: TCP listening on {tcp_local}");
        bound.push((bind_addr, udp_sock, tcp_listener));
    }
    Ok(bound)
}

async fn run_listeners_until_shutdown<F>(
    listeners: Vec<(SocketAddr, Arc<UdpSocket>, TcpListener)>,
    table: Arc<RwLock<ZoneTable>>,
    shutdown: F,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()>,
{
    if listeners.is_empty() {
        return Err("no DNS listeners bound".to_string());
    }
    let mut set = tokio::task::JoinSet::new();
    for (bind_addr, udp_sock, tcp_listener) in listeners {
        let t1 = Arc::clone(&table);
        set.spawn(async move {
            serve_udp_socket(udp_sock, t1)
                .await
                .map_err(|err| format!("UDP server on {bind_addr} failed: {err}"))
        });
        let t2 = Arc::clone(&table);
        set.spawn(async move {
            serve_tcp_listener(tcp_listener, t2)
                .await
                .map_err(|err| format!("TCP server on {bind_addr} failed: {err}"))
        });
    }

    tokio::select! {
        _ = shutdown => {
            set.abort_all();
            Ok(())
        }
        res = set.join_next() => {
            set.abort_all();
            match res {
                Some(Ok(Err(err))) => Err(err),
                Some(Ok(Ok(()))) => Err("DNS listener task exited unexpectedly".to_string()),
                Some(Err(join_err)) => Err(format!("DNS listener task panicked: {join_err}")),
                None => Err("no DNS listener tasks running".to_string()),
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), String> {
    if let Err(err) = harden_ram_only() {
        eprintln!("elektrine-dns-mirror: FATAL RAM hardening failed: {err}");
        return Err(format!("RAM hardening failed: {err}"));
    }

    let cfg = match Config::from_env() {
        Ok(c) => Arc::new(c),
        Err(err) => {
            eprintln!("elektrine-dns-mirror: FATAL config error: {err}");
            return Err(format!("config error: {err}"));
        }
    };

    let mut bind_addrs = Vec::new();
    for raw_addr in [cfg.listen_v4.as_ref(), cfg.listen_v6.as_ref()]
        .into_iter()
        .flatten()
    {
        let bind_addr: SocketAddr = match raw_addr.parse() {
            Ok(a) => a,
            Err(err) => {
                eprintln!("elektrine-dns-mirror: FATAL invalid listen addr {raw_addr}: {err}");
                return Err(format!("invalid listen addr {raw_addr}: {err}"));
            }
        };
        bind_addrs.push(bind_addr);
    }

    let listeners = match bind_dns_listeners(&bind_addrs).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("elektrine-dns-mirror: FATAL bind error: {err}");
            return Err(err);
        }
    };

    let table = Arc::new(RwLock::new(ZoneTable::default()));
    let tls = build_tls_connector();

    let cfg_sync = Arc::clone(&cfg);
    let table_sync = Arc::clone(&table);
    let sync_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(cfg_sync.poll_interval_secs));
        loop {
            ticker.tick().await;
            let etag = {
                let guard = table_sync.read().unwrap_or_else(|e| e.into_inner());
                guard.etag.clone()
            };
            match fetch_snapshot(&cfg_sync, &tls, etag.as_deref()).await {
                Ok(Some(new_table)) => {
                    let count = new_table.zones.len();
                    let mut guard = table_sync.write().unwrap_or_else(|e| e.into_inner());
                    if let Err(err) = guard.verify_not_rolled_back(&new_table) {
                        eprintln!("elektrine-dns-mirror: WARN rejected rolled-back snapshot: {err}");
                    } else {
                        *guard = new_table;
                        eprintln!("elektrine-dns-mirror: loaded {count} authoritative zones");
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    eprintln!("elektrine-dns-mirror: WARN snapshot sync failed: {err}");
                }
            }
        }
    });

    let serve_res = run_listeners_until_shutdown(listeners, table, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await;
    sync_handle.abort();
    if let Err(ref err) = serve_res {
        eprintln!("elektrine-dns-mirror: FATAL listener error: {err}");
    }
    serve_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use hickory_resolver::proto::op::Query;
    use hickory_resolver::proto::rr::RData;
    use hickory_resolver::proto::rr::rdata::{A, SOA};
    use std::net::Ipv4Addr;

    fn sample_snapshot() -> SnapshotPayload {
        let apex = Name::from_ascii("example.test.").unwrap();
        let mut axfr = Message::response(1, OpCode::Query);
        axfr.add_answer(Record::from_rdata(
            apex.clone(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.elektrine.com.").unwrap(),
                Name::from_ascii("admin.elektrine.com.").unwrap(),
                42,
                3600,
                600,
                1_209_600,
                300,
            )),
        ));
        axfr.add_answer(Record::from_rdata(
            Name::from_ascii("www.example.test.").unwrap(),
            300,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 42))),
        ));
        axfr.add_answer(Record::from_rdata(
            apex,
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.elektrine.com.").unwrap(),
                Name::from_ascii("admin.elektrine.com.").unwrap(),
                42,
                3600,
                600,
                1_209_600,
                300,
            )),
        ));

        SnapshotPayload {
            version: "dns-mirror-snapshot-v1".to_string(),
            etag: "etag1234".to_string(),
            exp: "2027-01-01T00:00:00Z".to_string(),
            zones: vec![SnapshotZone {
                domain: "example.test".to_string(),
                axfr_messages_b64: vec![BASE64.encode(&axfr.to_bytes().unwrap())],
            }],
        }
    }

    #[test]
    fn answers_authoritative_queries_nxdomain_and_refuses_unknown_zones() {
        let table = ZoneTable::from_snapshot(&sample_snapshot()).unwrap();

        let mut q = Message::new(101, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        q.add_query(Query::query(
            Name::from_ascii("www.example.test.").unwrap(),
            RecordType::A,
        ));

        let resp = table.answer_query(&q);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.metadata.authoritative);
        assert!(!resp.metadata.recursion_available);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            &resp.answers[0].data,
            &RData::A(A(Ipv4Addr::new(198, 51, 100, 42)))
        );

        let mut nx = Message::new(102, MessageType::Query, OpCode::Query);
        nx.add_query(Query::query(
            Name::from_ascii("missing.example.test.").unwrap(),
            RecordType::A,
        ));
        let nx_resp = table.answer_query(&nx);
        assert_eq!(nx_resp.metadata.response_code, ResponseCode::NXDomain);
        assert!(nx_resp.metadata.authoritative);
        assert_eq!(nx_resp.authorities.len(), 1);

        let mut refused = Message::new(103, MessageType::Query, OpCode::Query);
        refused.add_query(Query::query(
            Name::from_ascii("google.com.").unwrap(),
            RecordType::A,
        ));
        let ref_resp = table.answer_query(&refused);
        assert_eq!(ref_resp.metadata.response_code, ResponseCode::Refused);
        assert!(!ref_resp.metadata.authoritative);
        assert!(!ref_resp.metadata.recursion_available);
    }

    #[test]
    fn verifies_hmac_and_ed25519_snapshot_signatures_and_rejects_tampering() {
        let snap = sample_snapshot();
        let body = b"{\"version\":\"dns-mirror-snapshot-v1\",\"etag\":\"etag1234\",\"exp\":\"2027-01-01T00:00:00Z\",\"zones\":[]}";
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = HEXLOWER.encode(sk.verifying_key().as_bytes());
        let cfg = Config {
            control_plane_url: "https://elektrine.com".to_string(),
            node_public_id: "nod_dns01".to_string(),
            node_api_key: "super-secret-node-key".to_string(),
            ed25519_pubkey_hex: Some(pk_hex),
            listen_v4: Some("127.0.0.1:5353".to_string()),
            listen_v6: None,
            poll_interval_secs: 30,
            require_signed: true,
        };

        let body_sha256 = HEXLOWER.encode(&Sha256::digest(body));
        let canonical = format!("dns-mirror-body-v1|{body_sha256}|{}|{}", snap.etag, snap.exp);
        let hmac = hmac_sha256_hex(cfg.node_api_key.as_bytes(), canonical.as_bytes());
        let ed_sig = BASE64.encode(&sk.sign(canonical.as_bytes()).to_bytes());

        assert!(verify_snapshot_signatures_at(&cfg, body, &snap, Some(&hmac), Some(&ed_sig), 1_790_000_000).is_ok());
        assert!(verify_snapshot_signatures_at(&cfg, body, &snap, Some("deadbeef"), Some(&ed_sig), 1_790_000_000).is_err());
        assert!(verify_snapshot_signatures_at(&cfg, body, &snap, Some(&hmac), None, 1_790_000_000).is_err());
        // Expired snapshot MUST fail closed.
        assert!(verify_snapshot_signatures_at(&cfg, body, &snap, Some(&hmac), Some(&ed_sig), 1_850_000_000).is_err());
        // Missing Ed25519 pubkey in require_signed mode MUST fail closed.
        let mut cfg_no_ed = cfg;
        cfg_no_ed.ed25519_pubkey_hex = None;
        assert!(verify_snapshot_signatures_at(&cfg_no_ed, body, &snap, Some(&hmac), None, 1_790_000_000).is_err());
    }

    #[test]
    fn decode_chunked_rejects_overflow_and_invalid_hex() {
        assert!(decode_chunked(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b"+5\r\nhello\r\n0\r\n\r\n").is_err());
        assert_eq!(decode_chunked(b"5\r\nhello\r\n0\r\n\r\n").unwrap(), b"hello");
    }

    #[test]
    fn drops_non_query_packets_and_serves_rfc8482_minimal_any_and_rrl() {
        let table = ZoneTable::from_snapshot(&sample_snapshot()).unwrap();

        let resp_msg = Message::response(1, OpCode::Query);
        assert!(should_drop_packet(&resp_msg));
        let notify_msg = Message::new(2, MessageType::Query, OpCode::Notify);
        assert!(should_drop_packet(&notify_msg));
        let ok_query = Message::new(3, MessageType::Query, OpCode::Query);
        assert!(!should_drop_packet(&ok_query));

        let mut any_q = Message::new(4, MessageType::Query, OpCode::Query);
        any_q.add_query(Query::query(
            Name::from_ascii("www.example.test.").unwrap(),
            RecordType::ANY,
        ));
        let udp_any = table.answer_query_for_transport(&any_q, true);
        assert_eq!(udp_any.metadata.response_code, ResponseCode::NoError);
        assert_eq!(udp_any.answers.len(), 1);
        assert_eq!(udp_any.answers[0].record_type(), RecordType::HINFO);

        let rrl = UdpRrl::new(2);
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "198.51.100.200".parse().unwrap();
        assert!(rrl.allow(ip1, 100));
        assert!(rrl.allow(ip2, 100)); // same /24 prefix
        assert!(!rrl.allow(ip1, 100)); // 3rd in same second blocked
        assert!(rrl.allow(ip1, 101)); // next second allowed
    }

    #[test]
    fn dnssec_selects_exact_covering_nsec_and_rewrites_wildcard_rrsig_owner() {
        use hickory_resolver::proto::dnssec::rdata::{NSEC, RRSIG, SigInput};
        use hickory_resolver::proto::dnssec::{Algorithm, rdata::DNSSECRData};
        use hickory_resolver::proto::rr::rdata::A;
        use std::net::Ipv4Addr;

        let apex = Name::from_ascii("example.test.").unwrap();
        let a_name = Name::from_ascii("a.example.test.").unwrap();
        let wild_name = Name::from_ascii("*.w.example.test.").unwrap();
        let m_name = Name::from_ascii("m.example.test.").unwrap();
        let z_name = Name::from_ascii("z.example.test.").unwrap();

        let make_nsec = |owner: &Name, next: &Name, types: Vec<RecordType>| {
            Record::from_rdata(
                owner.clone(),
                300,
                RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next.clone(), types))),
            )
        };
        let make_sig = |owner: &Name, covered: RecordType, labels: u8| {
            let input = SigInput {
                type_covered: covered,
                algorithm: Algorithm::ECDSAP256SHA256,
                num_labels: labels,
                original_ttl: 300,
                sig_expiration: 2_000_000_000u32.into(),
                sig_inception: 1_700_000_000u32.into(),
                key_tag: 12345,
                signer_name: apex.clone(),
            };
            Record::from_rdata(
                owner.clone(),
                300,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![1u8; 64]))),
            )
        };

        let mut axfr = Message::response(1, OpCode::Query);
        let soa = Record::from_rdata(
            apex.clone(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.example.test.").unwrap(),
                Name::from_ascii("hostmaster.example.test.").unwrap(),
                1,
                3600,
                600,
                1_209_600,
                300,
            )),
        );
        axfr.add_answer(soa.clone());
        axfr.add_answer(make_nsec(&apex, &a_name, vec![RecordType::SOA, RecordType::NSEC]));
        axfr.add_answer(make_sig(&apex, RecordType::NSEC, 2));
        axfr.add_answer(Record::from_rdata(a_name.clone(), 300, RData::A(A(Ipv4Addr::new(198, 51, 100, 1)))));
        axfr.add_answer(make_nsec(&a_name, &m_name, vec![RecordType::A, RecordType::NSEC]));
        axfr.add_answer(make_sig(&a_name, RecordType::NSEC, 3));
        axfr.add_answer(Record::from_rdata(m_name.clone(), 300, RData::A(A(Ipv4Addr::new(198, 51, 100, 2)))));
        axfr.add_answer(make_nsec(&m_name, &wild_name, vec![RecordType::A, RecordType::NSEC]));
        axfr.add_answer(make_sig(&m_name, RecordType::NSEC, 3));
        axfr.add_answer(Record::from_rdata(wild_name.clone(), 300, RData::A(A(Ipv4Addr::new(198, 51, 100, 9)))));
        axfr.add_answer(make_sig(&wild_name, RecordType::A, 3));
        axfr.add_answer(make_nsec(&wild_name, &z_name, vec![RecordType::A, RecordType::NSEC]));
        axfr.add_answer(make_sig(&wild_name, RecordType::NSEC, 3));
        axfr.add_answer(Record::from_rdata(z_name.clone(), 300, RData::A(A(Ipv4Addr::new(198, 51, 100, 3)))));
        axfr.add_answer(make_nsec(&z_name, &apex, vec![RecordType::A, RecordType::NSEC]));
        axfr.add_answer(make_sig(&z_name, RecordType::NSEC, 3));
        axfr.add_answer(soa);

        let snap = SnapshotPayload {
            version: "dns-mirror-snapshot-v1".to_string(),
            etag: "etag-dnssec".to_string(),
            exp: "2027-01-01T00:00:00Z".to_string(),
            zones: vec![SnapshotZone {
                domain: "example.test".to_string(),
                axfr_messages_b64: vec![BASE64.encode(&axfr.to_bytes().unwrap())],
            }],
        };
        let table = ZoneTable::from_snapshot(&snap).unwrap();

        // 1. NXDOMAIN for `zz.example.test.` must select the wrap-around NSEC `z.example.test. -> example.test.`
        // plus wildcard-denial NSEC `example.test. -> a.example.test.` covering `*.example.test.`.
        let mut nx_q = Message::new(10, MessageType::Query, OpCode::Query);
        let mut edns = Edns::new();
        edns.flags_mut().dnssec_ok = true;
        nx_q.set_edns(edns.clone());
        nx_q.add_query(Query::query(Name::from_ascii("zz.example.test.").unwrap(), RecordType::A));
        let nx_resp = table.answer_query(&nx_q);
        assert_eq!(nx_resp.metadata.response_code, ResponseCode::NXDomain);
        let nsec_owners: Vec<String> = nx_resp
            .authorities
            .iter()
            .filter(|r| r.record_type() == RecordType::NSEC)
            .map(|r| r.name.to_ascii())
            .collect();
        assert!(nsec_owners.contains(&"z.example.test.".to_string()), "{nsec_owners:?}");
        assert!(nsec_owners.contains(&"example.test.".to_string()), "{nsec_owners:?}");

        // 2. Wildcard synthesis for `sub.w.example.test.` must rewrite RRSIG owner to `sub.w.example.test.`
        // AND include covering NSEC (`*.w.example.test. -> z.example.test.`) in authorities.
        let mut w_q = Message::new(11, MessageType::Query, OpCode::Query);
        w_q.set_edns(edns);
        w_q.add_query(Query::query(Name::from_ascii("sub.w.example.test.").unwrap(), RecordType::A));
        let w_resp = table.answer_query(&w_q);
        assert_eq!(w_resp.metadata.response_code, ResponseCode::NoError);
        let rrsig_ans: Vec<&Record> = w_resp
            .answers
            .iter()
            .filter(|r| r.record_type() == RecordType::RRSIG)
            .collect();
        assert_eq!(rrsig_ans.len(), 1);
        assert_eq!(rrsig_ans[0].name.to_ascii(), "sub.w.example.test.");
        let w_nsecs: Vec<String> = w_resp
            .authorities
            .iter()
            .filter(|r| r.record_type() == RecordType::NSEC)
            .map(|r| r.name.to_ascii())
            .collect();
        assert_eq!(w_nsecs, vec!["*.w.example.test.".to_string()]);
    }

    #[test]
    fn udp_rrl_bounded_o1_never_fails_globally_closed_on_prefix_flood() {
        let rrl = UdpRrl::with_buckets(3, 64);
        let now = 1_750_000_000;
        let abuser: IpAddr = "198.51.100.1".parse().unwrap();

        assert!(rrl.allow(abuser, now));
        assert!(rrl.allow(abuser, now));
        assert!(rrl.allow(abuser, now));
        assert!(!rrl.allow(abuser, now));

        // Flood with far more distinct /24 prefixes than total slots (64 * 2 = 128).
        for i in 0..1000u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                203,
                ((i >> 8) & 0xFF) as u8,
                (i & 0xFF) as u8,
                1,
            ));
            assert!(
                rrl.allow(ip, now),
                "unseen prefix #{i} must not be globally fail-closed"
            );
        }

        // Next second resets window cleanly.
        assert!(rrl.allow(abuser, now + 1));
    }

    #[test]
    fn precomputed_ent_and_sorted_nsec_binary_search_handle_unsorted_snapshot() {
        use hickory_resolver::proto::dnssec::rdata::NSEC;
        use hickory_resolver::proto::rr::rdata::{A, SOA};
        use hickory_resolver::proto::op::Query;

        let apex = Name::from_ascii("ent.test.").unwrap();
        let deep = Name::from_ascii("leaf.mid.sub.ent.test.").unwrap();
        let soa = Record::from_rdata(
            apex.clone(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.ent.test.").unwrap(),
                Name::from_ascii("hostmaster.ent.test.").unwrap(),
                1,
                3600,
                600,
                86400,
                300,
            )),
        );
        // Deliberately insert NSEC records out of canonical order.
        let nsec_deep = Record::from_rdata(
            deep.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                apex.clone(),
                vec![RecordType::A, RecordType::NSEC],
            ))),
        );
        let nsec_apex = Record::from_rdata(
            apex.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                deep.clone(),
                vec![RecordType::SOA, RecordType::NSEC],
            ))),
        );

        let mut axfr = Message::new(0, MessageType::Response, OpCode::Query);
        axfr.add_answer(soa.clone());
        axfr.add_answer(nsec_deep);
        axfr.add_answer(nsec_apex);
        axfr.add_answer(Record::from_rdata(
            deep.clone(),
            300,
            RData::A(A::new(192, 0, 2, 7)),
        ));
        axfr.add_answer(soa);

        let snap = SnapshotPayload {
            version: "dns-mirror-snapshot-v1".to_string(),
            etag: "etag-ent".to_string(),
            exp: "2027-01-01T00:00:00Z".to_string(),
            zones: vec![SnapshotZone {
                domain: "ent.test".to_string(),
                axfr_messages_b64: vec![BASE64.encode(&axfr.to_bytes().unwrap())],
            }],
        };
        let table = ZoneTable::from_snapshot(&snap).unwrap();

        // ENT `mid.sub.ent.test.` must return NOERROR (NODATA), not NXDOMAIN.
        let mut ent_q = Message::new(20, MessageType::Query, OpCode::Query);
        let mut edns = Edns::new();
        edns.flags_mut().dnssec_ok = true;
        ent_q.set_edns(edns.clone());
        ent_q.add_query(Query::query(Name::from_ascii("mid.sub.ent.test.").unwrap(), RecordType::A));
        let ent_resp = table.answer_query(&ent_q);
        assert_eq!(ent_resp.metadata.response_code, ResponseCode::NoError);

        // Deep NXDOMAIN under ENT `nope.mid.sub.ent.test.` finds covering NSEC via binary search.
        let mut nx_q = Message::new(21, MessageType::Query, OpCode::Query);
        nx_q.set_edns(edns);
        nx_q.add_query(Query::query(
            Name::from_ascii("nope.mid.sub.ent.test.").unwrap(),
            RecordType::A,
        ));
        let nx_resp = table.answer_query(&nx_q);
        assert_eq!(nx_resp.metadata.response_code, ResponseCode::NXDomain);
        assert!(
            nx_resp
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NSEC),
            "expected covering NSEC in authority section"
        );
    }

    #[tokio::test]
    async fn serve_tcp_enforces_per_ip_limit_and_total_connection_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let table = Arc::new(RwLock::new(ZoneTable::default()));

        tokio::spawn(async move {
            let _ = serve_tcp_listener_with_limits(
                listener,
                table,
                16,
                1,
                Duration::from_secs(2),
                Duration::from_millis(120),
            )
            .await;
        });

        let mut c1 = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Second concurrent TCP connection from the same IP must be closed immediately.
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        let mut probe = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_millis(150), c2.read(&mut probe))
            .await
            .expect("second connection from same IP must be dropped promptly")
            .unwrap();
        assert_eq!(n, 0);

        // First idle connection must close when the total deadline expires.
        let n1 = tokio::time::timeout(Duration::from_millis(300), c1.read(&mut probe))
            .await
            .expect("idle connection must close at total deadline")
            .unwrap();
        assert_eq!(n1, 0);
    }

    #[test]
    fn l15_wildcard_respects_ent_and_existing_owners_and_delegations_emit_aa0_referrals() {
        use hickory_resolver::proto::rr::rdata::{NS, TXT};

        let apex = Name::from_ascii("example.test.").unwrap();
        let mut axfr = Message::response(1, OpCode::Query);
        let soa = Record::from_rdata(
            apex.clone(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.example.test.").unwrap(),
                Name::from_ascii("hostmaster.example.test.").unwrap(),
                10,
                3600,
                600,
                86400,
                300,
            )),
        );
        axfr.add_answer(soa.clone());
        // Zone apex wildcard.
        axfr.add_answer(Record::from_rdata(
            Name::from_ascii("*.example.test.").unwrap(),
            300,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 99))),
        ));
        // Deep leaf creating ENT `mid.example.test.`.
        axfr.add_answer(Record::from_rdata(
            Name::from_ascii("leaf.mid.example.test.").unwrap(),
            300,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 10))),
        ));
        // Existing owner `owned.example.test.`.
        axfr.add_answer(Record::from_rdata(
            Name::from_ascii("owned.example.test.").unwrap(),
            300,
            RData::TXT(TXT::new(vec!["hello".to_string()])),
        ));
        // Delegated subzone `sub.example.test.` with in-bailiwick glue.
        axfr.add_answer(Record::from_rdata(
            Name::from_ascii("sub.example.test.").unwrap(),
            300,
            RData::NS(NS(Name::from_ascii("ns1.sub.example.test.").unwrap())),
        ));
        axfr.add_answer(Record::from_rdata(
            Name::from_ascii("ns1.sub.example.test.").unwrap(),
            300,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 53))),
        ));
        axfr.add_answer(soa);

        let snap = SnapshotPayload {
            version: "dns-mirror-snapshot-v1".to_string(),
            etag: "etag-l15".to_string(),
            exp: "2027-01-01T00:00:00Z".to_string(),
            zones: vec![SnapshotZone {
                domain: "example.test".to_string(),
                axfr_messages_b64: vec![BASE64.encode(&axfr.to_bytes().unwrap())],
            }],
        };
        let table = ZoneTable::from_snapshot(&snap).unwrap();

        // 1. Ordinary unmatched label synthesizes `*.example.test.`.
        let mut q_wild = Message::new(1, MessageType::Query, OpCode::Query);
        q_wild.add_query(Query::query(Name::from_ascii("fresh.example.test.").unwrap(), RecordType::A));
        let r_wild = table.answer_query(&q_wild);
        assert_eq!(r_wild.metadata.response_code, ResponseCode::NoError);
        assert!(r_wild.metadata.authoritative);
        assert_eq!(r_wild.answers.len(), 1);

        // 2. ENT `mid.example.test.` must NOT synthesize `*.example.test.` (NOERROR / NODATA).
        let mut q_ent = Message::new(2, MessageType::Query, OpCode::Query);
        q_ent.add_query(Query::query(Name::from_ascii("mid.example.test.").unwrap(), RecordType::A));
        let r_ent = table.answer_query(&q_ent);
        assert_eq!(r_ent.metadata.response_code, ResponseCode::NoError);
        assert!(r_ent.answers.is_empty());

        // 3. Name beneath ENT `other.mid.example.test.` must stop at ENT closest encloser -> NXDOMAIN.
        let mut q_under_ent = Message::new(3, MessageType::Query, OpCode::Query);
        q_under_ent.add_query(Query::query(Name::from_ascii("other.mid.example.test.").unwrap(), RecordType::A));
        let r_under_ent = table.answer_query(&q_under_ent);
        assert_eq!(r_under_ent.metadata.response_code, ResponseCode::NXDomain);
        assert!(r_under_ent.answers.is_empty());

        // 4. Name beneath existing owner `child.owned.example.test.` must NOT fall through to `*.example.test.`.
        let mut q_under_owned = Message::new(4, MessageType::Query, OpCode::Query);
        q_under_owned.add_query(Query::query(Name::from_ascii("child.owned.example.test.").unwrap(), RecordType::A));
        let r_under_owned = table.answer_query(&q_under_owned);
        assert_eq!(r_under_owned.metadata.response_code, ResponseCode::NXDomain);

        // 5. Query under delegated subzone emits AA=0 referral with NS in authority and glue in additional.
        let mut q_del = Message::new(5, MessageType::Query, OpCode::Query);
        q_del.add_query(Query::query(Name::from_ascii("www.sub.example.test.").unwrap(), RecordType::A));
        let r_del = table.answer_query(&q_del);
        assert_eq!(r_del.metadata.response_code, ResponseCode::NoError);
        assert!(!r_del.metadata.authoritative, "delegation referral must set AA=0");
        assert!(r_del.answers.is_empty());
        assert!(r_del.authorities.iter().any(|r| r.record_type() == RecordType::NS));
        assert!(r_del.additionals.iter().any(|r| r.record_type() == RecordType::A));

        // 6. DS query directly at delegation cut remains authoritative (AA=1).
        let mut q_ds = Message::new(6, MessageType::Query, OpCode::Query);
        q_ds.add_query(Query::query(Name::from_ascii("sub.example.test.").unwrap(), RecordType::DS));
        let r_ds = table.answer_query(&q_ds);
        assert!(r_ds.metadata.authoritative, "DS at zone cut must be authoritative");
    }

    #[tokio::test]
    async fn m9_bind_dns_listeners_fails_fast_when_udp_or_tcp_port_in_use() {
        // 1. UDP port already bound -> bind_dns_listeners returns Err immediately.
        let occupied_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = occupied_udp.local_addr().unwrap();
        let udp_err = bind_dns_listeners(&[udp_addr]).await.unwrap_err();
        assert!(
            udp_err.contains("UDP bind"),
            "expected UDP bind error, got: {udp_err}"
        );
        drop(occupied_udp);

        // 2. TCP port already bound -> bind_dns_listeners returns Err immediately.
        let occupied_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = occupied_tcp.local_addr().unwrap();
        let tcp_err = bind_dns_listeners(&[tcp_addr]).await.unwrap_err();
        assert!(
            tcp_err.contains("TCP bind"),
            "expected TCP bind error, got: {tcp_err}"
        );
        drop(occupied_tcp);

        // 3. Empty listen list fails closed.
        assert!(bind_dns_listeners(&[]).await.is_err());
    }

    #[tokio::test]
    async fn m9_bind_and_run_listeners_exits_cleanly_on_shutdown() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listeners = bind_dns_listeners(&[addr]).await.unwrap();
        assert_eq!(listeners.len(), 1);
        let table = Arc::new(RwLock::new(ZoneTable::default()));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            run_listeners_until_shutdown(listeners, table, async {
                let _ = rx.await;
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = tx.send(());
        let res = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("listener task must shut down promptly")
            .unwrap();
        assert!(res.is_ok());
    }
}
