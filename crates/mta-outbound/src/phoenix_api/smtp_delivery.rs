use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use elektrine_core::zeroize_with_fence;
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::rr::rdata::TLSA;
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};

use crate::tls_dane::{
    DispatcherError, build_dot_stuffed_smtp_data, is_dns_record_absent,
    is_dns_record_absent_dnssec_proven, is_public_routable_smtp_ip,
};

use super::{
    DOMAIN_DELIVERY_DEADLINE, MAX_IPS_PER_MX, MAX_MX_HOSTS, MtaStsMode, MtaStsPolicy,
    PhoenixOutboundServer, build_outbound_smtp_tls_connector, resolve_mta_sts_policy_for_domain,
    sanitize_crlf,
};

pub fn parse_dnssec_validate_env(val: Option<&str>) -> bool {
    let Some(raw) = val else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    !matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MxLookupOutcome {
    Hosts {
        hosts: Vec<(u16, String)>,
        authenticated: bool,
    },
    /// RFC 7505 Null MX (`0 .`): domain explicitly accepts no mail.
    NullMx,
}

pub(crate) fn extract_mx_lookup_outcome(
    answers: &[Record],
    ad_bit: bool,
    local_dnssec_validated: bool,
    trust_upstream_ad: bool,
) -> MxLookupOutcome {
    let mut hosts = Vec::new();
    let mut all_mx_secure = true;
    let mut saw_null_mx = false;
    for r in answers {
        if let RData::MX(mx) = &r.data {
            let exch = mx.exchange.to_utf8().trim_end_matches('.').to_string();
            if mx.exchange.is_root() || exch.is_empty() {
                if mx.preference == 0 {
                    saw_null_mx = true;
                }
                continue;
            }
            if r.proof != Proof::Secure {
                all_mx_secure = false;
            }
            hosts.push((mx.preference, exch));
        }
    }
    if saw_null_mx && hosts.is_empty() {
        return MxLookupOutcome::NullMx;
    }
    let authenticated = if local_dnssec_validated {
        !hosts.is_empty() && all_mx_secure
    } else {
        trust_upstream_ad && ad_bit && !hosts.is_empty()
    };
    MxLookupOutcome::Hosts {
        hosts,
        authenticated,
    }
}

#[cfg(test)]
pub(crate) fn extract_mx_hosts_and_dnssec_auth(
    answers: &[Record],
    ad_bit: bool,
    local_dnssec_validated: bool,
    trust_upstream_ad: bool,
) -> (Vec<(u16, String)>, bool) {
    match extract_mx_lookup_outcome(answers, ad_bit, local_dnssec_validated, trust_upstream_ad) {
        MxLookupOutcome::Hosts {
            hosts,
            authenticated,
        } => (hosts, authenticated),
        MxLookupOutcome::NullMx => (Vec::new(), false),
    }
}

pub(crate) fn extract_authenticated_tlsa_records(
    answers: &[Record],
    ad_bit: bool,
    local_dnssec_validated: bool,
    trust_upstream_ad: bool,
) -> Vec<TLSA> {
    if !local_dnssec_validated && !(trust_upstream_ad && ad_bit) {
        return Vec::new();
    }
    answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::TLSA(t) if !local_dnssec_validated || r.proof == Proof::Secure => {
                Some(t.clone())
            }
            _ => None,
        })
        .collect()
}

impl PhoenixOutboundServer {
    pub(crate) async fn deliver_single_recipient(
        &self,
        mail_from: &str,
        rcpt_to: &str,
        rcpt_domain: &str,
        signed_mime: &[u8],
    ) -> Result<(), DispatcherError> {
        let one = [rcpt_to.to_string()];
        let mut res = self
            .deliver_domain_recipients(mail_from, &one, rcpt_domain, signed_mime)
            .await;
        res.pop().map(|(_, r)| r).unwrap_or_else(|| {
            Err(DispatcherError::RemoteTempDeferral4xx(
                "missing recipient result".into(),
            ))
        })
    }

    pub(crate) async fn deliver_domain_recipients(
        &self,
        mail_from: &str,
        rcpts: &[String],
        rcpt_domain: &str,
        signed_mime: &[u8],
    ) -> Vec<(String, Result<(), DispatcherError>)> {
        self.deliver_domain_recipients_with_deadline(
            mail_from,
            rcpts,
            rcpt_domain,
            signed_mime,
            DOMAIN_DELIVERY_DEADLINE,
        )
        .await
    }

    pub(crate) async fn deliver_domain_recipients_with_deadline(
        &self,
        mail_from: &str,
        rcpts: &[String],
        rcpt_domain: &str,
        signed_mime: &[u8],
        deadline: Duration,
    ) -> Vec<(String, Result<(), DispatcherError>)> {
        // HIGH-4: Enforce an overall wall-clock deadline per domain delivery attempt.
        match tokio::time::timeout(
            deadline,
            self.deliver_domain_recipients_inner(mail_from, rcpts, rcpt_domain, signed_mime),
        )
        .await
        {
            Ok(results) => results,
            Err(_) => rcpts
                .iter()
                .map(|r| {
                    (
                        r.clone(),
                        Err(DispatcherError::RemoteTempDeferral4xx(
                            "outbound domain delivery deadline exceeded".into(),
                        )),
                    )
                })
                .collect(),
        }
    }

    async fn deliver_domain_recipients_inner(
        &self,
        mail_from: &str,
        rcpts: &[String],
        rcpt_domain: &str,
        signed_mime: &[u8],
    ) -> Vec<(String, Result<(), DispatcherError>)> {
        let mut outcomes: Vec<Option<Result<(), DispatcherError>>> =
            (0..rcpts.len()).map(|_| None).collect();
        let mut per_idx_err: Vec<Option<DispatcherError>> =
            (0..rcpts.len()).map(|_| None).collect();

        #[cfg(any(test, debug_assertions))]
        if let Some(test_port) = self.smtp_port_override
            && test_port != 25
        {
            let addr = SocketAddr::from(([127, 0, 0, 1], test_port));
            let pending: Vec<usize> = (0..rcpts.len()).collect();
            let err_opt = self
                .deliver_to_mx_host_multi(
                    "localhost",
                    &[addr],
                    Vec::new(),
                    false,
                    mail_from,
                    rcpts,
                    &pending,
                    signed_mime,
                    &mut outcomes,
                    &mut per_idx_err,
                )
                .await
                .err();
            return finalize_domain_rcpt_outcomes(rcpts, outcomes, per_idx_err, err_opt);
        }

        let (mx_resolver, mx_local_dnssec) = match self.dane_resolver.as_ref() {
            Some(dane) => (dane, true),
            None => (&self.resolver, false),
        };
        let (mut mx_hosts, mx_dnssec_ad): (Vec<(u16, String)>, bool) =
            match mx_resolver.mx_lookup(rcpt_domain).await {
                Ok(lookup) => {
                    self.metrics
                        .consecutive_dns_errors
                        .store(0, std::sync::atomic::Ordering::Relaxed);
                    match extract_mx_lookup_outcome(
                        lookup.answers(),
                        lookup.message().metadata.authentic_data,
                        mx_local_dnssec,
                        self.trust_dnssec_ad,
                    ) {
                        MxLookupOutcome::NullMx => {
                            // MED-2: RFC 7505 Null MX (`0 .`) explicitly refuses mail
                            // with a permanent 5xx hard bounce instead of falling back to A/AAAA.
                            let err = DispatcherError::RemoteHardBounce5xx(format!(
                                "domain {rcpt_domain} publishes RFC 7505 Null MX (accepts no mail)"
                            ));
                            return finalize_domain_rcpt_outcomes(
                                rcpts,
                                outcomes,
                                per_idx_err,
                                Some(err),
                            );
                        }
                        MxLookupOutcome::Hosts {
                            hosts,
                            authenticated,
                        } => {
                            let implicit_ad = if hosts.is_empty() {
                                if mx_local_dnssec {
                                    lookup.answers().iter().all(|r| r.proof == Proof::Secure)
                                        && lookup.message().metadata.authentic_data
                                } else {
                                    self.trust_dnssec_ad && lookup.message().metadata.authentic_data
                                }
                            } else {
                                authenticated
                            };
                            (hosts, implicit_ad)
                        }
                    }
                }
                Err(e) if is_dns_record_absent(&e) => {
                    self.metrics
                        .consecutive_dns_errors
                        .store(0, std::sync::atomic::Ordering::Relaxed);
                    // MED-2 (RFC 7672 §2.2.1): When MX absence is DNSSEC-proven,
                    // enforce `_25._tcp.<rcpt_domain>` TLSA records on the implicit MX.
                    // Never blindly trust `self.trust_dnssec_ad` without a verified
                    // DNSSEC proof or explicit wire AD=1 bit on the negative response.
                    let implicit_ad = if mx_local_dnssec {
                        implicit_mx_absence_dnssec_authenticated(&e, true)
                    } else if self.trust_dnssec_ad {
                        probe_mx_negative_ad_bit(&self.dns_servers, rcpt_domain).await
                    } else {
                        false
                    };
                    (Vec::new(), implicit_ad)
                }
                Err(e) => {
                    self.metrics
                        .dns_errors_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    self.metrics
                        .consecutive_dns_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let err = DispatcherError::RemoteTempDeferral4xx(format!(
                        "MX lookup for {rcpt_domain} failed (fail-closed): {e}"
                    ));
                    return finalize_domain_rcpt_outcomes(rcpts, outcomes, per_idx_err, Some(err));
                }
            };

        if mx_hosts.is_empty() {
            mx_hosts.push((0, rcpt_domain.to_string()));
        } else {
            mx_hosts.sort_by_key(|(pref, _)| *pref);
            // HIGH-4: Cap MX hosts after sorting by preference to defeat fan-out tarpits.
            mx_hosts.truncate(MAX_MX_HOSTS);
        }

        let mut resolved_mta_sts: Option<Option<MtaStsPolicy>> = None;
        let mut last_err: Option<DispatcherError> = None;

        for (_, mx_host) in mx_hosts {
            let pending: Vec<usize> = outcomes
                .iter()
                .enumerate()
                .filter_map(|(i, o)| if o.is_none() { Some(i) } else { None })
                .collect();
            if pending.is_empty() {
                break;
            }

            let tlsa_records: Vec<TLSA> = if mx_dnssec_ad {
                let tlsa_name = format!("_25._tcp.{mx_host}.");
                match mx_resolver.lookup(tlsa_name, RecordType::TLSA).await {
                    Ok(lookup) => extract_authenticated_tlsa_records(
                        lookup.answers(),
                        lookup.message().metadata.authentic_data,
                        mx_local_dnssec,
                        self.trust_dnssec_ad,
                    ),
                    Err(e) if is_dns_record_absent(&e) => Vec::new(),
                    Err(e) => {
                        self.metrics
                            .dns_errors_total
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        self.metrics
                            .consecutive_dns_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        last_err = Some(DispatcherError::RemoteTempDeferral4xx(format!(
                            "TLSA lookup for MX {mx_host} failed (fail-closed): {e}"
                        )));
                        continue;
                    }
                }
            } else {
                Vec::new()
            };

            let enforce_mta_sts = if tlsa_records.is_empty() {
                let sts_opt = match &resolved_mta_sts {
                    Some(cached) => cached.clone(),
                    None => {
                        let fetched = resolve_mta_sts_policy_for_domain(
                            &self.resolver,
                            &self.mta_sts_cache,
                            self.bind_ipv4,
                            self.bind_ipv6,
                            rcpt_domain,
                        )
                        .await
                        .filter(|p| p.mode == MtaStsMode::Enforce);
                        resolved_mta_sts = Some(fetched.clone());
                        fetched
                    }
                };
                if let Some(ref sts_policy) = sts_opt {
                    if !sts_policy.matches_mx(&mx_host) {
                        last_err = Some(DispatcherError::DaneTls(format!(
                            "MX {mx_host} is not permitted by MTA-STS enforce policy for {rcpt_domain}"
                        )));
                        continue;
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            };

            let ips = match self.resolver.lookup_ip(mx_host.as_str()).await {
                Ok(found) => found,
                Err(e) => {
                    self.metrics
                        .dns_errors_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    self.metrics
                        .consecutive_dns_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    last_err = Some(DispatcherError::RemoteTempDeferral4xx(format!(
                        "DNS lookup for MX {mx_host} failed: {e}"
                    )));
                    continue;
                }
            };

            let mut saw_any_ip = false;
            let mut addrs: Vec<SocketAddr> = ips
                .iter()
                .inspect(|_| saw_any_ip = true)
                .filter(|ip| is_public_routable_smtp_ip(*ip))
                .map(|ip| SocketAddr::new(ip, 25))
                .collect();
            addrs.sort_by_key(|addr| addr.is_ipv6());
            // HIGH-4: Cap resolved IPs per MX host to defeat multi-A/AAAA tarpits.
            addrs.truncate(MAX_IPS_PER_MX);
            if addrs.is_empty() {
                if saw_any_ip {
                    last_err = Some(DispatcherError::RemoteHardBounce5xx(format!(
                        "MX {mx_host} resolved only to non-public IP addresses"
                    )));
                } else {
                    last_err = Some(DispatcherError::RemoteTempDeferral4xx(format!(
                        "MX {mx_host} has no A/AAAA records"
                    )));
                }
                continue;
            }

            match self
                .deliver_to_mx_host_multi(
                    &mx_host,
                    &addrs,
                    tlsa_records,
                    enforce_mta_sts,
                    mail_from,
                    rcpts,
                    &pending,
                    signed_mime,
                    &mut outcomes,
                    &mut per_idx_err,
                )
                .await
            {
                Ok(()) => {}
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        finalize_domain_rcpt_outcomes(rcpts, outcomes, per_idx_err, last_err)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn deliver_to_mx_host_multi(
        &self,
        mx_host: &str,
        addrs: &[SocketAddr],
        tlsa_records: Vec<TLSA>,
        enforce_mta_sts: bool,
        mail_from: &str,
        rcpts: &[String],
        pending_indices: &[usize],
        signed_mime: &[u8],
        outcomes: &mut [Option<Result<(), DispatcherError>>],
        per_idx_err: &mut [Option<DispatcherError>],
    ) -> Result<(), DispatcherError> {
        let mut connected_tcp: Option<TcpStream> = None;
        let mut conn_err: Option<String> = None;
        let mut saw_public_candidate = false;

        for &remote_sock in addrs {
            let allow_test_loopback = {
                #[cfg(any(test, debug_assertions))]
                {
                    self.smtp_port_override
                        .is_some_and(|p| p != 25 && remote_sock.port() == p)
                        && remote_sock.ip().is_loopback()
                }
                #[cfg(not(any(test, debug_assertions)))]
                {
                    false
                }
            };

            if !allow_test_loopback && !is_public_routable_smtp_ip(remote_sock.ip()) {
                conn_err = Some(format!(
                    "refusing outbound SMTP connection to non-public IP {}",
                    remote_sock.ip()
                ));
                continue;
            }
            saw_public_candidate = true;

            let sock_res = match remote_sock.ip() {
                IpAddr::V4(_) => TcpSocket::new_v4().and_then(|s| {
                    if let Some(IpAddr::V4(b4)) = self.bind_ipv4 {
                        s.bind(SocketAddr::new(IpAddr::V4(b4), 0))?;
                    }
                    Ok(s)
                }),
                IpAddr::V6(_) => TcpSocket::new_v6().and_then(|s| {
                    if let Some(IpAddr::V6(b6)) = self.bind_ipv6 {
                        s.bind(SocketAddr::new(IpAddr::V6(b6), 0))?;
                    }
                    Ok(s)
                }),
            };

            let Ok(socket) = sock_res else {
                continue;
            };

            match tokio::time::timeout(Duration::from_secs(15), socket.connect(remote_sock)).await {
                Ok(Ok(stream)) => {
                    connected_tcp = Some(stream);
                    break;
                }
                Ok(Err(e)) => conn_err = Some(e.to_string()),
                Err(_) => conn_err = Some("TCP connect timeout".into()),
            }
        }

        let tcp = match connected_tcp {
            Some(stream) => stream,
            None if !saw_public_candidate => {
                return Err(DispatcherError::RemoteHardBounce5xx(
                    conn_err.unwrap_or_else(|| "refusing outbound SMTP to non-public MX".into()),
                ));
            }
            None => {
                return Err(DispatcherError::RemoteTempDeferral4xx(
                    conn_err.unwrap_or_else(|| "unable to connect to MX".into()),
                ));
            }
        };

        let mut tcp_reader = BufReader::new(tcp);
        let (_, _) = read_smtp_reply(&mut tcp_reader, b"220").await?;
        let ehlo_cmd = format!("EHLO {}\r\n", sanitize_crlf(&self.mx_hostname));
        smtp_write_and_flush_with_timeout(
            tcp_reader.get_mut(),
            ehlo_cmd.as_bytes(),
            SMTP_REPLY_TIMEOUT,
        )
        .await?;
        let (_, ehlo_lines) = read_smtp_reply(&mut tcp_reader, b"250").await?;

        let advertises_starttls = ehlo_advertises_starttls(&ehlo_lines);
        let has_dane_tlsa = !tlsa_records.is_empty();

        if has_dane_tlsa && !advertises_starttls {
            return Err(DispatcherError::DaneTls(format!(
                "MX {mx_host} has DANE TLSA records but omitted STARTTLS (downgrade blocked)"
            )));
        }
        if enforce_mta_sts && !advertises_starttls {
            return Err(DispatcherError::DaneTls(format!(
                "MX {mx_host} has active MTA-STS enforce policy but omitted STARTTLS (downgrade blocked)"
            )));
        }
        if enforce_mta_sts && mx_host.parse::<IpAddr>().is_ok() {
            return Err(DispatcherError::DaneTls(
                "MTA-STS enforce forbids IP-literal MX host".into(),
            ));
        }

        if advertises_starttls {
            smtp_write_and_flush_with_timeout(
                tcp_reader.get_mut(),
                b"STARTTLS\r\n",
                SMTP_REPLY_TIMEOUT,
            )
            .await?;
            let (_, _) = read_smtp_reply(&mut tcp_reader, b"220").await?;

            let tls_connector =
                build_outbound_smtp_tls_connector(tlsa_records, has_dane_tlsa, enforce_mta_sts)?;
            let sni_host = if mx_host.parse::<IpAddr>().is_ok() {
                "localhost".to_string()
            } else {
                mx_host.to_string()
            };
            let server_name = ServerName::try_from(sni_host)
                .map_err(|e| DispatcherError::DaneTls(e.to_string()))?;

            let tls = tokio::time::timeout(
                Duration::from_secs(15),
                tls_connector.connect(server_name, tcp_reader.into_inner()),
            )
            .await
            .map_err(|_| {
                DispatcherError::RemoteTempDeferral4xx("STARTTLS handshake timeout".into())
            })?
            .map_err(|e| DispatcherError::DaneTls(e.to_string()))?;

            let mut tls_reader = BufReader::new(tls);
            smtp_write_and_flush_with_timeout(
                tls_reader.get_mut(),
                ehlo_cmd.as_bytes(),
                SMTP_REPLY_TIMEOUT,
            )
            .await?;
            let (_, _) = read_smtp_reply(&mut tls_reader, b"250").await?;
            send_envelope_and_data_multi(
                &mut tls_reader,
                mail_from,
                rcpts,
                pending_indices,
                signed_mime,
                outcomes,
                per_idx_err,
            )
            .await
        } else {
            send_envelope_and_data_multi(
                &mut tcp_reader,
                mail_from,
                rcpts,
                pending_indices,
                signed_mime,
                outcomes,
                per_idx_err,
            )
            .await
        }
    }
}

pub(crate) fn clone_smtp_err(err: &DispatcherError) -> DispatcherError {
    match err {
        DispatcherError::RemoteTempDeferral4xx(s) => {
            DispatcherError::RemoteTempDeferral4xx(s.clone())
        }
        DispatcherError::RemoteHardBounce5xx(s) => DispatcherError::RemoteHardBounce5xx(s.clone()),
        DispatcherError::DaneTls(s) => DispatcherError::DaneTls(s.clone()),
        DispatcherError::Io(e) => DispatcherError::Io(io::Error::new(e.kind(), e.to_string())),
        other => DispatcherError::RemoteTempDeferral4xx(other.to_string()),
    }
}

pub(crate) fn finalize_domain_rcpt_outcomes(
    rcpts: &[String],
    outcomes: Vec<Option<Result<(), DispatcherError>>>,
    mut per_idx_err: Vec<Option<DispatcherError>>,
    last_err: Option<DispatcherError>,
) -> Vec<(String, Result<(), DispatcherError>)> {
    let mut results = Vec::with_capacity(rcpts.len());
    for (i, slot) in outcomes.into_iter().enumerate() {
        let res = match slot {
            Some(r) => r,
            None => Err(per_idx_err[i]
                .take()
                .or_else(|| last_err.as_ref().map(clone_smtp_err))
                .unwrap_or_else(|| {
                    DispatcherError::RemoteTempDeferral4xx("all MX hosts unreachable".into())
                })),
        };
        results.push((rcpts[i].clone(), res));
    }
    results
}

pub(crate) fn ehlo_advertises_starttls(ehlo_lines: &[String]) -> bool {
    ehlo_lines.iter().skip(1).any(|line| {
        let rest = line
            .strip_prefix("250-")
            .or_else(|| line.strip_prefix("250 "))
            .unwrap_or("");
        rest.trim().eq_ignore_ascii_case("STARTTLS")
    })
}

pub(crate) fn format_sanitized_delivery_warning(context: &str, err: &DispatcherError) -> String {
    format!("{context}: {}", err.sanitized_log_code())
}

pub(crate) fn validate_smtp_envelope_addr(
    addr: &str,
    allow_empty: bool,
) -> Result<String, DispatcherError> {
    let clean = sanitize_crlf(addr.trim());
    if clean.is_empty() {
        if allow_empty {
            return Ok(String::new());
        }
        return Err(DispatcherError::RemoteHardBounce5xx(
            "Empty SMTP envelope address".into(),
        ));
    }
    if clean.len() > 320
        || clean
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'<' | b'>' | b'"' | b'\\' | b';'))
    {
        return Err(DispatcherError::RemoteHardBounce5xx(
            "Invalid characters in SMTP envelope address".into(),
        ));
    }
    let mut parts = clean.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if local.is_empty() || domain.is_empty() || parts.next().is_some() {
        return Err(DispatcherError::RemoteHardBounce5xx(
            "Malformed SMTP envelope address".into(),
        ));
    }
    Ok(clean)
}

pub(crate) async fn smtp_write_and_flush_with_timeout<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    timeout: Duration,
) -> Result<(), DispatcherError> {
    tokio::time::timeout(timeout, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| DispatcherError::RemoteTempDeferral4xx("SMTP write timeout".into()))?
    .map_err(|e| DispatcherError::RemoteTempDeferral4xx(e.to_string()))
}

pub(crate) async fn send_envelope_and_data_multi<S>(
    reader: &mut BufReader<S>,
    mail_from: &str,
    rcpts: &[String],
    pending_indices: &[usize],
    signed_mime: &[u8],
    outcomes: &mut [Option<Result<(), DispatcherError>>],
    per_idx_err: &mut [Option<DispatcherError>],
) -> Result<(), DispatcherError>
where
    S: AsyncRead + AsyncWriteExt + Unpin,
{
    let mf = validate_smtp_envelope_addr(mail_from, true)?;
    smtp_write_and_flush_with_timeout(
        reader.get_mut(),
        format!("MAIL FROM:<{mf}>\r\n").as_bytes(),
        SMTP_REPLY_TIMEOUT,
    )
    .await?;
    let (_, _) = read_smtp_reply(reader, b"250").await?;

    let mut accepted_indices: Vec<usize> = Vec::with_capacity(pending_indices.len());
    for &idx in pending_indices {
        let rt = match validate_smtp_envelope_addr(&rcpts[idx], false) {
            Ok(v) => v,
            Err(err) => {
                outcomes[idx] = Some(Err(err));
                continue;
            }
        };
        smtp_write_and_flush_with_timeout(
            reader.get_mut(),
            format!("RCPT TO:<{rt}>\r\n").as_bytes(),
            SMTP_REPLY_TIMEOUT,
        )
        .await?;
        match read_smtp_reply(reader, b"250").await {
            Ok(_) => accepted_indices.push(idx),
            Err(err @ DispatcherError::RemoteHardBounce5xx(_)) => {
                outcomes[idx] = Some(Err(err));
            }
            Err(err) => {
                per_idx_err[idx] = Some(err);
            }
        }
    }

    if accepted_indices.is_empty() {
        let _ = smtp_write_and_flush_with_timeout(
            reader.get_mut(),
            b"QUIT\r\n",
            Duration::from_secs(5),
        )
        .await;
        return Ok(());
    }

    smtp_write_and_flush_with_timeout(reader.get_mut(), b"DATA\r\n", SMTP_REPLY_TIMEOUT).await?;
    if let Err(err) = read_smtp_reply(reader, b"354").await {
        for &idx in &accepted_indices {
            if matches!(err, DispatcherError::RemoteHardBounce5xx(_)) {
                outcomes[idx] = Some(Err(clone_smtp_err(&err)));
            } else {
                per_idx_err[idx] = Some(clone_smtp_err(&err));
            }
        }
        return Err(err);
    }

    let mut data_wire = build_dot_stuffed_smtp_data(signed_mime);
    let write_res =
        smtp_write_and_flush_with_timeout(reader.get_mut(), &data_wire, SMTP_REPLY_TIMEOUT).await;
    zeroize_with_fence(&mut *data_wire);
    if let Err(err) = write_res {
        for &idx in &accepted_indices {
            per_idx_err[idx] = Some(clone_smtp_err(&err));
        }
        return Err(err);
    }
    if let Err(err) = read_smtp_reply(reader, b"250").await {
        for &idx in &accepted_indices {
            if matches!(err, DispatcherError::RemoteHardBounce5xx(_)) {
                outcomes[idx] = Some(Err(clone_smtp_err(&err)));
            } else {
                per_idx_err[idx] = Some(clone_smtp_err(&err));
            }
        }
        return Err(err);
    }

    for idx in accepted_indices {
        outcomes[idx] = Some(Ok(()));
    }

    let _ =
        smtp_write_and_flush_with_timeout(reader.get_mut(), b"QUIT\r\n", Duration::from_secs(5))
            .await;
    Ok(())
}

pub(crate) const MAX_SMTP_REPLY_LINE_BYTES: usize = 4096;
pub(crate) const MAX_SMTP_REPLY_LINES: usize = 64;
pub(crate) const SMTP_REPLY_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) async fn read_smtp_reply<R>(
    reader: &mut R,
    expected_prefix: &[u8; 3],
) -> Result<(u16, Vec<String>), DispatcherError>
where
    R: AsyncBufRead + Unpin,
{
    read_smtp_reply_with_timeout(reader, expected_prefix, SMTP_REPLY_TIMEOUT).await
}

pub(crate) async fn read_smtp_reply_with_timeout<R>(
    reader: &mut R,
    expected_prefix: &[u8; 3],
    timeout: Duration,
) -> Result<(u16, Vec<String>), DispatcherError>
where
    R: AsyncBufRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut lines = Vec::new();
    let mut line_buf = Vec::with_capacity(256);

    loop {
        line_buf.clear();
        let n = tokio::time::timeout_at(
            deadline,
            reader
                .take((MAX_SMTP_REPLY_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut line_buf),
        )
        .await
        .map_err(|_| DispatcherError::RemoteTempDeferral4xx("SMTP read timeout".into()))??;
        if n == 0 {
            return Err(DispatcherError::RemoteTempDeferral4xx(
                "remote MX closed connection unexpectedly".into(),
            ));
        }
        if line_buf.len() > MAX_SMTP_REPLY_LINE_BYTES {
            return Err(DispatcherError::RemoteTempDeferral4xx(
                "SMTP reply line exceeds maximum length".into(),
            ));
        }
        let line = String::from_utf8_lossy(&line_buf);
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        let cont = trimmed.len() >= 4 && trimmed.as_bytes()[3] == b'-';
        lines.push(trimmed);
        if !cont {
            break;
        }
        if lines.len() >= MAX_SMTP_REPLY_LINES {
            return Err(DispatcherError::RemoteTempDeferral4xx(
                "SMTP reply exceeded maximum continuation lines".into(),
            ));
        }
    }

    let last = lines.last().cloned().unwrap_or_default();
    let code = last
        .get(0..3)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);

    if last.as_bytes().starts_with(expected_prefix) {
        Ok((code, lines))
    } else if (400..500).contains(&code) {
        Err(DispatcherError::RemoteTempDeferral4xx(last))
    } else {
        Err(DispatcherError::RemoteHardBounce5xx(last))
    }
}

pub(crate) fn implicit_mx_absence_dnssec_authenticated(
    err: &hickory_resolver::net::NetError,
    mx_local_dnssec: bool,
) -> bool {
    // Only treat MX absence as DNSSEC-authenticated when local DNSSEC
    // validation cryptographically proved the negative answer (NSEC/NSEC3 or
    // Proof::Secure SOA/authorities). Hickory's `NoRecords` error does not carry
    // the upstream AD flag, so callers without local DNSSEC validation MUST verify
    // the wire AD=1 bit explicitly via `probe_mx_negative_ad_bit`.
    mx_local_dnssec && is_dns_record_absent_dnssec_proven(err)
}

pub(crate) async fn probe_mx_negative_ad_bit(
    dns_servers: &[SocketAddr],
    rcpt_domain: &str,
) -> bool {
    use hickory_resolver::proto::op::{Edns, Message, MessageType, Query, ResponseCode};
    use hickory_resolver::proto::rr::Name;

    let fqdn = if rcpt_domain.ends_with('.') {
        rcpt_domain.to_string()
    } else {
        format!("{rcpt_domain}.")
    };
    let Ok(name) = Name::from_utf8(&fqdn) else {
        return false;
    };

    let mut id_bytes = [0u8; 2];
    if getrandom::fill(&mut id_bytes).is_err() {
        return false;
    }
    let tx_id = u16::from_be_bytes(id_bytes);
    let mut query_msg = Message::query();
    query_msg.metadata.id = tx_id;
    query_msg.metadata.recursion_desired = true;
    query_msg.metadata.authentic_data = true;
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.set_dnssec_ok(true);
    query_msg.set_edns(edns);
    query_msg.add_query(Query::query(name, RecordType::MX));
    let Ok(wire) = query_msg.to_vec() else {
        return false;
    };

    for &server in dns_servers {
        let prefer_tcp = server.ip().is_loopback() && server.port() == 53;
        let raw_resp = if prefer_tcp {
            exchange_dns_tcp(server, &wire).await
        } else {
            match exchange_dns_udp(server, &wire).await {
                Some(udp_bytes) => {
                    // Check the raw header TC bit before decoding so malformed
                    // truncated UDP responses still trigger TCP retry.
                    let raw_tc = udp_bytes.len() >= 4 && (udp_bytes[2] & 0x02) != 0;
                    if raw_tc || Message::from_vec(&udp_bytes).is_err() {
                        exchange_dns_tcp(server, &wire).await.or(Some(udp_bytes))
                    } else {
                        Some(udp_bytes)
                    }
                }
                None => exchange_dns_tcp(server, &wire).await,
            }
        };
        let Some(resp_bytes) = raw_resp else {
            continue;
        };
        let Ok(resp) = Message::from_vec(&resp_bytes) else {
            continue;
        };
        if resp.metadata.id != tx_id
            || resp.metadata.message_type != MessageType::Response
            || resp.metadata.truncation
            || !matches!(
                resp.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        {
            continue;
        }
        if resp
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::MX)
        {
            return false;
        }
        return resp.metadata.authentic_data;
    }
    false
}

async fn exchange_dns_udp(server: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
    let bind_addr: SocketAddr = match server {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => SocketAddr::from(([127, 0, 0, 1], 0)),
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0))
        }
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let sock = tokio::net::UdpSocket::bind(bind_addr).await.ok()?;
    sock.connect(server).await.ok()?;
    tokio::time::timeout(Duration::from_secs(2), sock.send(wire))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 4096];
    let len = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(buf[..len].to_vec())
}

async fn exchange_dns_tcp(server: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
    let wire_len = u16::try_from(wire.len()).ok()?;
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(server))
        .await
        .ok()?
        .ok()?;
    let mut framed = Vec::with_capacity(2 + wire.len());
    framed.extend_from_slice(&wire_len.to_be_bytes());
    framed.extend_from_slice(wire);
    tokio::time::timeout(Duration::from_secs(2), stream.write_all(&framed))
        .await
        .ok()?
        .ok()?;
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut len_buf))
        .await
        .ok()?
        .ok()?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if resp_len == 0 || resp_len > 65_535 {
        return None;
    }
    let mut resp_buf = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut resp_buf))
        .await
        .ok()?
        .ok()?;
    Some(resp_buf)
}
