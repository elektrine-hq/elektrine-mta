//! Full RFC 7208 SPF, RFC 6376 DKIM, RFC 7489 DMARC, and FCrDNS (`iprev`)
//! verification backed by Stalwart's pure-Rust `mail-auth` crate.

use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use mail_auth::dmarc::Policy as DmarcPolicy;
use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{
    AuthenticatedMessage, DkimResult, DmarcResult, DnsCache, IprevResult, MessageAuthenticator,
    NoCache, Parameters, SpfResult,
};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcPolicyKind {
    None,
    Quarantine,
    Reject,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthSummary {
    pub spf: Option<String>,
    pub dkim: Option<String>,
    pub dmarc: Option<String>,
    pub dmarc_policy: Option<DmarcPolicyKind>,
    pub dkim_domains: Vec<String>,
    pub iprev_pass: Option<bool>,
}

/// Builds a `MessageAuthenticator` honoring explicit `dns_servers` (such as
/// `127.0.0.53:53` DoT stub on UKIs or `ELEKTRINE_DNS_SERVERS`), falling back
/// to system `/etc/resolv.conf`.
pub fn build_authenticator(dns_servers: &[SocketAddr]) -> Result<MessageAuthenticator, String> {
    if dns_servers.is_empty() {
        MessageAuthenticator::new_system_conf().map_err(|e| format!("dns system conf: {e}"))
    } else {
        let mut name_servers = Vec::with_capacity(dns_servers.len());
        for &addr in dns_servers {
            name_servers.push(build_name_server_config(addr));
        }
        let cfg = ResolverConfig::from_parts(None, Vec::new(), name_servers);
        let mut opts = ResolverOpts::default();
        opts.timeout = Duration::from_secs(3);
        opts.attempts = 2;
        MessageAuthenticator::new(cfg, opts).map_err(|e| format!("dns custom conf: {e}"))
    }
}

/// Builds a `NameServerConfig` for `addr`, preferring TCP-only for loopback
/// port-53 stub resolvers (such as `systemd-resolved` on `127.0.0.53:53`) to
/// avoid malformed UDP truncation on large DNSSEC/TXT responses.
fn build_name_server_config(addr: SocketAddr) -> NameServerConfig {
    let mut ns = if addr.ip().is_loopback() && addr.port() == 53 {
        NameServerConfig::tcp(addr.ip())
    } else {
        NameServerConfig::udp_and_tcp(addr.ip())
    };
    for conn in &mut ns.connections {
        conn.port = addr.port();
    }
    ns
}

/// Parses comma-separated `ELEKTRINE_DNS_SERVERS` (e.g. `127.0.0.1:53`).
pub fn parse_dns_servers_env(raw: Option<&str>) -> Vec<SocketAddr> {
    let Some(s) = raw else {
        return Vec::new();
    };
    s.split(',')
        .filter_map(|tok| {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(addr) = trimmed.parse::<SocketAddr>() {
                Some(addr)
            } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                Some(SocketAddr::new(ip, 53))
            } else {
                None
            }
        })
        .collect()
}

/// Evaluates ONLY pre-DATA SMTP envelope authentication: SPF (`remote_ip`, `helo`,
/// `mail_from`) and optional FCrDNS (`iprev`). Safe to run on blind Split-MX
/// connections before `DATA` begins with zero access to message headers or body.
pub async fn verify_envelope_auth(
    auth: &MessageAuthenticator,
    remote_ip: IpAddr,
    helo: &str,
    mx_hostname: &str,
    mail_from: &str,
    check_iprev: bool,
) -> AuthSummary {
    verify_envelope_auth_with_cache::<NoCache>(
        auth,
        None,
        remote_ip,
        helo,
        mx_hostname,
        mail_from,
        check_iprev,
    )
    .await
}

pub async fn verify_envelope_auth_with_cache<'x, C: DnsCache + 'x>(
    auth: &MessageAuthenticator,
    cache: Option<&'x C>,
    remote_ip: IpAddr,
    helo: &str,
    mx_hostname: &str,
    mail_from: &str,
    check_iprev: bool,
) -> AuthSummary {
    let mail_from_domain = mail_from
        .rsplit_once('@')
        .map(|(_, d)| d.trim())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| helo.trim());

    let spf_params = SpfParameters::new(remote_ip, mail_from_domain, helo, mx_hostname, mail_from);
    let spf_output = match cache {
        Some(c) => auth.verify_spf(Parameters::new(spf_params).with_cache(c)).await,
        None => auth.verify_spf(spf_params).await,
    };

    let spf = match spf_output.result() {
        SpfResult::Pass => Some("pass".to_string()),
        SpfResult::Fail => Some("fail".to_string()),
        SpfResult::SoftFail => Some("softfail".to_string()),
        _ => None,
    };

    let iprev_pass = if check_iprev {
        let out = match cache {
            Some(c) => auth.verify_iprev(Parameters::new(remote_ip).with_cache(c)).await,
            None => auth.verify_iprev(remote_ip).await,
        };
        Some(out.result == IprevResult::Pass)
    } else {
        None
    };

    AuthSummary {
        spf,
        dkim: None,
        dmarc: None,
        dmarc_policy: None,
        dkim_domains: Vec::new(),
        iprev_pass,
    }
}

/// Evaluates SPF, DKIM, DMARC, and FCrDNS (`iprev`) for an inbound SMTP message.
pub async fn verify_inbound_auth(
    auth: &MessageAuthenticator,
    remote_ip: IpAddr,
    helo: &str,
    mx_hostname: &str,
    mail_from: &str,
    raw_msg: &[u8],
    check_iprev: bool,
) -> AuthSummary {
    verify_inbound_auth_with_cache::<NoCache>(
        auth,
        None,
        remote_ip,
        helo,
        mx_hostname,
        mail_from,
        raw_msg,
        check_iprev,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn verify_inbound_auth_with_cache<'x, C: DnsCache + 'x>(
    auth: &MessageAuthenticator,
    cache: Option<&'x C>,
    remote_ip: IpAddr,
    helo: &str,
    mx_hostname: &str,
    mail_from: &str,
    raw_msg: &[u8],
    check_iprev: bool,
) -> AuthSummary {
    let mail_from_domain = mail_from
        .rsplit_once('@')
        .map(|(_, d)| d.trim())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| helo.trim());

    let spf_params = SpfParameters::new(remote_ip, mail_from_domain, helo, mx_hostname, mail_from);
    let spf_output = match cache {
        Some(c) => auth.verify_spf(Parameters::new(spf_params).with_cache(c)).await,
        None => auth.verify_spf(spf_params).await,
    };

    let spf = match spf_output.result() {
        SpfResult::Pass => Some("pass".to_string()),
        SpfResult::Fail => Some("fail".to_string()),
        SpfResult::SoftFail => Some("softfail".to_string()),
        _ => None,
    };

    let iprev_pass = if check_iprev {
        let out = match cache {
            Some(c) => auth.verify_iprev(Parameters::new(remote_ip).with_cache(c)).await,
            None => auth.verify_iprev(remote_ip).await,
        };
        Some(out.result == IprevResult::Pass)
    } else {
        None
    };

    let Some(parsed_msg) = AuthenticatedMessage::parse(raw_msg) else {
        return AuthSummary {
            spf,
            dkim: None,
            dmarc: None,
            dmarc_policy: None,
            dkim_domains: Vec::new(),
            iprev_pass,
        };
    };

    let dkim_outputs = match cache {
        Some(c) => auth.verify_dkim(Parameters::new(&parsed_msg).with_cache(c)).await,
        None => auth.verify_dkim(&parsed_msg).await,
    };

    let mut dkim_domains = Vec::new();
    let mut saw_pass = false;
    let mut saw_fail = false;
    let mut saw_temp = false;
    for out in &dkim_outputs {
        match out.result() {
            DkimResult::Pass => {
                saw_pass = true;
                if let Some(sig) = out.signature() {
                    let dom = sig.d.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !dom.is_empty() && !dkim_domains.contains(&dom) {
                        dkim_domains.push(dom);
                    }
                }
            }
            DkimResult::Fail(_) | DkimResult::PermError(_) | DkimResult::Neutral(_) => {
                saw_fail = true;
            }
            DkimResult::TempError(_) => {
                saw_temp = true;
            }
            DkimResult::None => {}
        }
    }
    let dkim = if saw_pass {
        Some("pass".to_string())
    } else if saw_fail {
        Some("fail".to_string())
    } else if saw_temp {
        Some("softfail".to_string())
    } else {
        None
    };

    let dmarc_params = DmarcParameters::new(&parsed_msg, &dkim_outputs, mail_from_domain, &spf_output);
    let dmarc_output = match cache {
        Some(c) => auth.verify_dmarc(Parameters::new(dmarc_params).with_cache(c)).await,
        None => auth.verify_dmarc(dmarc_params).await,
    };

    let dmarc_policy = match dmarc_output.policy() {
        DmarcPolicy::Reject => Some(DmarcPolicyKind::Reject),
        DmarcPolicy::Quarantine => Some(DmarcPolicyKind::Quarantine),
        DmarcPolicy::None => Some(DmarcPolicyKind::None),
        DmarcPolicy::Unspecified => None,
    };

    let dmarc = match dmarc_output.result() {
        DmarcResult::Pass => Some("pass".to_string()),
        DmarcResult::Fail(_) => match dmarc_policy {
            Some(DmarcPolicyKind::Reject | DmarcPolicyKind::Quarantine) => Some("fail".to_string()),
            _ => Some("softfail".to_string()),
        },
        _ => None,
    };

    AuthSummary {
        spf,
        dkim,
        dmarc,
        dmarc_policy,
        dkim_domains,
        iprev_pass,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_auth::crypto::{RsaKey, Sha256 as MailSha256};
    use mail_auth::dkim::generate::DkimKeyPair;
    use mail_auth::dkim::{DkimSigner, DomainKey};
    use mail_auth::dmarc::DmarcRecord;
    use mail_auth::dns::TxtRecordParser;
    use mail_auth::headers::HeaderWriter;
    use mail_auth::spf::SpfRecord;
    use mail_auth::{Mx, Negative, RecordSet, ResolverCache, TxtRecord};
    use std::borrow::Borrow;
    use std::collections::HashMap;
    use std::hash::Hash;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    struct MapCache<K, V>(Mutex<HashMap<K, V>>);

    impl<K, V> Default for MapCache<K, V> {
        fn default() -> Self {
            Self(Mutex::new(HashMap::new()))
        }
    }

    impl<K: Hash + Eq, V: Clone> ResolverCache<K, V> for MapCache<K, V> {
        fn get<Q>(&self, key: &Q) -> Option<V>
        where
            K: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            self.0.lock().unwrap().get(key).cloned()
        }
        fn remove<Q>(&self, key: &Q) -> Option<V>
        where
            K: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            self.0.lock().unwrap().remove(key)
        }
        fn insert(&self, key: K, value: V, _: Instant) {
            self.0.lock().unwrap().insert(key, value);
        }
    }

    struct OfflineTxtCache(Mutex<HashMap<Box<str>, TxtRecord>>);

    impl Default for OfflineTxtCache {
        fn default() -> Self {
            Self(Mutex::new(HashMap::new()))
        }
    }

    impl ResolverCache<Box<str>, TxtRecord> for OfflineTxtCache {
        fn get<Q>(&self, key: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            Some(
                self.0
                    .lock()
                    .unwrap()
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| {
                        TxtRecord::Error(mail_auth::Error::Dns(
                            mail_auth::DnsError::RecordNotFound(
                                hickory_resolver::proto::op::ResponseCode::NXDomain,
                            ),
                        ))
                    }),
            )
        }
        fn remove<Q>(&self, key: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            self.0.lock().unwrap().remove(key)
        }
        fn insert(&self, key: Box<str>, value: TxtRecord, _: Instant) {
            self.0.lock().unwrap().insert(key, value);
        }
    }

    #[derive(Default)]
    struct TestCaches {
        txt: OfflineTxtCache,
        mx: MapCache<Box<str>, Result<RecordSet<Mx>, Negative>>,
        ptr: MapCache<IpAddr, Result<RecordSet<Box<str>>, Negative>>,
        ipv4: MapCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>>,
        ipv6: MapCache<Box<str>, Result<RecordSet<std::net::Ipv6Addr>, Negative>>,
    }

    impl DnsCache for TestCaches {
        type Txt = OfflineTxtCache;
        type Mx = MapCache<Box<str>, Result<RecordSet<Mx>, Negative>>;
        type Ptr = MapCache<IpAddr, Result<RecordSet<Box<str>>, Negative>>;
        type Ipv4 = MapCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>>;
        type Ipv6 = MapCache<Box<str>, Result<RecordSet<std::net::Ipv6Addr>, Negative>>;

        fn txt(&self) -> Option<&Self::Txt> {
            Some(&self.txt)
        }
        fn mx(&self) -> Option<&Self::Mx> {
            Some(&self.mx)
        }
        fn ptr(&self) -> Option<&Self::Ptr> {
            Some(&self.ptr)
        }
        fn ipv4(&self) -> Option<&Self::Ipv4> {
            Some(&self.ipv4)
        }
        fn ipv6(&self) -> Option<&Self::Ipv6> {
            Some(&self.ipv6)
        }
    }

    #[tokio::test]
    async fn verifies_real_spf_dkim_and_dmarc_pass_and_fail() {
        let auth = MessageAuthenticator::new_system_conf().unwrap();
        let kp = DkimKeyPair::generate_rsa(2048).unwrap();
        let key = RsaKey::<MailSha256>::from_key_der(rustls_pki_types::PrivateKeyDer::Pkcs1(
            kp.private_key().into(),
        ))
        .unwrap();

        let body = b"From: alice@trusted.example\r\nTo: bob@elektrine.com\r\nSubject: Hello\r\n\r\nReal signed body.\r\n";
        let sig = DkimSigner::from_key(key)
            .domain("trusted.example")
            .selector("sel1")
            .headers(["From", "To", "Subject"])
            .sign(body)
            .unwrap();
        let mut signed_msg = sig.to_header().into_bytes();
        signed_msg.extend_from_slice(body);

        let caches = TestCaches::default();
        let exp = Instant::now() + Duration::from_secs(300);

        // Publish DKIM key, SPF record, and DMARC p=reject in cache
        let dk_txt = format!("v=DKIM1; k=rsa; p={}", kp.encoded_public_key());
        let dk = DomainKey::parse(dk_txt.as_bytes()).unwrap();
        caches.txt.insert(
            "sel1._domainkey.trusted.example.".into(),
            TxtRecord::DomainKey(Arc::new(dk)),
            exp,
        );
        let spf = SpfRecord::parse(b"v=spf1 ip4:198.51.100.10 -all").unwrap();
        caches.txt.insert(
            "trusted.example.".into(),
            TxtRecord::Spf(Arc::new(spf)),
            exp,
        );
        let dmarc = DmarcRecord::parse(b"v=DMARC1; p=reject; adkim=s; aspf=s").unwrap();
        caches.txt.insert(
            "_dmarc.trusted.example.".into(),
            TxtRecord::Dmarc(Arc::new(dmarc)),
            exp,
        );

        let pass = verify_inbound_auth_with_cache(
            &auth,
            Some(&caches),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            "mail.trusted.example",
            "mx.elektrine.com",
            "alice@trusted.example",
            &signed_msg,
            false,
        )
        .await;
        assert_eq!(pass.spf.as_deref(), Some("pass"));
        assert_eq!(pass.dkim.as_deref(), Some("pass"));
        assert_eq!(pass.dmarc.as_deref(), Some("pass"));
        assert_eq!(pass.dmarc_policy, Some(DmarcPolicyKind::Reject));
        assert_eq!(pass.dkim_domains, vec!["trusted.example".to_string()]);

        // Spoofed IP with tampered body -> SPF fail, DKIM fail, DMARC fail (p=reject)
        let mut tampered = signed_msg.clone();
        tampered.extend_from_slice(b"tampered\r\n");
        let fail = verify_inbound_auth_with_cache(
            &auth,
            Some(&caches),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
            "evil.example",
            "mx.elektrine.com",
            "alice@trusted.example",
            &tampered,
            false,
        )
        .await;
        assert_eq!(fail.spf.as_deref(), Some("fail"));
        assert_eq!(fail.dkim.as_deref(), Some("fail"));
        assert_eq!(fail.dmarc.as_deref(), Some("fail"));
        assert_eq!(fail.dmarc_policy, Some(DmarcPolicyKind::Reject));
        assert!(fail.dkim_domains.is_empty());
    }

    #[test]
    fn loopback_port_53_dns_uses_tcp_only() {
        use hickory_resolver::config::ProtocolConfig;

        let stub = build_name_server_config("127.0.0.53:53".parse().unwrap());
        assert_eq!(stub.connections.len(), 1);
        assert!(matches!(stub.connections[0].protocol, ProtocolConfig::Tcp));
        assert_eq!(stub.connections[0].port, 53);

        let remote = build_name_server_config("9.9.9.9:53".parse().unwrap());
        assert_eq!(remote.connections.len(), 2);
        assert!(matches!(remote.connections[0].protocol, ProtocolConfig::Udp));
        assert!(matches!(remote.connections[1].protocol, ProtocolConfig::Tcp));
    }
}
