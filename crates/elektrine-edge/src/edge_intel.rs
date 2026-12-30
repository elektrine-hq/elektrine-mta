use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerClassification {
    pub ip: Option<IpAddr>,
    pub country: Option<String>,
    pub continent: Option<String>,
    pub asn: Option<u32>,
    pub categories: Vec<&'static str>,
}

impl PeerClassification {
    pub fn has_category(&self, cat: &str) -> bool {
        self.categories.iter().any(|c| c.eq_ignore_ascii_case(cat))
    }
}

#[derive(Debug, Clone)]
struct V4Range<T> {
    start: u32,
    end: u32,
    value: T,
}

#[derive(Debug, Clone)]
struct V6Range<T> {
    start: u128,
    end: u128,
    value: T,
}

#[derive(Debug, Clone, Default)]
struct RangeTable<T> {
    v4: Vec<V4Range<T>>,
    v6: Vec<V6Range<T>>,
}

impl<T: Clone + PartialEq> RangeTable<T> {
    fn sort(&mut self) {
        self.v4 = normalize_v4_ranges(std::mem::take(&mut self.v4));
        self.v6 = normalize_v6_ranges(std::mem::take(&mut self.v6));
    }

    fn lookup(&self, ip: IpAddr) -> Option<T> {
        match ip {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                let idx = self.v4.partition_point(|r| r.start <= n);
                if idx == 0 {
                    return None;
                }
                let entry = &self.v4[idx - 1];
                (n <= entry.end).then(|| entry.value.clone())
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return self.lookup(IpAddr::V4(mapped));
                }
                let n = u128::from(v6);
                let idx = self.v6.partition_point(|r| r.start <= n);
                if idx == 0 {
                    return None;
                }
                let entry = &self.v6[idx - 1];
                (n <= entry.end).then(|| entry.value.clone())
            }
        }
    }
}

fn push_merged_v4<T: PartialEq>(out: &mut Vec<V4Range<T>>, start: u32, end: u32, value: T) {
    if start > end {
        return;
    }
    if let Some(prev) = out.last_mut()
        && prev.value == value
        && prev.end.checked_add(1) == Some(start)
    {
        prev.end = end;
        return;
    }
    out.push(V4Range { start, end, value });
}

fn normalize_v4_ranges<T: Clone + PartialEq>(raw: Vec<V4Range<T>>) -> Vec<V4Range<T>> {
    if raw.len() <= 1 {
        return raw;
    }
    let mut indexed: Vec<(u32, u32, usize, T)> = raw
        .into_iter()
        .enumerate()
        .map(|(order, r)| (r.start, r.end, order, r.value))
        .collect();
    // Broadest enclosing prefix first at any start address; for identical
    // bounds, later insertion wins.
    indexed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)).then_with(|| a.2.cmp(&b.2)));

    let mut out: Vec<V4Range<T>> = Vec::with_capacity(indexed.len());
    let mut stack: Vec<(u32, T)> = Vec::new();
    let mut cur: Option<u32> = None;

    for (start, end, _order, value) in indexed {
        while let Some(&(top_end, _)) = stack.last() {
            if top_end < start {
                let (e, v) = stack.pop().unwrap();
                if let Some(c) = cur
                    && c <= e
                {
                    push_merged_v4(&mut out, c, e, v);
                    cur = e.checked_add(1);
                }
            } else {
                break;
            }
        }
        if !stack.is_empty() {
            if let Some(c) = cur
                && c < start
            {
                let v = stack.last().unwrap().1.clone();
                push_merged_v4(&mut out, c, start - 1, v);
            }
            while stack.last().is_some_and(|&(top_end, _)| top_end <= end) {
                stack.pop();
            }
        }
        stack.push((end, value));
        cur = Some(start);
    }

    while let Some((e, v)) = stack.pop() {
        if let Some(c) = cur
            && c <= e
        {
            push_merged_v4(&mut out, c, e, v);
            cur = e.checked_add(1);
        }
    }
    out
}

fn push_merged_v6<T: PartialEq>(out: &mut Vec<V6Range<T>>, start: u128, end: u128, value: T) {
    if start > end {
        return;
    }
    if let Some(prev) = out.last_mut()
        && prev.value == value
        && prev.end.checked_add(1) == Some(start)
    {
        prev.end = end;
        return;
    }
    out.push(V6Range { start, end, value });
}

fn normalize_v6_ranges<T: Clone + PartialEq>(raw: Vec<V6Range<T>>) -> Vec<V6Range<T>> {
    if raw.len() <= 1 {
        return raw;
    }
    let mut indexed: Vec<(u128, u128, usize, T)> = raw
        .into_iter()
        .enumerate()
        .map(|(order, r)| (r.start, r.end, order, r.value))
        .collect();
    indexed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)).then_with(|| a.2.cmp(&b.2)));

    let mut out: Vec<V6Range<T>> = Vec::with_capacity(indexed.len());
    let mut stack: Vec<(u128, T)> = Vec::new();
    let mut cur: Option<u128> = None;

    for (start, end, _order, value) in indexed {
        while let Some(&(top_end, _)) = stack.last() {
            if top_end < start {
                let (e, v) = stack.pop().unwrap();
                if let Some(c) = cur
                    && c <= e
                {
                    push_merged_v6(&mut out, c, e, v);
                    cur = e.checked_add(1);
                }
            } else {
                break;
            }
        }
        if !stack.is_empty() {
            if let Some(c) = cur
                && c < start
            {
                let v = stack.last().unwrap().1.clone();
                push_merged_v6(&mut out, c, start - 1, v);
            }
            while stack.last().is_some_and(|&(top_end, _)| top_end <= end) {
                stack.pop();
            }
        }
        stack.push((end, value));
        cur = Some(start);
    }

    while let Some((e, v)) = stack.pop() {
        if let Some(c) = cur
            && c <= e
        {
            push_merged_v6(&mut out, c, e, v);
            cur = e.checked_add(1);
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct EdgeIntelTable {
    countries: RangeTable<String>,
    asns: RangeTable<u32>,
    tor_exits: HashSet<IpAddr>,
    vpn_asns: HashSet<u32>,
    datacenter_asns: HashSet<u32>,
}

impl EdgeIntelTable {
    pub fn from_env() -> Self {
        let mut table = Self::default();
        if let Ok(path) = std::env::var("ELEKTRINE_EDGE_COUNTRY_DB") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                table.load_country_file(Path::new(trimmed));
            }
        }
        if let Ok(path) = std::env::var("ELEKTRINE_EDGE_ASN_DB") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                table.load_asn_file(Path::new(trimmed));
            }
        }
        if let Ok(path) = std::env::var("ELEKTRINE_EDGE_TOR_EXITS") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                table.load_tor_exits_file(Path::new(trimmed));
            }
        }
        if let Ok(path) = std::env::var("ELEKTRINE_EDGE_VPN_ASNS") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                table.load_asn_set_file(Path::new(trimmed), true);
            }
        }
        if let Ok(path) = std::env::var("ELEKTRINE_EDGE_DATACENTER_ASNS") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                table.load_asn_set_file(Path::new(trimmed), false);
            }
        }
        table
    }

    pub fn load_country_str(&mut self, text: &str) {
        for raw_line in text.lines() {
            let line = strip_comment(raw_line);
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (Some(cidr), Some(code)) = (parts.next(), parts.next()) else {
                continue;
            };
            let Some(country) = normalize_country(code) else {
                continue;
            };
            match parse_cidr_bounds(cidr) {
                Some(CidrBounds::V4(start, end)) => {
                    self.countries.v4.push(V4Range {
                        start,
                        end,
                        value: country,
                    });
                }
                Some(CidrBounds::V6(start, end)) => {
                    self.countries.v6.push(V6Range {
                        start,
                        end,
                        value: country,
                    });
                }
                None => {}
            }
        }
        self.countries.sort();
    }

    pub fn load_asn_str(&mut self, text: &str) {
        for raw_line in text.lines() {
            let line = strip_comment(raw_line);
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (Some(cidr), Some(asn_str)) = (parts.next(), parts.next()) else {
                continue;
            };
            let Some(asn) = normalize_asn(asn_str) else {
                continue;
            };
            match parse_cidr_bounds(cidr) {
                Some(CidrBounds::V4(start, end)) => {
                    self.asns.v4.push(V4Range {
                        start,
                        end,
                        value: asn,
                    });
                }
                Some(CidrBounds::V6(start, end)) => {
                    self.asns.v6.push(V6Range {
                        start,
                        end,
                        value: asn,
                    });
                }
                None => {}
            }
        }
        self.asns.sort();
    }

    pub fn load_tor_exits_str(&mut self, text: &str) {
        for raw_line in text.lines() {
            let line = strip_comment(raw_line);
            if line.is_empty() {
                continue;
            }
            if let Ok(ip) = line.parse::<IpAddr>() {
                self.tor_exits.insert(canonical_ip(ip));
            }
        }
    }

    pub fn load_vpn_asns_str(&mut self, text: &str) {
        for raw_line in text.lines() {
            let line = strip_comment(raw_line);
            if let Some(asn) = normalize_asn(line) {
                self.vpn_asns.insert(asn);
            }
        }
    }

    pub fn load_datacenter_asns_str(&mut self, text: &str) {
        for raw_line in text.lines() {
            let line = strip_comment(raw_line);
            if let Some(asn) = normalize_asn(line) {
                self.datacenter_asns.insert(asn);
            }
        }
    }

    fn load_country_file(&mut self, path: &Path) {
        if let Ok(text) = fs::read_to_string(path) {
            self.load_country_str(&text);
        }
    }

    fn load_asn_file(&mut self, path: &Path) {
        if let Ok(text) = fs::read_to_string(path) {
            self.load_asn_str(&text);
        }
    }

    fn load_tor_exits_file(&mut self, path: &Path) {
        if let Ok(text) = fs::read_to_string(path) {
            self.load_tor_exits_str(&text);
        }
    }

    fn load_asn_set_file(&mut self, path: &Path, is_vpn: bool) {
        if let Ok(text) = fs::read_to_string(path) {
            if is_vpn {
                self.load_vpn_asns_str(&text);
            } else {
                self.load_datacenter_asns_str(&text);
            }
        }
    }

    pub fn classify(&self, ip: Option<IpAddr>) -> PeerClassification {
        let Some(raw_ip) = ip else {
            return PeerClassification::default();
        };
        let ip = canonical_ip(raw_ip);
        if !is_public_lookup(ip) {
            return PeerClassification {
                ip: Some(ip),
                ..PeerClassification::default()
            };
        }

        let country = self.countries.lookup(ip);
        let continent = country
            .as_deref()
            .and_then(continent_for_country)
            .map(str::to_string)
            .or_else(|| rir_continent_for_ip(ip).map(str::to_string));
        let asn = self.asns.lookup(ip);

        let mut categories = Vec::new();
        if self.tor_exits.contains(&ip) {
            categories.push("tor");
        }
        if let Some(a) = asn {
            if self.vpn_asns.contains(&a) {
                categories.push("vpn");
            }
            if self.datacenter_asns.contains(&a) {
                categories.push("datacenter");
            }
        }

        PeerClassification {
            ip: Some(ip),
            country,
            continent,
            asn,
            categories,
        }
    }
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub fn normalize_country(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_uppercase()) {
        Some(trimmed)
    } else {
        None
    }
}

pub fn normalize_continent(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "AF" => Some("AF"),
        "AN" => Some("AN"),
        "AS" => Some("AS"),
        "EU" => Some("EU"),
        "NA" => Some("NA"),
        "OC" => Some("OC"),
        "SA" => Some("SA"),
        _ => None,
    }
}

pub fn normalize_asn(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .or_else(|| trimmed.strip_prefix("As"))
        .or_else(|| trimmed.strip_prefix("aS"))
        .unwrap_or(trimmed);
    digits.parse::<u32>().ok().filter(|&n| n > 0)
}

pub fn ip_matches_exact(ip: IpAddr, candidate: &str) -> bool {
    candidate
        .trim()
        .parse::<IpAddr>()
        .ok()
        .map(|parsed| canonical_ip(parsed) == canonical_ip(ip))
        .unwrap_or(false)
}

pub fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let ip = canonical_ip(ip);
    match (ip, parse_cidr_bounds(cidr)) {
        (IpAddr::V4(v4), Some(CidrBounds::V4(start, end))) => {
            let n = u32::from(v4);
            n >= start && n <= end
        }
        (IpAddr::V6(v6), Some(CidrBounds::V6(start, end))) => {
            let n = u128::from(v6);
            n >= start && n <= end
        }
        _ => false,
    }
}

enum CidrBounds {
    V4(u32, u32),
    V6(u128, u128),
}

fn parse_cidr_bounds(raw: &str) -> Option<CidrBounds> {
    let (addr_str, prefix_str) = raw.trim().split_once('/')?;
    let addr = canonical_ip(addr_str.trim().parse::<IpAddr>().ok()?);
    let prefix: u32 = prefix_str.trim().parse().ok()?;
    match addr {
        IpAddr::V4(v4) if prefix <= 32 => {
            let n = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            let start = n & mask;
            let end = start | !mask;
            Some(CidrBounds::V4(start, end))
        }
        IpAddr::V6(v6) if prefix <= 128 => {
            let n = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            let start = n & mask;
            let end = start | !mask;
            Some(CidrBounds::V6(start, end))
        }
        _ => None,
    }
}

fn strip_comment(line: &str) -> &str {
    match line.split_once('#') {
        Some((head, _)) => head.trim(),
        None => line.trim(),
    }
}

fn is_public_lookup(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback() && !v4.is_unspecified() && !is_private_v4(v4)
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && !is_private_v6(v6)
        }
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    a == 10
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

pub fn continent_for_country(code: &str) -> Option<&'static str> {
    match code {
        "AO" | "BF" | "BI" | "BJ" | "BW" | "CD" | "CF" | "CG" | "CI" | "CM" | "CV" | "DJ"
        | "DZ" | "EG" | "EH" | "ER" | "ET" | "GA" | "GH" | "GM" | "GN" | "GQ" | "GW" | "KE"
        | "KM" | "LR" | "LS" | "LY" | "MA" | "MG" | "ML" | "MR" | "MU" | "MW" | "MZ" | "NA"
        | "NE" | "NG" | "RE" | "RW" | "SC" | "SD" | "SH" | "SL" | "SN" | "SO" | "SS" | "ST"
        | "SZ" | "TD" | "TG" | "TN" | "TZ" | "UG" | "YT" | "ZA" | "ZM" | "ZW" => Some("AF"),
        "AQ" | "BV" | "GS" | "HM" | "TF" => Some("AN"),
        "AE" | "AF" | "AM" | "AZ" | "BD" | "BH" | "BN" | "BT" | "CC" | "CN" | "CX" | "CY"
        | "GE" | "HK" | "ID" | "IL" | "IN" | "IO" | "IQ" | "IR" | "JO" | "JP" | "KG" | "KH"
        | "KP" | "KR" | "KW" | "KZ" | "LA" | "LB" | "LK" | "MM" | "MN" | "MO" | "MV" | "MY"
        | "NP" | "OM" | "PH" | "PK" | "PS" | "QA" | "SA" | "SG" | "SY" | "TH" | "TJ" | "TL"
        | "TM" | "TR" | "TW" | "UZ" | "VN" | "YE" => Some("AS"),
        "AD" | "AL" | "AT" | "AX" | "BA" | "BE" | "BG" | "BY" | "CH" | "CZ" | "DE" | "DK"
        | "EE" | "ES" | "FI" | "FO" | "FR" | "GB" | "GG" | "GI" | "GR" | "HR" | "HU" | "IE"
        | "IM" | "IS" | "IT" | "JE" | "LI" | "LT" | "LU" | "LV" | "MC" | "MD" | "ME" | "MK"
        | "MT" | "NL" | "NO" | "PL" | "PT" | "RO" | "RS" | "RU" | "SE" | "SI" | "SJ" | "SK"
        | "SM" | "UA" | "VA" | "XK" => Some("EU"),
        "AG" | "AI" | "AW" | "BB" | "BL" | "BM" | "BQ" | "BS" | "BZ" | "CA" | "CR" | "CU"
        | "CW" | "DM" | "DO" | "GD" | "GL" | "GP" | "GT" | "HN" | "HT" | "JM" | "KN" | "KY"
        | "LC" | "MF" | "MQ" | "MS" | "MX" | "NI" | "PA" | "PM" | "PR" | "SV" | "SX" | "TC"
        | "TT" | "UM" | "US" | "VC" | "VG" | "VI" => Some("NA"),
        "AS" | "AU" | "CK" | "FJ" | "FM" | "GU" | "KI" | "MH" | "MP" | "NC" | "NR" | "NU"
        | "NZ" | "PF" | "PG" | "PN" | "PW" | "SB" | "TK" | "TO" | "TV" | "VU" | "WF" | "WS" => {
            Some("OC")
        }
        "AR" | "BO" | "BR" | "CL" | "CO" | "EC" | "FK" | "GF" | "GY" | "PE" | "PY" | "SR"
        | "UY" | "VE" => Some("SA"),
        _ => None,
    }
}

/// Fallback continent estimate from IANA /8 and IPv6 /12 RIR blocks when no country DB is mounted.
pub fn rir_continent_for_ip(ip: IpAddr) -> Option<&'static str> {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            if !is_public_lookup(IpAddr::V4(v4)) {
                return None;
            }
            let a = v4.octets()[0];
            match a {
                2 | 5 | 31 | 37 | 46 | 51 | 53 | 57 | 62 | 77..=95 | 109 | 141 | 145 | 151
                | 176 | 178 | 185 | 188 | 193..=195 | 212 | 213 | 217 => Some("EU"),
                41 | 102 | 105 | 154 | 196 | 197 => Some("AF"),
                177 | 179 | 181 | 186 | 187 | 189..=191 | 200 | 201 => Some("SA"),
                1 | 14 | 27 | 36 | 39 | 42 | 43 | 49 | 58..=61 | 101 | 103 | 106 | 110..=126
                | 133 | 150 | 153 | 163 | 171 | 175 | 180 | 182 | 183 | 202 | 203 | 210 | 211
                | 218..=223 => Some("AS"),
                1..=223 => Some("NA"),
                _ => None,
            }
        }
        IpAddr::V6(v6) => {
            if !is_public_lookup(IpAddr::V6(v6)) {
                return None;
            }
            let [a, b, ..] = v6.segments();
            match a {
                0x2001 => match b {
                    0x0200..=0x03ff | 0x0c00..=0x0fff | 0x4400..=0x45ff | 0x8000..=0xbfff => {
                        Some("AS")
                    }
                    0x0400..=0x05ff | 0x1800..=0x19ff | 0x4800..=0x49ff => Some("NA"),
                    0x0600..=0x0bff
                    | 0x1400..=0x17ff
                    | 0x1a00..=0x3fff
                    | 0x4000..=0x41ff
                    | 0x4600..=0x47ff
                    | 0x4a00..=0x5fff => Some("EU"),
                    0x1200..=0x13ff => Some("SA"),
                    0x4200..=0x43ff => Some("AF"),
                    _ => None,
                },
                0x2400..=0x24ff => Some("AS"),
                0x2600..=0x26ff => Some("NA"),
                0x2800..=0x28ff => Some("SA"),
                0x2a00..=0x2aff => Some("EU"),
                0x2c00..=0x2cff => Some("AF"),
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_country_asn_and_categories_from_tables() {
        let mut table = EdgeIntelTable::default();
        table.load_country_str("198.51.100.0/24 DE # test\n2001:db8::/32 JP\n");
        table.load_asn_str("198.51.100.0/24 AS64512\n");
        table.load_tor_exits_str("198.51.100.42\n");
        table.load_vpn_asns_str("AS64512\n");

        let hit = table.classify(Some("198.51.100.42".parse().unwrap()));
        assert_eq!(hit.country.as_deref(), Some("DE"));
        assert_eq!(hit.continent.as_deref(), Some("EU"));
        assert_eq!(hit.asn, Some(64512));
        assert!(hit.has_category("tor"));
        assert!(hit.has_category("vpn"));
        assert!(!hit.has_category("datacenter"));
    }

    #[test]
    fn falls_back_to_rir_continent_without_country_db() {
        let table = EdgeIntelTable::default();
        let eu = table.classify(Some("185.220.101.1".parse().unwrap()));
        assert_eq!(eu.country, None);
        assert_eq!(eu.continent.as_deref(), Some("EU"));

        let na = table.classify(Some("24.114.10.5".parse().unwrap()));
        assert_eq!(na.continent.as_deref(), Some("NA"));

        let priv_ip = table.classify(Some("127.0.0.1".parse().unwrap()));
        assert_eq!(priv_ip.continent, None);
    }

    #[test]
    fn matches_exact_ips_and_cidrs() {
        let ip: IpAddr = "203.0.113.17".parse().unwrap();
        assert!(ip_matches_exact(ip, "203.0.113.17"));
        assert!(!ip_matches_exact(ip, "203.0.113.18"));
        assert!(ip_in_cidr(ip, "203.0.113.0/24"));
        assert!(!ip_in_cidr(ip, "198.51.100.0/24"));
    }

    #[test]
    fn overlapping_and_nested_cidrs_resolve_most_specific_without_misses() {
        let mut table = EdgeIntelTable::default();
        table.load_country_str(
            "198.51.100.0/24 US\n\
             198.51.100.64/26 DE\n\
             198.51.100.80/28 FR\n\
             2001:db8::/32 US\n\
             2001:db8:1::/48 JP\n",
        );
        table.load_asn_str(
            "198.51.100.0/24 AS100\n\
             198.51.100.64/26 AS200\n",
        );

        // Before nested sub-prefix: hits parent /24
        assert_eq!(
            table.classify(Some("198.51.100.10".parse().unwrap())).country.as_deref(),
            Some("US")
        );
        // Inside /26 before /28: hits /26
        assert_eq!(
            table.classify(Some("198.51.100.70".parse().unwrap())).country.as_deref(),
            Some("DE")
        );
        // Inside most-specific /28: hits /28
        assert_eq!(
            table.classify(Some("198.51.100.85".parse().unwrap())).country.as_deref(),
            Some("FR")
        );
        // Inside /26 after /28: hits /26
        assert_eq!(
            table.classify(Some("198.51.100.100".parse().unwrap())).country.as_deref(),
            Some("DE")
        );
        // After nested /26 (previously a lookup miss!): hits parent /24
        let after = table.classify(Some("198.51.100.200".parse().unwrap()));
        assert_eq!(after.country.as_deref(), Some("US"));
        assert_eq!(after.asn, Some(100));

        // IPv6 nested and post-nested lookups
        assert_eq!(
            table.classify(Some("2001:db8:1::5".parse().unwrap())).country.as_deref(),
            Some("JP")
        );
        assert_eq!(
            table.classify(Some("2001:db8:ffff::1".parse().unwrap())).country.as_deref(),
            Some("US")
        );
    }
}
