//! Minimal URL parser and IDNA conversion replacing the `url`/`idna`
//! crates for the call sites in this project (http/https/quic style
//! absolute URLs, redirect resolution, form query parsing, and
//! domain-to-ASCII for xdns/strmatcher).
//!
//! IDNA: labels are lowercased (Unicode), split on the UTS-46 dot
//! equivalents, and non-ASCII labels are punycode-encoded (RFC 3492).
//! Full UTS-46 mapping/normalization tables are not reproduced; common
//! cases (accents, CJK, ß) convert correctly.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(&'static str);
impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ParseError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    scheme: String,
    username: String,
    password: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
}

fn valid_scheme(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn pct_encode(input: &str, keep: impl Fn(u8) -> bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if keep(b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_path(p: &str) -> String {
    pct_encode(p, |b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'/'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'%'
            )
    })
}

fn encode_query(q: &str) -> String {
    pct_encode(q, |b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'/'
                    | b'?'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'%'
            )
    })
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// application/x-www-form-urlencoded parsing: `+` is a space.
pub fn form_urlencoded_parse(input: &str) -> Vec<(String, String)> {
    if input.is_empty() {
        return Vec::new();
    }
    input
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (
                percent_decode(&k.replace('+', " ")),
                percent_decode(&v.replace('+', " ")),
            )
        })
        .collect()
}

fn form_encode(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn remove_dot_segments(path: &str) -> String {
    if !path.contains('.') {
        return path.to_string();
    }
    let absolute = path.starts_with('/');
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    let mut out = if absolute {
        "/".to_string()
    } else {
        String::new()
    };
    out.push_str(&parts.join("/"));
    if trailing && !out.ends_with('/') {
        out.push('/');
    }
    if out.is_empty() && absolute {
        out.push('/');
    }
    out
}

impl Url {
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let input = input.trim_matches(|c: char| c <= ' ');
        if input.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ParseError("control character in URL"));
        }
        let (scheme, rest) = input
            .split_once(':')
            .ok_or(ParseError("relative URL without a base"))?;
        if !valid_scheme(scheme) {
            return Err(ParseError("invalid scheme"));
        }
        let scheme = scheme.to_ascii_lowercase();
        let (rest, fragment) = match rest.split_once('#') {
            Some((r, f)) => (r, Some(encode_query(f))),
            None => (rest, None),
        };
        let (rest, query) = match rest.split_once('?') {
            Some((r, q)) => (r, Some(encode_query(q))),
            None => (rest, None),
        };
        let mut username = String::new();
        let mut password = None;
        let mut host = None;
        let mut port = None;
        let path;
        if let Some(authority_and_path) = rest.strip_prefix("//") {
            let (authority, raw_path) = match authority_and_path.find('/') {
                Some(i) => (&authority_and_path[..i], &authority_and_path[i..]),
                None => (authority_and_path, ""),
            };
            let hostport = match authority.rsplit_once('@') {
                Some((userinfo, hp)) => {
                    match userinfo.split_once(':') {
                        Some((u, p)) => {
                            username = u.to_string();
                            password = Some(p.to_string());
                        }
                        None => username = userinfo.to_string(),
                    }
                    hp
                }
                None => authority,
            };
            let (raw_host, raw_port) = if let Some(stripped) = hostport.strip_prefix('[') {
                let end = stripped.find(']').ok_or(ParseError("invalid IPv6 host"))?;
                let h = &stripped[..end];
                if h.parse::<std::net::Ipv6Addr>().is_err() {
                    return Err(ParseError("invalid IPv6 host"));
                }
                let after = &stripped[end + 1..];
                let p = if after.is_empty() {
                    None
                } else if let Some(p) = after.strip_prefix(':') {
                    Some(p)
                } else {
                    return Err(ParseError("invalid authority"));
                };
                (format!("[{h}]"), p)
            } else {
                match hostport.rsplit_once(':') {
                    Some((h, p)) => (h.to_string(), Some(p)),
                    None => (hostport.to_string(), None),
                }
            };
            if let Some(p) = raw_port
                && !p.is_empty()
            {
                if !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ParseError("invalid port"));
                }
                port = Some(p.parse::<u16>().map_err(|_| ParseError("invalid port"))?);
                if port == default_port(&scheme) {
                    port = None;
                }
            }
            if raw_host.is_empty() {
                if matches!(scheme.as_str(), "http" | "https" | "ws" | "wss" | "ftp") {
                    return Err(ParseError("empty host"));
                }
                host = Some(String::new());
            } else if raw_host.starts_with('[') {
                host = Some(raw_host.to_ascii_lowercase());
            } else {
                host = Some(
                    domain_to_ascii(&percent_decode(&raw_host))
                        .map_err(|_| ParseError("invalid domain"))?,
                );
            }
            path = if raw_path.is_empty() {
                "/".to_string()
            } else {
                remove_dot_segments(&encode_path(raw_path))
            };
        } else {
            path = encode_path(rest);
        }
        Ok(Self {
            scheme,
            username,
            password,
            host,
            port,
            path,
            query,
            fragment,
        })
    }

    /// RFC 3986 reference resolution, as used for HTTP redirects.
    pub fn join(&self, reference: &str) -> Result<Self, ParseError> {
        let reference = reference.trim_matches(|c: char| c <= ' ');
        if let Some((scheme, _)) = reference.split_once(':')
            && valid_scheme(scheme)
            && !reference.starts_with("//")
            && scheme.len() > 1
        {
            return Self::parse(reference);
        }
        let mut out = self.clone();
        out.fragment = None;
        if let Some(rest) = reference.strip_prefix("//") {
            return Self::parse(&format!("{}://{rest}", self.scheme));
        }
        let (rest, fragment) = match reference.split_once('#') {
            Some((r, f)) => (r, Some(encode_query(f))),
            None => (reference, None),
        };
        out.fragment = fragment;
        let (ref_path, query) = match rest.split_once('?') {
            Some((r, q)) => (r, Some(encode_query(q))),
            None => (rest, None),
        };
        if ref_path.is_empty() {
            if query.is_some() {
                out.query = query;
            }
            return Ok(out);
        }
        out.query = query;
        out.path = if ref_path.starts_with('/') {
            remove_dot_segments(&encode_path(ref_path))
        } else {
            let base_dir = match self.path.rfind('/') {
                Some(i) => &self.path[..=i],
                None => "/",
            };
            remove_dot_segments(&encode_path(&format!("{base_dir}{ref_path}")))
        };
        Ok(out)
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }
    pub fn username(&self) -> &str {
        &self.username
    }
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }
    pub fn host_str(&self) -> Option<&str> {
        self.host.as_deref()
    }
    pub fn port(&self) -> Option<u16> {
        self.port
    }
    pub fn port_or_known_default(&self) -> Option<u16> {
        self.port.or_else(|| default_port(&self.scheme))
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }
    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }
    /// Host (bracketed for IPv6) plus `:port` when explicit.
    pub fn authority(&self) -> String {
        match (self.host_str(), self.port) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => String::new(),
        }
    }
    pub fn set_path(&mut self, path: &str) {
        self.path = if path.is_empty() && self.host.is_some() {
            "/".to_string()
        } else if self.host.is_some() && !path.starts_with('/') {
            encode_path(&format!("/{path}"))
        } else {
            encode_path(path)
        };
    }
    pub fn set_query(&mut self, query: Option<&str>) {
        self.query = query.map(encode_query);
    }
    pub fn query_pairs(&self) -> Vec<(String, String)> {
        form_urlencoded_parse(self.query.as_deref().unwrap_or(""))
    }
    pub fn set_query_pairs<'a>(&mut self, pairs: impl IntoIterator<Item = (&'a str, &'a str)>) {
        let encoded: Vec<String> = pairs
            .into_iter()
            .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
            .collect();
        self.query = if encoded.is_empty() {
            None
        } else {
            Some(encoded.join("&"))
        };
    }
    pub fn as_str(&self) -> String {
        self.to_string()
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.scheme)?;
        if let Some(host) = &self.host {
            write!(f, "//")?;
            if !self.username.is_empty() || self.password.is_some() {
                write!(f, "{}", self.username)?;
                if let Some(p) = &self.password {
                    write!(f, ":{p}")?;
                }
                write!(f, "@")?;
            }
            write!(f, "{host}")?;
            if let Some(p) = self.port {
                write!(f, ":{p}")?;
            }
        }
        write!(f, "{}", self.path)?;
        if let Some(q) = &self.query {
            write!(f, "?{q}")?;
        }
        if let Some(fr) = &self.fragment {
            write!(f, "#{fr}")?;
        }
        Ok(())
    }
}

// ---- IDNA / punycode (RFC 3492) ----

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

fn adapt(mut delta: u32, num_points: u32, first: bool) -> u32 {
    delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + ((BASE - TMIN + 1) * delta) / (delta + SKEW)
}

fn encode_digit(d: u32) -> char {
    if d < 26 {
        (b'a' + d as u8) as char
    } else {
        (b'0' + (d - 26) as u8) as char
    }
}

/// Punycode-encode one label (without the `xn--` prefix).
pub fn punycode_encode(label: &str) -> Option<String> {
    let chars: Vec<char> = label.chars().collect();
    let mut out: String = chars.iter().filter(|c| c.is_ascii()).collect();
    let basic = out.len() as u32;
    if basic > 0 && (basic as usize) < chars.len() {
        out.push('-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut handled = basic;
    while (handled as usize) < chars.len() {
        let m = chars.iter().map(|&c| c as u32).filter(|&c| c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
        n = m;
        for &c in &chars {
            let c = c as u32;
            if c < n {
                delta += 1;
            } else if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(encode_digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(encode_digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Some(out)
}

/// Convert a domain to ASCII: lowercase, UTS-46 dot equivalents,
/// punycode for non-ASCII labels. ASCII labels pass through
/// (lowercased); spaces/controls/underscores are rejected.
pub fn domain_to_ascii(domain: &str) -> Result<String, ParseError> {
    let normalized: String = domain
        .chars()
        .map(|c| match c {
            '\u{3002}' | '\u{ff0e}' | '\u{ff61}' => '.',
            c => c,
        })
        .collect();
    let mut out = String::with_capacity(normalized.len());
    for (i, label) in normalized.split('.').enumerate() {
        if i > 0 {
            out.push('.');
        }
        if label.is_empty() {
            continue;
        }
        let lower: String = label.chars().flat_map(char::to_lowercase).collect();
        if lower.is_ascii() {
            if !lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(ParseError("invalid domain label"));
            }
            out.push_str(&lower);
        } else {
            if lower
                .chars()
                .any(|c| c.is_control() || c == ' ' || c == '_')
            {
                return Err(ParseError("invalid domain label"));
            }
            let encoded = punycode_encode(&lower).ok_or(ParseError("invalid domain label"))?;
            out.push_str("xn--");
            out.push_str(&encoded);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_join() {
        let u = Url::parse("https://User@Example.COM:443/a/b?x=1+2#frag").unwrap();
        assert_eq!(u.scheme(), "https");
        assert_eq!(u.host_str(), Some("example.com"));
        assert_eq!(u.port(), None);
        assert_eq!(u.port_or_known_default(), Some(443));
        assert_eq!(u.path(), "/a/b");
        assert_eq!(u.query_pairs(), vec![("x".into(), "1 2".into())]);
        assert_eq!(
            u.join("../c?y=2").unwrap().as_str(),
            "https://User@example.com/c?y=2"
        );
        assert_eq!(
            u.join("//other.test:8443/p").unwrap().authority(),
            "other.test:8443"
        );
        assert_eq!(u.join("/abs").unwrap().path(), "/abs");
        assert!(Url::parse("https:///no-host").is_err());
        assert!(Url::parse("https://example.com:99999/").is_err());
        let v6 = Url::parse("http://[::1]:8080/").unwrap();
        assert_eq!(v6.host_str(), Some("[::1]"));
        assert_eq!(v6.authority(), "[::1]:8080");
    }

    #[test]
    fn idna() {
        assert_eq!(
            domain_to_ascii("bücher.example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert_eq!(domain_to_ascii("MÜNCHEN.de").unwrap(), "xn--mnchen-3ya.de");
        assert_eq!(domain_to_ascii("日本語.jp").unwrap(), "xn--wgv71a119e.jp");
        assert_eq!(
            domain_to_ascii("example.公益").unwrap(),
            "example.xn--55qw42g"
        );
        assert_eq!(domain_to_ascii("faß.de").unwrap(), "xn--fa-hia.de");
        assert_eq!(domain_to_ascii("EXAMPLE.com.").unwrap(), "example.com.");
        assert!(domain_to_ascii("bad_label.com").is_err());
        assert_eq!(punycode_encode("☃-⌘").as_deref(), Some("--dqo34k"));
    }
}
