use crate::common::net::{Destination, Network};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct HeaderTemplate {
    parts: Vec<Part>,
}

#[derive(Clone, PartialEq, Eq)]
enum Part {
    Text(String),
    Field(Endpoint, Field),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    Source,
    Target,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Destination,
    Address,
    Port,
    Network,
    NetAddr,
}

impl HeaderTemplate {
    pub(crate) fn parse(text: &str) -> Result<Self, ()> {
        let mut parts = Vec::new();
        let mut rest = text;
        let mut trim_next = false;
        while let Some(open) = rest.find("{{") {
            let mut before = &rest[..open];
            if trim_next {
                before = before.trim_start_matches(is_go_space);
            }
            let mut action = &rest[open + 2..];
            if let Some(trimmed) = action.strip_prefix('-') {
                if trimmed.starts_with(is_go_space) {
                    before = before.trim_end_matches(is_go_space);
                    action = trimmed;
                }
            }
            push_text(&mut parts, before);
            let (body, after, trims) = split_action(action)?;
            trim_next = trims;
            if let Some(part) = parse_action(body)? {
                parts.push(part);
            }
            rest = after;
        }
        let tail = if trim_next {
            rest.trim_start_matches(is_go_space)
        } else {
            rest
        };
        push_text(&mut parts, tail);
        Ok(Self { parts })
    }

    pub(crate) fn render(&self, source: Option<SocketAddr>, target: &Destination) -> String {
        let mut value = String::new();
        for part in &self.parts {
            match part {
                Part::Text(text) => value.push_str(text),
                Part::Field(endpoint, field) => {
                    let (address, port, network) = match endpoint {
                        Endpoint::Source => source.map_or_else(
                            || ("0.0.0.0".to_owned(), 0, Network::Tcp),
                            |source| (ip_text(source.ip()), source.port(), Network::Tcp),
                        ),
                        Endpoint::Target => {
                            (address_text(&target.address), target.port, target.network)
                        }
                    };
                    match field {
                        Field::Destination => {
                            value.push_str(&network_prefix(network));
                            value.push_str(&address);
                            value.push(':');
                            value.push_str(&port.to_string());
                        }
                        Field::Address => value.push_str(&address),
                        Field::Port => value.push_str(&port.to_string()),
                        Field::Network => value.push_str(network_name(network)),
                        Field::NetAddr => {
                            value.push_str(&address);
                            value.push(':');
                            value.push_str(&port.to_string());
                        }
                    }
                }
            }
        }
        value
            .replace(['\r', '\n'], " ")
            .trim_matches(|ch| matches!(ch, ' ' | '\t'))
            .to_owned()
    }
}

pub(crate) fn canonical_header_name(name: &str) -> Result<String, ()> {
    if name.is_empty() || !name.bytes().all(is_token_byte) {
        return Err(());
    }
    let mut canonical = String::with_capacity(name.len());
    let mut uppercase = true;
    for byte in name.bytes() {
        canonical.push(if uppercase {
            (byte as char).to_ascii_uppercase()
        } else {
            (byte as char).to_ascii_lowercase()
        });
        uppercase = byte == b'-';
    }
    Ok(canonical)
}

pub(crate) fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || !byte.is_ascii_control())
}

fn split_action(action: &str) -> Result<(&str, &str, bool), ()> {
    let search_from = if action.trim_start_matches(is_go_space).starts_with("/*") {
        action.find("*/").ok_or(())?
    } else {
        0
    };
    let close = action[search_from..]
        .find("}}")
        .map(|at| at + search_from)
        .ok_or(())?;
    let body = &action[..close];
    let after = &action[close + 2..];
    if let Some(trimmed) = body.strip_suffix('-') {
        if trimmed.ends_with(is_go_space) {
            return Ok((trimmed, after, true));
        }
    }
    Ok((body, after, false))
}

fn parse_action(body: &str) -> Result<Option<Part>, ()> {
    let body = body.trim_matches(is_go_space);
    if let Some(comment) = body.strip_prefix("/*") {
        return if comment.ends_with("*/") {
            Ok(None)
        } else {
            Err(())
        };
    }
    let mut names = body.strip_prefix('.').map(|chain| chain.split('.'));
    let endpoint = match names.as_mut().and_then(Iterator::next) {
        Some("Source") => Endpoint::Source,
        Some("Target") => Endpoint::Target,
        _ => return Err(()),
    };
    let field = match names.as_mut().and_then(Iterator::next) {
        None => Field::Destination,
        Some("Address") => Field::Address,
        Some("Port") => Field::Port,
        Some("Network") => Field::Network,
        Some("NetAddr") => Field::NetAddr,
        _ => return Err(()),
    };
    if names.and_then(|mut rest| rest.next()).is_some() {
        return Err(());
    }
    Ok(Some(Part::Field(endpoint, field)))
}

fn push_text(parts: &mut Vec<Part>, text: &str) {
    if !text.is_empty() {
        parts.push(Part::Text(text.to_owned()));
    }
}

fn is_go_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\n')
}

pub(super) fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn ip_text(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

fn address_text(address: &crate::common::net::Address) -> String {
    match address {
        crate::common::net::Address::Ipv4(ip) => ip.to_string(),
        crate::common::net::Address::Ipv6(ip) => format!("[{ip}]"),
        crate::common::net::Address::Domain(domain) => domain.clone(),
    }
}

fn network_prefix(network: Network) -> &'static str {
    match network {
        Network::Tcp => "tcp:",
        Network::Udp => "udp:",
    }
}

fn network_name(network: Network) -> &'static str {
    match network {
        Network::Tcp => "TCP",
        Network::Udp => "UDP",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::net::{Address, Destination};

    #[test]
    fn renders_go_destination_fields_and_trim_markers() {
        let template = HeaderTemplate::parse(
            "src={{.Source}} target={{ .Target.Address }}:{{.Target.Port}} {{.Target.Network}} {{.Target.NetAddr}}",
        )
        .unwrap();
        let source = Some("192.0.2.3:4567".parse().unwrap());
        let target = Destination::tcp(Address::ipv6("2001:db8::7".parse().unwrap()), 443);
        assert_eq!(
            template.render(source, &target),
            "src=tcp:192.0.2.3:4567 target=[2001:db8::7]:443 TCP [2001:db8::7]:443"
        );
        let trimmed = HeaderTemplate::parse("left  {{- .Target.Address -}}  right").unwrap();
        assert_eq!(trimmed.render(None, &target), "left[2001:db8::7]right");
    }

    #[test]
    fn rejects_unimplemented_template_actions_and_invalid_header_names() {
        for value in [
            "{{printf \"%s\" .Target}}",
            "{{.Target.Domain}}",
            "{{.Target",
        ] {
            assert!(HeaderTemplate::parse(value).is_err(), "{value}");
        }
        assert_eq!(canonical_header_name("x-uSER_id").unwrap(), "X-User_id");
        for name in ["", "Bad Header", "x\r\nInjected"] {
            assert!(canonical_header_name(name).is_err(), "{name:?}");
        }
    }
}
