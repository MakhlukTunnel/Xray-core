// Mirrors transport/internet/finalmask/mkcp/header/conn.go.
//
// Like Go, this conn never touches the underlying PacketConn: the
// finalmask headerManager owns the socket, reserves Size() bytes of
// headroom, and calls WriteTo on the headroom slice so Serialize
// fills it in place; ReadFrom just reports the payload length after
// the header is stripped by the manager.
use super::config::Config;
use super::header::{Header, HeaderId};
use super::header_dns::new_header_dns;
use super::header_dtls::Dtls;
use super::header_srtp::Srtp;
use super::header_utp::Utp;
use super::header_wechat::Wechat;
use super::header_wireguard::Wireguard;
use crate::common::errors::{Error, Result};

pub struct HeaderConn {
    header: Box<dyn Header>,
}

pub fn new_conn_client(c: &Config) -> Result<HeaderConn> {
    let header: Box<dyn Header> = match c.id {
        x if x == HeaderId::Dns as i32 => Box::new(new_header_dns(&c.domain)?),
        x if x == HeaderId::Dtls as i32 => Box::new(Dtls::default()),
        x if x == HeaderId::Srtp as i32 => Box::new(Srtp::default()),
        x if x == HeaderId::Utp as i32 => Box::new(Utp::default()),
        x if x == HeaderId::Wechat as i32 => Box::new(Wechat::default()),
        x if x == HeaderId::Wireguard as i32 => Box::new(Wireguard),
        _ => {
            return Err(Error::Message(format!(
                "transport/internet/finalmask/mkcp/header: invalid id {}",
                c.id
            )));
        }
    };
    Ok(HeaderConn { header })
}

pub fn new_conn_server(c: &Config) -> Result<HeaderConn> {
    new_conn_client(c)
}

impl HeaderConn {
    pub fn size(&self) -> usize {
        self.header.size()
    }
    // Go ReadFrom: returns len(p)-Size, no I/O.
    pub fn read_from(&self, p: &[u8]) -> usize {
        p.len() - self.header.size()
    }
    // Go WriteTo: Serialize into p in place, returns len(p).
    pub fn write_to(&mut self, p: &mut [u8]) -> usize {
        self.header.serialize(p);
        p.len()
    }
}
