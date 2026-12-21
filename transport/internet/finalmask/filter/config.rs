//! Port of Go `transport/internet/finalmask/filter/config.go`:
//! the mask only acts on the server side — TCP filtering is
//! installed by `listen`, before per-connection masks, and UDP
//! filtering wraps the server packet conn. Client wraps and the
//! per-connection server wrap are identity, exactly like Go. An
//! empty config preserves the inner listener/socket (`Ok(None)`).
use super::config_pb::Config;
use super::filter::{Filter, FilterListener, FilterPacketConn, Listener, PacketConn};
use crate::common::errors::Result;

impl Config {
    pub fn build_filter(&self) -> Result<Option<Filter>> {
        Filter::build(self)
    }

    pub fn listen<L: Listener>(&self, inner: L) -> Result<Option<FilterListener<L>>> {
        Ok(self
            .build_filter()?
            .map(|filter| FilterListener::new(inner, filter)))
    }

    pub fn wrap_conn_client<C>(&self, conn: C) -> Result<C> {
        Ok(conn)
    }

    pub fn wrap_conn_server<C>(&self, conn: C) -> Result<C> {
        // TCP filtering is installed by listen, before per-connection masks.
        Ok(conn)
    }

    pub fn wrap_packet_conn_client<P>(&self, conn: P) -> Result<P> {
        Ok(conn)
    }

    pub fn wrap_packet_conn_server<P: PacketConn>(
        &self,
        conn: P,
    ) -> Result<Option<FilterPacketConn<P>>> {
        Ok(self
            .build_filter()?
            .map(|filter| FilterPacketConn::new(conn, filter)))
    }
}
