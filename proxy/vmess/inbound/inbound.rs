use crate::common::errors::{Error, Result};
use crate::common::net::{BoxStream, Network};
use crate::common::protocol::{RequestCommand, SessionContext, User};
use crate::common::uuid::Uuid;
use crate::features::inbound::{InboundHandler, InboundResult};
use crate::proxy::vmess::encoding::{RequestHeader, stream::wrap_server};
use crate::proxy::vmess::validator::MemoryValidator;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;

pub struct Server {
    tag: String,
    validator: Arc<MemoryValidator>,
}

impl Server {
    pub fn new(tag: impl Into<String>, users: Vec<Uuid>) -> Self {
        let validator = MemoryValidator::new();
        for u in users {
            let _ = validator.add(User::new(u));
        }
        Self {
            tag: tag.into(),
            validator: Arc::new(validator),
        }
    }
    pub fn with_users(tag: impl Into<String>, users: Vec<User>) -> Self {
        let validator = MemoryValidator::new();
        for u in users {
            let _ = validator.add(u);
        }
        Self::with_validator(tag, Arc::new(validator))
    }
    pub fn with_validator(tag: impl Into<String>, validator: Arc<MemoryValidator>) -> Self {
        Self {
            tag: tag.into(),
            validator,
        }
    }
}

#[async_trait]
impl InboundHandler for Server {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn supports_unix(&self) -> bool {
        true
    }
    async fn handle_connection(
        &self,
        mut stream: BoxStream,
        remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        let users = self.validator.ids();
        let req = RequestHeader::decode_secure(&mut stream, &users).await?;
        if self.validator.count() > 0 && self.validator.get(&req.user_id).is_none() {
            return Err(Error::AuthFailed(format!(
                "Unauthorized VMess user UUID: {}",
                req.user_id
            )));
        }
        crate::common::errors::log_info(format!("received request for {}", {
            let mut destination = req.destination.clone();
            destination.network = if req.command == RequestCommand::Udp {
                Network::Udp
            } else {
                Network::Tcp
            };
            destination.go_string()
        }));
        let stream = wrap_server(stream, req.clone());
        let mut session =
            SessionContext::new(&self.tag, req.destination).with_inbound_name("vmess");
        session.source = Some(remote_addr);
        session.destination.network = if req.command == RequestCommand::Udp {
            Network::Udp
        } else {
            Network::Tcp
        };
        session.user = Some(
            self.validator
                .get(&req.user_id)
                .unwrap_or_else(|| User::new(req.user_id)),
        );
        Ok(InboundResult { stream, session })
    }
}

pub use Server as VMessInboundServer;
