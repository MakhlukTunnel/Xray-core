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

fn user_to_pb(user: &User) -> crate::common::protocol::user_pb::User {
    crate::common::protocol::user_pb::User::with_account(
        user.email.clone(),
        user.level,
        "xray.proxy.vmess.Account",
        &crate::proxy::vmess::account_pb::Account {
            id: user.id.to_string(),
            ..Default::default()
        },
    )
}

/// Go VMess inbound `UserManager`: runtime add/remove/list
/// behind the HandlerService gRPC API. Removal force-closes
/// the user's live dispatched connections via the handler
/// service connection registry, like every other protocol.
impl crate::proxy::UserManager for Server {
    fn add_user(&self, user: crate::common::protocol::user_pb::User) -> Result<()> {
        let account = user.decode_account::<crate::proxy::vmess::account_pb::Account>(
            "xray.proxy.vmess.Account",
            "vmess",
        )?;
        let id = crate::common::uuid::parse_id(&account.id)
            .map_err(|e| Error::Config(format!("VMess user id: {e}")))?;
        if !user.email.is_empty() && self.validator.get_by_email(&user.email).is_some() {
            return Err(Error::Config(format!(
                "User {} already exists.",
                user.email
            )));
        }
        self.validator
            .add(User::with_email(id, user.email, user.level))
    }
    fn remove_user(&self, email: &str) -> Result<()> {
        self.validator.remove_by_email(email)?;
        Ok(())
    }
    fn get_user(&self, email: &str) -> Option<crate::common::protocol::user_pb::User> {
        self.validator.get_by_email(email).map(|u| user_to_pb(&u))
    }
    fn get_users(&self) -> Vec<crate::common::protocol::user_pb::User> {
        let mut users: Vec<_> = self.validator.all().iter().map(user_to_pb).collect();
        users.sort_by(|a, b| a.email.cmp(&b.email));
        users
    }
    fn get_users_count(&self) -> usize {
        self.validator.count()
    }
}

#[async_trait]
impl InboundHandler for Server {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn user_manager(&self) -> Option<&dyn crate::proxy::UserManager> {
        Some(self)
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
        crate::common::errors::log_info_fmt(format_args!("received request for {}", {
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
