//! Handler API operations against the managers used by a running Instance.
use super::{HandlerService, command_pb::*};
use crate::common::{
    errors::{Error, Result},
    serial::TypedMessage,
};
use crate::core::config_pb::{InboundHandlerConfig, OutboundHandlerConfig};
use crate::features::{inbound::InboundManager, outbound::OutboundManager};
use prost::Message;

fn settings(bytes: Option<Vec<u8>>) -> Result<Option<TypedMessage>> {
    bytes
        .map(|bytes| {
            TypedMessage::decode(bytes.as_slice())
                .map_err(|error| Error::Config(format!("invalid handler settings: {error}")))
        })
        .transpose()
}

impl HandlerService {
    async fn user_handler(
        &self,
        tag: &str,
    ) -> Result<std::sync::Arc<dyn crate::features::inbound::InboundHandler>> {
        self.inbound_manager
            .as_ref()
            .ok_or_else(|| Error::NotFound("inbound manager".into()))?
            .get_handler(tag)
            .await
            .map_err(|error| error.context(format!("failed to get handler: {tag}")))
    }

    pub async fn alter_inbound_rpc(
        &self,
        req: AlterInboundRequest,
    ) -> Result<AlterInboundResponse> {
        // Decode the operation before handler lookup, matching AlterInbound Go.
        enum Operation {
            Add(crate::common::protocol::user_pb::User),
            Remove(String),
        }
        let operation = req
            .operation
            .ok_or_else(|| Error::Config("unknown operation: missing operation".into()))?;
        let operation = match operation.type_name() {
            "xray.app.proxyman.command.AddUserOperation" => {
                let add = AddUserOperation::decode(operation.value.as_slice())
                    .map_err(|error| Error::Config(format!("unknown operation: {error}")))?;
                Operation::Add(add.user.unwrap_or_default())
            }
            "xray.app.proxyman.command.RemoveUserOperation" => {
                let remove = RemoveUserOperation::decode(operation.value.as_slice())
                    .map_err(|error| Error::Config(format!("unknown operation: {error}")))?;
                Operation::Remove(remove.email)
            }
            name => {
                return Err(Error::Unsupported(format!(
                    "unknown inbound operation: {name}"
                )));
            }
        };
        let handler = self.user_handler(&req.tag).await?;
        let manager = handler
            .user_manager()
            .ok_or_else(|| Error::Config("proxy is not a UserManager".into()))?;
        match operation {
            Operation::Add(user) => manager
                .add_user(user)
                .map_err(|error| error.context("failed to parse user"))?,
            Operation::Remove(email) => manager.remove_user(&email)?,
        }
        Ok(AlterInboundResponse {})
    }

    pub async fn alter_outbound_rpc(
        &self,
        req: AlterOutboundRequest,
    ) -> Result<AlterOutboundResponse> {
        // Go registers no outbound operations; an inbound operation
        // type is "not an outbound operation", anything else is
        // "unknown operation".
        let operation = req
            .operation
            .ok_or_else(|| Error::Config("unknown operation: missing operation".into()))?;
        match operation.type_name() {
            "xray.app.proxyman.command.AddUserOperation"
            | "xray.app.proxyman.command.RemoveUserOperation" => {
                Err(Error::Config("not an outbound operation".into()))
            }
            name => Err(Error::Config(format!("unknown operation: {name}"))),
        }
    }

    pub async fn get_inbound_users_rpc(
        &self,
        req: GetInboundUserRequest,
    ) -> Result<GetInboundUserResponse> {
        let handler = self.user_handler(&req.tag).await?;
        let manager = handler
            .user_manager()
            .ok_or_else(|| Error::Config("proxy is not a UserManager".into()))?;
        let users = if req.email.is_empty() {
            manager.get_users()
        } else {
            // Go emits a repeated nil message for a missing email; on the wire
            // this is one empty User, not an empty list or a NotFound status.
            vec![manager.get_user(&req.email).unwrap_or_default()]
        };
        Ok(GetInboundUserResponse { users })
    }

    pub async fn get_inbound_users_count_rpc(
        &self,
        req: GetInboundUserRequest,
    ) -> Result<GetInboundUsersCountResponse> {
        let handler = self.user_handler(&req.tag).await?;
        let manager = handler
            .user_manager()
            .ok_or_else(|| Error::Config("proxy is not a UserManager".into()))?;
        Ok(GetInboundUsersCountResponse {
            count: manager.get_users_count() as i64,
        })
    }

    pub async fn add_inbound_rpc(&self, req: AddInboundRequest) -> Result<AddInboundResponse> {
        let manager = self
            .inbound_manager
            .as_ref()
            .ok_or_else(|| Error::NotFound("inbound manager".into()))?;
        let dispatcher = self
            .dispatcher
            .as_ref()
            .ok_or_else(|| Error::NotFound("dispatcher".into()))?;
        let config = req
            .inbound
            .ok_or_else(|| Error::Config("missing inbound config".into()))?;
        let (addresses, handler) = super::builder::inbound(config)?;
        manager
            .add_handler(std::sync::Arc::new(
                crate::app::proxyman::inbound::listener::ListeningGroup::new(
                    addresses,
                    handler,
                    dispatcher.clone(),
                ),
            ))
            .await?;
        Ok(AddInboundResponse {})
    }
    pub async fn add_outbound_rpc(&self, req: AddOutboundRequest) -> Result<AddOutboundResponse> {
        let manager = self
            .outbound_manager
            .as_ref()
            .ok_or_else(|| Error::NotFound("outbound manager".into()))?;
        let config = req
            .outbound
            .ok_or_else(|| Error::Config("missing outbound config".into()))?;
        let handler = super::builder::outbound_with_policy(config, |level| {
            self.dispatcher
                .as_ref()
                .map(|d| d.timeouts_for_level(level))
                .unwrap_or_default()
        })?;
        manager.add_handler(handler).await?;
        Ok(AddOutboundResponse {})
    }

    pub async fn list_inbounds_rpc(
        &self,
        req: ListInboundsRequest,
    ) -> Result<ListInboundsResponse> {
        let manager = self
            .inbound_manager
            .as_ref()
            .ok_or_else(|| Error::NotFound("inbound manager".into()))?;
        let mut inbounds = Vec::new();
        for handler in manager.list_handlers().await {
            inbounds.push(InboundHandlerConfig {
                tag: handler.tag().into(),
                receiver_settings: if req.is_only_tags {
                    None
                } else {
                    settings(handler.receiver_settings())?
                },
                proxy_settings: if req.is_only_tags {
                    None
                } else {
                    settings(handler.proxy_settings())?
                },
            });
        }
        Ok(ListInboundsResponse { inbounds })
    }

    pub async fn list_outbounds_rpc(
        &self,
        _: ListOutboundsRequest,
    ) -> Result<ListOutboundsResponse> {
        let manager = self
            .outbound_manager
            .as_ref()
            .ok_or_else(|| Error::NotFound("outbound manager".into()))?;
        let mut outbounds = Vec::new();
        for handler in manager.list_handlers().await {
            // Go ListOutbounds ignores the gRPC (commander) outbound.
            #[cfg(not(feature = "client-only"))]
            if handler
                .as_any()
                .downcast_ref::<crate::app::commander::CommanderOutbound>()
                .is_some()
            {
                continue;
            }
            outbounds.push(OutboundHandlerConfig {
                tag: handler.tag().into(),
                sender_settings: settings(handler.sender_settings())?,
                proxy_settings: settings(handler.proxy_settings())?,
                expire: 0,
                comment: String::new(),
            });
        }
        Ok(ListOutboundsResponse { outbounds })
    }

    pub async fn remove_inbound_rpc(
        &self,
        req: RemoveInboundRequest,
    ) -> Result<RemoveInboundResponse> {
        self.inbound_manager
            .as_ref()
            .ok_or_else(|| Error::NotFound("inbound manager".into()))?
            .remove_handler(&req.tag)
            .await?;
        Ok(RemoveInboundResponse {})
    }

    pub async fn remove_outbound_rpc(
        &self,
        req: RemoveOutboundRequest,
    ) -> Result<RemoveOutboundResponse> {
        self.outbound_manager
            .as_ref()
            .ok_or_else(|| Error::NotFound("outbound manager".into()))?
            .remove_handler(&req.tag)
            .await?;
        Ok(RemoveOutboundResponse {})
    }
}
