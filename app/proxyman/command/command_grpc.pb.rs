use super::command_pb::*;
use crate::common::errors::Result;
use async_trait::async_trait;

#[async_trait]
pub trait HandlerService: Send + Sync {
    async fn add_inbound(&self, req: AddInboundRequest) -> Result<AddInboundResponse>;
    async fn remove_inbound(&self, req: RemoveInboundRequest) -> Result<RemoveInboundResponse>;
    async fn alter_inbound(&self, req: AlterInboundRequest) -> Result<AlterInboundResponse>;
    async fn list_inbounds(&self, req: ListInboundsRequest) -> Result<ListInboundsResponse>;
    async fn get_inbound_users(&self, req: GetInboundUserRequest)
    -> Result<GetInboundUserResponse>;
    async fn get_inbound_users_count(
        &self,
        req: GetInboundUserRequest,
    ) -> Result<GetInboundUsersCountResponse>;
    async fn add_outbound(&self, req: AddOutboundRequest) -> Result<AddOutboundResponse>;
    async fn remove_outbound(&self, req: RemoveOutboundRequest) -> Result<RemoveOutboundResponse>;
    async fn alter_outbound(&self, req: AlterOutboundRequest) -> Result<AlterOutboundResponse>;
    async fn list_outbounds(&self, req: ListOutboundsRequest) -> Result<ListOutboundsResponse>;
}
