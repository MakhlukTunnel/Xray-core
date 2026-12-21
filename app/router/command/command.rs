use crate::app::commander::Service;
use crate::app::router::Router;
use crate::app::router::command::command_pb::{ListRuleItem, ListRuleResponse};
use crate::common::errors::log_info_inner;
use crate::common::protocol::SessionContext;
use crate::features::routing::RouterFeature;
use std::sync::Arc;

pub struct RoutingService {
    router: Arc<Router>,
    stats: Option<Arc<dyn crate::features::stats::stats::Channel>>,
}

impl RoutingService {
    pub fn new(router: Arc<Router>) -> Self {
        Self {
            router,
            stats: None,
        }
    }
    pub fn with_stats(
        router: Arc<Router>,
        stats: Arc<dyn crate::features::stats::stats::Channel>,
    ) -> Self {
        Self {
            router,
            stats: Some(stats),
        }
    }
    pub fn router(&self) -> &Arc<Router> {
        &self.router
    }
    pub fn subscribe(
        &self,
    ) -> crate::common::errors::Result<crate::features::stats::stats::StatsSubscription> {
        self.stats
            .as_ref()
            .ok_or_else(|| {
                crate::common::errors::Error::Message(
                    "app/router/command: Routing statistics not enabled.".into(),
                )
            })?
            .subscribe_runnable()
    }
    pub fn test_route(&self, session: &SessionContext) -> Option<String> {
        self.router.pick_outbound(session)
    }
    pub async fn test_route_request(
        &self,
        request: super::command_pb::TestRouteRequest,
    ) -> crate::common::errors::Result<super::command_pb::RoutingContext> {
        let mut original = request.routing_context.ok_or_else(|| {
            crate::common::errors::Error::Message(
                "app/router/command: Invalid routing request.".into(),
            )
        })?;
        original.outbound_group_tags.clear();
        let context = super::config::ProtobufRoutingContext(&original);
        let (tag, route) = self.router.pick_route_with_context(&context)?;
        let published = Arc::new(PublishedRoute {
            original: original.clone(),
            outbound: tag,
            resolve: route.target_ip_resolver(),
        });
        if request.publish_result
            && let Some(stats) = &self.stats
        {
            let cancel = tokio_util::sync::CancellationToken::new();
            let timer_cancel = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                timer_cancel.cancel();
            });
            // Primary publishing uses a background context with a four-second
            // timeout, independent from the RPC context.
            stats
                .publish_with_cancel(
                    Arc::new(RoutingStatsEvent::DeferredRoute(published.clone())),
                    cancel,
                )
                .await;
        }
        Ok(published.project(&request.field_selectors))
    }

    pub fn get_balancer_info(
        &self,
        tag: &str,
    ) -> crate::common::errors::Result<super::command_pb::GetBalancerInfoResponse> {
        use super::command_pb::{
            BalancerMsg, GetBalancerInfoResponse, OverrideInfo, PrincipleTargetInfo,
        };
        let target = self.router.get_override_target(tag)?;
        Ok(GetBalancerInfoResponse {
            balancer: Some(BalancerMsg {
                r#override: Some(OverrideInfo { target }),
                principle_target: match self.router.get_principle_target(tag) {
                    Ok(tag) => Some(PrincipleTargetInfo { tag }),
                    Err(error) => {
                        log_info_inner(&error, "unable to obtain principle target");
                        None
                    }
                },
            }),
        })
    }
    pub fn list_rules(&self) -> ListRuleResponse {
        ListRuleResponse {
            rules: self
                .router
                .list_rule()
                .iter()
                .map(|rule| ListRuleItem {
                    tag: rule.tag.clone(),
                    rule_tag: rule.rule_tag.clone(),
                })
                .collect(),
        }
    }
}

impl Service for RoutingService {
    fn service_name(&self) -> &str {
        "xray.app.router.command.RoutingService"
    }
}

#[derive(Clone)]
pub enum RoutingStatsEvent {
    Route(super::command_pb::RoutingContext),
    DeferredRoute(Arc<PublishedRoute>),
    Malformed,
}
pub type RoutingStatsChannel =
    crate::app::stats::channel::StatsChannel<crate::features::stats::stats::StatsValue>;

/// An owned route preserves lazy DNS across the unary result and every subscriber.
pub struct PublishedRoute {
    original: super::command_pb::RoutingContext,
    outbound: String,
    resolve: Arc<dyn Fn() -> Option<Vec<std::net::IpAddr>> + Send + Sync>,
}
impl PublishedRoute {
    pub fn project(&self, selectors: &[String]) -> super::command_pb::RoutingContext {
        let include_ip = selectors.is_empty()
            || selectors
                .iter()
                .any(|selector| "ip_target".starts_with(selector));
        super::config::as_protobuf_message(
            &self.original,
            self.outbound.clone(),
            include_ip.then(|| (self.resolve)()).flatten(),
            selectors,
        )
    }
}
