//! Shared GeoIP sets and staged reloads, following common/geodata/ip_registry.go.
use super::ip_matcher::{IpMatcher, IpSetFactory};
use crate::common::utils::weak_cache::WeakCacheMap;
use crate::{common::errors::Result, core::wire::common::geodata::IpRule};
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, LazyLock, Mutex, RwLock, RwLockReadGuard},
};

#[derive(Debug)]
struct State {
    matcher: IpMatcher,
    reverse: bool,
    reverse_set: bool,
}
#[derive(Debug)]
pub struct DynamicIpMatcher {
    rules: Vec<IpRule>,
    state: RwLock<State>,
}
impl DynamicIpMatcher {
    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(|e| e.into_inner())
    }
    pub fn matches(&self, ip: IpAddr) -> bool {
        self.read().matcher.matches(ip)
    }
    pub fn any_match(&self, ips: &[IpAddr]) -> bool {
        self.read().matcher.any_match(ips)
    }
    pub fn matches_all(&self, ips: &[IpAddr]) -> bool {
        self.read().matcher.matches_all(ips)
    }
    pub fn filter_ips(&self, ips: &[IpAddr]) -> Result<(Vec<IpAddr>, Vec<IpAddr>)> {
        self.read().matcher.filter_ips(ips)
    }
    pub fn toggle_reverse(&self) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.reverse = !state.reverse;
        state.matcher.toggle_reverse();
    }
    pub fn set_reverse(&self, reverse: bool) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.reverse = reverse;
        state.reverse_set = true;
        state.matcher.set_reverse(reverse);
    }
    fn reload(&self, mut matcher: IpMatcher) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if state.reverse_set {
            matcher.set_reverse(state.reverse);
        } else if state.reverse {
            matcher.toggle_reverse();
        }
        state.matcher = matcher;
    }
}
#[derive(Default)]
struct RegistryState {
    factory: IpSetFactory,
    matchers: WeakCacheMap<crate::common::uuid::Uuid, DynamicIpMatcher>,
}
pub struct IpRegistry {
    state: Mutex<RegistryState>,
    asset_dir: Option<PathBuf>,
}
impl IpRegistry {
    pub fn new(asset_dir: Option<PathBuf>) -> Self {
        Self {
            state: Mutex::default(),
            asset_dir,
        }
    }
    pub fn build_ip_matcher(&self, rules: &[IpRule]) -> Result<Arc<DynamicIpMatcher>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let matcher = state.factory.build(rules, self.asset_dir.as_deref())?;
        let result = Arc::new(DynamicIpMatcher {
            rules: rules.to_owned(),
            state: RwLock::new(State {
                matcher,
                reverse: false,
                reverse_set: false,
            }),
        });
        state
            .matchers
            .store(crate::common::uuid::Uuid::new_v4(), &result);
        Ok(result)
    }
    pub fn reload(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut factory = IpSetFactory::default();
        let mut staged = Vec::new();
        let mut live = Vec::new();
        state.matchers.range(|_, matcher| {
            live.push(matcher);
            true
        });
        crate::common::errors::log_info_fmt(format_args!(
            "reloading GeoIP data for {} IP matcher(s)",
            live.len()
        ));
        let reload_count = live.len();
        for handle in live {
            let matcher = factory.build(&handle.rules, self.asset_dir.as_deref())?;
            staged.push((handle, matcher));
        }
        for (handle, matcher) in staged {
            handle.reload(matcher);
        }
        crate::common::errors::log_info_fmt(format_args!(
            "reloaded GeoIP data for {} IP matcher(s)",
            reload_count
        ));
        state.factory = factory;
        Ok(())
    }
}
pub static IP_REG: LazyLock<IpRegistry> = LazyLock::new(|| IpRegistry::new(None));
