//! Keep weak handles to active rules and stage a full generation before publishing.
use super::domain_matcher::{DomainMatcher, DomainMatcherFactory, Loader};
use crate::common::utils::weak_cache::WeakCacheMap;
use crate::{common::errors::Result, core::wire::common::geodata::DomainRule};
use std::sync::{Arc, LazyLock, Mutex, RwLock};

#[derive(Debug)]
pub struct DynamicDomainMatcher {
    rules: Vec<DomainRule>,
    state: RwLock<Arc<DomainMatcher>>,
}
impl DynamicDomainMatcher {
    fn snapshot(&self) -> Arc<DomainMatcher> {
        self.state.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.snapshot().match_any(input)
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        self.snapshot().matches(input)
    }
}
struct RegistryState {
    factory: DomainMatcherFactory,
    matchers: WeakCacheMap<crate::common::uuid::Uuid, DynamicDomainMatcher>,
}
pub struct DomainRegistry {
    state: Mutex<RegistryState>,
    load: Box<Loader>,
}
impl DomainRegistry {
    pub fn new(
        load: impl Fn(
            &crate::core::wire::common::geodata::GeoSiteRule,
            &mut dyn FnMut(i32, &str),
        ) -> Result<()>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            state: Mutex::new(RegistryState {
                factory: DomainMatcherFactory::new(cfg!(any(
                    target_os = "ios",
                    target_os = "android"
                ))),
                matchers: WeakCacheMap::new(),
            }),
            load: Box::new(load),
        }
    }
    pub fn build_domain_matcher(&self, rules: &[DomainRule]) -> Result<Arc<DynamicDomainMatcher>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let matcher = state.factory.build(rules, &*self.load)?;
        let result = Arc::new(DynamicDomainMatcher {
            rules: rules.to_owned(),
            state: RwLock::new(Arc::new(matcher)),
        });
        state
            .matchers
            .store(crate::common::uuid::Uuid::new_v4(), &result);
        Ok(result)
    }
    // No domain constraint is distinct from a site with zero selected entries.
    pub fn optional(&self, rules: &[DomainRule]) -> Result<Option<Arc<DynamicDomainMatcher>>> {
        (!rules.is_empty())
            .then(|| self.build_domain_matcher(rules))
            .transpose()
    }
    pub fn reload(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut factory = DomainMatcherFactory::new(state.factory.compact);
        let mut staged = Vec::new();
        let mut live = Vec::new();
        state.matchers.range(|_, matcher| {
            live.push(matcher);
            true
        });
        crate::common::errors::log_info_fmt(format_args!(
            "reloading GeoSite data for {} domain matcher(s)",
            live.len()
        ));
        let reload_count = live.len();
        for handle in live {
            let matcher = factory.build(&handle.rules, &*self.load)?;
            staged.push((handle, Arc::new(matcher)));
        }
        for (handle, matcher) in staged {
            *handle.state.write().unwrap_or_else(|e| e.into_inner()) = matcher;
        }
        crate::common::errors::log_info_fmt(format_args!(
            "reloaded GeoSite data for {} domain matcher(s)",
            reload_count
        ));
        state.factory = factory;
        Ok(())
    }
}

pub static DOMAIN_REG: LazyLock<DomainRegistry> = LazyLock::new(|| {
    DomainRegistry::new(|site, emit| super::geodat_loader::load_site(site, None, emit))
});
