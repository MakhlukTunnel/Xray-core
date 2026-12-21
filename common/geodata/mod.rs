pub mod consts;
pub mod domain_matcher;
pub mod domain_registry;
pub mod geodat_loader;
#[path = "geodat.pb.rs"]
pub mod geodat_pb;
pub mod ip_matcher;
pub mod ip_registry;
pub(crate) mod lua;
pub mod rule_parser;
pub mod strmatcher;

pub use geodat_pb::{
    Cidr, CidrRule, Domain, DomainRule, GeoIp, GeoIpList, GeoIpRule, GeoSite, GeoSiteList,
    GeoSiteRule, IpRule,
};

#[cfg(test)]
mod domain_matcher_test;
#[cfg(test)]
mod ip_matcher_test;
#[cfg(test)]
mod lua_test;
#[cfg(test)]
mod rule_parser_test;
