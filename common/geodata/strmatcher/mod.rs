pub mod anymatcher_linear;
pub mod indexmatcher_linear;
pub mod indexmatcher_mph;
pub mod matchergroup_ac_automation;
pub mod matchergroup_domain;
pub mod matchergroup_full;
pub mod matchergroup_mph;
pub mod matchergroup_simple;
pub mod matchergroup_substr;
pub mod matchers;
pub mod matcherset_domain;
pub mod matcherset_full;
pub mod matcherset_simple;
pub mod matcherset_substr;
pub mod strmatcher;
pub mod valuematcher_linear;
pub mod valuematcher_mph;
pub use anymatcher_linear::LinearAnyMatcher;
pub use indexmatcher_linear::LinearIndexMatcher;
pub use indexmatcher_mph::MphIndexMatcher;
pub use matchers::{Matcher, RegexMatcher, lowercase, to_domain};
pub use strmatcher::Type;
pub use valuematcher_linear::LinearValueMatcher;
pub use valuematcher_mph::{MphValueMatcher, MphValueMatcherCombiner};

#[cfg(test)]
mod benchmark_indexmatcher_test;
#[cfg(test)]
mod benchmark_matchers_test;
#[cfg(test)]
mod fixture;
#[cfg(test)]
mod indexmatcher_linear_test;
#[cfg(test)]
mod indexmatcher_mph_test;
#[cfg(test)]
mod matchergroup_ac_automation_test;
#[cfg(test)]
mod matchergroup_domain_test;
#[cfg(test)]
mod matchergroup_full_test;
#[cfg(test)]
mod matchergroup_mph_test;
#[cfg(test)]
mod matchergroup_simple_test;
#[cfg(test)]
mod matchergroup_substr_test;
#[cfg(test)]
mod matchers_regex_test;
#[cfg(test)]
mod matchers_test;
#[cfg(test)]
mod matcherset_domain_test;
#[cfg(test)]
mod matcherset_full_test;
#[cfg(test)]
mod matcherset_simple_test;
#[cfg(test)]
mod matcherset_substr_test;
