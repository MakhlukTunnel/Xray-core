use super::matchers::{Matcher, RegexMatcher, to_domain};
use crate::common::errors::{Error, Result};

// strmatcher.Type and geodata.Domain.Type have different wire order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Type {
    Full = 0,
    Domain = 1,
    Substr = 2,
    Regex = 3,
}
impl Type {
    pub fn matcher(self, pattern: impl Into<String>) -> Result<Matcher> {
        let pattern = pattern.into();
        Ok(match self {
            Self::Full => Matcher::Full(pattern),
            Self::Domain => Matcher::Domain(pattern),
            Self::Substr => Matcher::Substr(pattern),
            Self::Regex => Matcher::Regex(
                RegexMatcher::new(&pattern).map_err(|e| Error::Config(e.to_string()))?,
            ),
        })
    }
    pub fn new_domain_pattern(self, pattern: &str) -> Result<Matcher> {
        if self == Self::Regex {
            return self.matcher(pattern);
        }
        self.matcher(to_domain(pattern)?.into_owned())
    }
}
