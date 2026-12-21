//! Primary strmatcher.Matcher variants. Input normalization belongs to each caller.
use regex::Regex;
use regex_syntax::hir::{Class, Hir, HirKind, Look};

#[derive(Debug, Clone)]
pub enum Matcher {
    Full(String),
    Domain(String),
    Substr(String),
    Regex(RegexMatcher),
}
impl Matcher {
    pub fn kind(&self) -> super::Type {
        match self {
            Self::Full(_) => super::Type::Full,
            Self::Domain(_) => super::Type::Domain,
            Self::Substr(_) => super::Type::Substr,
            Self::Regex(_) => super::Type::Regex,
        }
    }
    pub fn pattern(&self) -> &str {
        match self {
            Self::Full(s) | Self::Domain(s) | Self::Substr(s) => s,
            Self::Regex(r) => r.as_str(),
        }
    }
    pub fn matches(&self, input: &str) -> bool {
        match self {
            Self::Full(s) => input == s,
            Self::Domain(s) => input
                .strip_suffix(s.as_str())
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.')),
            Self::Substr(s) => input.contains(s),
            Self::Regex(re) => re.is_match(input),
        }
    }
}

/// RegexMatcher mirrors Go strmatcher.RegexMatcher: the compiled pattern
/// plus a prefilter of required literals and a tail guard, so most
/// non-matching domains are rejected without running the regex engine.
/// The prefilter only ever rejects inputs the pattern cannot match.
#[derive(Debug, Clone)]
pub struct RegexMatcher {
    pattern: Regex,
    original: String,
    literals: Vec<String>, // every match contains all of them, longest first
    tail: Vec<ByteSet>,    // tail[i]: bytes a matching input can have i bytes before its end
    rest: Option<ByteSet>, // bytes it can have further before, None if any
}

impl RegexMatcher {
    pub fn new(pattern: &str) -> Result<Self, regex::Error> {
        let translated = translate_quoted(pattern);
        let regex = Regex::new(&translated)?;
        let mut m = Self {
            pattern: regex,
            original: pattern.to_string(),
            literals: Vec::new(),
            tail: Vec::new(),
            rest: None,
        };
        if let Ok(hir) = regex_syntax::Parser::new().parse(&translated) {
            if let Some(re) = Re::from_hir(&hir) {
                let mut literals = Vec::new();
                required_literals(&re, &mut literals);
                // Go slices.SortStableFunc by descending byte length.
                literals.sort_by_key(|l| std::cmp::Reverse(l.len()));
                m.literals = literals;
                let (tail, rest) = tail_guard(&re);
                m.tail = tail;
                m.rest = rest;
            }
        }
        Ok(m)
    }

    pub fn as_str(&self) -> &str {
        &self.original
    }

    pub fn is_match(&self, input: &str) -> bool {
        if !self.may_match(input) {
            return false;
        }
        for literal in &self.literals {
            if !input.contains(literal.as_str()) {
                return false;
            }
        }
        self.pattern.is_match(input)
    }

    /// may_match reports whether input passes the tail guard (Go mayMatch).
    pub(super) fn may_match(&self, input: &str) -> bool {
        let bytes = input.as_bytes();
        let mut n = bytes.len();
        if self.rest.is_none() {
            n = n.min(self.tail.len());
        }
        for i in 0..n {
            let set = if i < self.tail.len() {
                &self.tail[i]
            } else {
                self.rest.as_ref().unwrap()
            };
            if !set.has(bytes[bytes.len() - 1 - i]) {
                return false;
            }
        }
        true
    }

    #[cfg(test)]
    pub(super) fn literals(&self) -> &[String] {
        &self.literals
    }

    #[cfg(test)]
    pub(super) fn has_tail_guard(&self) -> bool {
        !self.tail.is_empty() || self.rest.is_some()
    }

    #[cfg(test)]
    pub(super) fn raw_is_match(&self, input: &str) -> bool {
        self.pattern.is_match(input)
    }
}

/// Go RE2 supports \Q...\E literal quoting; the regex crate does not.
/// Translate quoted spans outside character classes into escaped literals.
pub(super) fn translate_quoted(pattern: &str) -> String {
    if !pattern.contains("\\Q") {
        return pattern.to_string();
    }
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' if !in_class && chars.peek() == Some(&'Q') => {
                chars.next();
                // Quote until \E or end of pattern, like RE2.
                let mut prev_backslash = false;
                for q in chars.by_ref() {
                    if prev_backslash && q == 'E' {
                        prev_backslash = false;
                        break;
                    }
                    if prev_backslash {
                        out.push_str(&regex::escape("\\"));
                        prev_backslash = false;
                    }
                    if q == '\\' {
                        prev_backslash = true;
                    } else {
                        out.push_str(&regex::escape(&q.to_string()));
                    }
                }
                if prev_backslash {
                    out.push_str(&regex::escape("\\"));
                }
            }
            '\\' => {
                out.push(c);
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            '[' => {
                in_class = true;
                out.push(c);
            }
            ']' => {
                in_class = false;
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Re is the subset of Go syntax.Regexp ops the prefilter walks, translated
/// from regex-syntax HIR. Case-insensitive literals arrive as classes in
/// HIR, which matches Go skipping FoldCase literals in requiredLiterals.
enum Re {
    Empty,
    Literal(Vec<char>),
    Class(Vec<(u32, u32)>),
    ClassBytes(Vec<(u8, u8)>),
    AnyChar,
    AnyCharNotNL,
    BeginText,
    EndText,
    OtherLook,
    Capture(Box<Re>),
    Concat(Vec<Re>),
    Alternate(Vec<Re>),
    Repetition {
        min: u32,
        max: Option<u32>,
        sub: Box<Re>,
    },
}

impl Re {
    fn from_hir(hir: &Hir) -> Option<Re> {
        Some(match hir.kind() {
            HirKind::Empty => Re::Empty,
            HirKind::Literal(literal) => {
                // A non-UTF-8 byte literal has no Go rune counterpart here;
                // drop the prefilter rather than guess.
                Re::Literal(std::str::from_utf8(&literal.0).ok()?.chars().collect())
            }
            HirKind::Class(Class::Unicode(class)) => {
                let ranges: Vec<(u32, u32)> = class
                    .ranges()
                    .iter()
                    .map(|r| (r.start() as u32, r.end() as u32))
                    .collect();
                // Dot arrives as a class; name it like Go OpAnyChar[NotNL].
                if ranges == [(0, 0x10ffff)] {
                    Re::AnyChar
                } else if ranges == [(0, 9), (11, 0x10ffff)] {
                    Re::AnyCharNotNL
                } else {
                    Re::Class(ranges)
                }
            }
            HirKind::Class(Class::Bytes(class)) => Re::ClassBytes(
                class
                    .ranges()
                    .iter()
                    .map(|r| (r.start(), r.end()))
                    .collect(),
            ),
            HirKind::Look(look) => match look {
                Look::Start => Re::BeginText,
                Look::End => Re::EndText,
                _ => Re::OtherLook,
            },
            HirKind::Capture(capture) => Re::Capture(Box::new(Re::from_hir(&capture.sub)?)),
            HirKind::Concat(subs) => {
                Re::Concat(subs.iter().map(Re::from_hir).collect::<Option<Vec<_>>>()?)
            }
            HirKind::Alternation(subs) => {
                Re::Alternate(subs.iter().map(Re::from_hir).collect::<Option<Vec<_>>>()?)
            }
            HirKind::Repetition(rep) => Re::Repetition {
                min: rep.min,
                max: rep.max,
                sub: Box::new(Re::from_hir(&rep.sub)?),
            },
        })
    }
}

/// required_literals appends the case-sensitive strings every match of re
/// contains (Go requiredLiterals). Alternation additionally contributes the
/// common literal prefix of its branches, which Go syntax.Simplify factors
/// out before the walk (abc|abd requires "ab").
fn required_literals(re: &Re, dst: &mut Vec<String>) {
    match re {
        Re::Literal(runes) => {
            // regexp matches U+FFFD against invalid UTF-8 bytes,
            // strings.Contains does not.
            if !runes.contains(&'\u{fffd}') {
                dst.push(runes.iter().collect());
            }
        }
        Re::Capture(sub) => required_literals(sub, dst),
        Re::Repetition { min, sub, .. } => {
            if *min > 0 {
                required_literals(sub, dst);
            }
        }
        Re::Concat(subs) => {
            for sub in subs {
                required_literals(sub, dst);
            }
        }
        Re::Alternate(subs) => {
            if let Some(prefix) = common_leading_literal(subs) {
                if !prefix.is_empty() && !prefix.contains('\u{fffd}') {
                    dst.push(prefix);
                }
            }
        }
        _ => {}
    }
}

/// The literal string every branch of an alternation starts with, if any.
fn common_leading_literal(subs: &[Re]) -> Option<String> {
    let mut common: Option<Vec<char>> = None;
    for sub in subs {
        let leading = leading_literal(sub)?;
        common = Some(match common {
            None => leading,
            Some(prev) => prev
                .iter()
                .zip(leading.iter())
                .take_while(|(a, b)| a == b)
                .map(|(a, _)| *a)
                .collect(),
        });
    }
    common.map(|chars| chars.into_iter().collect())
}

fn leading_literal(re: &Re) -> Option<Vec<char>> {
    match re {
        Re::Literal(runes) => Some(runes.clone()),
        Re::Capture(sub) => leading_literal(sub),
        Re::Repetition { min, sub, .. } if *min > 0 => leading_literal(sub),
        Re::Concat(subs) => {
            for sub in subs {
                match sub {
                    Re::Empty | Re::BeginText | Re::EndText | Re::OtherLook => continue,
                    _ => return leading_literal(sub),
                }
            }
            None
        }
        Re::Alternate(subs) => common_leading_literal(subs).map(|s| s.chars().collect()),
        _ => None,
    }
}

/// ByteSet is a set of bytes. The bytes >= 0x80 share one bit with 0x7f.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ByteSet([u32; 4]);

impl ByteSet {
    const ALL: ByteSet = ByteSet([u32::MAX; 4]);

    fn add(&mut self, c: u8) {
        let c = c.min(0x7f);
        self.0[(c >> 5) as usize] |= 1 << (c & 31);
    }
    fn has(&self, c: u8) -> bool {
        let c = c.min(0x7f);
        self.0[(c >> 5) as usize] & (1 << (c & 31)) != 0
    }
    fn or(&mut self, other: &ByteSet) {
        for i in 0..4 {
            self.0[i] |= other.0[i];
        }
    }
}

/// tailLen is how many positions before the end of the input tailGuard
/// tells apart.
const TAIL_LEN: usize = 8;

/// tailBudget caps how many repetition steps tailGuard walks. Only nested
/// repeats can make the walk explode, so only they are charged: a flat
/// pattern, however long, is walked once and keeps its guard.
const TAIL_BUDGET: usize = 100000;

/// TailWalk is a set of positions in the input, counted in bytes before
/// its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct TailWalk {
    at: u32,    // bit i: exactly i bytes before the end, for i < TAIL_LEN
    far: bool,  // TAIL_LEN or more bytes before the end
    free: bool, // not tied to the end of the input yet
}

impl TailWalk {
    fn union(self, other: TailWalk) -> TailWalk {
        TailWalk {
            at: self.at | other.at,
            far: self.far || other.far,
            free: self.free || other.free,
        }
    }
}

#[derive(Default)]
struct TailBuilder {
    tail: [ByteSet; TAIL_LEN],
    rest: ByteSet,
    void: bool,
    work: usize,
}

/// tail_guard walks re backwards from the end of the input and collects the
/// bytes an input matching re can have at each position before its end. It
/// returns empty/None when a branch of re does not end with $ or when
/// nested repeats push the walk past TAIL_BUDGET.
fn tail_guard(re: &Re) -> (Vec<ByteSet>, Option<ByteSet>) {
    let mut b = TailBuilder::default();
    let w = b.walk(
        re,
        TailWalk {
            free: true,
            ..Default::default()
        },
    );
    b.stop(w);
    if b.void {
        return (Vec::new(), None);
    }
    if w.at != 0 {
        // A match can start here, so any bytes can come before.
        for i in w.at.trailing_zeros() as usize..TAIL_LEN {
            b.tail[i] = ByteSet::ALL;
        }
    }
    if w.at != 0 || w.far {
        b.rest = ByteSet::ALL;
    }
    let mut n = TAIL_LEN;
    while n > 0 && b.tail[n - 1] == b.rest {
        n -= 1;
    }
    let tail = b.tail[..n].to_vec();
    if b.rest != ByteSet::ALL {
        return (tail, Some(b.rest));
    }
    (tail, None)
}

impl TailBuilder {
    /// stop ends the paths of w. One that never met $ lets its match be
    /// followed by anything.
    fn stop(&mut self, w: TailWalk) {
        if w.free {
            self.void = true;
        }
    }

    fn walk(&mut self, re: &Re, mut w: TailWalk) -> TailWalk {
        if w == TailWalk::default() || self.void {
            return w;
        }
        match re {
            Re::Literal(runes) => {
                for r in runes.iter().rev() {
                    let mut set = ByteSet::default();
                    set.add((*r as u32).min(0x7f) as u8);
                    w = self.step(w, &set);
                }
                w
            }
            Re::Class(ranges) => {
                if ranges.is_empty() {
                    return TailWalk::default(); // OpNoMatch
                }
                let mut set = ByteSet::default();
                for &(lo, hi) in ranges {
                    for r in lo.min(0x7f)..=hi.min(0x7f) {
                        set.add(r as u8);
                    }
                }
                self.step(w, &set)
            }
            Re::ClassBytes(ranges) => {
                if ranges.is_empty() {
                    return TailWalk::default();
                }
                let mut set = ByteSet::default();
                for &(lo, hi) in ranges {
                    for byte in lo..=hi {
                        set.add(byte);
                    }
                }
                self.step(w, &set)
            }
            // A domain has no \n to reject.
            Re::AnyChar | Re::AnyCharNotNL => self.step(w, &ByteSet::ALL),
            Re::BeginText => {
                // Nothing comes before.
                self.stop(w);
                TailWalk::default()
            }
            Re::EndText => {
                let mut out = TailWalk {
                    at: w.at & 1,
                    ..Default::default()
                };
                if w.free {
                    out.at = 1;
                }
                out
            }
            Re::Capture(sub) => self.walk(sub, w),
            Re::Concat(subs) => {
                for sub in subs.iter().rev() {
                    w = self.walk(sub, w);
                }
                w
            }
            Re::Alternate(subs) => {
                let mut out = TailWalk::default();
                for sub in subs {
                    out = out.union(self.walk(sub, w));
                }
                out
            }
            Re::Repetition { min, max, sub } => match (*min, *max) {
                (0, Some(1)) => self.repeat(sub, w, 1), // OpQuest
                (0, None) => self.repeat(sub, w, -1),   // OpStar
                (1, None) => {
                    // OpPlus
                    let w = self.walk(sub, w);
                    self.repeat(sub, w, -1)
                }
                _ => {
                    // OpRepeat
                    for _ in 0..*min {
                        if self.charge() {
                            return w;
                        }
                        w = self.walk(sub, w);
                    }
                    match max {
                        None => self.repeat(sub, w, -1),
                        Some(max) => self.repeat(sub, w, (max - min) as i64),
                    }
                }
            },
            // Empty match, line and word boundaries: no constraint.
            Re::Empty | Re::OtherLook => w,
        }
    }

    /// charge counts one repetition step and reports whether the walk has
    /// run out of budget. Only repeats re-walk their body, so charging them
    /// alone bounds the blow-up of nested repeats while leaving a single
    /// linear pass, of any length, free.
    fn charge(&mut self) -> bool {
        self.work += 1;
        if self.work > TAIL_BUDGET {
            self.void = true;
        }
        self.void
    }

    /// repeat walks back over up to n more repetitions of re, any number
    /// if n < 0.
    fn repeat(&mut self, re: &Re, mut w: TailWalk, mut n: i64) -> TailWalk {
        while n != 0 {
            if self.charge() {
                return w;
            }
            let next = w.union(self.walk(re, w));
            if next == w {
                break;
            }
            w = next;
            n -= 1;
        }
        w
    }

    /// step walks back over one character whose last byte is in set. A
    /// character that can be non-ASCII can take up to 4 bytes, all >= 0x80;
    /// regexp matches an invalid byte as U+FFFD.
    fn step(&mut self, w: TailWalk, set: &ByteSet) -> TailWalk {
        let mut out = TailWalk {
            far: w.far,
            free: w.free,
            ..Default::default()
        };
        if w.far {
            self.rest.or(set);
        }
        let width = if set.has(0x80) { 4 } else { 1 }; // utf8.UTFMax
        for i in 0..TAIL_LEN {
            if w.at & (1 << i) == 0 {
                continue;
            }
            self.tail[i].or(set);
            for n in 1..=width {
                let j = i + n;
                if j < TAIL_LEN {
                    out.at |= 1 << j;
                    if n < width {
                        self.tail[j].add(0x80);
                    }
                } else {
                    out.far = true;
                    if n < width {
                        self.rest.add(0x80);
                    }
                }
            }
        }
        out
    }
}

// Go strings.ToLower uses simple mappings, including for sigma and dotted I.
pub fn lowercase(value: &str) -> String {
    if value.is_ascii() {
        return value.to_ascii_lowercase();
    }
    value
        .chars()
        .map(|ch| ch.to_lowercase().next().unwrap_or(ch))
        .collect()
}

/// Strict LDH conversion for NewDomainPattern. Raw rule parsing uses Type.New.
pub fn to_domain(input: &str) -> crate::common::errors::Result<std::borrow::Cow<'_, str>> {
    use crate::common::errors::Error;
    use std::borrow::Cow;
    let mut name = Cow::Borrowed(input);
    if !input.is_ascii() {
        let mut ascii = String::with_capacity(input.len());
        for (i, label) in input.split('.').enumerate() {
            if i != 0 {
                ascii.push('.');
            }
            if label.is_ascii() {
                ascii.push_str(label);
            } else {
                ascii.push_str("xn--");
                ascii.push_str(
                    &idna::punycode::encode_str(label)
                        .ok_or_else(|| Error::Config("invalid international domain".into()))?,
                );
            }
        }
        name = Cow::Owned(ascii);
    }
    if !name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
    {
        return Err(Error::Config(
            "pattern string does not conform to Letter-Digit-Hyphen (LDH) subset".into(),
        ));
    }
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        name.to_mut().make_ascii_lowercase();
    }
    Ok(name)
}

impl std::fmt::Display for Matcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let prefix = match self {
            Self::Full(_) => "full",
            Self::Domain(_) => "domain",
            Self::Substr(_) => "keyword",
            Self::Regex(_) => "regexp",
        };
        write!(f, "{prefix}:{}", self.pattern())
    }
}
