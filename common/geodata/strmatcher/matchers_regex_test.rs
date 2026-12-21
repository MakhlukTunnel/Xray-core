//! Mirrors Go matchers_regex_test.go: required literals, tail guard and
//! the fuzz invariant that the prefilter never changes the match result.
//! Go inputs holding invalid UTF-8 bytes ("\xff") are written as U+FFFD
//! here, which is what Go regexp matches those bytes as; Rust inputs are
//! &str and cannot hold the raw bytes.
use super::RegexMatcher;
use regex_syntax::hir::{Class, Hir, HirKind};

const LITERAL_CASES: &[(&str, &[&str])] = &[
    (r"(^|\.)91porn\.(best|com)$", &["91porn."]),
    (
        r".+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$",
        &[".awsdns-cn-", "."],
    ),
    (
        r"^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$",
        &[".googlevideo.com", "sn-", "r"],
    ),
    (r"(?i)abc", &[]),
    (r"ab(?i:CD)ef", &["ab", "ef"]),
    (r"(abc)?x", &["x"]),
    (r"(abc)*x", &["x"]),
    (r"x{0,3}yy", &["yy"]),
    (r"(ab)+c{2}", &["ab", "c"]),
    (r"abc|abd", &["ab"]),
    (r"\Qa.b\E", &["a.b"]),
    (r"a\x{FFFD}b", &[]),
    (r"^[^.]+$", &[]),
];

#[test]
fn regex_required_literals() {
    for (pattern, literals) in LITERAL_CASES {
        let m = RegexMatcher::new(pattern).unwrap();
        assert_eq!(m.literals(), *literals, "{pattern}");
    }
}

struct TailCase {
    pattern: &'static str,
    guard: bool,
    matches: &'static [&'static str], // inputs the pattern matches
    reject: &'static [&'static str],  // inputs the tail guard alone rejects
}

const TAIL_CASES: &[TailCase] = &[
    TailCase {
        pattern: r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$",
        guard: true,
        matches: &["a", "localhost", "x-1"],
        reject: &["www.example.com", "localhost.", "LOCALHOST", "a b"],
    },
    TailCase {
        pattern: r"(^|\.)[a-z][1-9][0-9][a-z]\.com$",
        guard: true,
        matches: &["a12b.com", "x.q10z.com"],
        reject: &["google.com", "a12b.co", "a12b.com.", "ab12.com"],
    },
    TailCase {
        pattern: r"^hses[1-7]?\.akamaized\.net$",
        guard: true,
        matches: &["hses.akamaized.net", "hses3.akamaized.net"],
        reject: &["xhses.akamaized.net", "www.hses.akamaized.net"],
    },
    TailCase {
        pattern: r"(?i)k\.net$",
        guard: true,
        matches: &["k.net", "K.NET", "\u{212a}.net"],
        reject: &["x.net", "k.nex"],
    },
    TailCase {
        pattern: r"[^.]+\.cn$",
        guard: true,
        matches: &["a.cn", "\u{fffd}.cn", "\u{4e2d}.cn"],
        reject: &["a.cnn", "a.c"],
    },
    TailCase {
        pattern: r"\x{FFFD}$",
        guard: true,
        matches: &["\u{fffd}", "a\u{fffd}"],
        reject: &["a", "\u{fffd}."],
    },
    TailCase {
        pattern: r"^.\.cn$",
        guard: true,
        matches: &["a.cn", "\u{4e2d}.cn", "\u{fffd}.cn"],
        reject: &["ab.cn"],
    },
    TailCase {
        pattern: r"^$",
        guard: true,
        matches: &[""],
        reject: &["a"],
    },
    TailCase {
        pattern: r"(^|\.)youyuapi\..+$",
        guard: false,
        matches: &["youyuapi.com"],
        reject: &[],
    },
    TailCase {
        pattern: r"abc",
        guard: false,
        matches: &["abc", "xabcx"],
        reject: &[],
    },
    TailCase {
        pattern: r"^ab",
        guard: false,
        matches: &["ab", "abc"],
        reject: &[],
    },
    TailCase {
        pattern: r"a$|b",
        guard: false,
        matches: &["a", "bx"],
        reject: &[],
    },
    TailCase {
        pattern: r"(?m)a$",
        guard: false,
        matches: &["a", "a\nb"],
        reject: &[],
    },
];

#[test]
fn regex_tail_guard() {
    for case in TAIL_CASES {
        let m = RegexMatcher::new(case.pattern).unwrap();
        assert_eq!(m.has_tail_guard(), case.guard, "{}", case.pattern);
        for s in case.matches {
            assert!(
                m.raw_is_match(s) && m.is_match(s),
                "{}: {s:?} does not match",
                case.pattern
            );
        }
        for s in case.reject {
            assert!(
                !m.raw_is_match(s) && !m.may_match(s),
                "{}: {s:?} passes the guard",
                case.pattern
            );
        }
    }
    // Over tailBudget: nested repeats lose the guard.
    let pattern = format!(
        "{}{}\\.com$",
        "(?:abcdefgh(?:a".repeat(20),
        ")*)*".repeat(20)
    );
    let m = RegexMatcher::new(&pattern).unwrap();
    assert!(!m.has_tail_guard(), "over-budget pattern kept its guard");
    for s in [".com", "abcdefgha.com"] {
        assert!(m.raw_is_match(s) && m.is_match(s), "{s:?} should match");
    }
}

/// A long but non-recursive pattern keeps its guard. Only nested repeats
/// are charged against tailBudget, so a flat alternation of many names,
/// however large, is walked once and guarded.
#[test]
fn regex_tail_guard_flat_alternation() {
    let mut pattern = String::from("(?:");
    for i in 0..20000 {
        if i > 0 {
            pattern.push('|');
        }
        pattern.push_str(&format!("name{i}"));
    }
    pattern.push_str(r")\.example\.com$");
    let m = RegexMatcher::new(&pattern).unwrap();
    assert!(
        m.has_tail_guard(),
        "flat alternation of 20000 names lost its guard"
    );
    for s in [
        "name0.example.com",
        "name19999.example.com",
        "x.name12345.example.com",
    ] {
        assert!(m.raw_is_match(s) && m.is_match(s), "{s:?} should match");
    }
    for s in [
        "name0.example.org",
        "name0.example.com.",
        "name0.example.con",
        "google.com",
    ] {
        assert!(!m.raw_is_match(s), "test bug: {s:?} matches the pattern");
        assert!(!m.may_match(s), "{s:?} should be rejected by the guard");
    }
}

// Deterministic counterpart of Go FuzzRegexMatcher over its seed corpus:
// for every seed pattern/input pair, strings sampled from the pattern
// (sampleMatch) and mutations must give the same result through the
// prefilter as through the bare regex.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// sample_match appends a string that hir matches, assertions aside,
/// unless it runs out of budget, which it spends one per call so that
/// nested repeats stay cheap.
fn sample_match(out: &mut String, hir: &Hir, rng: &mut Rng, budget: &mut i32) {
    if *budget <= 0 {
        return;
    }
    *budget -= 1;
    match hir.kind() {
        HirKind::Literal(literal) => {
            if let Ok(s) = std::str::from_utf8(&literal.0) {
                out.push_str(s);
            }
        }
        HirKind::Class(Class::Unicode(class)) => {
            let ranges = class.ranges();
            if !ranges.is_empty() {
                let range = &ranges[rng.below(ranges.len())];
                let span = (range.end() as u32 - range.start() as u32 + 1).min(300);
                if let Some(c) =
                    char::from_u32(range.start() as u32 + rng.below(span as usize) as u32)
                {
                    out.push(c);
                }
            }
        }
        HirKind::Class(Class::Bytes(class)) => {
            let ranges = class.ranges();
            if !ranges.is_empty() {
                let range = &ranges[rng.below(ranges.len())];
                let span = ((range.end() - range.start()) as usize + 1).min(300);
                out.push((range.start() as usize + rng.below(span)) as u8 as char);
            }
        }
        HirKind::Capture(capture) => sample_match(out, &capture.sub, rng, budget),
        HirKind::Concat(subs) => {
            for sub in subs {
                sample_match(out, sub, rng, budget);
            }
        }
        HirKind::Alternation(subs) => {
            if !subs.is_empty() {
                sample_match(out, &subs[rng.below(subs.len())], rng, budget);
            }
        }
        HirKind::Repetition(rep) => {
            let lo = rep.min;
            let hi = rep.max.map_or(lo + 3, |max| (lo + 3).min(max));
            let count = lo + rng.below((hi - lo + 1) as usize) as u32;
            for _ in 0..count {
                sample_match(out, &rep.sub, rng, budget);
            }
        }
        HirKind::Empty | HirKind::Look(_) => {}
    }
}

#[test]
fn fuzz_regex_matcher_seed_corpus() {
    let inputs = [
        "",
        "x",
        "yy",
        "abd",
        "ccc",
        "ABC",
        "abCDef",
        "abcdef",
        "abababcc",
        "a.b",
        "a\u{fffd}b",
        "www.91porn.com",
        "ns1.awsdns-cn-01.top",
        "r1---sn-2x3abcde.googlevideo.com",
    ];
    let mut seeds: Vec<(&str, &str)> = Vec::new();
    for (pattern, _) in LITERAL_CASES {
        for s in inputs {
            seeds.push((pattern, s));
        }
    }
    for case in TAIL_CASES {
        for s in case.matches.iter().chain(case.reject) {
            seeds.push((case.pattern, s));
        }
    }
    for (pattern, s) in seeds {
        let m = RegexMatcher::new(pattern).unwrap();
        let check = |input: &str| {
            assert_eq!(
                m.is_match(input),
                m.raw_is_match(input),
                "pattern {pattern:?}, input {input:?}"
            );
        };
        check(s);
        // Random inputs seldom match, so also try strings built from the
        // pattern. \Q quoting is translated before parsing, like the
        // matcher itself.
        let translated = super::matchers::translate_quoted(pattern);
        let Ok(hir) = regex_syntax::Parser::new().parse(&translated) else {
            continue;
        };
        let mut rng = Rng(fnv1a(s.as_bytes()));
        for _ in 0..8 {
            let mut sample = String::new();
            let mut budget = 256;
            sample_match(&mut sample, &hir, &mut rng, &mut budget);
            check(&sample);
            check(&format!("{s}{sample}"));
            let sample_chars: Vec<char> = sample.chars().collect();
            let s_chars: Vec<char> = s.chars().collect();
            if !sample_chars.is_empty() && !s_chars.is_empty() {
                let i = rng.below(sample_chars.len());
                let mut mutated: String = sample_chars[..i].iter().collect();
                mutated.push(s_chars[0]);
                mutated.extend(&sample_chars[i + 1..]);
                check(&mutated);
            }
        }
    }
}

/// Interop: run testing/interop/strmatcher/regex.go built from the Go
/// baseline; it prints Match results for the same pattern/input matrix
/// through strmatcher.Regex.New, compared here against RegexMatcher.
#[test]
#[ignore = "needs Go interop driver via XRAY_STRMATCHER188_GO"]
fn regex_matcher_interop_go() {
    let driver = std::env::var("XRAY_STRMATCHER188_GO").unwrap();
    let output = std::process::Command::new(driver).output().unwrap();
    assert!(output.status.success(), "driver failed: {output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut checked = 0;
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let pattern_idx: usize = parts.next().unwrap().parse().unwrap();
        let input_idx: usize = parts.next().unwrap().parse().unwrap();
        let want = parts.next().unwrap() == "1";
        let m = RegexMatcher::new(INTEROP_PATTERNS[pattern_idx]).unwrap();
        assert_eq!(
            m.is_match(INTEROP_INPUTS[input_idx]),
            want,
            "pattern {:?} input {:?}",
            INTEROP_PATTERNS[pattern_idx],
            INTEROP_INPUTS[input_idx]
        );
        checked += 1;
    }
    assert_eq!(checked, INTEROP_PATTERNS.len() * INTEROP_INPUTS.len());
}

// Shared with testing/interop/strmatcher/regex.go; keep both in sync.
const INTEROP_PATTERNS: &[&str] = &[
    r"(^|\.)91porn\.(best|com)$",
    r".+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$",
    r"^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$",
    r"(?i)abc",
    r"ab(?i:CD)ef",
    r"(abc)?x",
    r"abc|abd",
    r"\Qa.b\E",
    r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$",
    r"(?i)k\.net$",
    r"[^.]+\.cn$",
    r"^$",
    r"(^|\.)youyuapi\..+$",
    r"abc",
    r"(?m)a$",
    r"^[^.]*$",
];

const INTEROP_INPUTS: &[&str] = &[
    "",
    "x",
    "www.91porn.com",
    "91porn.com",
    "ns1.awsdns-cn-01.top",
    "r1---sn-2x3abcde.googlevideo.com",
    "ABC",
    "abCDef",
    "abcdef",
    "a.b",
    "localhost",
    "www.example.com",
    "k.net",
    "K.NET",
    "\u{212a}.net",
    "a.cn",
    "youyuapi.com",
    "xabcx",
    "a\nb",
    "0.example.com",
];
