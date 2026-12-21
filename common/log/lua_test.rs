//! Mirrors Go `common/log/lua_test.go`: `TestLuaLog` (source prefixes,
//! argument rendering, native errors, `__tostring`, hook identity),
//! `TestLuaLogSeverity` (filtered calls never format their arguments)
//! and the `BenchmarkLuaLog` / `BenchmarkLuaLogFiltered` argument shapes
//! as correctness loops. The handler is process-global, as in Go, so
//! each scenario retries while a parallel test holds the handler and
//! only its own messages are asserted.
use super::{GeneralMessage, Handler, Message, Severity, lua, register_handler};
use crate::common::{errors::Error, lua::utils::NativeError};
use mlua::Lua;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Capture {
    messages: Mutex<Vec<(Severity, String)>>,
    level: Option<Severity>,
}

impl Capture {
    fn new(level: Option<Severity>) -> Arc<Self> {
        Arc::new(Self {
            messages: Mutex::new(Vec::new()),
            level,
        })
    }
    fn install(self: &Arc<Self>) {
        register_handler(self.clone());
    }
    fn taken(&self) -> Vec<(Severity, String)> {
        self.messages.lock().unwrap().clone()
    }
}

impl Handler for Capture {
    fn handle(&self, msg: &dyn Message) {
        if let Some(general) = msg.as_any().downcast_ref::<GeneralMessage>() {
            self.messages
                .lock()
                .unwrap()
                .push((general.severity, general.to_log_string()));
        }
    }
    fn severity(&self) -> Option<Severity> {
        self.level
    }
}

fn lua_state() -> Lua {
    let lua = Lua::new();
    let modules = lua.create_table().unwrap();
    lua::register(&lua, &modules, "<string>").unwrap();
    let registry = modules.clone();
    lua.globals()
        .set(
            "require",
            lua.create_function(move |_, key: String| registry.get::<mlua::Table>(key.as_str()))
                .unwrap(),
        )
        .unwrap();
    lua
}

const LOGGING: &str = r##"
local log = require("xray.log")
assert(log == require("xray.log"))
log.Debug("query: ", "example.com")
log.Info("count=", 42, ", enabled=", true, ", value=", nil)
log.Warning(setmetatable({}, {
    __tostring = function() return "fallback" end
}))
assert(select("#", log.Error("failed")) == 0)
log.Error("DNS failed: ", nativeError)
log.Warning(nativeError)
local ok, err = pcall(function() error("Lua failure", 0) end)
assert(not ok)
log.Error(err)
local calls = 0
local custom = setmetatable({}, {
    __tostring = function() calls = calls + 1; return "custom" end
})
log.Info(custom, custom)
assert(calls == 2)
log.Info("a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l")
log.Info()
function logHook()
    log.Info("hook")
end
"##;

#[test]
fn lua_log() {
    let want: Vec<(Severity, String)> = [
        (Severity::Debug, "[Debug] logging.lua: query: example.com"),
        (
            Severity::Info,
            "[Info] logging.lua: count=42, enabled=true, value=nil",
        ),
        (Severity::Warning, "[Warning] logging.lua: fallback"),
        (Severity::Error, "[Error] logging.lua: failed"),
        (
            Severity::Error,
            "[Error] logging.lua: DNS failed: lookup failed: upstream timeout",
        ),
        (
            Severity::Warning,
            "[Warning] logging.lua: lookup failed: upstream timeout",
        ),
        (Severity::Error, "[Error] logging.lua: Lua failure"),
        (Severity::Info, "[Info] logging.lua: customcustom"),
        (Severity::Info, "[Info] logging.lua: abcdefghijkl"),
        (Severity::Info, "[Info] logging.lua: "),
        (Severity::Info, "[Info] logging.lua: hook"),
        (Severity::Info, "[Info] <string>: anonymous"),
        (Severity::Info, "[Info] other.lua: other"),
        (Severity::Info, "[Info] logging.lua: hook"),
        (Severity::Info, "[Info] other.lua: other again"),
    ]
    .into_iter()
    .map(|(severity, message)| (severity, message.to_string()))
    .collect();

    let mut last = Vec::new();
    for _ in 0..20 {
        let capture = Capture::new(None);
        capture.install();
        let lua = lua_state();
        lua.globals()
            .set(
                "nativeError",
                NativeError(Error::Message("lookup failed: upstream timeout".into())),
            )
            .unwrap();
        // Go loads these from files; the chunk names carry the same
        // source identity the prefix is derived from.
        // A parallel test holding the global handler at a higher
        // severity filters Info before formatting, tripping the
        // script's __tostring count assertion; retry instead of
        // failing, as in lua_log_severity below.
        if lua.load(LOGGING).set_name("@logging.lua").exec().is_err() {
            continue;
        }
        if lua
            .load(
                r#"
logHook()
require("xray.log").Info("anonymous")
"#,
            )
            .set_name("=<string>")
            .exec()
            .is_err()
        {
            continue;
        }
        if lua
            .load(
                r#"
local log = require("xray.log")
log.Info("other")
logHook()
log.Info("other again")
"#,
            )
            .set_name("@other.lua")
            .exec()
            .is_err()
        {
            continue;
        }
        last = capture
            .taken()
            .into_iter()
            .filter(|(_, message)| {
                message.contains("logging.lua:")
                    || message.contains("other.lua:")
                    || message.contains("<string>: anonymous")
            })
            .collect();
        if last == want {
            return;
        }
    }
    assert_eq!(last, want);
}

#[test]
fn lua_log_severity() {
    for level in [
        Severity::Unknown,
        Severity::Error,
        Severity::Warning,
        Severity::Info,
        Severity::Debug,
        Severity::Warning,
    ] {
        let want: Vec<Severity> = [
            Severity::Error,
            Severity::Warning,
            Severity::Info,
            Severity::Debug,
        ]
        .into_iter()
        .filter(|severity| severity.number() <= level.number())
        .collect();
        let script = format!(
            r##"
local log = require("xray.log")
local calls = 0
local value = setmetatable({{}}, {{
    __tostring = function() calls = calls + 1; return "message" end
}})
for _, write in ipairs({{log.Error, log.Warning, log.Info, log.Debug}}) do
    assert(select("#", write(value)) == 0)
end
return calls
"##,
        );
        let mut last = Vec::new();
        let mut passed = false;
        for _ in 0..20 {
            let capture = Capture::new(Some(level));
            capture.install();
            let lua = lua_state();
            // A parallel test holding the global handler changes the
            // effective severity; the formatting count is checked in
            // Rust so such interference retries instead of failing.
            let calls: i64 = lua.load(&script).set_name("=<string>").eval().unwrap_or(-1);
            if calls != want.len() as i64 {
                continue;
            }
            last = capture
                .taken()
                .into_iter()
                .filter(|(_, message)| message.ends_with("<string>: message"))
                .collect::<Vec<_>>();
            let severities: Vec<Severity> = last.iter().map(|(severity, _)| *severity).collect();
            if severities == want {
                passed = true;
                break;
            }
        }
        assert!(passed, "level {level}: got {last:?}, want {want:?}");
    }
}

/// Go `BenchmarkLuaLog` (handler at Debug) and
/// `BenchmarkLuaLogFiltered` (handler at Warning, so `Info` calls are
/// filtered before formatting): each argument shape looped, with the
/// delivered count asserted.
#[test]
fn benchmark_lua_log() {
    for (level, delivered) in [(Severity::Debug, 100), (Severity::Warning, 0)] {
        for (name, arguments, rendered) in [
            (
                "strings",
                r#""query: ", "example.com""#,
                "query: example.com",
            ),
            (
                "mixed",
                r#""count=", 42, ", enabled=", true, ", value=", nil"#,
                "count=42, enabled=true, value=nil",
            ),
            (
                "many_arguments",
                r#""a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l""#,
                "abcdefghijkl",
            ),
            ("tostring", "custom", "custom"),
        ] {
            let want = format!("[Info] benchmark.lua: {rendered}");
            let mut count = usize::MAX;
            for _ in 0..20 {
                let capture = Capture::new(Some(level));
                capture.install();
                let lua = lua_state();
                lua.load(
                    r#"custom = setmetatable({}, {__tostring = function() return "custom" end})"#,
                )
                .exec()
                .unwrap();
                lua.load(format!(
                    "local log = require(\"xray.log\")\nfunction benchmarkLog() log.Info({arguments}) end"
                ))
                .set_name("@benchmark.lua")
                .exec()
                .unwrap();
                let benchmark: mlua::Function = lua.globals().get("benchmarkLog").unwrap();
                for _ in 0..100 {
                    benchmark.call::<()>(()).unwrap();
                }
                count = capture
                    .taken()
                    .into_iter()
                    .filter(|(_, message)| *message == want)
                    .count();
                if count == delivered {
                    break;
                }
            }
            assert_eq!(count, delivered, "{name} at {level}");
        }
    }
}
