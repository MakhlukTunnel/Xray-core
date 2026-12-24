pub const VERSION: &str = "26.12.22";

pub fn version() -> &'static str {
    VERSION
}

/// Port of Go `printVersion`: the core version statement, one line
/// per entry.
pub fn print_version_lines() {
    for line in crate::core::version_statement() {
        println!("{line}");
    }
}

pub fn print_version() -> String {
    crate::core::version_statement().join("\n")
}
