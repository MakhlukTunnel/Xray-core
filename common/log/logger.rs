use super::log::{Handler, LogLevel, Message, register_handler};
use super::log_pb::Severity;
use crate::common::platform;
use std::fs::OpenOptions;
use std::io::Write as IoWrite;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Go `log.Ldate|log.Ltime|log.Lmicroseconds` prefix in local time:
/// `2006/01/02 15:04:05.000000`.
pub fn log_timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let micros = now.subsec_micros();
    let (year, month, day, hour, min, sec) = local_civil(secs);
    format!("{year:04}/{month:02}/{day:02} {hour:02}:{min:02}:{sec:02}.{micros:06}")
}

fn local_civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    utc_civil(secs + local_offset_seconds(secs))
}

/// Local UTC offset at `secs`, resolved like Go's time.Local:
/// $TZ zone name/path under the system zoneinfo database, else
/// /etc/localtime (TZif). POSIX TZ rules without a zone file use
/// their standard offset (DST rules are not evaluated). The zone
/// is parsed once and cached, like Go.
fn local_offset_seconds(secs: i64) -> i64 {
    use std::sync::OnceLock;
    static ZONE: OnceLock<Vec<(i64, i64)>> = OnceLock::new();
    let transitions = ZONE.get_or_init(load_local_zone);
    let mut offset = transitions.first().map_or(0, |(_, offset)| *offset);
    for (transition, candidate) in transitions {
        if secs >= *transition {
            offset = *candidate;
        } else {
            break;
        }
    }
    offset
}

fn load_local_zone() -> Vec<(i64, i64)> {
    let tz = std::env::var("TZ").unwrap_or_default();
    let tz = tz.trim().trim_start_matches(':');
    if !tz.is_empty() {
        let candidates = [
            tz.to_string(),
            format!("/usr/share/zoneinfo/{tz}"),
            format!("/usr/share/lib/zoneinfo/{tz}"),
            format!("/usr/lib/locale/TZ/{tz}"),
        ];
        for candidate in candidates {
            if let Ok(data) = std::fs::read(&candidate)
                && let Some(zone) = parse_tzif(&data)
            {
                return zone;
            }
        }
        if let Some(offset) = parse_posix_tz_offset(tz) {
            return vec![(i64::MIN, offset)];
        }
        return vec![(i64::MIN, 0)];
    }
    if let Ok(data) = std::fs::read("/etc/localtime")
        && let Some(zone) = parse_tzif(&data)
    {
        return zone;
    }
    vec![(i64::MIN, 0)]
}

/// TZif (RFC 8536) transitions as (unix time, gmtoff seconds),
/// starting with the offset in effect before the first transition.
fn parse_tzif(data: &[u8]) -> Option<Vec<(i64, i64)>> {
    fn be32(data: &[u8], offset: usize) -> Option<u32> {
        Some(u32::from_be_bytes(
            data.get(offset..offset + 4)?.try_into().ok()?,
        ))
    }
    if data.get(..4)? != b"TZif" {
        return None;
    }
    let version = *data.get(4)?;
    let counts = |base: usize| -> Option<[usize; 6]> {
        let mut out = [0usize; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = be32(data, base + 20 + i * 4)? as usize;
        }
        Some(out)
    };
    // isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt
    let v1 = counts(0)?;
    let v1_len = 44 + v1[3] * 5 + v1[4] * 6 + v1[5] + v1[2] * 8 + v1[1] + v1[0];
    let (base, counts, wide) = if version >= b'2' && data.len() > v1_len {
        (v1_len, counts(v1_len)?, true)
    } else {
        (0, v1, false)
    };
    let timecnt = counts[3];
    let typecnt = counts[4];
    if typecnt == 0 {
        return None;
    }
    let mut pos = base + 44;
    let mut times = Vec::with_capacity(timecnt);
    for _ in 0..timecnt {
        if wide {
            times.push(i64::from_be_bytes(data.get(pos..pos + 8)?.try_into().ok()?));
            pos += 8;
        } else {
            times.push(be32(data, pos)? as i32 as i64);
            pos += 4;
        }
    }
    let indices = data.get(pos..pos + timecnt)?;
    pos += timecnt;
    let mut offsets = Vec::with_capacity(typecnt);
    let mut isdst = Vec::with_capacity(typecnt);
    for _ in 0..typecnt {
        offsets.push(be32(data, pos)? as i32 as i64);
        isdst.push(*data.get(pos + 4)?);
        pos += 6;
    }
    // Before the first transition Go/tzcode use the first standard
    // (non-DST) type, or the first type.
    let initial = isdst
        .iter()
        .position(|dst| *dst == 0)
        .map_or(offsets[0], |idx| offsets[idx]);
    let mut zone = vec![(i64::MIN, initial)];
    for (time, index) in times.into_iter().zip(indices) {
        zone.push((time, *offsets.get(*index as usize)?));
    }
    Some(zone)
}

/// POSIX TZ standard offset: `WIB-7`, `EST5`, `<+07>-7` (sign is
/// inverted versus UTC offset). DST suffixes are ignored.
fn parse_posix_tz_offset(tz: &str) -> Option<i64> {
    let rest = if let Some(stripped) = tz.strip_prefix('<') {
        stripped.split_once('>')?.1
    } else {
        tz.trim_start_matches(|c: char| c.is_ascii_alphabetic())
    };
    let (sign, rest) = match rest.strip_prefix('-') {
        Some(rest) => (1i64, rest),
        None => (-1i64, rest.strip_prefix('+').unwrap_or(rest)),
    };
    let mut parts = rest.split(':');
    let hours: i64 = parts.next()?.parse().ok()?;
    let mins: i64 = parts
        .next()
        .map_or(Ok(0), |p| {
            p.trim_end_matches(|c: char| c.is_ascii_alphabetic())
                .parse()
        })
        .ok()?;
    let secs: i64 = parts
        .next()
        .map_or(Ok(0), |p| {
            p.trim_end_matches(|c: char| c.is_ascii_alphabetic())
                .parse()
        })
        .ok()?;
    Some(sign * (hours * 3600 + mins * 60 + secs))
}

fn utc_civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (
        if m <= 2 { y + 1 } else { y },
        m,
        d,
        (tod / 3600) as u32,
        ((tod % 3600) / 60) as u32,
        (tod % 60) as u32,
    )
}

pub trait Writer: Send + Sync {
    fn write_str(&mut self, s: &str) -> std::io::Result<()>;
    fn close(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub type WriterCreator = Arc<dyn Fn() -> Option<Box<dyn Writer>> + Send + Sync>;

struct StdoutWriter;
impl Writer for StdoutWriter {
    fn write_str(&mut self, s: &str) -> std::io::Result<()> {
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        handle.write_all(format!("{} {}", log_timestamp(), s).as_bytes())?;
        handle.flush()
    }
}

struct StderrWriter;
impl Writer for StderrWriter {
    fn write_str(&mut self, s: &str) -> std::io::Result<()> {
        let stderr = std::io::stderr();
        let mut handle = stderr.lock();
        handle.write_all(format!("{} {}", log_timestamp(), s).as_bytes())?;
        handle.flush()
    }
}

struct FileWriter {
    file: std::fs::File,
}
impl Writer for FileWriter {
    fn write_str(&mut self, s: &str) -> std::io::Result<()> {
        self.file
            .write_all(format!("{} {}", log_timestamp(), s).as_bytes())?;
        self.file.flush()
    }
    fn close(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

pub fn create_stdout_log_writer() -> WriterCreator {
    Arc::new(|| Some(Box::new(StdoutWriter)))
}

pub fn create_stderr_log_writer() -> WriterCreator {
    Arc::new(|| Some(Box::new(StderrWriter)))
}

fn open_log_file(path: &str) -> std::io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

pub fn create_file_log_writer(path: &str) -> std::io::Result<WriterCreator> {
    let _ = open_log_file(path)?;
    let path_buf = path.to_string();
    Ok(Arc::new(move || {
        open_log_file(&path_buf)
            .ok()
            .map(|f| Box::new(FileWriter { file: f }) as Box<dyn Writer>)
    }))
}

pub struct GeneralLogger {
    sender: SyncSender<String>,
    done: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl GeneralLogger {
    pub fn new(creator: WriterCreator) -> Arc<Self> {
        let (tx, rx) = sync_channel::<String>(128);
        let done = Arc::new(AtomicBool::new(false));
        let done_clone = done.clone();
        let worker = thread::spawn(move || {
            let Some(mut writer) = creator() else { return };
            let rx: Receiver<String> = rx;
            let sep = platform::line_separator();
            loop {
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(msg) => {
                        let _ = writer.write_str(&format!("{}{}", msg, sep));
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                        if done_clone.load(Ordering::SeqCst) =>
                    {
                        while let Ok(msg) = rx.try_recv() {
                            let _ = writer.write_str(&format!("{}{}", msg, sep));
                        }
                        break;
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            let _ = writer.close();
        });
        Arc::new(Self {
            sender: tx,
            done,
            worker: Mutex::new(Some(worker)),
        })
    }
    pub fn close(&self) {
        self.done.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.worker.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

impl Handler for GeneralLogger {
    fn handle(&self, msg: &dyn Message) {
        let _ = self.sender.try_send(msg.to_log_string());
    }
}

impl Drop for GeneralLogger {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn new_logger(creator: WriterCreator) -> Arc<GeneralLogger> {
    GeneralLogger::new(creator)
}

pub struct SeverityLogger {
    inner: Arc<GeneralLogger>,
    log_level: Severity,
}

impl SeverityLogger {
    pub fn new(inner: Arc<GeneralLogger>, log_level: Severity) -> Self {
        Self { inner, log_level }
    }
}

impl Handler for SeverityLogger {
    fn severity(&self) -> Option<Severity> {
        Some(self.log_level)
    }
    fn handle(&self, msg: &dyn Message) {
        if let Some(sev) = msg.severity() {
            if sev.number() <= self.log_level.number() {
                self.inner.handle(msg);
            }
        } else {
            self.inner.handle(msg);
        }
    }
}

pub fn replace_with_severity_logger(severity: Severity) {
    let general = new_logger(create_stdout_log_writer());
    let severity_logger = SeverityLogger::new(general, severity);
    register_handler(Arc::new(severity_logger));
}

pub struct Logger {
    level: AtomicUsize,
}

impl Logger {
    pub fn new(level: LogLevel) -> Self {
        Self {
            level: AtomicUsize::new(level.number() as usize),
        }
    }
    pub fn set_level(&self, level: LogLevel) {
        self.level.store(level.number() as usize, Ordering::SeqCst);
    }
    pub fn is_enabled(&self, level: LogLevel) -> bool {
        (level.number() as usize) <= self.level.load(Ordering::Relaxed)
    }
    pub fn log(&self, level: LogLevel, msg: &str) {
        if self.is_enabled(level) {
            println!("{} [{}] {}", log_timestamp(), level.as_str(), msg);
        }
    }
}
