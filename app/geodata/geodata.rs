//! Mirrors Go app/geodata/geodata.go: the scheduled asset reload
//! feature. Construction validates like Go `New` (empty cron means a
//! no-op instance), the cron schedule follows robfig/cron
//! ParseStandard in local time, and each fire downloads (when assets
//! are configured), swaps, and reloads the geodata registries with
//! rollback on reload failure.

use super::download::{AssetResolver, Downloader, clean, swap_all};
use super::{Asset, Config};
use crate::common::errors::{Error, Result, log_error_inner, log_info};
use crate::common::platform::filesystem::resolve_asset;
use crate::features::feature::Feature;
use crate::features::routing::Dispatcher;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct Instance {
    assets: Vec<Asset>,
    downloader: Option<Downloader>,
    schedule: Option<Schedule>,
    tz: Tz,
    reload_fn: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    running: bool,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    done: Option<std::sync::mpsc::Receiver<()>>,
}

impl Instance {
    /// Go New(ctx, config): the dispatcher feature is required only
    /// when assets are configured.
    pub fn new(config: &Config, dispatcher: Option<Arc<dyn Dispatcher>>) -> Result<Arc<Self>> {
        Self::with_parts(
            config,
            dispatcher,
            Arc::new(|file| resolve_asset(file)),
            None,
            None,
        )
    }

    pub(crate) fn with_parts(
        config: &Config,
        dispatcher: Option<Arc<dyn Dispatcher>>,
        resolve: AssetResolver,
        downloader: Option<Downloader>,
        reload_fn: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    ) -> Result<Arc<Self>> {
        if config.cron.is_empty() {
            return Ok(Arc::new(Self {
                assets: Vec::new(),
                downloader: None,
                schedule: None,
                tz: Tz::Utc,
                reload_fn: Arc::new(reload),
                state: Mutex::default(),
            }));
        }
        if config.assets.len() > 100 {
            return Err(Error::Message("geodata supports at most 100 assets".into()));
        }
        for asset in &config.assets {
            if !std::path::Path::new(&asset.file)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("dat"))
            {
                return Err(Error::Message(
                    "geodata asset file extension must be .dat".into(),
                ));
            }
            resolve(&asset.file).map_err(|err| {
                Error::Message(format!(
                    "invalid geodata asset file: {} > {err}",
                    asset.file
                ))
            })?;
        }
        let schedule = Schedule::parse_standard(&config.cron)
            .map_err(|err| Error::Message(format!("invalid geodata cron > {err}")))?;
        if let Schedule::Every(delay) = schedule
            && delay < Duration::from_secs(60)
        {
            return Err(Error::Message(
                "geodata cron interval must be at least 1 minute".into(),
            ));
        }

        let downloader = if config.assets.is_empty() {
            None
        } else if let Some(downloader) = downloader {
            Some(downloader)
        } else {
            let dispatcher = dispatcher.ok_or_else(|| {
                Error::Message(
                    "failed to get dispatcher for geodata downloader > \
                     missing required feature: dispatcher"
                        .into(),
                )
            })?;
            Some(Downloader::new(dispatcher, config.outbound.clone()))
        };

        log_info(format!(
            "scheduled geodata reload with cron: {}",
            config.cron
        ));
        Ok(Arc::new(Self {
            assets: config.assets.clone(),
            downloader,
            schedule: Some(schedule),
            tz: Tz::local(),
            reload_fn: reload_fn.unwrap_or_else(|| Arc::new(reload)),
            state: Mutex::default(),
        }))
    }

    /// Go execute: one scheduled reload, errors logged not returned.
    pub(crate) async fn execute(&self) {
        let result = if self.downloader.is_some() {
            self.reload_with_update().await
        } else {
            (self.reload_fn)()
        };
        if let Err(err) = result {
            log_error_inner(err, "scheduled geodata reload failed");
        }
    }

    async fn reload_with_update(&self) -> Result<()> {
        let downloader = self.downloader.as_ref().expect("checked by caller");
        let staged = downloader.download(&self.assets).await?;
        let result = async {
            let tx = swap_all(&staged)?;
            if let Err(err) = (self.reload_fn)() {
                log_error_inner(
                    &err,
                    "failed to reload geodata after downloading assets, rolling back",
                );
                let rollback = tx.rollback();
                return Err(match rollback {
                    Some(rollback) => {
                        crate::common::errors::combine(vec![Some(err), Some(rollback)])
                            .map(Error::Multi)
                            .unwrap()
                    }
                    None => err,
                });
            }
            tx.commit()
        }
        .await;
        clean(&staged);
        result
    }

    /// Go Start: idempotent, starts the cron tasker.
    pub fn start(self: &Arc<Self>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.running {
            return;
        }
        state.running = true;
        let Some(schedule) = self.schedule.clone() else {
            return;
        };
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        state.stop = Some(stop_tx);
        state.done = Some(done_rx);
        let instance = self.clone();
        tokio::spawn(async move {
            let _done = done_tx;
            let mut next = schedule.next_after(now_unix(), &instance.tz);
            loop {
                let Some(fire) = next else {
                    // robfig: a schedule with no next time never fires.
                    let _ = (&mut stop_rx).await;
                    break;
                };
                let wait = Duration::from_secs((fire - now_unix()).max(0) as u64);
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = &mut stop_rx => break,
                }
                instance.execute().await;
                // SkipIfStillRunning: ticks missed while executing are
                // skipped, the schedule stays anchored to fire times.
                let now = now_unix();
                let mut following = schedule.next_after(fire, &instance.tz);
                while following.is_some_and(|candidate| candidate <= now) {
                    following = schedule.next_after(following.unwrap(), &instance.tz);
                }
                next = following;
            }
        });
    }

    /// Go Close: idempotent, blocks until the tasker stops (a running
    /// reload finishes first).
    pub fn close(&self) {
        let (stop, done) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !state.running {
                return;
            }
            state.running = false;
            (state.stop.take(), state.done.take())
        };
        if let Some(stop) = stop {
            let _ = stop.send(());
        }
        if let Some(done) = done {
            // Go blocks on the cron tasker; on a current-thread tokio
            // runtime that would deadlock the scheduler task itself,
            // so only wait when another thread can run it.
            let current_thread = tokio::runtime::Handle::try_current().is_ok_and(|handle| {
                handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread
            });
            if !current_thread {
                let _ = done.recv();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        schedule: Schedule,
        reload_fn: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self {
            assets: Vec::new(),
            downloader: None,
            schedule: Some(schedule),
            tz: Tz::Utc,
            reload_fn,
            state: Mutex::default(),
        })
    }

    pub fn is_running(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).running
    }
}

impl Feature for Instance {
    fn feature_type(&self) -> &'static str {
        crate::features::feature::TYPE_GEODATA
    }
}

fn reload() -> Result<()> {
    let ip = crate::common::geodata::ip_registry::IP_REG.reload();
    let domain = crate::common::geodata::domain_registry::DOMAIN_REG.reload();
    match crate::common::errors::combine(vec![ip.err(), domain.err()]) {
        Some(err) => Err(Error::Multi(err)),
        None => Ok(()),
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// robfig/cron ParseStandard schedules: a constant delay (`@every`)
/// or a five-field spec (minute hour day-of-month month day-of-week).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Schedule {
    Every(Duration),
    Spec {
        minute: u64,
        hour: u64,
        dom: u64,
        month: u64,
        dow: u64,
    },
}

const STAR_BIT: u64 = 1 << 63;

impl Schedule {
    pub(crate) fn parse_standard(spec: &str) -> std::result::Result<Self, String> {
        let spec = spec.trim();
        let spec = match spec {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            _ => spec,
        };
        if let Some(rest) = spec.strip_prefix("@every ") {
            let delay = parse_go_duration(rest.trim())
                .map_err(|_| format!("failed to parse duration {rest:?}"))?;
            // robfig ConstantDelaySchedule: minimum one second,
            // truncated to whole seconds.
            let delay = delay.max(Duration::from_secs(1));
            return Ok(Schedule::Every(Duration::from_secs(delay.as_secs())));
        }
        if spec.starts_with('@') {
            return Err(format!("unrecognized descriptor: {spec}"));
        }
        let fields: Vec<&str> = spec.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(format!(
                "expected exactly 5 fields, found {}: [{spec}]",
                fields.len()
            ));
        }
        const MONTHS: [&str; 12] = [
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ];
        const DOWS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
        let bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 6)];
        let mut bits = [0u64; 5];
        for (i, field) in fields.iter().enumerate() {
            let names: &[&str] = match i {
                3 => &MONTHS,
                4 => &DOWS,
                _ => &[],
            };
            bits[i] = parse_cron_field(field, bounds[i].0, bounds[i].1, names)?;
        }
        Ok(Schedule::Spec {
            minute: bits[0],
            hour: bits[1],
            dom: bits[2],
            month: bits[3],
            dow: bits[4],
        })
    }

    /// Next fire time strictly after `unix` (whole seconds), or None
    /// when nothing matches within five years (robfig returns the
    /// zero time).
    pub(crate) fn next_after(&self, unix: i64, tz: &Tz) -> Option<i64> {
        match self {
            Schedule::Every(delay) => Some(unix + delay.as_secs() as i64),
            Schedule::Spec {
                minute,
                hour,
                dom,
                month,
                dow,
            } => {
                let mut candidate = unix - unix.rem_euclid(60) + 60;
                let limit = candidate + 5 * 366 * 86_400;
                while candidate <= limit {
                    let local = candidate + tz.offset_at(candidate);
                    let (year, mon, day, hh, mm, weekday) = breakdown(local);
                    let _ = year;
                    if month & (1u64 << mon) != 0
                        && hour & (1u64 << hh) != 0
                        && minute & (1u64 << mm) != 0
                    {
                        let dom_match = dom & (1u64 << day) != 0;
                        let dow_match = dow & (1u64 << weekday) != 0;
                        // robfig: when either day field is a star, both
                        // must match; otherwise either may match.
                        let day_match = if dom & STAR_BIT != 0 || dow & STAR_BIT != 0 {
                            dom_match && dow_match
                        } else {
                            dom_match || dow_match
                        };
                        if day_match {
                            return Some(candidate);
                        }
                    }
                    candidate += 60;
                }
                None
            }
        }
    }
}

fn parse_cron_field(
    field: &str,
    min: i64,
    max: i64,
    names: &[&str],
) -> std::result::Result<u64, String> {
    let mut bits = 0u64;
    if field.starts_with('*') || field.starts_with('?') {
        bits |= STAR_BIT;
    }
    for part in field.split(',') {
        if part.is_empty() {
            return Err(format!("empty list element in {field:?}"));
        }
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => {
                let step: i64 = step.parse().map_err(|_| format!("invalid step {step:?}"))?;
                if step <= 0 {
                    return Err(format!("step must be positive: {step}"));
                }
                (range, step)
            }
            None => (part, 1),
        };
        let (lo, hi) = if range == "*" || range == "?" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (cron_value(a, names, min)?, cron_value(b, names, min)?)
        } else {
            let value = cron_value(range, names, min)?;
            // robfig: "N/step" means N-max/step.
            (value, if part.contains('/') { max } else { value })
        };
        if lo < min || hi > max || lo > hi {
            return Err(format!("value out of range [{min}, {max}]: {part:?}"));
        }
        let mut value = lo;
        while value <= hi {
            bits |= 1u64 << value;
            value += step;
        }
    }
    Ok(bits)
}

fn cron_value(text: &str, names: &[&str], base: i64) -> std::result::Result<i64, String> {
    if let Ok(value) = text.parse::<i64>() {
        return Ok(value);
    }
    let lower = text.to_ascii_lowercase();
    names
        .iter()
        .position(|name| *name == lower)
        .map(|position| base + position as i64)
        .ok_or_else(|| format!("invalid value {text:?}"))
}

/// Go time.ParseDuration, returning a Duration (negative rejected by
/// the caller through the minimum-interval rule, like robfig).
fn parse_go_duration(text: &str) -> std::result::Result<Duration, ()> {
    if text == "0" {
        return Ok(Duration::ZERO);
    }
    let (negative, mut rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest.is_empty() {
        return Err(());
    }
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .ok_or(())?;
        if num_len == 0 {
            return Err(());
        }
        let (num, tail) = rest.split_at(num_len);
        let value: f64 = num.parse().map_err(|_| ())?;
        let (unit, next) = ["ns", "us", "µs", "μs", "ms", "s", "m", "h"]
            .iter()
            .find_map(|unit| tail.strip_prefix(unit).map(|next| (*unit, next)))
            .ok_or(())?;
        let nanos = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            _ => 3600e9,
        };
        total += Duration::from_nanos((value * nanos) as u64);
        rest = next;
    }
    if negative {
        // robfig clamps sub-second delays to one second, which the
        // geodata minimum-interval rule then rejects.
        return Ok(Duration::ZERO);
    }
    Ok(total)
}

/// (year, month 1-12, day 1-31, hour, minute, weekday 0=Sunday) for
/// a local civil timestamp in seconds.
fn breakdown(local: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    let weekday = (days + 4).rem_euclid(7) as u32;
    (
        year,
        month,
        day,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        weekday,
    )
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// Local timezone for cron evaluation, mirroring Go time.Local:
/// TZ unset reads /etc/localtime, TZ empty or "UTC" is UTC, a zone
/// name loads zoneinfo, otherwise a POSIX TZ rule is parsed.
#[derive(Debug, Clone)]
pub(crate) enum Tz {
    Utc,
    Zone(Box<Zone>),
    Posix(Box<PosixRule>),
}

#[derive(Debug, Clone)]
pub(crate) struct Zone {
    /// (transition unix time, offset east of UTC after it), sorted.
    transitions: Vec<(i64, i64)>,
    initial_offset: i64,
    footer: Option<PosixRule>,
}

impl Tz {
    pub(crate) fn local() -> Self {
        match crate::common::platform::env_var("TZ") {
            None => Self::from_file("/etc/localtime"),
            Some(tz) if tz.is_empty() || tz == "UTC" => Tz::Utc,
            Some(tz) if tz == "Local" => Self::from_file("/etc/localtime"),
            Some(tz) => {
                if !tz.contains("..") {
                    let candidate = if tz.starts_with('/') {
                        PathBuf::from(&tz)
                    } else {
                        PathBuf::from("/usr/share/zoneinfo").join(&tz)
                    };
                    if let Ok(data) = std::fs::read(&candidate)
                        && let Some(zone) = parse_tzif(&data)
                    {
                        return Tz::Zone(Box::new(zone));
                    }
                }
                match PosixRule::parse(&tz) {
                    Some(rule) => Tz::Posix(Box::new(rule)),
                    None => Tz::Utc,
                }
            }
        }
    }

    fn from_file(path: &str) -> Self {
        match std::fs::read(path).ok().and_then(|data| parse_tzif(&data)) {
            Some(zone) => Tz::Zone(Box::new(zone)),
            None => Tz::Utc,
        }
    }

    pub(crate) fn offset_at(&self, unix: i64) -> i64 {
        match self {
            Tz::Utc => 0,
            Tz::Posix(rule) => rule.offset_at(unix),
            Tz::Zone(zone) => {
                if zone.transitions.is_empty() {
                    return zone.initial_offset;
                }
                if unix < zone.transitions[0].0 {
                    return zone.initial_offset;
                }
                let index = zone.transitions.partition_point(|(at, _)| *at <= unix);
                if index == zone.transitions.len()
                    && let Some(footer) = &zone.footer
                {
                    return footer.offset_at(unix);
                }
                zone.transitions[index - 1].1
            }
        }
    }
}

fn parse_tzif(data: &[u8]) -> Option<Zone> {
    fn counts(data: &[u8]) -> Option<[usize; 6]> {
        if data.len() < 44 || &data[0..4] != b"TZif" {
            return None;
        }
        let mut out = [0usize; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            let at = 20 + i * 4;
            *slot = u32::from_be_bytes(data[at..at + 4].try_into().ok()?) as usize;
        }
        Some(out)
    }
    fn block_len(counts: &[usize; 6], time_size: usize) -> usize {
        let [isut, isstd, leap, time, types, chars] = *counts;
        time * time_size + time + types * 6 + chars + leap * (time_size + 4) + isstd + isut
    }
    let version = *data.get(4)?;
    let first = counts(data)?;
    let (counts, offset, time_size) = if version == 0 || version == b'1' {
        (first, 44, 4)
    } else {
        let second_at = 44 + block_len(&first, 4);
        (counts(data.get(second_at..)?)?, second_at + 44, 8)
    };
    let [_, _, leap, time_count, type_count, chars] = counts;
    let mut cursor = offset;
    let mut transition_times = Vec::with_capacity(time_count);
    for _ in 0..time_count {
        let value = if time_size == 8 {
            i64::from_be_bytes(data.get(cursor..cursor + 8)?.try_into().ok()?)
        } else {
            i32::from_be_bytes(data.get(cursor..cursor + 4)?.try_into().ok()?) as i64
        };
        transition_times.push(value);
        cursor += time_size;
    }
    let type_indices = data.get(cursor..cursor + time_count)?;
    cursor += time_count;
    let mut types = Vec::with_capacity(type_count);
    for _ in 0..type_count {
        let offset = i32::from_be_bytes(data.get(cursor..cursor + 4)?.try_into().ok()?) as i64;
        let is_dst = *data.get(cursor + 4)? != 0;
        types.push((offset, is_dst));
        cursor += 6;
    }
    cursor += chars + leap * (time_size + 4) + counts[1] + counts[0];
    let initial_offset = types
        .iter()
        .find(|(_, is_dst)| !is_dst)
        .or_else(|| types.first())
        .map(|(offset, _)| *offset)
        .unwrap_or(0);
    let transitions = transition_times
        .into_iter()
        .zip(type_indices.iter())
        .filter_map(|(at, index)| types.get(*index as usize).map(|(offset, _)| (at, *offset)))
        .collect();
    let footer = data
        .get(cursor..)
        .and_then(|rest| std::str::from_utf8(rest).ok())
        .and_then(|text| text.trim_matches('\n').split('\n').next())
        .filter(|text| !text.is_empty())
        .and_then(PosixRule::parse);
    Some(Zone {
        transitions,
        initial_offset,
        footer,
    })
}

/// POSIX TZ rule: `std offset [dst [offset] [,start[/time],end[/time]]]`
/// with offsets counted west of UTC in the string.
#[derive(Debug, Clone)]
pub(crate) struct PosixRule {
    std_offset: i64,
    dst: Option<DstRule>,
}

#[derive(Debug, Clone)]
struct DstRule {
    dst_offset: i64,
    start: (RuleDay, i64),
    end: (RuleDay, i64),
}

#[derive(Debug, Clone, Copy)]
enum RuleDay {
    /// Jn: 1-365, February 29 never counted.
    Julian(u32),
    /// n: 0-365, leap day counted.
    ZeroBased(u32),
    /// Mm.w.d: month, week (5 = last), weekday 0=Sunday.
    MonthWeek { month: u32, week: u32, weekday: u32 },
}

impl PosixRule {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (std_name, rest) = parse_tz_name(text)?;
        let _ = std_name;
        let (std_west, rest) = parse_tz_offset(rest)?;
        let std_offset = -std_west;
        if rest.is_empty() {
            return Some(Self {
                std_offset,
                dst: None,
            });
        }
        let (_dst_name, rest) = parse_tz_name(rest)?;
        let (dst_offset, rest) = match parse_tz_offset(rest) {
            Some((west, rest)) => (-west, rest),
            None => (std_offset + 3600, rest),
        };
        let (start, end) = if let Some(rules) = rest.strip_prefix(',') {
            let (start, rest) = parse_rule_day(rules)?;
            let rest = rest.strip_prefix(',')?;
            let (end, rest) = parse_rule_day(rest)?;
            if !rest.is_empty() {
                return None;
            }
            (start, end)
        } else if rest.is_empty() {
            // Default rules when a DST name has none (historical US).
            (
                (
                    RuleDay::MonthWeek {
                        month: 4,
                        week: 1,
                        weekday: 0,
                    },
                    2 * 3600,
                ),
                (
                    RuleDay::MonthWeek {
                        month: 10,
                        week: 5,
                        weekday: 0,
                    },
                    2 * 3600,
                ),
            )
        } else {
            return None;
        };
        Some(Self {
            std_offset,
            dst: Some(DstRule {
                dst_offset,
                start,
                end,
            }),
        })
    }

    fn offset_at(&self, unix: i64) -> i64 {
        let Some(dst) = &self.dst else {
            return self.std_offset;
        };
        let (year, ..) = breakdown(unix + self.std_offset);
        let start = transition_instant(year, dst.start, self.std_offset);
        let end = transition_instant(year, dst.end, dst.dst_offset);
        let in_dst = if start < end {
            unix >= start && unix < end
        } else {
            unix >= start || unix < end
        };
        if in_dst {
            dst.dst_offset
        } else {
            self.std_offset
        }
    }
}

fn transition_instant(year: i64, (day, time): (RuleDay, i64), offset_before: i64) -> i64 {
    let days = match day {
        RuleDay::Julian(n) => {
            let mut days = days_from_civil(year, 1, 1) + n as i64 - 1;
            if is_leap(year) && n > 59 {
                days += 1;
            }
            days
        }
        RuleDay::ZeroBased(n) => days_from_civil(year, 1, 1) + n as i64,
        RuleDay::MonthWeek {
            month,
            week,
            weekday,
        } => {
            let first = days_from_civil(year, month, 1);
            let first_weekday = (first + 4).rem_euclid(7) as u32;
            let mut day = 1 + (weekday + 7 - first_weekday) % 7 + (week - 1) * 7;
            let month_days = days_in_month(year, month);
            if day > month_days {
                day -= 7;
            }
            days_from_civil(year, month, day)
        }
    };
    days * 86_400 + time - offset_before
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
    }
}

fn parse_tz_name(text: &str) -> Option<(&str, &str)> {
    if let Some(rest) = text.strip_prefix('<') {
        let end = rest.find('>')?;
        if end == 0 {
            return None;
        }
        return Some((&rest[..end], &rest[end + 1..]));
    }
    let len = text
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(text.len());
    if len < 3 {
        return None;
    }
    Some((&text[..len], &text[len..]))
}

/// POSIX offset: [-]hh[:mm[:ss]], counted west of UTC.
fn parse_tz_offset(text: &str) -> Option<(i64, &str)> {
    let (sign, rest) = match text.strip_prefix('-') {
        Some(rest) => (-1i64, rest),
        None => (1, text.strip_prefix('+').unwrap_or(text)),
    };
    let (hours, rest) = parse_tz_number(rest)?;
    if hours > 24 {
        return None;
    }
    let mut total = hours * 3600;
    let mut rest = rest;
    for unit in [60, 1] {
        if let Some(after) = rest.strip_prefix(':') {
            let (value, next) = parse_tz_number(after)?;
            if value > 59 {
                return None;
            }
            total += value * unit;
            rest = next;
        }
    }
    Some((sign * total, rest))
}

fn parse_tz_number(text: &str) -> Option<(i64, &str)> {
    let len = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    if len == 0 || len > 3 {
        return None;
    }
    Some((text[..len].parse().ok()?, &text[len..]))
}

fn parse_rule_day(text: &str) -> Option<((RuleDay, i64), &str)> {
    let (day, rest) = if let Some(rest) = text.strip_prefix('J') {
        let (n, rest) = parse_tz_number(rest)?;
        if !(1..=365).contains(&n) {
            return None;
        }
        (RuleDay::Julian(n as u32), rest)
    } else if let Some(rest) = text.strip_prefix('M') {
        let (month, rest) = parse_tz_number(rest)?;
        let rest = rest.strip_prefix('.')?;
        let (week, rest) = parse_tz_number(rest)?;
        let rest = rest.strip_prefix('.')?;
        let (weekday, rest) = parse_tz_number(rest)?;
        if !(1..=12).contains(&month) || !(1..=5).contains(&week) || weekday > 6 {
            return None;
        }
        (
            RuleDay::MonthWeek {
                month: month as u32,
                week: week as u32,
                weekday: weekday as u32,
            },
            rest,
        )
    } else {
        let (n, rest) = parse_tz_number(text)?;
        if n > 365 {
            return None;
        }
        (RuleDay::ZeroBased(n as u32), rest)
    };
    let (time, rest) = match rest.strip_prefix('/') {
        Some(rest) => parse_tz_offset(rest)?,
        None => (2 * 3600, rest),
    };
    Some(((day, time), rest))
}
