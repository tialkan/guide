//! Guard for the deleting jobs against a wrong system clock. While the process runs, the wall clock
//! must move with the clock that counts since boot: a large difference means somebody (or a broken
//! time source) set the time, and content must not expire because of that.
//!
//! Every pass leaves both clocks in [`LAST_SEEN_FILE`], so a new process (`guide:cleanup` beside
//! `serve`, or `serve` started again) measures from there as long as the machine was not restarted.
//! After a restart of the machine only a clock behind the last time this node saw is suspicious: a
//! clock far ahead looks the same as a node that was switched off for long, whose content really is
//! due. That case is logged.
//!
//! The pause ends when the clock is right again (after a backward start: when it passes the recorded
//! time, however late that is), or as soon as the operator removes [`LAST_SEEN_FILE`], which means:
//! the present time is right, the recorded one was not.
//! The raw system clock is compared, not the application clock that tests move.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use crate::services::support::data_dir;

/// What the last cleanup pass saw, in the data directory: the time (Unix ms), the milliseconds since
/// boot, and which boot that was. Without the last two only the time is known.
pub const LAST_SEEN_FILE: &str = "clock-last-seen";

/// A difference up to this is an ordinary correction.
const MAX_JUMP_MS: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;
/// A step this soon after the start belongs to the start: a node without an RTC battery boots with
/// an old time and gets the right one from NTP moments later.
const SETTLING_MS: i64 = 600_000;
/// The file is refreshed this often; well below [`MAX_JUMP_MS`].
const RECORD_EVERY_MS: i64 = 600_000;

/// The content of [`LAST_SEEN_FILE`].
struct Seen {
    wall: i64,
    /// The boot clock at that time; `None` if the machine was restarted since.
    boot: Option<i64>,
}

struct Guard {
    wall: i64,
    boot: i64,
    started: i64,
    /// Set when the node started behind the recorded time: that time.
    behind: Option<i64>,
    recorded: i64,
    /// The file has been there: if it is missing now, somebody removed it.
    known: bool,
    paused: bool,
}

static GUARDS: LazyLock<Mutex<HashMap<PathBuf, Guard>>> = LazyLock::new(Default::default);

impl Guard {
    fn start(wall: i64, boot: i64, last_seen: Option<Seen>) -> Self {
        let mut guard = Self {
            wall,
            boot,
            started: boot,
            behind: None,
            recorded: 0,
            known: last_seen.is_some(),
            paused: false,
        };
        match last_seen {
            // Go on from the reading of the process before. The boot clock starts at zero, so only a
            // step soon after the start of the machine still counts as belonging to it.
            Some(Seen {
                wall: then,
                boot: Some(at),
            }) => (guard.wall, guard.boot, guard.started) = (then, at, 0),
            Some(seen) if wall < seen.wall - MAX_JUMP_MS => guard.behind = Some(seen.wall),
            Some(seen) if wall > seen.wall + DAY_MS => tracing::warn!(
                days = (wall - seen.wall) / DAY_MS,
                "the clock is ahead of the last time this node saw. If the node was not switched off that long, stop it and set the clock: content expires by this time"
            ),
            _ => {}
        }
        guard
    }

    /// Take the present reading as right; later jumps are measured from it.
    fn trust(&mut self, wall: i64, boot: i64) {
        (self.wall, self.boot, self.behind) = (wall, boot, None);
    }

    /// Whether deleting must wait at this reading of the two clocks.
    fn check(&mut self, wall: i64, boot: i64) -> bool {
        if self.behind.is_some_and(|seen| wall >= seen) {
            // The step away from a start known to be wrong is the correction, not a jump.
            self.trust(wall, boot);
        }
        let mut jump = (wall - self.wall) - (boot - self.boot);
        if jump.abs() > MAX_JUMP_MS && boot - self.started < SETTLING_MS {
            (self.wall, self.boot, jump) = (wall, boot, 0);
        }
        let paused = self.behind.is_some() || jump.abs() > MAX_JUMP_MS;
        if paused != self.paused {
            self.paused = paused;
            if paused {
                tracing::error!(
                    jump_ms = jump,
                    behind_last_seen = self.behind.is_some(),
                    file = LAST_SEEN_FILE,
                    "system clock jumped: nothing expires or is deleted until it is right again"
                );
            } else {
                tracing::info!("system clock is right again: expiry and deletion resumed");
            }
        }
        paused
    }
}

fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Milliseconds since boot, including the time the machine slept: `Instant` stops then, and waking
/// up would look like a jump.
fn boot_ms() -> i64 {
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
        #[cfg(not(target_os = "linux"))]
        const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
        let mut now: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: a valid clock id and an out-pointer to a zeroed struct...
        if unsafe { libc::clock_gettime(CLOCK, &mut now) } == 0 {
            return now.tv_sec as i64 * 1000 + now.tv_nsec as i64 / 1_000_000;
        }
    }
    static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
    START.elapsed().as_millis() as i64
}

/// Names the running boot of the machine; `None` where the system does not tell.
fn boot_id() -> Option<&'static str> {
    static ID: LazyLock<Option<String>> = LazyLock::new(|| {
        #[cfg(target_os = "linux")]
        let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok();
        #[cfg(target_os = "macos")]
        let id = {
            let (mut text, mut len) = ([0u8; 64], 64);
            // SAFETY: a NUL-terminated name, and a buffer with its length.
            let failed = unsafe {
                libc::sysctlbyname(
                    c"kern.bootsessionuuid".as_ptr(),
                    text.as_mut_ptr().cast(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            } != 0;
            (!failed).then(|| String::from_utf8_lossy(&text[..len]).trim_end_matches('\0').to_string())
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let id: Option<String> = None;
        id.map(|id| id.trim().to_string()).filter(|id| !id.is_empty())
    });
    ID.as_deref()
}

fn last_seen(dir: &Path) -> Option<Seen> {
    parse_seen(&std::fs::read_to_string(dir.join(LAST_SEEN_FILE)).ok()?, boot_id())
}

fn parse_seen(text: &str, this_boot: Option<&str>) -> Option<Seen> {
    let mut parts = text.split_whitespace();
    let wall = parts.next()?.parse().ok()?;
    let boot = parts.next().and_then(|at| at.parse().ok());
    let same = this_boot.is_some() && parts.next() == this_boot;
    Some(Seen {
        wall,
        boot: boot.filter(|_| same),
    })
}

fn write_seen(dir: &Path, wall: i64, boot: i64) -> guide_pki::Result<()> {
    let text = match boot_id() {
        Some(id) => format!("{wall} {boot} {id}"),
        None => wall.to_string(),
    };
    guide_pki::write_file(&dir.join(LAST_SEEN_FILE), text.as_bytes(), 0o600)
}

/// Whether the deleting jobs must wait because the system clock cannot be trusted.
pub fn paused() -> bool {
    let dir = data_dir();
    let (wall, boot) = (wall_ms(), boot_ms());
    let mut guards = GUARDS.lock().unwrap();
    let file = dir.join(LAST_SEEN_FILE);
    let guard = guards
        .entry(dir.clone())
        .or_insert_with_key(|dir| Guard::start(wall, boot, last_seen(dir)));
    if !guard.check(wall, boot) {
        return false;
    }
    if guard.known && matches!(file.try_exists(), Ok(false)) {
        (guard.known, guard.recorded) = (false, 0);
        guard.trust(wall, boot);
    } else if let Some(Seen {
        wall: then,
        boot: Some(at),
    }) = last_seen(&dir)
        && at > guard.boot
    {
        // Nobody records in doubt: another process was told in the meantime that the time is right.
        guard.trust(then, at);
    }
    guard.check(wall, boot)
}

/// Remember the present time for the next start, unless it is in doubt.
pub(super) fn record() {
    if paused() {
        return;
    }
    let (dir, wall, boot) = (data_dir(), wall_ms(), boot_ms());
    let mut guards = GUARDS.lock().unwrap();
    let Some(guard) = guards.get_mut(&dir) else { return };
    if (wall - guard.recorded).abs() < RECORD_EVERY_MS && dir.join(LAST_SEEN_FILE).exists() {
        return;
    }
    match write_seen(&dir, wall, boot) {
        Ok(()) => (guard.recorded, guard.known) = (wall, true),
        Err(error) => tracing::warn!(error = %error, "last seen time not recorded"),
    }
}

/// Tests: as if this process had started `uptime_ms` ago and the clock had jumped by `jump_ms`
/// since. Only the guard and its file see this.
#[doc(hidden)]
pub fn simulate(uptime_ms: i64, jump_ms: i64) {
    let (dir, wall, boot) = (data_dir(), wall_ms(), boot_ms());
    let seen = last_seen(&dir);
    let guard = if uptime_ms == 0 {
        Guard::start(wall, boot, seen)
    } else {
        // What this process recorded since is not what it saw at its start.
        Guard {
            known: seen.is_some(),
            ..Guard::start(wall - uptime_ms - jump_ms, boot - uptime_ms, None)
        }
    };
    if guard.known && jump_ms != 0 {
        write_seen(&dir, wall - jump_ms, boot).unwrap();
    }
    GUARDS.lock().unwrap().insert(dir, guard);
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = DAY_MS;

    fn restarted(wall: i64) -> Option<Seen> {
        Some(Seen { wall, boot: None })
    }

    #[test]
    fn a_new_process_goes_on_from_the_record_of_the_same_boot() {
        let t = 1_800_000_000_000;
        let at = |wall, boot| Some(Seen { wall, boot: Some(boot) });
        let mut g = Guard::start(t + 40 * DAY, 2 * DAY, at(t, DAY));
        assert!(g.check(t + 40 * DAY, 2 * DAY), "39 days more than the machine ran");
        assert!(
            g.check(t + 40 * DAY + 60_000, 2 * DAY + 60_000),
            "a new process is no excuse"
        );
        assert!(!g.check(t + DAY + 120_000, 2 * DAY + 120_000), "right again");
        let mut g = Guard::start(t + 5 * DAY, 6 * DAY, at(t, DAY));
        assert!(
            !g.check(t + 5 * DAY, 6 * DAY),
            "stopped for five days beside a running machine"
        );
        let mut g = Guard::start(t + 3 * DAY, 120_000, at(t, 30_000));
        assert!(!g.check(t + 3 * DAY, 120_000), "NTP right after the machine started");
    }

    #[test]
    fn the_record_names_its_boot() {
        let read = |text: &str| parse_seen(text, Some("b")).map(|s| (s.wall, s.boot));
        assert_eq!(read("17 5 b"), Some((17, Some(5))));
        assert_eq!(read("17 5 a"), Some((17, None)), "another boot");
        assert_eq!(read("17\n"), Some((17, None)));
        assert_eq!(read("?"), None);
        assert!(parse_seen("17 5", None).unwrap().boot.is_none());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert!(boot_id().is_some());
    }

    #[test]
    fn only_a_jump_while_running_or_a_backward_start_pauses() {
        let t = 1_800_000_000_000;
        let mut g = Guard::start(t, 0, None);
        assert!(!g.check(t + 30 * DAY, 30 * DAY), "clocks move together");
        assert!(g.check(t + 71 * DAY, 31 * DAY), "40 days ahead");
        assert!(g.check(t - 9 * DAY, 31 * DAY), "40 days back");
        assert!(!g.check(t + 32 * DAY + 60_000, 32 * DAY), "right again");

        let mut g = Guard::start(t, 0, restarted(t - 300 * DAY));
        assert!(!g.check(t, 0), "a long downtime is no jump");
        let mut g = Guard::start(t, 0, restarted(t + 2 * DAY));
        assert!(g.check(t, 0), "started behind the last seen time");
        assert!(!g.check(t + 2 * DAY, 60_000), "NTP corrected it moments later");
        let mut g = Guard::start(t, 0, restarted(t + 2 * DAY));
        assert!(g.check(t + 3_600_000, 3_600_000), "still behind after an hour");
        assert!(!g.check(t + 3 * DAY, 7_200_000), "NTP corrected it hours later");
        assert!(g.check(t + 9 * DAY, 10_800_000), "the next step is a jump again");
        let mut g = Guard::start(t, 0, None);
        assert!(
            !g.check(t + 3 * DAY, 60_000),
            "no RTC: the first correction is the start time"
        );
        assert!(g.check(t + 9 * DAY, 3_600_000), "a later step is a jump");
    }
}
