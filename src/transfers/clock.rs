//! Guard for the deleting jobs against a wrong system clock. While the process runs, the wall clock
//! must move with the clock that counts since boot: a large difference means somebody (or a broken
//! time source) set the time, and content must not expire because of that. At start-up only a clock
//! behind the last time this node saw is suspicious: a clock far ahead looks the same as a node
//! that was switched off for long, whose content really is due.
//!
//! The pause ends when the clock is right again, or with a restart. After a backward start it ends
//! when the clock passes the recorded time, however late that is, or as soon as the operator removes
//! [`LAST_SEEN_FILE`]: the recorded time was the wrong one then.
//! The raw system clock is compared, not the application clock that tests move.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use crate::services::support::data_dir;

/// The last time (Unix ms) a cleanup pass saw, in the data directory.
pub const LAST_SEEN_FILE: &str = "clock-last-seen";

/// A difference up to this is an ordinary correction.
const MAX_JUMP_MS: i64 = 3_600_000;
/// A step this soon after the start belongs to the start: a node without an RTC battery boots with
/// an old time and gets the right one from NTP moments later.
const SETTLING_MS: i64 = 600_000;
/// The file is refreshed this often; well below [`MAX_JUMP_MS`].
const RECORD_EVERY_MS: i64 = 600_000;

struct Guard {
    wall: i64,
    boot: i64,
    started: i64,
    /// Set when the node started behind the recorded time: that time.
    behind: Option<i64>,
    recorded: i64,
    paused: bool,
}

static GUARDS: LazyLock<Mutex<HashMap<PathBuf, Guard>>> = LazyLock::new(Default::default);

impl Guard {
    fn start(wall: i64, boot: i64, last_seen: Option<i64>) -> Self {
        Self {
            wall,
            boot,
            started: boot,
            behind: last_seen.filter(|seen| wall < seen - MAX_JUMP_MS),
            recorded: 0,
            paused: false,
        }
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

fn last_seen(dir: &Path) -> Option<i64> {
    std::fs::read_to_string(dir.join(LAST_SEEN_FILE))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Whether the deleting jobs must wait because the system clock cannot be trusted.
pub fn paused() -> bool {
    let dir = data_dir();
    let (wall, boot) = (wall_ms(), boot_ms());
    let mut guards = GUARDS.lock().unwrap();
    let file = dir.join(LAST_SEEN_FILE);
    let guard = guards
        .entry(dir)
        .or_insert_with_key(|dir| Guard::start(wall, boot, last_seen(dir)));
    if guard.behind.is_some() && matches!(file.try_exists(), Ok(false)) {
        guard.trust(wall, boot);
    }
    guard.check(wall, boot)
}

/// Remember the present time for the next start, unless it is in doubt.
pub(super) fn record() {
    if paused() {
        return;
    }
    let (dir, wall) = (data_dir(), wall_ms());
    let mut guards = GUARDS.lock().unwrap();
    let Some(guard) = guards.get_mut(&dir) else { return };
    if (wall - guard.recorded).abs() < RECORD_EVERY_MS {
        return;
    }
    match guide_pki::write_file(&dir.join(LAST_SEEN_FILE), wall.to_string().as_bytes(), 0o600) {
        Ok(()) => guard.recorded = wall,
        Err(error) => tracing::warn!(error = %error, "last seen time not recorded"),
    }
}

/// Tests: as if this process had started `uptime_ms` ago and the clock had jumped by `jump_ms`
/// since. The guard is the only thing that sees this.
#[doc(hidden)]
pub fn simulate(uptime_ms: i64, jump_ms: i64) {
    let (dir, wall, boot) = (data_dir(), wall_ms(), boot_ms());
    // What this process recorded since is not what it saw at its start.
    let seen = last_seen(&dir).filter(|_| uptime_ms == 0);
    let guard = Guard::start(wall - uptime_ms - jump_ms, boot - uptime_ms, seen);
    GUARDS.lock().unwrap().insert(dir, guard);
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400_000;

    #[test]
    fn only_a_jump_while_running_or_a_backward_start_pauses() {
        let t = 1_800_000_000_000;
        let mut g = Guard::start(t, 0, None);
        assert!(!g.check(t + 30 * DAY, 30 * DAY), "clocks move together");
        assert!(g.check(t + 71 * DAY, 31 * DAY), "40 days ahead");
        assert!(g.check(t - 9 * DAY, 31 * DAY), "40 days back");
        assert!(!g.check(t + 32 * DAY + 60_000, 32 * DAY), "right again");

        let mut g = Guard::start(t, 0, Some(t - 300 * DAY));
        assert!(!g.check(t, 0), "a long downtime is no jump");
        let mut g = Guard::start(t, 0, Some(t + 2 * DAY));
        assert!(g.check(t, 0), "started behind the last seen time");
        assert!(!g.check(t + 2 * DAY, 60_000), "NTP corrected it moments later");
        let mut g = Guard::start(t, 0, Some(t + 2 * DAY));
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
