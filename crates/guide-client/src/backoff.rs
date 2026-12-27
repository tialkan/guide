//! Reconnect/retry delays: 1, 2, 4, 8, 16, then 30 s cap, with random jitter.

use std::time::Duration;

pub const STEPS_SECS: [u64; 5] = [1, 2, 4, 8, 16];
pub const MAX_SECS: u64 = 30;

/// Base delay for attempt `n` (0-based) without jitter.
pub fn base_delay(attempt: u32) -> Duration {
    Duration::from_secs(STEPS_SECS.get(attempt as usize).copied().unwrap_or(MAX_SECS))
}

/// Delay with jitter in [0.5, 1.0] x base, never above 30 s.
pub fn delay(attempt: u32) -> Duration {
    let base = base_delay(attempt).as_millis() as u64;
    let mut b = [0u8; 2];
    let _ = getrandom_fill(&mut b);
    let r = u16::from_le_bytes(b) as u64; // 0..65535
    let ms = base / 2 + (base / 2) * r / 65535;
    Duration::from_millis(ms.min(MAX_SECS * 1000))
}

/// Extra delay in [0, `max`] so that every client of a restarting edge does not return at once.
pub fn spread(max: Duration) -> Duration {
    let mut b = [0u8; 2];
    let _ = getrandom_fill(&mut b);
    max * u32::from(u16::from_le_bytes(b)) / 65535
}

fn getrandom_fill(b: &mut [u8]) -> Option<()> {
    // Jitter only; uses the crypto crate's nonce RNG to avoid another dependency.
    let s = guide_crypto::random_nonce_prefix();
    let raw = guide_crypto::unb64(&s).ok()?;
    for (d, s) in b.iter_mut().zip(raw) {
        *d = s;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schedule() {
        let s: Vec<u64> = (0..8).map(|i| base_delay(i).as_secs()).collect();
        assert_eq!(s, [1, 2, 4, 8, 16, 30, 30, 30]);
        for i in 0..10 {
            let d = delay(i);
            assert!(d <= Duration::from_secs(30));
            assert!(d >= base_delay(i) / 2);
        }
        let five = Duration::from_secs(5);
        let spreads: Vec<_> = (0..8).map(|_| spread(five)).collect();
        assert!(spreads.iter().all(|d| *d <= five) && spreads.iter().any(|d| *d != spreads[0]));
    }
}
