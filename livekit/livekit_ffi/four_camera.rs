// The Teleop worker owns one room per process. Register the complete plan
// before connecting, so even a fast offer for the first camera sees all four.
use std::sync::atomic::{AtomicU64, Ordering};

static PLANNED_BPS: AtomicU64 = AtomicU64::new(0);
const START_CAP_KBPS: u32 = 2_000;

fn aggregate_bps(rates: [u32; 4]) -> u64 {
    if rates.iter().all(|rate| (64_000..=10_000_000).contains(rate)) {
        rates.iter().map(|&rate| u64::from(rate)).sum()
    } else {
        0
    }
}

// This opt-in ABI is only used by the dedicated four-camera media worker.
#[no_mangle]
pub extern "C" fn wheelos_set_four_camera_bitrates_v1(
    left: u32, center: u32, right: u32, rear: u32,
) {
    PLANNED_BPS.store(aggregate_bps([left, center, right, rear]), Ordering::Relaxed);
}

pub(super) fn plan() -> u64 {
    PLANNED_BPS.load(Ordering::Relaxed)
}

pub(super) fn startup(
    target_bps: u64, screen: bool, planned_bps: u64, default_cap: u32,
) -> (u64, u32) {
    if !screen && planned_bps > 0 {
        (planned_bps, START_CAP_KBPS)
    } else {
        (target_bps, default_cap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::PeerTransport;
    use std::time::Duration;

    fn hint(rates: [u32; 4], ms: u64) -> Option<u32> {
        PeerTransport::compute_start_with_plan(
            Some(rates[0].into()), false, Some(Duration::from_millis(ms)), aggregate_bps(rates),
        )
    }

    #[test]
    fn four_camera_offer_is_independent_of_track_order() {
        for (mut rates, sum) in [
            ([450_000, 2_500_000, 450_000, 2_500_000], 5_900_000),
            ([1_500_000, 4_000_000, 1_500_000, 4_000_000], 11_000_000),
        ] {
            for _ in 0..4 {
                assert_eq!(aggregate_bps(rates), sum);
                assert_eq!(hint(rates, 1500), Some(2000));
                rates.rotate_left(1);
            }
        }
        assert_eq!(hint([120_000, 240_000, 360_000, 480_000], 500), Some(1080));
    }

    #[test]
    fn four_camera_backoff_and_fallback() {
        let rates = [450_000, 2_500_000, 450_000, 2_500_000];
        for (ms, expected) in [(500, 2000), (2000, 1575), (2500, 1150),
                               (3000, 725), (3500, 300), (6000, 300)] {
            assert_eq!(hint(rates, ms), Some(expected));
        }
        assert_eq!(hint([450_000, 0, 450_000, 2_500_000], 500), Some(405));
        assert_eq!(hint([64_000; 4], 500), None);
        let plan = aggregate_bps(rates);
        assert_eq!(PeerTransport::compute_start_with_plan(None, false, None, plan), None);
        assert_eq!(PeerTransport::compute_start_with_plan(Some(3_000_000), true, None, plan), Some(2700));
        assert_eq!(PeerTransport::compute_start_with_plan(Some(450_000), false, None, 0), Some(405));
    }
}
