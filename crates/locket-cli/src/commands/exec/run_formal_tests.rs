//! Conformance with `formal/lean/LocketProofs/RunScoring.lean`.
//!
//! Each test walks the same finite input grid as the Lean vector, in the same order, and
//! packs the Rust results into the hex literal that Lean proves for its model. A change to
//! `run_verified`, `classify_child_end`, or `ChildLimit::ready_after` that alters any output
//! fails here until the Lean model and its proofs are updated with it.

use std::time::Duration;

use super::{ChildLimit, EndedBy, classify_child_end, run_verified};

/// Packs digits of `bits` bits each (most significant first) into lowercase hex.
fn pack_hex(digits: &[u8], bits: u32) -> Result<String, String> {
    let per_nibble = usize::try_from(4 / bits).map_err(|error| error.to_string())?;
    let chunks = digits.chunks_exact(per_nibble);
    if !chunks.remainder().is_empty() {
        return Err(format!("{} digits do not fill whole nibbles", digits.len()));
    }
    chunks
        .map(|chunk| {
            let nibble = chunk.iter().fold(0_u32, |acc, digit| (acc << bits) | u32::from(*digit));
            char::from_digit(nibble, 16).ok_or_else(|| format!("bad nibble {nibble}"))
        })
        .collect()
}

const ENDED_BY: [EndedBy; 4] =
    [EndedBy::Exit, EndedBy::Interrupt, EndedBy::Deadline, EndedBy::Timeout];
const BOOLS: [bool; 2] = [false, true];
const UPTIME_MS: [u64; 6] = [0, 1, 14_999, 15_000, 15_001, 20_000];
const THRESHOLD_MS: [Option<u64>; 4] = [None, Some(0), Some(15_000), Some(20_000)];

fn limits() -> [Option<ChildLimit>; 3] {
    let twenty = Duration::from_secs(20);
    [None, Some(ChildLimit::Timeout(twenty)), Some(ChildLimit::VerifyFor(twenty))]
}

const fn ended_by_code(ended_by: EndedBy) -> u8 {
    match ended_by {
        EndedBy::Exit => 0,
        EndedBy::Interrupt => 1,
        EndedBy::Deadline => 2,
        EndedBy::Timeout => 3,
    }
}

/// `RunScoring.runVerifiedVector_value`.
#[test]
fn run_verified_matches_lean_vector() -> Result<(), String> {
    let mut bits = Vec::new();
    for ended_by in ENDED_BY {
        for exit_success in BOOLS {
            for uptime in UPTIME_MS {
                for threshold in THRESHOLD_MS {
                    let verified = run_verified(
                        ended_by,
                        exit_success,
                        Duration::from_millis(uptime),
                        threshold.map(Duration::from_millis),
                    );
                    bits.push(u8::from(verified));
                }
            }
        }
    }
    assert_eq!(pack_hex(&bits, 1)?, "000000ffffff444667444667444667444667000000000000");
    Ok(())
}

/// `RunScoring.classifyVector_value`.
#[test]
fn classify_child_end_matches_lean_vector() -> Result<(), String> {
    let mut digits = Vec::new();
    for limit in limits() {
        for limit_reached in BOOLS {
            for interrupted in BOOLS {
                for interrupt_exit in BOOLS {
                    let ended_by =
                        classify_child_end(limit, limit_reached, interrupted, interrupt_exit);
                    digits.push(ended_by_code(ended_by));
                }
            }
        }
    }
    assert_eq!(pack_hex(&digits, 2)?, "151515f515a5");
    Ok(())
}

/// `RunScoring.readyAfter_values`.
#[test]
fn ready_after_matches_lean_values() {
    let [none, timeout, verify_for] = limits();
    assert_eq!(ChildLimit::ready_after(none), Some(Duration::from_millis(15_000)));
    assert_eq!(ChildLimit::ready_after(timeout), None);
    assert_eq!(ChildLimit::ready_after(verify_for), Some(Duration::from_millis(20_000)));
}
