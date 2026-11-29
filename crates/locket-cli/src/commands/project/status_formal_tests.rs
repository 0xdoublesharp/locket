//! Conformance with `formal/lean/LocketProofs/FleetReadiness.lean`.
//!
//! The vector tests walk the same finite input grid as the Lean vectors, in the same order,
//! and pack the Rust results into the hex literals that Lean proves for its model. A change to
//! `file_ready_by` or `profile_runnable_locally` that alters any output fails here until the
//! Lean model and its proofs are updated with it.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    FleetEnvFile, FleetProfileInfo, ProfileRunCounts, ReadyBy, classify_env_file, file_ready_by,
    profile_runnable_locally,
};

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

const BOOLS: [bool; 2] = [false, true];

const fn ready_code(ready_by: Option<ReadyBy>) -> u8 {
    match ready_by {
        None => 0,
        Some(ReadyBy::VerifiedRun) => 1,
        Some(ReadyBy::NamesMatch) => 2,
        Some(ReadyBy::EnvProbe) => 3,
    }
}

/// `FleetReadiness.fileReadyByVector_value`.
#[test]
fn file_ready_by_matches_lean_vector() -> Result<(), String> {
    let mut digits = Vec::new();
    for is_non_dotenv in BOOLS {
        for target_profile_missing in BOOLS {
            for missing_keys_in_profile in [None, Some(0), Some(1)] {
                for target_profile_verified_runs in [0, 1] {
                    for target_profile_env_probes in [0, 1] {
                        for runnable_locally in BOOLS {
                            let file = FleetEnvFile {
                                rel_path: ".env".to_owned(),
                                target_profile: "dev".to_owned(),
                                target_profile_missing,
                                target_profile_verified_runs,
                                target_profile_env_probes,
                                runnable_locally,
                                world_or_group_readable_mode: None,
                                missing_keys_in_profile,
                                is_non_dotenv,
                                template_like: false,
                                ready_by: None,
                                empty: false,
                                conflict_keys: Vec::new(),
                                duplicate_keys: Vec::new(),
                            };
                            digits.push(ready_code(file_ready_by(&file)));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(pack_hex(&digits, 2)?, "00008f550000000000000000000000000000000000000000");
    Ok(())
}

/// `FleetReadiness.profileRunnableVector_value`.
#[test]
fn profile_runnable_locally_matches_lean_vector() -> Result<(), String> {
    let mut bits = Vec::new();
    for profile in ["dev", "DEV", "Prod", "production", "STAGING", "stage", "admin", "preview"] {
        for default_profile in ["dev", "prod"] {
            for attempts in [0, 1] {
                bits.push(u8::from(profile_runnable_locally(profile, default_profile, attempts)));
            }
        }
    }
    assert_eq!(pack_hex(&bits, 1)?, "dd300055");
    Ok(())
}

fn profile_infos(
    dev: ProfileRunCounts,
    admin: ProfileRunCounts,
) -> BTreeMap<String, FleetProfileInfo> {
    let keys: BTreeSet<String> = std::iter::once("API_KEY".to_owned()).collect();
    [("dev", dev), ("admin", admin)]
        .into_iter()
        .map(|(name, runs)| {
            (name.to_owned(), FleetProfileInfo { name: name.to_owned(), keys: keys.clone(), runs })
        })
        .collect()
}

type Readiness = (String, usize, bool, Option<&'static str>);

fn runs_label(dev: ProfileRunCounts, admin: ProfileRunCounts) -> String {
    format!(
        "dev attempts={} verified={} probes={}, admin attempts={} verified={} probes={}",
        dev.attempts,
        dev.verified,
        dev.env_probes,
        admin.attempts,
        admin.verified,
        admin.env_probes
    )
}

fn readiness(file: &FleetEnvFile) -> Readiness {
    (
        file.target_profile.clone(),
        file.target_profile_verified_runs,
        file.runnable_locally,
        file.ready_by.map(ReadyBy::as_str),
    )
}

/// `FleetReadiness.runs_are_per_profile`: a file's readiness depends only on the runs
/// recorded under its own target profile.
#[test]
fn readiness_depends_only_on_the_target_profile_runs() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    for name in [".env", ".env.admin"] {
        std::fs::write(dir.path().join(name), "API_KEY=value\n")?;
    }
    let classify = |name: &str, dev, admin| {
        readiness(&classify_env_file(
            &dir.path().join(name),
            name,
            name.to_owned(),
            "dev",
            &profile_infos(dev, admin),
        ))
    };
    let grid = [(0, 0, 0), (1, 0, 0), (1, 1, 0), (2, 2, 0), (0, 0, 1), (1, 1, 1)].map(
        |(attempts, verified, env_probes)| ProfileRunCounts { attempts, verified, env_probes },
    );
    let none = ProfileRunCounts::default();
    for dev in grid {
        for admin in grid {
            let dev_file = classify(".env", dev, admin);
            assert_eq!(dev_file.0, "dev");
            assert_eq!(dev_file, classify(".env", dev, none), "{}", runs_label(dev, admin));
            let admin_file = classify(".env.admin", dev, admin);
            assert_eq!(admin_file.0, "admin");
            assert_eq!(
                admin_file,
                classify(".env.admin", none, admin),
                "{}",
                runs_label(dev, admin)
            );
        }
        // The default profile is runnable, so only its own run evidence makes `.env` ready:
        // a verified run, else a passing env probe.
        let expected = if dev.verified > 0 {
            Some("verified_run")
        } else {
            (dev.env_probes > 0).then_some("env_probe")
        };
        assert_eq!(classify(".env", dev, none).3, expected, "{}", runs_label(dev, none));
    }
    Ok(())
}
