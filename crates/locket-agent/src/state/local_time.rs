//! Local wall-clock labels for metadata timestamps, such as when an unlock
//! expires. Used by CLI output; the agent itself stores Unix seconds.

/// Formats `unix_seconds` as local time with the zone abbreviation, such as
/// `2026-11-28 22:07:33 PST`. Falls back to UTC (`2026-11-29 06:07:33 UTC`)
/// where the local zone is unavailable.
#[must_use]
pub fn local_time_label(unix_seconds: i64) -> String {
    #[cfg(unix)]
    if let Some(label) = unix_local_time(unix_seconds, c"%Y-%m-%d %H:%M:%S %Z") {
        return label;
    }
    utc_time_label(unix_seconds)
}

/// Formats `unix_seconds` as a compact local `YYYYMMDD-HHMMSS` stamp, such as
/// `20261128-221502`, or `None` where the local zone is unavailable.
#[must_use]
#[cfg_attr(not(unix), allow(clippy::missing_const_for_fn))]
pub fn local_time_stamp(unix_seconds: i64) -> Option<String> {
    #[cfg(unix)]
    {
        unix_local_time(unix_seconds, c"%Y%m%d-%H%M%S")
    }
    #[cfg(not(unix))]
    {
        let _ = unix_seconds;
        None
    }
}

fn utc_time_label(unix_seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix_seconds).map_or_else(
        |_| format!("unix {unix_seconds}"),
        |moment| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
                moment.year(),
                u8::from(moment.month()),
                moment.day(),
                moment.hour(),
                moment.minute(),
                moment.second()
            )
        },
    )
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unix_local_time(unix_seconds: i64, format: &std::ffi::CStr) -> Option<String> {
    // `time_t` is 32 bits on some targets, where the conversion can fail.
    #[allow(clippy::useless_conversion)]
    let seconds: libc::time_t = unix_seconds.try_into().ok()?;
    // SAFETY: `tm` is plain old data, so all-zero bytes are a valid value
    // for `localtime_r` to overwrite.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers refer to live, properly aligned locals for the
    // duration of the call, and `localtime_r` is the reentrant variant.
    let converted = unsafe { libc::localtime_r(&raw const seconds, &raw mut tm) };
    if converted.is_null() {
        return None;
    }
    let mut buffer = [0_u8; 64];
    // SAFETY: the format is NUL-terminated, the buffer length passed is its
    // real length, and `tm` was filled by `localtime_r` above.
    let written = unsafe {
        libc::strftime(buffer.as_mut_ptr().cast(), buffer.len(), format.as_ptr(), &raw const tm)
    };
    if written == 0 {
        return None;
    }
    String::from_utf8(buffer.get(..written)?.to_vec()).ok().map(|label| label.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_label_is_seconds_precise() {
        assert_eq!(utc_time_label(1_795_929_453), "2026-11-29 05:17:33 UTC");
        assert_eq!(utc_time_label(i64::MAX), format!("unix {}", i64::MAX));
    }

    #[cfg(unix)]
    #[test]
    fn local_stamp_is_the_label_without_separators_or_zone() {
        let label = local_time_label(1_795_929_453);
        let stamp = local_time_stamp(1_795_929_453).unwrap_or_default();
        let expected: String = label
            .split(' ')
            .take(2)
            .collect::<Vec<_>>()
            .join("-")
            .chars()
            .filter(|ch| *ch != ':')
            .collect();
        assert_eq!(stamp, expected.replacen('-', "", 2), "{label}");
    }

    #[test]
    fn local_label_has_a_date_a_time_and_a_zone() {
        let label = local_time_label(1_795_929_453);
        let parts: Vec<&str> = label.split(' ').collect();
        assert!(parts.len() >= 3, "{label}");
        assert_eq!(parts[0].len(), 10, "{label}");
        assert_eq!(parts[1].len(), 8, "{label}");
        assert!(parts[1].ends_with(":33"), "{label}");
        assert!(!parts[2].is_empty(), "{label}");
    }
}
