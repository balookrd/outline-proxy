//! Minimal IMF-fixdate HTTP `Date` header parser used to surface clock-skew diagnostics.

/// Parses an IMF-fixdate HTTP `Date` header (e.g. `"Wed, 21 Oct 2015 07:28:00 GMT"`)
/// into Unix seconds.
pub(super) fn parse_http_date_unix(raw: &str) -> Option<u64> {
    let (_, rest) = raw.trim().split_once(',')?;
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 5 || !parts[4].eq_ignore_ascii_case("GMT") {
        return None;
    }
    let day: i64 = parts[0].parse().ok()?;
    let month: i64 = match parts[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    let mut time_parts = parts[3].split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let min: i64 = time_parts.next()?.parse().ok()?;
    let sec: i64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some()
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let day_secs = days.checked_mul(86_400)?;
    let time_secs = hour
        .checked_mul(3600)?
        .checked_add(min.checked_mul(60)?)?
        .checked_add(sec)?;
    let total_secs = day_secs.checked_add(time_secs)?;
    u64::try_from(total_secs).ok()
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let y = year.checked_sub(i64::from(month <= 2))?;
    let era = if y >= 0 { y } else { y.checked_sub(399)? }.checked_div(400)?;
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let m_adj = month.checked_add(if month > 2 { -3 } else { 9 })?;
    let doy = 153i64
        .checked_mul(m_adj)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?.checked_add(doe)?.checked_sub(719_468)
}
