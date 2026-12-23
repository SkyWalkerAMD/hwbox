//! Offline, self-contained single-file HTML diagnostic report renderer (`REPORT.html`).
//!
//! Security & privacy invariants:
//! - Pure Safe Rust (`#![forbid(unsafe_code)]`), zero external crates, zero external network URLs.
//! - Every dynamic text string passes through [`escape_html`] (and [`scrub_brand_tokens_for_neutral_mode`]
//!   when `neutral == true`).
//! - Inline JavaScript uses only `textContent` / `getAttribute` / `classList` / `hidden` (never `innerHTML`).
//! - Inline `<svg>` charts omit `xmlns="http://..."` so the output contains zero external URLs.
//! - Pure LF (`\n`), UTF-8 without BOM, deterministic byte-for-byte output for identical inputs.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use hwbox_proto::diagnostics::{
    CollectorHealth, CollectorHealthStatus, DiagnosticSeverity, HostResourcesV1,
};
use hwbox_proto::neutral::scrub_brand_tokens_for_neutral_mode;
use hwbox_proto::report::{
    format_utc_iso8601, BlackboxTailSummary, CollectorState, GrabManifestV1, HardwareHealthSummary,
    IncidentReport, KernelCmdlineFlags, LiveSnapshotV1, OcPosture, RebootCategory, VerdictPriority,
};

use crate::diagnosis_export::{
    compute_health_lamp, downsample_rows, is_active_anomaly_fault, HealthLamp, ReportLang,
    TelemetrySampleRow,
};

const SVG_WIDTH: f64 = 640.0;
const SVG_HEIGHT: f64 = 220.0;
const PLOT_LEFT: f64 = 58.0;
const PLOT_RIGHT: f64 = 18.0;
const PLOT_TOP: f64 = 20.0;
const PLOT_BOTTOM: f64 = 34.0;
const PLOT_W: f64 = SVG_WIDTH - PLOT_LEFT - PLOT_RIGHT;
const PLOT_H: f64 = SVG_HEIGHT - PLOT_TOP - PLOT_BOTTOM;

/// Escape untrusted text strictly for HTML body and quoted attribute contexts.
///
/// Escapes `&`, `<`, `>`, `"`, `'`, normalizes `\r\n` / `\r` to `\n`, preserves `\n` and `\t`,
/// and masks all other ASCII control bytes (`0x00..=0x08`, `0x0B`, `0x0C`, `0x0E..=0x1F`, `0x7F`)
/// with U+FFFD so untrusted logs, hostnames, model names, or context JSON can never inject markup
/// or raw terminal control sequences.
#[allow(dead_code)]
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' | '\t' => out.push(ch),
            '\u{2028}' | '\u{2029}' => out.push(' '),
            '\u{0000}'..='\u{0008}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}' => {
                out.push('\u{FFFD}');
            }
            other => out.push(other),
        }
    }
    out
}

/// Neutralize serialized JSON before embedding inside an HTML `<script>` element.
///
/// Escapes `</script` (case-insensitive -> `\u003c\/script`), `<!--` -> `\u003c!--`,
/// `-->` -> `--\u003e`, every `<` -> `\u003c`, every `>` -> `\u003e`, and line separators
/// U+2028 / U+2029 -> ASCII `\u2028` / `\u2029`, while normalizing CRLF/CR to LF.
#[allow(dead_code)]
pub fn escape_script_json(raw_json: &str) -> String {
    let bytes = raw_json.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 16);
    let mut i = 0usize;

    while i < len {
        let rest = &bytes[i..];
        if starts_with_ignore_ascii_case(rest, b"</script") {
            out.push_str("\\u003c\\/script");
            i += 8;
            continue;
        }
        if rest.starts_with(b"<!--") {
            out.push_str("\\u003c!--");
            i += 4;
            continue;
        }
        if rest.starts_with(b"-->") {
            out.push_str("--\\u003e");
            i += 3;
            continue;
        }
        if rest.starts_with(b"\r\n") {
            out.push('\n');
            i += 2;
            continue;
        }
        if bytes[i] == b'\r' {
            out.push('\n');
            i += 1;
            continue;
        }
        if bytes[i] == b'<' {
            out.push_str("\\u003c");
            i += 1;
            continue;
        }
        if bytes[i] == b'>' {
            out.push_str("\\u003e");
            i += 1;
            continue;
        }
        let ch = raw_json[i..].chars().next().expect("valid UTF-8 boundary");
        match ch {
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
        i += ch.len_utf8();
    }
    out
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn prep_text(s: &str, neutral: bool) -> String {
    if neutral {
        escape_html(&scrub_brand_tokens_for_neutral_mode(s))
    } else {
        escape_html(s)
    }
}

fn prep_attr(s: &str, neutral: bool) -> String {
    let escaped = prep_text(s, neutral);
    let mut out = String::with_capacity(escaped.len());
    for ch in escaped.chars() {
        if ch == '\n' || ch == '\t' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn pick(lang: ReportLang, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        ReportLang::Zh => zh,
        ReportLang::En => en,
    }
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let s = secs % 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m {s:02}s")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m {s:02}s")
    } else if mins > 0 {
        format!("{mins}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

fn collector_state_str(state: CollectorState) -> &'static str {
    match state {
        CollectorState::Ok => "ok",
        CollectorState::Skipped => "skipped",
        CollectorState::Degraded => "degraded",
        CollectorState::Unavailable => "unavailable",
    }
}

fn finite_opt(v: Option<f64>) -> Option<f64> {
    v.filter(|x| x.is_finite())
}

/// Convert civil date `(year, month 1..=12, day 1..=31)` to days since Unix epoch `1970-01-01`.
fn civil_to_days(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || day < 1 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn parse_ascii_uint(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

/// Strictly parse RFC3339/ISO-8601 timestamps that carry an explicit UTC `Z` or numeric offset.
///
/// Bare local timestamps without a timezone suffix return `None` so they are never sorted as UTC.
fn parse_utc_epoch_s(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't' && b[10] != b' ') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = parse_ascii_uint(&b[0..4])? as i64;
    let month = parse_ascii_uint(&b[5..7])?;
    let day = parse_ascii_uint(&b[8..10])?;
    let hour = parse_ascii_uint(&b[11..13])? as i64;
    let min = parse_ascii_uint(&b[14..16])? as i64;
    let sec = parse_ascii_uint(&b[17..19])? as i64;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let sec_clamped = sec.min(59);
    let mut idx = 19usize;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
    }
    let tz = &b[idx..];
    let offset_s: i64 = if tz == b"Z" || tz == b"z" {
        0
    } else if tz.len() == 6 && (tz[0] == b'+' || tz[0] == b'-') && tz[3] == b':' {
        let oh = parse_ascii_uint(&tz[1..3])? as i64;
        let om = parse_ascii_uint(&tz[4..6])? as i64;
        if oh > 23 || om > 59 {
            return None;
        }
        let mag = oh * 3600 + om * 60;
        if tz[0] == b'+' {
            mag
        } else {
            -mag
        }
    } else if tz.len() == 5 && (tz[0] == b'+' || tz[0] == b'-') {
        let oh = parse_ascii_uint(&tz[1..3])? as i64;
        let om = parse_ascii_uint(&tz[3..5])? as i64;
        if oh > 23 || om > 59 {
            return None;
        }
        let mag = oh * 3600 + om * 60;
        if tz[0] == b'+' {
            mag
        } else {
            -mag
        }
    } else {
        return None;
    };

    let days = civil_to_days(year, month, day)?;
    let local_s = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec_clamped)?;
    local_s.checked_sub(offset_s)
}

fn short_time_label(row: &TelemetrySampleRow) -> String {
    let w = row.wall_utc.trim();
    if w.is_ascii() && w.len() >= 19 && w.as_bytes()[10] == b'T' {
        return format!("{} {}", &w[5..10], &w[11..19]);
    }
    if !w.is_empty() {
        return w.to_string();
    }
    format!("#{}", row.seq)
}

struct SeriesSpec<'a> {
    key: &'static str,
    label: &'a str,
    color: &'static str,
    values: Vec<Option<f64>>,
}

struct SeriesStats {
    count: usize,
    min: f64,
    max: f64,
    avg: f64,
}

fn compute_series_stats(values: &[Option<f64>]) -> Option<SeriesStats> {
    let mut count = 0usize;
    let mut min = f64::INFINITY;
    let mut max = f64::NEG_INFINITY;
    let mut sum = 0.0f64;
    for v in values.iter().copied().flatten() {
        if !v.is_finite() {
            continue;
        }
        if v < min {
            min = v;
        }
        if v > max {
            max = v;
        }
        sum += v;
        count += 1;
    }
    if count == 0 {
        None
    } else {
        Some(SeriesStats {
            count,
            min,
            max,
            avg: sum / count as f64,
        })
    }
}

fn format_metric_value(val: f64, decimals: usize) -> String {
    if !val.is_finite() {
        return "—".to_string();
    }
    match decimals {
        0 => format!("{val:.0}"),
        1 => format!("{val:.1}"),
        _ => format!("{val:.2}"),
    }
}

fn render_svg_chart(
    title: &str,
    unit: &str,
    decimals: usize,
    sampled: &[&TelemetrySampleRow],
    series: &[SeriesSpec<'_>],
    lang: ReportLang,
    neutral: bool,
) -> String {
    let mut out = String::new();
    let esc_title = prep_text(title, neutral);
    let esc_title_attr = prep_attr(title, neutral);
    let esc_unit = prep_text(unit, neutral);

    let mut all_min = f64::INFINITY;
    let mut all_max = f64::NEG_INFINITY;
    let mut any_point = false;
    let mut missing_keys: Vec<&'static str> = Vec::new();
    let mut stats_list: Vec<Option<SeriesStats>> = Vec::with_capacity(series.len());

    for s in series {
        let st = compute_series_stats(&s.values);
        if let Some(ref st_val) = st {
            if st_val.min < all_min {
                all_min = st_val.min;
            }
            if st_val.max > all_max {
                all_max = st_val.max;
            }
            any_point = true;
        } else {
            missing_keys.push(s.key);
        }
        stats_list.push(st);
    }

    let _ = writeln!(out, "<article class=\"chart-card\">");
    let _ = writeln!(
        out,
        "<div class=\"chart-head\"><h3>{esc_title}</h3><span class=\"unit-pill\">{esc_unit}</span></div>"
    );

    if !any_point || sampled.is_empty() {
        let empty_msg = pick(
            lang,
            "暂无有效采样数据（当前平台未上报此指标）",
            "No valid samples reported for this metric",
        );
        let keys_joined = missing_keys.join(", ");
        let _ = writeln!(
            out,
            "<div class=\"chart-empty\" role=\"status\"><div class=\"empty-title\">{}</div><div class=\"empty-sub\">{}: <code>{}</code></div></div>",
            empty_msg,
            pick(lang, "缺失指标", "Absent series"),
            prep_text(&keys_joined, neutral)
        );
        let _ = writeln!(out, "</article>");
        return out;
    }

    let (y_lo, y_hi) = if (all_max - all_min).abs() < 1e-9 {
        let pad = (all_min.abs() * 0.1).max(1.0);
        let lo = if all_min >= 0.0 {
            (all_min - pad).max(0.0)
        } else {
            all_min - pad
        };
        let hi = all_max + pad;
        if (hi - lo).abs() < 1e-9 {
            (lo, lo + 1.0)
        } else {
            (lo, hi)
        }
    } else {
        let span = all_max - all_min;
        let pad = span * 0.08;
        let lo = if all_min >= 0.0 {
            (all_min - pad).max(0.0)
        } else {
            all_min - pad
        };
        (lo, all_max + pad)
    };
    let y_span = (y_hi - y_lo).max(1e-9);
    let n = sampled.len();

    let x_for = |idx: usize| -> f64 {
        if n <= 1 {
            PLOT_LEFT + PLOT_W * 0.5
        } else {
            PLOT_LEFT + (idx as f64 / (n - 1) as f64) * PLOT_W
        }
    };
    let y_for = |val: f64| -> f64 {
        let norm = ((val - y_lo) / y_span).clamp(0.0, 1.0);
        PLOT_TOP + (1.0 - norm) * PLOT_H
    };

    // Inline SVG intentionally omits xmlns="http://..." so the report has zero external URLs.
    let _ = writeln!(
        out,
        "<svg class=\"chart-svg\" viewBox=\"0 0 {:.0} {:.0}\" role=\"img\" aria-label=\"{esc_title_attr} ({})\">",
        SVG_WIDTH,
        SVG_HEIGHT,
        prep_attr(unit, neutral)
    );
    let _ = writeln!(out, "<title>{esc_title} ({esc_unit})</title>");

    // Plot border and horizontal grid lines + Y ticks.
    let _ = writeln!(
        out,
        "<rect x=\"{PLOT_LEFT:.1}\" y=\"{PLOT_TOP:.1}\" width=\"{PLOT_W:.1}\" height=\"{PLOT_H:.1}\" class=\"plot-bg\"/>"
    );
    for step in 0..=4 {
        let frac = step as f64 / 4.0;
        let val = y_lo + frac * y_span;
        let y = PLOT_TOP + (1.0 - frac) * PLOT_H;
        let _ = writeln!(
            out,
            "<line x1=\"{PLOT_LEFT:.1}\" y1=\"{y:.1}\" x2=\"{:.1}\" y2=\"{y:.1}\" class=\"grid-line\"/>",
            PLOT_LEFT + PLOT_W
        );
        let tick_text = format_metric_value(val, decimals);
        let _ = writeln!(
            out,
            "<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" class=\"axis-text\">{}</text>",
            PLOT_LEFT - 6.0,
            y + 3.5,
            escape_html(&tick_text)
        );
    }

    // Axes lines.
    let axis_y = PLOT_TOP + PLOT_H;
    let axis_x_end = PLOT_LEFT + PLOT_W;
    let _ = writeln!(
        out,
        "<line x1=\"{PLOT_LEFT:.1}\" y1=\"{PLOT_TOP:.1}\" x2=\"{PLOT_LEFT:.1}\" y2=\"{axis_y:.1}\" class=\"axis-line\"/>"
    );
    let _ = writeln!(
        out,
        "<line x1=\"{PLOT_LEFT:.1}\" y1=\"{axis_y:.1}\" x2=\"{axis_x_end:.1}\" y2=\"{axis_y:.1}\" class=\"axis-line\"/>"
    );

    // X-axis labels (start / middle / end).
    let label_indices: Vec<usize> = if n == 1 {
        vec![0]
    } else if n == 2 {
        vec![0, 1]
    } else {
        vec![0, n / 2, n - 1]
    };
    for (pos, &idx) in label_indices.iter().enumerate() {
        let x = x_for(idx);
        let anchor = if label_indices.len() == 1 || pos == 1 {
            "middle"
        } else if pos == 0 {
            "start"
        } else {
            "end"
        };
        let label = prep_text(&short_time_label(sampled[idx]), neutral);
        let _ = writeln!(
            out,
            "<text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"{anchor}\" class=\"axis-text\">{label}</text>",
            axis_y + 18.0
        );
    }

    // Data polylines (broken cleanly at missing samples) + single-point circles.
    for s in series {
        let mut segment: Vec<(f64, f64)> = Vec::new();
        let flush_segment = |out: &mut String, seg: &mut Vec<(f64, f64)>, color: &str| {
            if seg.len() >= 2 {
                let mut pts = String::new();
                for (i, &(px, py)) in seg.iter().enumerate() {
                    if i > 0 {
                        pts.push(' ');
                    }
                    let _ = write!(pts, "{px:.1},{py:.1}");
                }
                let _ = writeln!(
                    out,
                    "<polyline fill=\"none\" stroke=\"{color}\" stroke-width=\"2\" stroke-linejoin=\"round\" stroke-linecap=\"round\" points=\"{pts}\"/>"
                );
            } else if seg.len() == 1 {
                let (px, py) = seg[0];
                let _ = writeln!(
                    out,
                    "<circle cx=\"{px:.1}\" cy=\"{py:.1}\" r=\"3.2\" fill=\"{color}\"/>"
                );
            }
            seg.clear();
        };

        for (idx, val_opt) in s.values.iter().enumerate().take(n) {
            match *val_opt {
                Some(v) if v.is_finite() => segment.push((x_for(idx), y_for(v))),
                _ => flush_segment(&mut out, &mut segment, s.color),
            }
        }
        flush_segment(&mut out, &mut segment, s.color);
    }
    let _ = writeln!(out, "</svg>");

    // Legend & min/avg/max summary strip.
    let _ = writeln!(out, "<div class=\"chart-legend\">");
    for (s, st_opt) in series.iter().zip(stats_list.iter()) {
        let label = prep_text(s.label, neutral);
        match st_opt {
            Some(st) => {
                let _ = writeln!(
                    out,
                    "<div class=\"legend-item\"><span class=\"swatch\" style=\"background:{}\"></span><strong>{label}</strong> <span>min {} / avg {} / max {} {esc_unit} (n={})</span></div>",
                    s.color,
                    format_metric_value(st.min, decimals),
                    format_metric_value(st.avg, decimals),
                    format_metric_value(st.max, decimals),
                    st.count
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "<div class=\"legend-item legend-missing\"><span class=\"swatch swatch-empty\"></span><strong>{label}</strong> <span>{}</span></div>",
                    pick(lang, "无数据", "no data")
                );
            }
        }
    }
    let _ = writeln!(out, "</div>");
    if !missing_keys.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"chart-note\">{}: <code>{}</code></div>",
            pick(lang, "未上报指标", "Not reported"),
            prep_text(&missing_keys.join(", "), neutral)
        );
    }
    let _ = writeln!(out, "</article>");
    out
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TimelineSev {
    Info,
    Warn,
    Critical,
}

impl TimelineSev {
    fn filter_key(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Critical => "critical",
        }
    }

    fn badge_label(self, lang: ReportLang) -> &'static str {
        match (self, lang) {
            (Self::Info, ReportLang::Zh) => "信息",
            (Self::Warn, ReportLang::Zh) => "告警",
            (Self::Critical, ReportLang::Zh) => "严重",
            (Self::Info, ReportLang::En) => "INFO",
            (Self::Warn, ReportLang::En) => "WARN",
            (Self::Critical, ReportLang::En) => "CRITICAL",
        }
    }

    fn css_class(self) -> &'static str {
        match self {
            Self::Info => "sev-info",
            Self::Warn => "sev-warn",
            Self::Critical => "sev-critical",
        }
    }
}

struct UnifiedTimelineRow {
    utc_epoch: Option<i64>,
    ts_display: String,
    uncalibrated: bool,
    sev: TimelineSev,
    source: String,
    scope: String,
    summary: String,
    detail: String,
}

fn build_unified_timeline(
    live: &LiveSnapshotV1,
    incidents: &[IncidentReport],
    lang: ReportLang,
) -> Vec<UnifiedTimelineRow> {
    let mut rows: Vec<UnifiedTimelineRow> = Vec::new();

    for f in &live.fault_timeline {
        let raw_ts = f
            .last_seen_at
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| f.first_seen_at.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or("");
        let parsed = if raw_ts.is_empty() {
            None
        } else {
            parse_utc_epoch_s(raw_ts)
        };
        let (ts_display, uncalibrated) = match parsed {
            Some(ep) => (format_utc_iso8601(ep), false),
            None if !raw_ts.is_empty() => (raw_ts.trim().to_string(), true),
            None => (String::new(), false),
        };
        let sev = match f.severity {
            DiagnosticSeverity::Critical => TimelineSev::Critical,
            DiagnosticSeverity::Warning => TimelineSev::Warn,
            DiagnosticSeverity::Info => TimelineSev::Info,
        };
        let detail = format!(
            "{}: {} | {}: {} | x{} | {} | {} | {}",
            pick(lang, "分类", "cat"),
            f.category.as_str(),
            pick(lang, "建议", "action"),
            f.suggested_action,
            f.count,
            f.probable_cause,
            f.raw_excerpt,
            f.id
        );
        rows.push(UnifiedTimelineRow {
            utc_epoch: parsed,
            ts_display,
            uncalibrated,
            sev,
            source: f.source.clone(),
            scope: f.scope.as_str().to_string(),
            summary: f.summary.clone(),
            detail,
        });
    }

    for b in &live.boot_history {
        let raw_ts = b
            .start_utc
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| b.end_utc.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or("");
        let parsed = if raw_ts.is_empty() {
            None
        } else {
            parse_utc_epoch_s(raw_ts)
        };
        let (ts_display, uncalibrated) = match parsed {
            Some(ep) => (format_utc_iso8601(ep), false),
            None if !raw_ts.is_empty() => (raw_ts.trim().to_string(), true),
            None => (String::new(), false),
        };
        let sev = if b.clean_shutdown == Some(false) {
            TimelineSev::Warn
        } else {
            TimelineSev::Info
        };
        let shutdown_str = match b.clean_shutdown {
            Some(true) => pick(lang, "正常关机", "clean shutdown"),
            Some(false) => pick(lang, "异常重启/未正常关机", "unclean shutdown"),
            None => pick(lang, "进行中/未知", "active/unknown"),
        };
        let summary = format!("boot {:+} ({shutdown_str})", b.boot_offset);
        let detail = format!(
            "boot_id={} end={}",
            b.boot_id.as_deref().unwrap_or("—"),
            b.end_utc.as_deref().unwrap_or("—")
        );
        rows.push(UnifiedTimelineRow {
            utc_epoch: parsed,
            ts_display,
            uncalibrated,
            sev,
            source: b.source.clone(),
            scope: "boot_history".to_string(),
            summary,
            detail,
        });
    }

    for inc in incidents {
        let ts_display = format_utc_iso8601(inc.created_at_s);
        let sev = incident_severity(inc);
        let summary = format!(
            "[{} / {}] {}",
            inc.verdict.priority.as_str(),
            inc.verdict.category.as_str(),
            inc.verdict.summary
        );
        let detail = format!(
            "id={} boot={} conf={}{}",
            inc.incident_id,
            inc.boot_id,
            inc.verdict.confidence.as_str(),
            inc.verdict
                .recovered_via
                .as_deref()
                .map(|r| format!(" recovered_via={r}"))
                .unwrap_or_default()
        );
        rows.push(UnifiedTimelineRow {
            utc_epoch: Some(inc.created_at_s),
            ts_display,
            uncalibrated: false,
            sev,
            source: "incident".to_string(),
            scope: inc.verdict.priority.as_str().to_string(),
            summary,
            detail,
        });
    }

    // Real UTC timestamps sorted chronologically descending first; uncalibrated/bare entries follow.
    rows.sort_by(|a, b| match (a.utc_epoch, b.utc_epoch) {
        (Some(ea), Some(eb)) => eb
            .cmp(&ea)
            .then_with(|| b.sev.cmp(&a.sev))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.summary.cmp(&b.summary)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => b
            .uncalibrated
            .cmp(&a.uncalibrated)
            .then_with(|| b.sev.cmp(&a.sev))
            .then_with(|| a.ts_display.cmp(&b.ts_display))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.summary.cmp(&b.summary)),
    });

    rows
}

fn incident_severity(inc: &IncidentReport) -> TimelineSev {
    if inc.verdict.category == RebootCategory::GracefulShutdown {
        return TimelineSev::Info;
    }
    match inc.verdict.priority {
        VerdictPriority::P1 | VerdictPriority::P2 | VerdictPriority::P3 => TimelineSev::Critical,
        VerdictPriority::P4 => TimelineSev::Warn,
        VerdictPriority::P0 => {
            if inc.verdict.category == RebootCategory::Unknown {
                TimelineSev::Warn
            } else {
                TimelineSev::Info
            }
        }
    }
}

fn lamp_meta(lamp: HealthLamp, lang: ReportLang) -> (&'static str, &'static str) {
    match (lamp, lang) {
        (HealthLamp::Green, ReportLang::Zh) => ("lamp-green", "正常 / GREEN"),
        (HealthLamp::Yellow, ReportLang::Zh) => ("lamp-yellow", "关注 / YELLOW"),
        (HealthLamp::Red, ReportLang::Zh) => ("lamp-red", "异常 / RED"),
        (HealthLamp::Green, ReportLang::En) => ("lamp-green", "HEALTHY / GREEN"),
        (HealthLamp::Yellow, ReportLang::En) => ("lamp-yellow", "ATTENTION / YELLOW"),
        (HealthLamp::Red, ReportLang::En) => ("lamp-red", "CRITICAL / RED"),
    }
}

fn build_key_conclusion(
    lamp: HealthLamp,
    live: &LiveSnapshotV1,
    incidents: &[IncidentReport],
    lang: ReportLang,
) -> String {
    let non_benign_incidents = incidents
        .iter()
        .filter(|i| {
            i.verdict.category != RebootCategory::GracefulShutdown
                && matches!(
                    i.verdict.priority,
                    VerdictPriority::P1 | VerdictPriority::P2 | VerdictPriority::P3
                )
        })
        .count();
    let degraded_collectors = live
        .collectors
        .values()
        .filter(|c| c.status.is_degraded())
        .count();
    let crit_faults = live
        .fault_timeline
        .iter()
        .filter(|f| f.severity == DiagnosticSeverity::Critical && is_active_anomaly_fault(f))
        .count();
    let warn_count = live.warnings.len();
    let active_hw = live.mca_faults.len() + live.software_faults.len();

    match (lamp, lang) {
        (HealthLamp::Green, ReportLang::Zh) => format!(
            "实时健康状态良好：无活动 MCA/内核软件故障，无严重历史事件，无告警（采集器异常={degraded_collectors}）。"
        ),
        (HealthLamp::Yellow, ReportLang::Zh) => format!(
            "存在需要关注的项目：警告={warn_count}，采集器降级={degraded_collectors}，严重时间线项={crit_faults}，请结合下方证据与 OC 配置核查。"
        ),
        (HealthLamp::Red, ReportLang::Zh) => format!(
            "检测到严重健康异常：活动故障(MCA+SW)={active_hw}，非良性 P1-P3 事件={non_benign_incidents}，严重时间线项={crit_faults}，请优先排查硬件与内核证据。"
        ),
        (HealthLamp::Green, ReportLang::En) => format!(
            "System health looks clean: zero active MCA/software faults, zero severe incidents, zero warnings (degraded collectors={degraded_collectors})."
        ),
        (HealthLamp::Yellow, ReportLang::En) => format!(
            "Attention recommended: warnings={warn_count}, degraded collectors={degraded_collectors}, critical timeline items={crit_faults}. Review evidence and OC posture below."
        ),
        (HealthLamp::Red, ReportLang::En) => format!(
            "Critical health findings detected: active faults (MCA+SW)={active_hw}, non-benign P1-P3 incidents={non_benign_incidents}, critical timeline items={crit_faults}. Prioritize hardware/kernel triage."
        ),
    }
}

fn collector_sort_group(status: CollectorHealthStatus) -> u8 {
    match status {
        CollectorHealthStatus::Error
        | CollectorHealthStatus::Timeout
        | CollectorHealthStatus::PermissionDenied => 0,
        CollectorHealthStatus::Disabled => 1,
        CollectorHealthStatus::Ok | CollectorHealthStatus::NotSupported => 2,
    }
}

fn collector_status_css(status: CollectorHealthStatus) -> &'static str {
    match status {
        CollectorHealthStatus::Ok => "st-ok",
        CollectorHealthStatus::NotSupported => "st-muted",
        CollectorHealthStatus::Disabled => "st-warn",
        CollectorHealthStatus::PermissionDenied
        | CollectorHealthStatus::Timeout
        | CollectorHealthStatus::Error => "st-err",
    }
}

fn write_host_resources_kv(
    out: &mut String,
    res: &HostResourcesV1,
    lang: ReportLang,
    neutral: bool,
) {
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd>{} / {} MiB (<code>{}</code>)</dd>",
        pick(lang, "内存 (可用/总计)", "Memory (avail/total)"),
        res.avail_mem_mib,
        res.total_mem_mib,
        prep_text(&res.mem_source, neutral)
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd>{} / {} MiB (<code>{}</code>)</dd>",
        pick(lang, "磁盘 (可用/总计)", "Disk (avail/total)"),
        res.avail_disk_mib,
        res.total_disk_mib,
        prep_text(&res.disk_path, neutral)
    );
    if let (Some(ref sp), Some(sa)) = (&res.state_disk_path, res.state_avail_disk_mib) {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd>{sa} MiB (<code>{}</code>)</dd>",
            pick(lang, "状态目录可用空间", "State dir free"),
            prep_text(sp, neutral)
        );
    }
    if let Some(taint) = res.kernel_tainted {
        let flags = if res.kernel_taint_flags.is_empty() {
            String::new()
        } else {
            format!(" ({})", res.kernel_taint_flags.join(", "))
        };
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{taint}</code>{}</dd>",
            pick(lang, "内核 taint", "Kernel taint"),
            prep_text(&flags, neutral)
        );
    }
}

fn write_cmdline_flags(
    out: &mut String,
    flags: &KernelCmdlineFlags,
    lang: ReportLang,
    neutral: bool,
) {
    let mut items: Vec<String> = Vec::new();
    if flags.idle_poll {
        items.push("idle=poll".to_string());
    }
    if flags.mce_ignore_ce {
        items.push("mce=ignore_ce".to_string());
    }
    if flags.nmi_watchdog_disabled {
        items.push("nmi_watchdog=0".to_string());
    }
    if flags.nosoftlockup {
        items.push("nosoftlockup".to_string());
    }
    if flags.noht {
        items.push("noht".to_string());
    }
    for extra in &flags.flags {
        if !items.contains(extra) {
            items.push(extra.clone());
        }
    }
    if items.is_empty() {
        let _ = writeln!(
            out,
            "<dd class=\"muted\">{}</dd>",
            pick(lang, "无诊断影响启动参数", "No diagnostic-affecting flags")
        );
    } else {
        let mut pills = String::new();
        for it in &items {
            let _ = write!(
                pills,
                "<span class=\"pill pill-warn\">{}</span> ",
                prep_text(it, neutral)
            );
        }
        let _ = writeln!(out, "<dd>{pills}</dd>");
    }
}

fn write_oc_posture_card(out: &mut String, oc: &OcPosture, lang: ReportLang, neutral: bool) {
    let _ = writeln!(out, "<article class=\"info-card\">");
    let _ = writeln!(
        out,
        "<h3>{}</h3><dl class=\"kv\">",
        pick(lang, "超频/功耗姿态 (oc_posture)", "OC Posture")
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><span class=\"pill\">{}</span></dd>",
        pick(lang, "状态", "Status"),
        escape_html(oc.status.as_str())
    );
    if !oc.signals.is_empty() {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd>{}</dd>",
            pick(lang, "信号", "Signals"),
            prep_text(&oc.signals.join("; "), neutral)
        );
    }
    let power_line = format!(
        "TDP={}W / PL1={}W / PL2={}W / peak={}W",
        oc.spec_tdp_w
            .map(|v| format!("{v:.0}"))
            .unwrap_or_else(|| "—".to_string()),
        oc.pl1_w
            .map(|v| format!("{v:.0}"))
            .unwrap_or_else(|| "—".to_string()),
        oc.pl2_w
            .map(|v| format!("{v:.0}"))
            .unwrap_or_else(|| "—".to_string()),
        oc.peak_observed_pkg_w
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_string()),
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><code>{}</code></dd>",
        pick(lang, "功耗门限", "Power limits"),
        escape_html(&power_line)
    );
    if oc.mem_rated_mts.is_some() || oc.mem_configured_mts.is_some() {
        let mem_line = format!(
            "rated={} / configured={} MT/s",
            oc.mem_rated_mts
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".to_string()),
            oc.mem_configured_mts
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".to_string()),
        );
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{}</code></dd>",
            pick(lang, "内存频率", "Memory speed"),
            escape_html(&mem_line)
        );
    }
    if oc.base_freq_mhz.is_some() || oc.peak_observed_freq_mhz.is_some() {
        let freq_line = format!(
            "base={} / peak={} MHz",
            oc.base_freq_mhz
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".to_string()),
            oc.peak_observed_freq_mhz
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".to_string()),
        );
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{}</code></dd>",
            pick(lang, "核心频率", "Core freq"),
            escape_html(&freq_line)
        );
    }
    if let Some(ref pm) = oc.provider_meta {
        let mut bits = Vec::new();
        if let Some(a) = pm.oc_active {
            bits.push(format!("oc_active={a}"));
        }
        if let Some(mv) = pm.vcore_offset_mv {
            bits.push(format!("vcore_offset={mv}mV"));
        }
        if let Some(ref co) = pm.co_profile {
            bits.push(format!("co={co}"));
        }
        if let Some(bclk) = pm.bclk_mhz {
            bits.push(format!("bclk={bclk:.2}MHz"));
        }
        if let Some(fclk) = pm.fclk_mhz {
            bits.push(format!("fclk={fclk}MHz"));
        }
        if let Some(ppt) = pm.ppt_limit_w {
            bits.push(format!("ppt={ppt:.0}W"));
        }
        if !bits.is_empty() {
            let _ = writeln!(
                out,
                "<dt>{}</dt><dd><code>{}</code></dd>",
                pick(lang, "扩展元数据", "Provider meta"),
                prep_text(&bits.join(", "), neutral)
            );
        }
    }
    let _ = writeln!(out, "</dl></article>");
}

fn write_hw_health_card(
    out: &mut String,
    hh: &HardwareHealthSummary,
    lang: ReportLang,
    neutral: bool,
) {
    let _ = writeln!(out, "<article class=\"info-card\">");
    let _ = writeln!(
        out,
        "<h3>{}</h3><dl class=\"kv\">",
        pick(lang, "硬件健康摘要 (hardware_health)", "Hardware Health")
    );
    for (k, v) in [
        ("ECC", hh.ecc.as_str()),
        ("NVMe", hh.nvme.as_str()),
        ("PCIe AER", hh.pcie_aer.as_str()),
        ("PSU", hh.psu.as_str()),
    ] {
        let cls = match v {
            "clean" | "redundant" => "st-ok",
            "errors" | "degraded" => "st-err",
            "firmware_first" => "st-warn",
            _ => "st-muted",
        };
        let _ = writeln!(
            out,
            "<dt>{k}</dt><dd><span class=\"status-badge {cls}\">{}</span></dd>",
            escape_html(v)
        );
    }
    if let Some(margin) = hh.thermal_margin_c {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{margin:.1} °C</code></dd>",
            pick(lang, "热裕量", "Thermal margin")
        );
    }
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd>{}</dd>",
        pick(lang, "汇总", "Summary"),
        prep_text(&hh.summary_line, neutral)
    );
    let _ = writeln!(out, "</dl></article>");
}

fn write_blackbox_tail_card(
    out: &mut String,
    tail: &BlackboxTailSummary,
    lang: ReportLang,
    neutral: bool,
) {
    let _ = writeln!(out, "<article class=\"info-card\">");
    let _ = writeln!(
        out,
        "<h3>{}</h3><dl class=\"kv\">",
        pick(lang, "黑匣子尾部摘要", "Blackbox Tail Snapshot")
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><code>{}</code> ({}s / {} frames)</dd>",
        pick(lang, "窗口", "Window"),
        prep_text(tail.tail_wall_utc.as_deref().unwrap_or("—"), neutral),
        tail.window_sec,
        tail.window_frames
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><code>{} / {}</code></dd>",
        pick(lang, "提供者", "Provider"),
        prep_text(tail.provider_kind.as_deref().unwrap_or("—"), neutral),
        prep_text(tail.provider_state.as_deref().unwrap_or("—"), neutral)
    );
    let metrics = format!(
        "Pkg={}W | PSU={}W | CPU={}C | DIMM={}C | VRM={}C | Freq={}MHz | Vcore={}mV",
        tail.pkg_power_w
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_string()),
        tail.psu_input_w
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_string()),
        tail.cpu_temp_c
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_string()),
        tail.dimm_temp_c
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_string()),
        tail.vrm_temp_c
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_string()),
        tail.core_freq_mhz
            .map(|v| v.to_string())
            .unwrap_or_else(|| "—".to_string()),
        tail.min_vcore_mv
            .map(|v| v.to_string())
            .unwrap_or_else(|| "—".to_string()),
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><code>{}</code></dd>",
        pick(lang, "读数", "Readings"),
        escape_html(&metrics)
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><code>0x{:08x}</code>{}</dd>",
        pick(lang, "限频标志", "Throttle flags"),
        tail.throttle_flags,
        tail.load_waveform
            .map(|w| format!(" ({})", escape_html(w.as_str())))
            .unwrap_or_default()
    );
    if !tail.missing_metrics.is_empty() {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{}</code></dd>",
            pick(lang, "缺失传感器", "Missing sensors"),
            prep_text(&tail.missing_metrics.join(", "), neutral)
        );
    }
    let _ = writeln!(out, "</dl></article>");
}

fn write_collectors_section(
    out: &mut String,
    collectors: &std::collections::BTreeMap<String, CollectorHealth>,
    lang: ReportLang,
    neutral: bool,
) {
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(
        out,
        "<h2>{} <span class=\"count-pill\">{}</span></h2>",
        pick(lang, "采集器状态矩阵", "Collector Status Matrix"),
        collectors.len()
    );
    if collectors.is_empty() {
        let _ = writeln!(
            out,
            "<p class=\"muted\">{}</p></section>",
            pick(
                lang,
                "未记录采集器健康信息。",
                "No collector health entries recorded."
            )
        );
        return;
    }

    let mut items: Vec<(&String, &CollectorHealth)> = collectors.iter().collect();
    items.sort_by(|(na, ha), (nb, hb)| {
        collector_sort_group(ha.status)
            .cmp(&collector_sort_group(hb.status))
            .then_with(|| na.cmp(nb))
    });

    for (name, h) in items {
        let group = collector_sort_group(h.status);
        let open_attr = if group < 2 { " open" } else { "" };
        let cls = collector_status_css(h.status);
        let iso_badge = h
            .collector_status
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| {
                format!(
                    " <span class=\"pill pill-warn\">{}</span>",
                    prep_text(s, neutral)
                )
            })
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "<details class=\"collector-item\"{open_attr}><summary><span class=\"status-badge {cls}\">{}</span> <strong>{}</strong>{iso_badge} <span class=\"muted-meta\">{} ms · {} {}</span></summary><div class=\"details-body\">{}</div></details>",
            escape_html(h.status.as_str()),
            prep_text(name, neutral),
            h.duration_ms,
            h.records_found,
            pick(lang, "条记录", "records"),
            prep_text(&h.detail, neutral)
        );
    }
    let _ = writeln!(out, "</section>");
}

fn write_incidents_section(
    out: &mut String,
    incidents: &[IncidentReport],
    lang: ReportLang,
    neutral: bool,
) {
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(
        out,
        "<h2>{} <span class=\"count-pill\">{}</span></h2>",
        pick(lang, "历史事件卡片", "Recent Incident Cards"),
        incidents.len()
    );
    if incidents.is_empty() {
        let _ = writeln!(
            out,
            "<p class=\"muted\">{}</p></section>",
            pick(lang, "未发现历史事件记录。", "No incident records bundled.")
        );
        return;
    }

    for inc in incidents {
        let sev = incident_severity(inc);
        let open_attr = if sev == TimelineSev::Critical {
            " open"
        } else {
            ""
        };
        let ts_utc = format_utc_iso8601(inc.created_at_s);
        let _ = writeln!(
            out,
            "<details class=\"incident-card\"{open_attr}><summary><span class=\"status-badge {}\">{}</span> <strong>{}</strong> · <code>{}</code> · {}</summary><div class=\"details-body\">",
            sev.css_class(),
            escape_html(inc.verdict.priority.as_str()),
            escape_html(inc.verdict.category.as_str()),
            prep_text(&inc.incident_id, neutral),
            escape_html(&ts_utc)
        );
        let _ = writeln!(out, "<dl class=\"kv\">");
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd>{}</dd>",
            pick(lang, "结论摘要", "Verdict"),
            prep_text(&inc.verdict.summary, neutral)
        );
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{}</code> (boot: <code>{}</code>)</dd>",
            pick(lang, "置信度", "Confidence"),
            escape_html(inc.verdict.confidence.as_str()),
            prep_text(&inc.boot_id, neutral)
        );
        if let Some(ref rec) = inc.verdict.recovered_via {
            let _ = writeln!(
                out,
                "<dt>{}</dt><dd>{}</dd>",
                pick(lang, "恢复途径", "Recovered via"),
                prep_text(rec, neutral)
            );
        }
        if !inc.verdict.conflicts.is_empty() {
            let _ = writeln!(
                out,
                "<dt>{}</dt><dd>{}</dd>",
                pick(lang, "证据冲突", "Conflicts"),
                prep_text(&inc.verdict.conflicts.join(" | "), neutral)
            );
        }
        if let Some(ref attr) = inc.attribution {
            let _ = writeln!(
                out,
                "<dt>{}</dt><dd><code>{}</code> ({}) — {}</dd>",
                pick(lang, "归因", "Attribution"),
                escape_html(attr.primary.as_str()),
                escape_html(attr.confidence.as_str()),
                prep_text(&attr.summary, neutral)
            );
        }
        if let Some(ref hh) = inc.hardware_health {
            let _ = writeln!(
                out,
                "<dt>{}</dt><dd>{}</dd>",
                pick(lang, "硬件健康", "Hardware health"),
                prep_text(&hh.summary_line, neutral)
            );
        }
        if let Some(ref oc) = inc.oc_posture {
            let _ = writeln!(
                out,
                "<dt>{}</dt><dd><code>{}</code> ({})</dd>",
                pick(lang, "OC 姿态", "OC posture"),
                escape_html(oc.status.as_str()),
                prep_text(&oc.signals.join(", "), neutral)
            );
        }
        if inc.bmc_clock.bmc_present {
            let dual = if inc.bmc_clock.dual_clock_detected {
                pick(lang, " [检测到双时钟偏差]", " [dual clock detected]")
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "<dt>BMC Clock</dt><dd>valid={} delta={}s{dual}</dd>",
                inc.bmc_clock.bmc_clock_valid,
                inc.bmc_clock
                    .delta_s
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "—".to_string())
            );
        }
        if let Some(ref bc) = inc.boot_continuity {
            let _ = writeln!(
                out,
                "<dt>{}</dt><dd>prev={} → {} | curr={} | downtime={}s | unclean_streak={}</dd>",
                pick(lang, "启动连续性", "Boot continuity"),
                prep_text(bc.prev_boot_start_utc.as_deref().unwrap_or("—"), neutral),
                prep_text(bc.prev_boot_end_utc.as_deref().unwrap_or("—"), neutral),
                prep_text(bc.curr_boot_start_utc.as_deref().unwrap_or("—"), neutral),
                bc.downtime_s
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "—".to_string()),
                bc.consecutive_unclean_boots
            );
        }
        if !inc.mca_faults.is_empty() {
            let _ = writeln!(out, "<dt>MCA ({})</dt><dd>", inc.mca_faults.len());
            for m in &inc.mca_faults {
                let _ =
                    writeln!(
                    out,
                    "<div class=\"sub-rec\">[{}] bank={} uncorr={} cpu={} dimm={} bdf={} {}</div>",
                    prep_text(&m.vendor, neutral),
                    m.bank.map(|b| b.to_string()).unwrap_or_else(|| "—".to_string()),
                    m.uncorrected,
                    m.cpu_id.map(|c| c.to_string()).unwrap_or_else(|| "—".to_string()),
                    prep_text(m.dimm_slot.as_deref().unwrap_or("—"), neutral),
                    prep_text(m.pcie_bdf.as_deref().unwrap_or("—"), neutral),
                    prep_text(&m.raw_excerpt, neutral)
                );
            }
            let _ = writeln!(out, "</dd>");
        }
        if !inc.software_faults.is_empty() {
            let _ = writeln!(out, "<dt>SW ({})</dt><dd>", inc.software_faults.len());
            for sf in &inc.software_faults {
                let _ =
                    writeln!(
                    out,
                    "<div class=\"sub-rec\">[{}] mod={} rip={} cpu={} task={} hw_corr={} {}</div>",
                    escape_html(sf.kind.as_str()),
                    prep_text(sf.culprit_module.as_deref().unwrap_or("—"), neutral),
                    prep_text(sf.rip_symbol.as_deref().unwrap_or("—"), neutral),
                    sf.cpu_id.map(|c| c.to_string()).unwrap_or_else(|| "—".to_string()),
                    prep_text(sf.task_comm.as_deref().unwrap_or("—"), neutral),
                    sf.suspected_hw_corruption,
                    prep_text(&sf.raw_excerpt, neutral)
                );
            }
            let _ = writeln!(out, "</dd>");
        }
        if let Some(ref uc) = inc.userspace_crashes {
            if uc.total_crashes > 0 || uc.suspected_hw_storm {
                let _ = writeln!(
                    out,
                    "<dt>{}</dt><dd>total={} (SEGV={}, ILL={}, BUS={}) storm={} {}</dd>",
                    pick(lang, "用户态崩溃", "Userspace crashes"),
                    uc.total_crashes,
                    uc.sigsegv_count,
                    uc.sigill_count,
                    uc.sigbus_count,
                    uc.suspected_hw_storm,
                    prep_text(uc.storm_reason.as_deref().unwrap_or(""), neutral)
                );
            }
        }
        if !inc.stale_kdump_ignored.is_empty() {
            let _ = writeln!(
                out,
                "<dt>{}</dt><dd>{}</dd>",
                pick(lang, "忽略过期 kdump", "Stale kdump ignored"),
                prep_text(&inc.stale_kdump_ignored.join(", "), neutral)
            );
        }
        if !inc.collectors_status.is_empty() {
            let parts: Vec<String> = inc
                .collectors_status
                .iter()
                .map(|c| format!("{}={}", c.name, collector_state_str(c.status)))
                .collect();
            let _ = writeln!(
                out,
                "<dt>{}</dt><dd><code>{}</code></dd>",
                pick(lang, "事件采集器", "Incident collectors"),
                prep_text(&parts.join(", "), neutral)
            );
        }
        let _ = writeln!(out, "</dl></div></details>");
    }
    let _ = writeln!(out, "</section>");
}

/// Render a 100% offline, self-contained single-file HTML diagnostic report (`REPORT.html`).
///
/// Guarantees:
/// - Zero external network references (`http://`, `https://`, `//cdn`, `<link>`, `src=`, `href=`,
///   `fetch`, `XMLHttpRequest`, remote fonts or images).
/// - Strictly escaped dynamic HTML/attributes via [`escape_html`] and zero `innerHTML` in JS.
/// - Four pure-Rust inline `<svg>` telemetry charts downsampled to `<= max_svg_points`.
/// - When `neutral == true`, zero `hwbox` / `HWBOX` brand tokens appear in templates, CSS/JS,
///   SVG titles, or scrubbed dynamic strings.
/// - Deterministic pure-LF (`\n`) UTF-8 output.
#[allow(dead_code, clippy::too_many_arguments)]
pub fn render_report_html(
    manifest: &GrabManifestV1,
    live: &LiveSnapshotV1,
    incidents: &[IncidentReport],
    grab_summary_text: &str,
    rows: &[TelemetrySampleRow],
    lang: ReportLang,
    neutral: bool,
    max_svg_points: usize,
) -> String {
    let html_lang = match lang {
        ReportLang::Zh => "zh-CN",
        ReportLang::En => "en",
    };
    let doc_title = match (neutral, lang) {
        (true, ReportLang::Zh) => "离线诊断报告",
        (true, ReportLang::En) => "Offline Diagnostic Report",
        (false, ReportLang::Zh) => "hwbox 离线诊断报告",
        (false, ReportLang::En) => "hwbox Offline Diagnostic Report",
    };
    let lamp = compute_health_lamp(live, incidents);
    let (lamp_cls, lamp_text) = lamp_meta(lamp, lang);
    let conclusion = build_key_conclusion(lamp, live, incidents, lang);
    let sampled: Vec<&TelemetrySampleRow> = if max_svg_points == 0 {
        Vec::new()
    } else {
        downsample_rows(rows, max_svg_points)
    };
    let timeline = build_unified_timeline(live, incidents, lang);
    let crit_count = timeline
        .iter()
        .filter(|r| r.sev == TimelineSev::Critical)
        .count();
    let warn_count = timeline
        .iter()
        .filter(|r| r.sev == TimelineSev::Warn)
        .count();
    let info_count = timeline
        .iter()
        .filter(|r| r.sev == TimelineSev::Info)
        .count();

    let mut out = String::with_capacity(32 * 1024);
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"{html_lang}\">");
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        out,
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    );
    let _ = writeln!(
        out,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\">"
    );
    let _ = writeln!(out, "<title>{}</title>", escape_html(doc_title));
    let _ = writeln!(out, "<style>{REPORT_CSS}</style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body>");
    let _ = writeln!(out, "<main class=\"wrap\">");

    // Top health lamp header.
    let _ = writeln!(out, "<header class=\"hero\">");
    let _ = writeln!(out, "<div class=\"hero-top\">");
    let _ = writeln!(out, "<div>");
    let _ = writeln!(out, "<h1>{}</h1>", escape_html(doc_title));
    let _ = writeln!(
        out,
        "<p class=\"hero-sub\">{}: <code>{}</code> · {}: <code>{}</code></p>",
        pick(lang, "采集时间 (UTC)", "Captured (UTC)"),
        prep_text(&manifest.captured_at_utc, neutral),
        pick(lang, "主机", "Host"),
        prep_text(&live.host.hostname, neutral)
    );
    let _ = writeln!(out, "</div>");
    let _ = writeln!(
        out,
        "<div class=\"lamp {lamp_cls}\" role=\"status\"><span class=\"lamp-dot\"></span>{}</div>",
        escape_html(lamp_text)
    );
    let _ = writeln!(out, "</div>");
    let _ = writeln!(
        out,
        "<p class=\"conclusion\">{}</p>",
        prep_text(&conclusion, neutral)
    );
    let _ = writeln!(out, "</header>");

    // Doctor / live warnings banner.
    if !live.warnings.is_empty() || !manifest.warnings.is_empty() {
        let _ = writeln!(out, "<section class=\"warn-banner\" role=\"alert\">");
        let _ = writeln!(
            out,
            "<strong>{}</strong><ul>",
            pick(lang, "告警 / 诊断提示", "Warnings & Notes")
        );
        for w in &live.warnings {
            let _ = writeln!(out, "<li>{}</li>", prep_text(w, neutral));
        }
        for w in &manifest.warnings {
            if !live.warnings.contains(w) {
                let _ = writeln!(out, "<li>{}</li>", prep_text(w, neutral));
            }
        }
        let _ = writeln!(out, "</ul></section>");
    }

    // Overview cards grid.
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(
        out,
        "<h2>{}</h2>",
        pick(
            lang,
            "主机概览与采集配置",
            "Host Overview & Capture Options"
        )
    );
    let _ = writeln!(out, "<div class=\"card-grid\">");

    // Host card.
    let _ = writeln!(out, "<article class=\"info-card\">");
    let _ = writeln!(
        out,
        "<h3>{}</h3><dl class=\"kv\">",
        pick(lang, "主机与内核", "Host & Kernel")
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><code>{}</code></dd>",
        pick(lang, "主机名", "Hostname"),
        prep_text(&live.host.hostname, neutral)
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><code>{}</code></dd>",
        pick(lang, "内核", "Kernel"),
        prep_text(&live.host.kernel, neutral)
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><code>{}</code></dd>",
        pick(lang, "架构", "Arch"),
        prep_text(&live.host.arch, neutral)
    );
    let _ = writeln!(
        out,
        "<dt>Boot ID</dt><dd><code>{}</code></dd>",
        prep_text(&live.boot_id, neutral)
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd>{}</dd>",
        pick(lang, "运行时长", "Uptime"),
        live.uptime_s
            .map(format_uptime)
            .unwrap_or_else(|| "—".to_string())
    );
    let _ = writeln!(
        out,
        "<dt>Lockdown / SB</dt><dd><code>{}</code> / {}</dd>",
        prep_text(&live.host.lockdown, neutral),
        live.host
            .secure_boot
            .map(|b| if b { "on" } else { "off" })
            .unwrap_or("—")
    );
    if let Some(ref res) = live.host_resources {
        write_host_resources_kv(&mut out, res, lang, neutral);
    }
    let _ = writeln!(
        out,
        "<dt>{}</dt>",
        pick(lang, "启动参数标志", "Cmdline flags")
    );
    match live.kernel_cmdline_flags {
        Some(ref fl) => write_cmdline_flags(&mut out, fl, lang, neutral),
        None => {
            let _ = writeln!(out, "<dd class=\"muted\">—</dd>");
        }
    }
    let _ = writeln!(out, "</dl></article>");

    // Capture options card.
    let _ = writeln!(out, "<article class=\"info-card\">");
    let _ = writeln!(
        out,
        "<h3>{}</h3><dl class=\"kv\">",
        pick(lang, "采集参数", "Capture Options")
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><code>{}</code></dd>",
        pick(lang, "模式", "Mode"),
        prep_text(&manifest.mode, neutral)
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd><code>{}</code></dd>",
        pick(lang, "采集器版本", "Collector version"),
        prep_text(&manifest.hwbox_version, neutral)
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd>redacted={} · no_collect={} · full_ring={} · live={} · history={}</dd>",
        pick(lang, "开关", "Flags"),
        manifest.redacted,
        manifest.no_collect,
        manifest.full_ring_included,
        manifest.live_included,
        manifest.boot_history_included
    );
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd>{} / {}</dd>",
        pick(lang, "请求/打包事件数", "Requested / bundled"),
        manifest.requested_last,
        manifest.incident_count
    );
    if let Some(ref fmt) = manifest.archive_format {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{}</code></dd>",
            pick(lang, "归档格式", "Archive format"),
            prep_text(fmt, neutral)
        );
    }
    if let Some(ref cid) = manifest.correlation_id {
        let _ = writeln!(
            out,
            "<dt>Correlation ID</dt><dd><code>{}</code></dd>",
            prep_text(cid, neutral)
        );
    }
    if !manifest.requested_collectors.is_empty() {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{}</code></dd>",
            pick(lang, "指定采集器", "Requested collectors"),
            prep_text(&manifest.requested_collectors.join(", "), neutral)
        );
    }
    if !manifest.skipped_collectors.is_empty() {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{}</code></dd>",
            pick(lang, "跳过采集器", "Skipped collectors"),
            prep_text(&manifest.skipped_collectors.join(", "), neutral)
        );
    }
    if let Some(ref tr) = manifest.truncation_report {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd>budget={}B · final={}B · truncated={} · dropped={}</dd>",
            pick(lang, "体积预算", "Archive budget"),
            tr.budget_bytes,
            tr.final_archive_bytes,
            tr.truncated_count,
            tr.dropped_count
        );
    }
    let _ = writeln!(out, "</dl></article>");

    if let Some(ref oc) = live.oc_posture {
        write_oc_posture_card(&mut out, oc, lang, neutral);
    }
    if let Some(ref hh) = live.hardware_health {
        write_hw_health_card(&mut out, hh, lang, neutral);
    }
    if let Some(ref tail) = live.blackbox_tail {
        write_blackbox_tail_card(&mut out, tail, lang, neutral);
    }

    let _ = writeln!(out, "</div></section>");

    // Pure-Rust inline SVG telemetry charts.
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(
        out,
        "<h2>{} <span class=\"count-pill\">{} / {} {}</span></h2>",
        pick(
            lang,
            "遥测趋势图 (离线 SVG)",
            "Telemetry Charts (Offline SVG)"
        ),
        sampled.len(),
        rows.len(),
        pick(lang, "采样点", "samples")
    );
    let _ = writeln!(out, "<div class=\"chart-grid\">");

    let power_series = [
        SeriesSpec {
            key: "pkg_power_w",
            label: "pkg_power_w",
            color: "#2563eb",
            values: sampled.iter().map(|r| finite_opt(r.pkg_power_w)).collect(),
        },
        SeriesSpec {
            key: "psu_input_w",
            label: "psu_input_w",
            color: "#0d9488",
            values: sampled.iter().map(|r| finite_opt(r.psu_input_w)).collect(),
        },
    ];
    out.push_str(&render_svg_chart(
        pick(lang, "功耗趋势 (Pkg / PSU)", "Power (Pkg / PSU)"),
        "W",
        1,
        &sampled,
        &power_series,
        lang,
        neutral,
    ));

    let temp_series = [
        SeriesSpec {
            key: "cpu_temp_c",
            label: "cpu_temp_c",
            color: "#dc2626",
            values: sampled.iter().map(|r| finite_opt(r.cpu_temp_c)).collect(),
        },
        SeriesSpec {
            key: "dimm_temp_c",
            label: "dimm_temp_c",
            color: "#d97706",
            values: sampled.iter().map(|r| finite_opt(r.dimm_temp_c)).collect(),
        },
        SeriesSpec {
            key: "vrm_temp_c",
            label: "vrm_temp_c",
            color: "#7c3aed",
            values: sampled.iter().map(|r| finite_opt(r.vrm_temp_c)).collect(),
        },
    ];
    out.push_str(&render_svg_chart(
        pick(
            lang,
            "温度趋势 (CPU / DIMM / VRM)",
            "Temperatures (CPU / DIMM / VRM)",
        ),
        "°C",
        1,
        &sampled,
        &temp_series,
        lang,
        neutral,
    ));

    let freq_series = [SeriesSpec {
        key: "core_freq_mhz",
        label: "core_freq_mhz",
        color: "#4f46e5",
        values: sampled
            .iter()
            .map(|r| r.core_freq_mhz.map(|v| v as f64))
            .collect(),
    }];
    out.push_str(&render_svg_chart(
        pick(lang, "核心频率趋势", "Core Frequency"),
        "MHz",
        0,
        &sampled,
        &freq_series,
        lang,
        neutral,
    ));

    let vcore_series = [SeriesSpec {
        key: "vcore_mv",
        label: "vcore_mv",
        color: "#059669",
        values: sampled
            .iter()
            .map(|r| r.vcore_mv.map(|v| v as f64))
            .collect(),
    }];
    out.push_str(&render_svg_chart(
        pick(lang, "核心电压趋势 (Vcore)", "Core Voltage (Vcore)"),
        "mV",
        0,
        &sampled,
        &vcore_series,
        lang,
        neutral,
    ));

    let _ = writeln!(out, "</div></section>");

    // Cross-source unified filterable timeline.
    let _ = writeln!(out, "<section class=\"panel\" id=\"timeline-panel\">");
    let _ = writeln!(
        out,
        "<h2>{} <span class=\"count-pill\" id=\"tl-count\">{}</span></h2>",
        pick(lang, "跨源统一时间线", "Unified Cross-Source Timeline"),
        timeline.len()
    );
    let _ = writeln!(out, "<div class=\"tl-controls\">");
    let _ = writeln!(
        out,
        "<div class=\"btn-group\" role=\"group\" aria-label=\"{}\">",
        pick(lang, "按严重度筛选", "Filter by severity")
    );
    let _ = writeln!(
        out,
        "<button type=\"button\" class=\"flt-btn is-active\" data-filter=\"all\">{} ({})</button>",
        pick(lang, "全部", "All"),
        timeline.len()
    );
    let _ = writeln!(
        out,
        "<button type=\"button\" class=\"flt-btn\" data-filter=\"critical\">{} ({crit_count})</button>",
        pick(lang, "严重", "Critical")
    );
    let _ = writeln!(
        out,
        "<button type=\"button\" class=\"flt-btn\" data-filter=\"warn\">{} ({warn_count})</button>",
        pick(lang, "告警", "Warn")
    );
    let _ = writeln!(
        out,
        "<button type=\"button\" class=\"flt-btn\" data-filter=\"info\">{} ({info_count})</button>",
        pick(lang, "信息", "Info")
    );
    let _ = writeln!(out, "</div>");
    let _ = writeln!(
        out,
        "<input type=\"search\" id=\"tl-search\" class=\"tl-search\" placeholder=\"{}\" aria-label=\"{}\">",
        pick(lang, "关键词过滤 (来源/摘要/模块/BDF)...", "Search keyword (source/summary/module/BDF)..."),
        pick(lang, "搜索时间线", "Search timeline")
    );
    let _ = writeln!(out, "</div>");

    if timeline.is_empty() {
        let _ = writeln!(
            out,
            "<p class=\"muted\">{}</p>",
            pick(lang, "当前无时间线事件。", "No timeline events recorded.")
        );
    } else {
        let _ = writeln!(out, "<div class=\"table-wrap\"><table class=\"tl-table\">");
        let _ = writeln!(
            out,
            "<thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody id=\"tl-body\">",
            pick(lang, "时间 (UTC)", "Time (UTC)"),
            pick(lang, "级别", "Severity"),
            pick(lang, "来源 / 范围", "Source / Scope"),
            pick(lang, "摘要", "Summary"),
            pick(lang, "详情", "Details")
        );
        for row in &timeline {
            let ts_cell = if row.ts_display.is_empty() {
                format!(
                    "<span class=\"pill pill-muted\">{}</span>",
                    pick(lang, "无时间戳", "no timestamp")
                )
            } else if row.uncalibrated {
                format!(
                    "<code>{}</code> <span class=\"pill pill-warn\">{}</span>",
                    prep_text(&row.ts_display, neutral),
                    pick(lang, "未校准本地时间", "uncalibrated local")
                )
            } else {
                format!("<code>{}</code>", prep_text(&row.ts_display, neutral))
            };
            let _ = writeln!(
                out,
                "<tr class=\"tl-row\" data-sev=\"{}\"><td class=\"col-ts\">{ts_cell}</td><td><span class=\"status-badge {}\">{}</span></td><td><code>{}</code><div class=\"muted-meta\">{}</div></td><td>{}</td><td class=\"col-detail\">{}</td></tr>",
                row.sev.filter_key(),
                row.sev.css_class(),
                row.sev.badge_label(lang),
                prep_text(&row.source, neutral),
                prep_text(&row.scope, neutral),
                prep_text(&row.summary, neutral),
                prep_text(&row.detail, neutral)
            );
        }
        let _ = writeln!(out, "</tbody></table></div>");
    }
    let _ = writeln!(out, "</section>");

    // Collector health matrix.
    write_collectors_section(&mut out, &live.collectors, lang, neutral);

    // Collapsible recent incident cards.
    write_incidents_section(&mut out, incidents, lang, neutral);

    // Collapsible GRAB_SUMMARY.txt raw dump.
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(
        out,
        "<details><summary class=\"summary-heading\">{}</summary><pre class=\"raw-pre\">{}</pre></details>",
        pick(lang, "原始摘要 (GRAB_SUMMARY.txt)", "Raw Summary (GRAB_SUMMARY.txt)"),
        prep_text(grab_summary_text, neutral)
    );
    let _ = writeln!(out, "</section>");

    let footer_text = match (neutral, lang) {
        (true, ReportLang::Zh) => "离线单文件诊断报告 · 零外部依赖 · 所有内容均为静态只读快照",
        (true, ReportLang::En) => "Offline single-file diagnostic report · Zero external dependencies · Read-only static snapshot",
        (false, ReportLang::Zh) => "hwbox 离线单文件诊断报告 · 零外部依赖 · 所有内容均为静态只读快照",
        (false, ReportLang::En) => "hwbox offline single-file diagnostic report · Zero external dependencies · Read-only static snapshot",
    };
    let _ = writeln!(
        out,
        "<footer class=\"foot\">{}</footer>",
        escape_html(footer_text)
    );
    let _ = writeln!(out, "</main>");
    let _ = writeln!(out, "<script>{REPORT_JS}</script>");
    let _ = writeln!(out, "</body>");
    let _ = writeln!(out, "</html>");
    out
}

const REPORT_CSS: &str = r#"/* Offline single-file diagnostic report styles */
:root {
  --bg: #f4f6f9;
  --surface: #ffffff;
  --ink: #111827;
  --muted: #6b7280;
  --border: #e5e7eb;
  --accent: #2563eb;
  --ok-bg: #dcfce7;
  --ok-fg: #166534;
  --warn-bg: #fef3c7;
  --warn-fg: #92400e;
  --err-bg: #fee2e2;
  --err-fg: #991b1b;
  --info-bg: #e0f2fe;
  --info-fg: #075985;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Noto Sans CJK SC", "Microsoft YaHei", sans-serif;
  background: var(--bg);
  color: var(--ink);
  line-height: 1.5;
  font-size: 14px;
}
.wrap { max-width: 1220px; margin: 0 auto; padding: 20px 16px 40px; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
h1 { margin: 0; font-size: 22px; }
h2 { margin: 0 0 12px; font-size: 16px; display: flex; align-items: center; gap: 8px; }
h3 { margin: 0 0 8px; font-size: 14px; }
.hero, .panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
  margin-bottom: 14px;
}
.hero-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
.hero-sub { margin: 4px 0 0; color: var(--muted); font-size: 13px; }
.conclusion { margin: 12px 0 0; padding: 10px 12px; background: #f9fafb; border-left: 3px solid var(--accent); border-radius: 4px; }
.lamp {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 7px 14px;
  border-radius: 999px;
  font-weight: 700;
  font-size: 13px;
  border: 1px solid transparent;
}
.lamp-dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
.lamp-green { background: var(--ok-bg); color: var(--ok-fg); border-color: #86efac; }
.lamp-green .lamp-dot { background: #16a34a; }
.lamp-yellow { background: var(--warn-bg); color: var(--warn-fg); border-color: #fcd34d; }
.lamp-yellow .lamp-dot { background: #d97706; }
.lamp-red { background: var(--err-bg); color: var(--err-fg); border-color: #fca5a5; }
.lamp-red .lamp-dot { background: #dc2626; }
.warn-banner {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border: 1px solid #fcd34d;
  border-radius: 8px;
  padding: 10px 14px;
  margin-bottom: 14px;
}
.warn-banner ul { margin: 6px 0 0; padding-left: 18px; }
.card-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 12px; }
.info-card { border: 1px solid var(--border); border-radius: 8px; padding: 12px; background: #fcfcfd; }
.kv { display: grid; grid-template-columns: 128px 1fr; gap: 4px 10px; margin: 0; font-size: 12.5px; }
.kv dt { color: var(--muted); font-weight: 600; }
.kv dd { margin: 0; word-break: break-word; }
.chart-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 12px; }
.chart-card { border: 1px solid var(--border); border-radius: 8px; padding: 12px; background: #fcfcfd; }
.chart-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }
.unit-pill, .count-pill, .pill {
  display: inline-block;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 11.5px;
  background: #f3f4f6;
  color: #374151;
}
.pill-warn { background: var(--warn-bg); color: var(--warn-fg); }
.pill-muted { background: #f3f4f6; color: var(--muted); }
.chart-svg { width: 100%; height: auto; display: block; }
.plot-bg { fill: #ffffff; }
.grid-line { stroke: #e5e7eb; stroke-width: 1; stroke-dasharray: 3,3; }
.axis-line { stroke: #9ca3af; stroke-width: 1; }
.axis-text { fill: #6b7280; font-size: 10.5px; font-family: ui-monospace, Menlo, monospace; }
.chart-empty {
  border: 1px dashed #d1d5db;
  border-radius: 6px;
  padding: 36px 12px;
  text-align: center;
  background: #ffffff;
  color: var(--muted);
}
.empty-title { font-weight: 600; color: #374151; margin-bottom: 4px; }
.empty-sub { font-size: 12px; }
.chart-legend { margin-top: 6px; font-size: 12px; display: flex; flex-direction: column; gap: 2px; }
.legend-item { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.legend-missing { color: var(--muted); }
.swatch { width: 10px; height: 10px; border-radius: 2px; display: inline-block; flex-shrink: 0; }
.swatch-empty { border: 1px solid #9ca3af; background: transparent; }
.chart-note { margin-top: 4px; font-size: 11.5px; color: var(--muted); }
.tl-controls { display: flex; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
.btn-group { display: flex; gap: 6px; flex-wrap: wrap; }
.flt-btn {
  padding: 5px 11px;
  border: 1px solid var(--border);
  background: #ffffff;
  color: var(--ink);
  border-radius: 6px;
  cursor: pointer;
  font-size: 12.5px;
}
.flt-btn.is-active { background: var(--accent); color: #ffffff; border-color: var(--accent); }
.tl-search {
  min-width: 240px;
  flex: 1 1 260px;
  max-width: 380px;
  padding: 5px 10px;
  border: 1px solid #d1d5db;
  border-radius: 6px;
  font-size: 12.5px;
}
.table-wrap { overflow-x: auto; }
.tl-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.tl-table th, .tl-table td { border-bottom: 1px solid var(--border); padding: 7px 8px; text-align: left; vertical-align: top; }
.tl-table th { background: #f9fafb; font-weight: 600; white-space: nowrap; }
.col-ts { white-space: nowrap; }
.col-detail { max-width: 360px; word-break: break-word; color: #374151; }
.status-badge {
  display: inline-block;
  padding: 1px 7px;
  border-radius: 4px;
  font-size: 11.5px;
  font-weight: 600;
  white-space: nowrap;
}
.st-ok { background: var(--ok-bg); color: var(--ok-fg); }
.sev-info { background: var(--info-bg); color: var(--info-fg); }
.st-warn, .sev-warn { background: var(--warn-bg); color: var(--warn-fg); }
.st-err, .sev-critical { background: var(--err-bg); color: var(--err-fg); }
.st-muted { background: #f3f4f6; color: var(--muted); }
.collector-item, .incident-card {
  border: 1px solid var(--border);
  border-radius: 6px;
  margin-bottom: 6px;
  padding: 6px 10px;
  background: #fcfcfd;
}
.collector-item summary, .incident-card summary, .summary-heading { cursor: pointer; font-size: 13px; }
.summary-heading { font-weight: 700; }
.details-body { padding: 8px 4px 2px; font-size: 12.5px; }
.sub-rec { padding: 2px 0; border-bottom: 1px dotted var(--border); word-break: break-word; }
.muted { color: var(--muted); }
.muted-meta { color: var(--muted); font-size: 11.5px; }
.raw-pre {
  margin: 10px 0 0;
  padding: 12px;
  background: #f9fafb;
  border: 1px solid var(--border);
  border-radius: 6px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
.foot { text-align: center; color: var(--muted); font-size: 12px; margin-top: 16px; }
@media (max-width: 640px) {
  .chart-grid { grid-template-columns: 1fr; }
  .kv { grid-template-columns: 1fr; }
}
"#;

const REPORT_JS: &str = r#"/* Offline timeline filter script (textContent and attributes only) */
(function () {
  var body = document.getElementById("tl-body");
  var search = document.getElementById("tl-search");
  var countEl = document.getElementById("tl-count");
  var buttons = document.querySelectorAll(".flt-btn");
  if (!body) { return; }
  var activeFilter = "all";
  function applyFilters() {
    var q = search ? search.value.toLowerCase().trim() : "";
    var rows = body.querySelectorAll(".tl-row");
    var visible = 0;
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      var sev = r.getAttribute("data-sev") || "";
      var matchSev = (activeFilter === "all") || (sev === activeFilter);
      var txt = (r.textContent || "").toLowerCase();
      var matchQuery = (q === "") || (txt.indexOf(q) !== -1);
      var show = matchSev && matchQuery;
      r.hidden = !show;
      if (show) { visible += 1; }
    }
    if (countEl) { countEl.textContent = String(visible); }
  }
  for (var j = 0; j < buttons.length; j++) {
    buttons[j].addEventListener("click", function (ev) {
      var btn = ev.currentTarget;
      activeFilter = btn.getAttribute("data-filter") || "all";
      for (var k = 0; k < buttons.length; k++) {
        buttons[k].classList.remove("is-active");
      }
      btn.classList.add("is-active");
      applyFilters();
    });
  }
  if (search) {
    search.addEventListener("input", applyFilters);
  }
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use hwbox_proto::diagnostics::{
        BootHistoryEntry, DiagnosticCategory, DiagnosticFault, DiagnosticScope,
    };
    use hwbox_proto::report::{
        BmcClockInfo, Confidence, HealthState, HostSummary, IncidentKind, OcPostureStatus, Verdict,
    };

    fn sample_manifest() -> GrabManifestV1 {
        GrabManifestV1 {
            schema_version: 1,
            hwbox_version: "0.9.1".to_string(),
            captured_at_utc: "2026-12-23T02:00:00Z".to_string(),
            mode: "unified_grab".to_string(),
            host_hostname: "node-alpha".to_string(),
            boot_id: "boot-0001".to_string(),
            redacted: false,
            no_collect: false,
            full_ring_included: true,
            live_included: true,
            boot_history_included: true,
            requested_last: 5,
            incident_count: 1,
            incidents: Vec::new(),
            warnings: vec!["hwbox-watch check ok".to_string()],
            neutral_root: None,
            archive_format: Some("tar.gz".to_string()),
            truncation_report: None,
            requested_collectors: Vec::new(),
            skipped_collectors: Vec::new(),
            correlation_id: Some("batch-001".to_string()),
            context: None,
        }
    }

    fn sample_live() -> LiveSnapshotV1 {
        let mut collectors = BTreeMap::new();
        collectors.insert(
            "edac".to_string(),
            CollectorHealth::ok("2 memory controllers", 5, 0),
        );
        collectors.insert(
            "bmc_sel".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                "EACCES opening /dev/ipmi0",
                12,
                0,
            ),
        );
        collectors.insert(
            "rasdaemon".to_string(),
            CollectorHealth::new(CollectorHealthStatus::Disabled, "service not enabled"),
        );
        collectors.insert(
            "nvme_smart".to_string(),
            CollectorHealth::new(CollectorHealthStatus::NotSupported, "no NVMe device"),
        );

        LiveSnapshotV1 {
            schema_version: 1,
            hwbox_version: "0.9.1".to_string(),
            captured_at_utc: "2026-12-23T02:00:00Z".to_string(),
            host: HostSummary {
                hostname: "node-alpha".to_string(),
                kernel: "6.8.0-generic".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            boot_id: "boot-0001".to_string(),
            uptime_s: Some(90_061),
            kernel_cmdline_flags: Some(KernelCmdlineFlags {
                idle_poll: true,
                ..KernelCmdlineFlags::default()
            }),
            oc_posture: Some(OcPosture {
                status: OcPostureStatus::Overclocked,
                signals: vec!["pl1_above_tdp".to_string()],
                spec_tdp_w: Some(250.0),
                pl1_w: Some(320.0),
                pl2_w: Some(360.0),
                peak_observed_pkg_w: Some(310.5),
                mem_rated_mts: Some(4800),
                mem_configured_mts: Some(5600),
                base_freq_mhz: Some(2600),
                peak_observed_freq_mhz: Some(4400),
                provider_meta: None,
                power_baseline_observed: Some(true),
            }),
            hardware_health: Some(HardwareHealthSummary {
                ecc: HealthState::Clean,
                nvme: HealthState::Clean,
                pcie_aer: HealthState::FirmwareFirst,
                psu: HealthState::Unknown,
                thermal_margin_c: Some(22.5),
                summary_line: "ECC clean; PCIe AER firmware_first".to_string(),
            }),
            software_faults: Vec::new(),
            mca_faults: Vec::new(),
            userspace_crashes: None,
            blackbox_tail: None,
            warnings: vec!["doctor warn from /var/lib/hwbox".to_string()],
            summary_lines: Vec::new(),
            host_resources: Some(HostResourcesV1 {
                total_mem_mib: 65_536,
                avail_mem_mib: 60_000,
                mem_source: "proc_meminfo".to_string(),
                disk_path: "/".to_string(),
                total_disk_mib: 256_000,
                avail_disk_mib: 180_000,
                state_disk_path: Some("/var/lib/hwbox".to_string()),
                state_avail_disk_mib: Some(180_000),
                uptime_s: Some(90_061),
                boot_id: Some("boot-0001".to_string()),
                kernel_tainted: Some(0),
                kernel_taint_flags: Vec::new(),
            }),
            collectors,
            boot_history: vec![BootHistoryEntry {
                boot_offset: 0,
                boot_id: Some("boot-0001".to_string()),
                start_utc: Some("2026-12-22T01:00:00Z".to_string()),
                end_utc: None,
                clean_shutdown: None,
                source: "journald".to_string(),
            }],
            fault_timeline: vec![
                DiagnosticFault {
                    id: "f-utc-1".to_string(),
                    category: DiagnosticCategory::ThermalThrottle,
                    severity: DiagnosticSeverity::Warning,
                    scope: DiagnosticScope::CurrentBoot,
                    boot_id: Some("boot-0001".to_string()),
                    boot_offset: Some(0),
                    source: "thermal_throttle".to_string(),
                    corroborating_sources: Vec::new(),
                    first_seen_at: Some("2026-12-23T01:00:00Z".to_string()),
                    last_seen_at: Some("2026-12-23T01:30:00Z".to_string()),
                    count: 2,
                    summary: "Package throttle detected".to_string(),
                    raw_excerpt: "pkg_throttle=2".to_string(),
                    probable_cause: "High ambient temperature".to_string(),
                    suggested_action: "Inspect airflow".to_string(),
                },
                DiagnosticFault {
                    id: "f-local-1".to_string(),
                    category: DiagnosticCategory::HardwareError,
                    severity: DiagnosticSeverity::Critical,
                    scope: DiagnosticScope::PreInstallHistory,
                    boot_id: None,
                    boot_offset: None,
                    source: "syslog_rotated".to_string(),
                    corroborating_sources: Vec::new(),
                    first_seen_at: Some("Dec 22 17:40:51".to_string()),
                    last_seen_at: Some("Dec 22 17:40:51".to_string()),
                    count: 1,
                    summary: "Uncalibrated local entry".to_string(),
                    raw_excerpt: "sample".to_string(),
                    probable_cause: "Unknown".to_string(),
                    suggested_action: "Verify TZ".to_string(),
                },
            ],
        }
    }

    fn sample_incident() -> IncidentReport {
        IncidentReport {
            schema_version: 1,
            incident_id: "20261220T000000Z-0001-boot".to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_797_724_800,
            boot_id: "boot-0000".to_string(),
            prev_boot_id: None,
            host: HostSummary {
                hostname: "node-alpha".to_string(),
                kernel: "6.8.0-generic".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P0,
                category: RebootCategory::GracefulShutdown,
                confidence: Confidence::High,
                summary: "Clean reboot".to_string(),
                primary_evidence_ids: Vec::new(),
                secondary_evidence_ids: Vec::new(),
                conflicts: Vec::new(),
                recovered_via: None,
            },
            bmc_clock: BmcClockInfo::default(),
            silent_reset_summary: None,
            blackbox_tail_summary: None,
            same_boot_force: false,
            boot_continuity: None,
            raw_snapshots: Vec::new(),
            baseline_snapshot: None,
            correlations: Vec::new(),
            timeline: Vec::new(),
            events: Vec::new(),
            collectors_status: Vec::new(),
            attribution: None,
            software_faults: Vec::new(),
            mca_faults: Vec::new(),
            oc_posture: None,
            hardware_health: None,
            history_pattern: None,
            kernel_cmdline_flags: None,
            stale_kdump_ignored: Vec::new(),
            userspace_crashes: None,
            host_resources: None,
            collectors: BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        }
    }

    fn sample_rows(count: usize) -> Vec<TelemetrySampleRow> {
        (0..count)
            .map(|i| TelemetrySampleRow {
                seq: i as u64,
                wall_utc: format!("2026-12-23T01:{:02}:{:02}Z", (i / 60) % 60, i % 60),
                pkg_power_w: Some(120.0 + i as f64 * 0.5),
                psu_input_w: Some(150.0 + i as f64 * 0.6),
                cpu_temp_c: None, // Simulates AMD desktop missing cpu_temp_c.
                dimm_temp_c: Some(41.5),
                vrm_temp_c: Some(55.0 + (i % 5) as f64),
                core_freq_mhz: Some(3600 + (i as u32 % 4) * 100),
                vcore_mv: Some(1150),
                cpu_busy_pct: Some(50.0),
                throttle_flags: 0,
                frame_type: "telemetry".to_string(),
            })
            .collect()
    }

    #[test]
    fn escape_html_neutralizes_xss_quotes_and_control_chars() {
        let payload = "</script><img src=x onerror=alert(1)> \"'&\x00\x07\x1b\x7f\r\n\t中文字";
        let out = escape_html(payload);
        assert!(!out.contains('<'));
        assert!(!out.contains('>'));
        assert!(!out.contains('"'));
        assert!(!out.contains('\''));
        assert!(!out.contains('\r'));
        assert!(!out.contains('\x00'));
        assert!(!out.contains('\x07'));
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\x7f'));
        assert!(out.contains("&lt;/script&gt;"));
        assert!(out.contains("&quot;&#39;&amp;"));
        assert!(out.contains('\n'));
        assert!(out.contains('\t'));
        assert!(out.contains("中文字"));
    }

    #[test]
    fn escape_script_json_neutralizes_script_breakout_comments_and_separators() {
        let raw = r#"{"x":"</SCRIPT><img src=x onerror=alert(1)><!-- hi -->"}"#.to_string()
            + "\u{2028}\u{2029}\r\n";
        let out = escape_script_json(&raw);
        let lower = out.to_ascii_lowercase();
        assert!(!lower.contains("</script"));
        assert!(!out.contains('<'));
        assert!(!out.contains('>'));
        assert!(!out.contains("<!--"));
        assert!(!out.contains("-->"));
        assert!(!out.contains('\u{2028}'));
        assert!(!out.contains('\u{2029}'));
        assert!(!out.contains('\r'));
        assert!(out.contains("\\u003c\\/script"));
        assert!(out.contains("\\u003c!--"));
        assert!(out.contains("--\\u003e"));
        assert!(out.contains("\\u2028"));
        assert!(out.contains("\\u2029"));
    }

    #[test]
    fn render_report_html_has_zero_external_urls_and_no_inner_html() {
        let html = render_report_html(
            &sample_manifest(),
            &sample_live(),
            &[sample_incident()],
            "GRAB SUMMARY line 1\nline 2\n",
            &sample_rows(300),
            ReportLang::Zh,
            false,
            240,
        );
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("http://"));
        assert!(!lower.contains("https://"));
        assert!(!lower.contains("//cdn"));
        assert!(!lower.contains("<link "));
        assert!(!lower.contains("<script src"));
        assert!(!lower.contains("src="));
        assert!(!lower.contains("href="));
        assert!(!lower.contains("fetch("));
        assert!(!lower.contains("xmlhttprequest"));
        assert!(!lower.contains("innerhtml"));
        assert!(!lower.contains("outerhtml"));
        assert!(!lower.contains("document.write"));
        assert!(!html.contains('\r'));
        assert!(html.contains("<svg "));
        assert!(html.contains("240 / 300"));
        assert!(html.contains("未校准本地时间"));
        assert!(html.contains("cpu_temp_c"));
        // Failed/disabled collectors are expanded (<details ... open>), ok/not_supported collapsed.
        assert!(html.contains("bmc_sel"));
        assert!(html.contains("collector-item\" open"));
    }

    #[test]
    fn render_report_html_handles_empty_single_flat_and_nan_inputs() {
        let empty_html = render_report_html(
            &sample_manifest(),
            &sample_live(),
            &[],
            "",
            &[],
            ReportLang::En,
            false,
            240,
        );
        assert!(empty_html.contains("No valid samples reported"));
        let assert_no_non_finite = |html: &str| {
            assert!(!html.contains("NaN"));
            assert!(!html.contains("Infinity"));
            assert!(!html.contains(">-inf<"));
            assert!(!html.contains(" -inf "));
            assert!(!html.contains("\"-inf\""));
            assert!(!html.contains(">inf<"));
            assert!(!html.contains(" inf "));
            assert!(!html.contains("\"inf\""));
        };
        assert_no_non_finite(&empty_html);

        let edge_rows = vec![TelemetrySampleRow {
            seq: 1,
            wall_utc: "2026-12-23T01:00:00Z".to_string(),
            pkg_power_w: Some(f64::NAN),
            psu_input_w: Some(f64::INFINITY),
            cpu_temp_c: Some(50.0),
            dimm_temp_c: None,
            vrm_temp_c: None,
            core_freq_mhz: Some(3200),
            vcore_mv: Some(1100),
            cpu_busy_pct: Some(f64::NEG_INFINITY),
            throttle_flags: 0,
            frame_type: "telemetry".to_string(),
        }];
        let single_html = render_report_html(
            &sample_manifest(),
            &sample_live(),
            &[],
            "",
            &edge_rows,
            ReportLang::En,
            false,
            240,
        );
        assert!(single_html.contains("<circle "));
        assert!(single_html.contains("No valid samples reported"));
        assert_no_non_finite(&single_html);

        let flat_rows = vec![
            TelemetrySampleRow {
                seq: 1,
                wall_utc: "2026-12-23T01:00:00Z".to_string(),
                pkg_power_w: Some(100.0),
                psu_input_w: None,
                cpu_temp_c: Some(55.0),
                dimm_temp_c: Some(40.0),
                vrm_temp_c: Some(50.0),
                core_freq_mhz: Some(3000),
                vcore_mv: Some(1000),
                cpu_busy_pct: Some(10.0),
                throttle_flags: 0,
                frame_type: "telemetry".to_string(),
            },
            TelemetrySampleRow {
                seq: 2,
                wall_utc: "2026-12-23T01:00:05Z".to_string(),
                pkg_power_w: Some(100.0),
                psu_input_w: None,
                cpu_temp_c: Some(55.0),
                dimm_temp_c: Some(40.0),
                vrm_temp_c: Some(50.0),
                core_freq_mhz: Some(3000),
                vcore_mv: Some(1000),
                cpu_busy_pct: Some(10.0),
                throttle_flags: 0,
                frame_type: "telemetry".to_string(),
            },
        ];
        let flat_html = render_report_html(
            &sample_manifest(),
            &sample_live(),
            &[],
            "",
            &flat_rows,
            ReportLang::En,
            false,
            240,
        );
        assert!(flat_html.contains("<polyline "));
        assert!(!flat_html.contains("NaN"));
    }

    #[test]
    fn render_report_html_escapes_untrusted_xss_across_fields() {
        let xss = "</script><img src=x onerror=alert(1)>";
        let mut manifest = sample_manifest();
        manifest.warnings.push(xss.to_string());
        let mut live = sample_live();
        live.host.hostname = xss.to_string();
        live.fault_timeline[0].summary = xss.to_string();
        live.fault_timeline[0].raw_excerpt = xss.to_string();

        let html = render_report_html(
            &manifest,
            &live,
            &[sample_incident()],
            xss,
            &sample_rows(3),
            ReportLang::En,
            false,
            240,
        );
        assert!(!html.contains("<img src=x"));
        assert!(!html.to_ascii_lowercase().contains("</script><img"));
        assert!(html.contains("&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;"));
    }

    #[test]
    fn render_report_html_neutral_mode_contains_zero_brand_tokens_and_supports_zh_en() {
        let manifest = sample_manifest();
        let live = sample_live();
        let incidents = [sample_incident()];
        let rows = sample_rows(10);

        for lang in [ReportLang::Zh, ReportLang::En] {
            let html = render_report_html(
                &manifest,
                &live,
                &incidents,
                "Collected by hwbox-grab-20261223 and HWBOX at /var/lib/hwbox\n",
                &rows,
                lang,
                true,
                240,
            );
            assert!(
                !html.to_ascii_lowercase().contains("hwbox"),
                "brand token leaked in neutral mode ({lang:?})"
            );
        }

        let zh = render_report_html(
            &manifest,
            &live,
            &incidents,
            "ok",
            &rows,
            ReportLang::Zh,
            true,
            240,
        );
        let en = render_report_html(
            &manifest,
            &live,
            &incidents,
            "ok",
            &rows,
            ReportLang::En,
            true,
            240,
        );
        assert!(zh.contains("跨源统一时间线"));
        assert!(zh.contains("采集器状态矩阵"));
        assert!(en.contains("Unified Cross-Source Timeline"));
        assert!(en.contains("Collector Status Matrix"));

        // Determinism check: identical inputs produce byte-for-byte identical output.
        let zh2 = render_report_html(
            &manifest,
            &live,
            &incidents,
            "ok",
            &rows,
            ReportLang::Zh,
            true,
            240,
        );
        assert_eq!(zh, zh2);
    }

    #[test]
    fn parse_utc_epoch_rejects_bare_local_timestamps() {
        assert!(parse_utc_epoch_s("2026-12-23T01:30:00Z").is_some());
        assert!(parse_utc_epoch_s("2026-12-23T09:30:00+08:00").is_some());
        assert_eq!(
            parse_utc_epoch_s("2026-12-23T01:30:00Z"),
            parse_utc_epoch_s("2026-12-23T09:30:00+08:00")
        );
        assert!(parse_utc_epoch_s("Dec 22 17:40:51").is_none());
        assert!(parse_utc_epoch_s("2026-12-23T01:30:00").is_none());
    }
}
