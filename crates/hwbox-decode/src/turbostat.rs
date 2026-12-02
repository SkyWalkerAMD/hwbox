//! Streaming `turbostat` dynamic header-binding parser.

use serde::{Deserialize, Serialize};

/// Parsed telemetry metrics from a single `turbostat` output row.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TurbostatSample {
    pub bzy_mhz: Option<u32>,
    pub busy_pct: Option<f64>,
    pub pkg_tmp_c: Option<f64>,
    pub pkg_watt: Option<f64>,
    pub cor_watt: Option<f64>,
    pub ram_watt: Option<f64>,
    pub irq: Option<u64>,
}

impl TurbostatSample {
    pub fn is_empty(&self) -> bool {
        self.bzy_mhz.is_none()
            && self.busy_pct.is_none()
            && self.pkg_tmp_c.is_none()
            && self.pkg_watt.is_none()
            && self.cor_watt.is_none()
            && self.ram_watt.is_none()
            && self.irq.is_none()
    }
}

/// Stateful streaming parser that dynamically binds `turbostat` header column indices.
#[derive(Debug, Clone, Default)]
pub struct TurbostatParser {
    header_bound: bool,
    bzy_mhz_col: Option<usize>,
    busy_pct_col: Option<usize>,
    pkg_tmp_col: Option<usize>,
    pkg_watt_col: Option<usize>,
    cor_watt_col: Option<usize>,
    ram_watt_col: Option<usize>,
    irq_col: Option<usize>,
}

impl TurbostatParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one output line from `turbostat`.
    ///
    /// Header lines dynamically update column bindings and return `None`.
    /// Valid data rows return `Some(TurbostatSample)` with `"-"` / `"N/A"` mapped to `None`.
    pub fn feed_line(&mut self, line: &str) -> Option<TurbostatSample> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            return None;
        }

        if is_header_line(&tokens) {
            self.bind_header(&tokens);
            return None;
        }

        if !self.header_bound {
            return None;
        }

        let sample = TurbostatSample {
            bzy_mhz: self
                .bzy_mhz_col
                .and_then(|i| tokens.get(i).copied())
                .and_then(parse_opt_u32_rounded),
            busy_pct: self
                .busy_pct_col
                .and_then(|i| tokens.get(i).copied())
                .and_then(parse_opt_f64),
            pkg_tmp_c: self
                .pkg_tmp_col
                .and_then(|i| tokens.get(i).copied())
                .and_then(parse_opt_f64),
            pkg_watt: self
                .pkg_watt_col
                .and_then(|i| tokens.get(i).copied())
                .and_then(parse_opt_f64),
            cor_watt: self
                .cor_watt_col
                .and_then(|i| tokens.get(i).copied())
                .and_then(parse_opt_f64),
            ram_watt: self
                .ram_watt_col
                .and_then(|i| tokens.get(i).copied())
                .and_then(parse_opt_f64),
            irq: self
                .irq_col
                .and_then(|i| tokens.get(i).copied())
                .and_then(parse_opt_u64),
        };

        if sample.is_empty() {
            None
        } else {
            Some(sample)
        }
    }

    fn bind_header(&mut self, tokens: &[&str]) {
        self.header_bound = true;
        self.bzy_mhz_col = None;
        self.busy_pct_col = None;
        self.pkg_tmp_col = None;
        self.pkg_watt_col = None;
        self.cor_watt_col = None;
        self.ram_watt_col = None;
        self.irq_col = None;

        for (idx, &col) in tokens.iter().enumerate() {
            match col {
                "Bzy_MHz" => self.bzy_mhz_col = Some(idx),
                "Busy%" => self.busy_pct_col = Some(idx),
                "PkgTmp" => self.pkg_tmp_col = Some(idx),
                "PkgWatt" => self.pkg_watt_col = Some(idx),
                "CorWatt" => self.cor_watt_col = Some(idx),
                "RAMWatt" => self.ram_watt_col = Some(idx),
                "IRQ" => self.irq_col = Some(idx),
                _ => {}
            }
        }
    }
}

fn is_header_line(tokens: &[&str]) -> bool {
    let known = [
        "Bzy_MHz", "Busy%", "PkgTmp", "PkgWatt", "CorWatt", "RAMWatt", "IRQ",
    ];
    tokens.iter().any(|t| known.contains(t))
}

fn is_missing_token(tok: &str) -> bool {
    tok == "-" || tok.eq_ignore_ascii_case("n/a") || tok.eq_ignore_ascii_case("na")
}

fn parse_opt_f64(tok: &str) -> Option<f64> {
    if is_missing_token(tok) {
        return None;
    }
    let v = tok.parse::<f64>().ok()?;
    v.is_finite().then_some(v)
}

fn parse_opt_u64(tok: &str) -> Option<u64> {
    if is_missing_token(tok) {
        return None;
    }
    tok.parse::<u64>().ok()
}

fn parse_opt_u32_rounded(tok: &str) -> Option<u32> {
    if is_missing_token(tok) {
        return None;
    }
    if let Ok(v) = tok.parse::<u32>() {
        return Some(v);
    }
    let f = tok.parse::<f64>().ok()?;
    if f.is_finite() && f >= 0.0 && f <= f64::from(u32::MAX) {
        Some(f.round() as u32)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reordered_headers_and_skips_missing_placeholders() {
        let mut parser = TurbostatParser::new();

        // Banner before header is ignored.
        assert!(parser
            .feed_line("turbostat version 2024.01.01 - Linux power/frequency tool")
            .is_none());

        // Header 1
        assert!(parser
            .feed_line("Package Core CPU Busy% Bzy_MHz IRQ PkgTmp PkgWatt CorWatt RAMWatt")
            .is_none());

        let s1 = parser
            .feed_line("- - - 42.50 3850 18420 71 215.40 165.10 24.80")
            .expect("summary sample");
        assert_eq!(s1.busy_pct, Some(42.5));
        assert_eq!(s1.bzy_mhz, Some(3850));
        assert_eq!(s1.irq, Some(18420));
        assert_eq!(s1.pkg_tmp_c, Some(71.0));
        assert_eq!(s1.pkg_watt, Some(215.4));
        assert_eq!(s1.cor_watt, Some(165.1));
        assert_eq!(s1.ram_watt, Some(24.8));

        // Row with "-" and "N/A" placeholders
        let s2 = parser
            .feed_line("0 0 0 10.00 3200 - N/A 110.25 - N/A")
            .expect("partial sample");
        assert_eq!(s2.busy_pct, Some(10.0));
        assert_eq!(s2.bzy_mhz, Some(3200));
        assert_eq!(s2.irq, None);
        assert_eq!(s2.pkg_tmp_c, None);
        assert_eq!(s2.pkg_watt, Some(110.25));
        assert_eq!(s2.cor_watt, None);
        assert_eq!(s2.ram_watt, None);

        // Dynamic re-binding when header changes column order
        assert!(parser.feed_line("PkgWatt\tBzy_MHz\tPkgTmp").is_none());
        let s3 = parser
            .feed_line("280.5\t4100.4\t84")
            .expect("rebound sample");
        assert_eq!(s3.pkg_watt, Some(280.5));
        assert_eq!(s3.bzy_mhz, Some(4100));
        assert_eq!(s3.pkg_tmp_c, Some(84.0));
        assert_eq!(s3.busy_pct, None);
        assert_eq!(s3.irq, None);

        // All-missing row returns None
        assert!(parser.feed_line("- N/A -").is_none());
    }
}
