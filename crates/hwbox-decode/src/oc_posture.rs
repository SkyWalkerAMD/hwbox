//! Overclocking / undervolting / power-unlocked posture evaluator for v0.4.0 attribution.
//!
//! Never marks a system `Overclocked` solely from `peak_observed_freq_mhz > base_freq_mhz`
//! because normal Turbo Boost / PBO routinely exceeds base clock on stock platforms.

use hwbox_proto::report::{OcPosture, OcPostureStatus, ProviderOcMetadata};

/// Multi-source inputs used to infer whether the host operated stock, power-unlocked,
/// undervolted/CO, or overclocked.
#[derive(Debug, Clone, Default)]
pub struct OcPostureInput {
    pub spec_tdp_w: Option<f32>,
    pub pl1_w: Option<f32>,
    pub pl2_w: Option<f32>,
    pub peak_observed_pkg_w: Option<f32>,
    pub mem_rated_mts: Option<u32>,
    pub mem_configured_mts: Option<u32>,
    pub base_freq_mhz: Option<u32>,
    pub peak_observed_freq_mhz: Option<u32>,
    pub provider_meta: Option<ProviderOcMetadata>,
}

fn positive_f32(v: Option<f32>) -> Option<f32> {
    v.filter(|x| x.is_finite() && *x > 0.0)
}

fn positive_u32(v: Option<u32>) -> Option<u32> {
    v.filter(|&x| x > 0)
}

/// Evaluate high-confidence OC / undervolt / power-unlocked signals against platform baselines.
pub fn evaluate_oc_posture(input: &OcPostureInput) -> OcPosture {
    let mut signals: Vec<String> = Vec::new();
    let mut is_overclocked = false;
    let mut is_undervolted = false;
    let mut is_power_unlocked = false;

    let spec_tdp = positive_f32(input.spec_tdp_w);
    let pl1 = positive_f32(input.pl1_w);
    let peak_pkg = positive_f32(input.peak_observed_pkg_w);
    let mem_rated = positive_u32(input.mem_rated_mts);
    let mem_cfg = positive_u32(input.mem_configured_mts);

    // 1. Memory configured speed strictly exceeds rated JEDEC/SPD speed.
    if let (Some(rated), Some(cfg)) = (mem_rated, mem_cfg) {
        if cfg > rated {
            signals.push("mem_oc".to_string());
            is_overclocked = true;
        }
    }

    // 2. Observed package power exceeds 115% of spec TDP.
    if let (Some(tdp), Some(peak)) = (spec_tdp, peak_pkg) {
        if peak > tdp * 1.15 {
            signals.push("power_above_spec".to_string());
            is_overclocked = true;
        }
    }

    // 3. PL1 or provider PPT limit unlocked above 115% of spec TDP.
    if let Some(tdp) = spec_tdp {
        let pl1_unlocked = pl1.is_some_and(|w| w > tdp * 1.15);
        let ppt_unlocked = input
            .provider_meta
            .as_ref()
            .and_then(|m| positive_f32(m.ppt_limit_w))
            .is_some_and(|w| w > tdp * 1.15);
        if pl1_unlocked || ppt_unlocked {
            signals.push("pl1_unlocked".to_string());
            is_power_unlocked = true;
        }
    }

    // 4-6. Explicit provider OC metadata signals.
    if let Some(ref meta) = input.provider_meta {
        if let Some(bclk) = positive_f32(meta.bclk_mhz) {
            if (bclk - 100.0).abs() > 0.8 {
                signals.push("bclk_non_default".to_string());
                is_overclocked = true;
            }
        }
        if meta.oc_active == Some(true) {
            signals.push("provider_oc_active".to_string());
            is_overclocked = true;
        }
        let has_uv_offset = meta.vcore_offset_mv.is_some_and(|v| v < 0);
        let has_co_profile = meta
            .co_profile
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if has_uv_offset || has_co_profile {
            signals.push("provider_undervolt".to_string());
            is_undervolted = true;
        }
    }

    let has_baseline = spec_tdp.is_some()
        || pl1.is_some()
        || mem_rated.is_some()
        || mem_cfg.is_some()
        || positive_u32(input.base_freq_mhz).is_some()
        || input
            .provider_meta
            .as_ref()
            .is_some_and(ProviderOcMetadata::has_oc_fields);

    let power_baseline_observed = spec_tdp.is_some()
        || pl1.is_some()
        || peak_pkg.is_some()
        || input
            .provider_meta
            .as_ref()
            .is_some_and(ProviderOcMetadata::has_oc_fields);

    let status = if is_overclocked {
        OcPostureStatus::Overclocked
    } else if is_undervolted {
        OcPostureStatus::UndervoltedOrCo
    } else if is_power_unlocked {
        OcPostureStatus::PowerUnlocked
    } else if has_baseline {
        OcPostureStatus::Stock
    } else {
        OcPostureStatus::Unknown
    };

    if status == OcPostureStatus::Stock && !power_baseline_observed {
        signals.push("partial_baseline_no_power_telemetry".to_string());
    }

    OcPosture {
        status,
        signals,
        spec_tdp_w: input.spec_tdp_w,
        pl1_w: input.pl1_w,
        pl2_w: input.pl2_w,
        peak_observed_pkg_w: input.peak_observed_pkg_w,
        mem_rated_mts: input.mem_rated_mts,
        mem_configured_mts: input.mem_configured_mts,
        base_freq_mhz: input.base_freq_mhz,
        peak_observed_freq_mhz: input.peak_observed_freq_mhz,
        provider_meta: input.provider_meta.clone(),
        power_baseline_observed: Some(power_baseline_observed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_turbo_above_base_freq_is_never_marked_overclocked() {
        let posture = evaluate_oc_posture(&OcPostureInput {
            spec_tdp_w: Some(350.0),
            pl1_w: Some(350.0),
            peak_observed_pkg_w: Some(340.0),
            mem_rated_mts: Some(4800),
            mem_configured_mts: Some(4800),
            base_freq_mhz: Some(2600),
            peak_observed_freq_mhz: Some(5300),
            ..OcPostureInput::default()
        });
        assert_eq!(posture.status, OcPostureStatus::Stock);
        assert!(posture.signals.is_empty());
    }

    #[test]
    fn empty_input_returns_unknown() {
        let posture = evaluate_oc_posture(&OcPostureInput::default());
        assert_eq!(posture.status, OcPostureStatus::Unknown);
        assert!(posture.signals.is_empty());
    }

    #[test]
    fn memory_oc_and_power_above_spec_elevate_to_overclocked() {
        let posture = evaluate_oc_posture(&OcPostureInput {
            spec_tdp_w: Some(350.0),
            pl1_w: Some(500.0),
            peak_observed_pkg_w: Some(460.0),
            mem_rated_mts: Some(4800),
            mem_configured_mts: Some(6400),
            ..OcPostureInput::default()
        });
        assert_eq!(posture.status, OcPostureStatus::Overclocked);
        assert!(posture.signals.contains(&"mem_oc".to_string()));
        assert!(posture.signals.contains(&"power_above_spec".to_string()));
        assert!(posture.signals.contains(&"pl1_unlocked".to_string()));
    }

    #[test]
    fn pl1_or_ppt_unlocked_without_overclock_yields_power_unlocked() {
        let posture = evaluate_oc_posture(&OcPostureInput {
            spec_tdp_w: Some(350.0),
            pl1_w: Some(350.0),
            peak_observed_pkg_w: Some(300.0),
            provider_meta: Some(ProviderOcMetadata {
                ppt_limit_w: Some(450.0),
                ..ProviderOcMetadata::default()
            }),
            ..OcPostureInput::default()
        });
        assert_eq!(posture.status, OcPostureStatus::PowerUnlocked);
        assert_eq!(posture.signals, vec!["pl1_unlocked"]);
    }

    #[test]
    fn provider_undervolt_and_co_profile_yield_undervolted_or_co() {
        let posture = evaluate_oc_posture(&OcPostureInput {
            spec_tdp_w: Some(350.0),
            pl1_w: Some(450.0),
            provider_meta: Some(ProviderOcMetadata {
                vcore_offset_mv: Some(-35),
                co_profile: Some("all-core -20".to_string()),
                ..ProviderOcMetadata::default()
            }),
            ..OcPostureInput::default()
        });
        assert_eq!(posture.status, OcPostureStatus::UndervoltedOrCo);
        assert!(posture.signals.contains(&"pl1_unlocked".to_string()));
        assert!(posture.signals.contains(&"provider_undervolt".to_string()));
    }

    #[test]
    fn bclk_deviation_and_provider_oc_active_elevate_above_undervolt() {
        let posture = evaluate_oc_posture(&OcPostureInput {
            provider_meta: Some(ProviderOcMetadata {
                oc_active: Some(true),
                vcore_offset_mv: Some(-20),
                bclk_mhz: Some(102.5),
                ..ProviderOcMetadata::default()
            }),
            ..OcPostureInput::default()
        });
        assert_eq!(posture.status, OcPostureStatus::Overclocked);
        assert!(posture.signals.contains(&"bclk_non_default".to_string()));
        assert!(posture.signals.contains(&"provider_oc_active".to_string()));
        assert!(posture.signals.contains(&"provider_undervolt".to_string()));
    }

    #[test]
    fn bclk_within_tolerance_stays_stock() {
        let posture = evaluate_oc_posture(&OcPostureInput {
            provider_meta: Some(ProviderOcMetadata {
                bclk_mhz: Some(100.4),
                oc_active: Some(false),
                ..ProviderOcMetadata::default()
            }),
            ..OcPostureInput::default()
        });
        assert_eq!(posture.status, OcPostureStatus::Stock);
        assert_eq!(posture.power_baseline_observed, Some(true));
        assert!(posture.signals.is_empty());
    }

    #[test]
    fn v041_partial_stock_baseline_without_power_telemetry_records_signal() {
        // Legacy kernel (e.g. EL7) with only SMBIOS memory + base freq and zero RAPL/provider data.
        let partial = evaluate_oc_posture(&OcPostureInput {
            mem_rated_mts: Some(2666),
            mem_configured_mts: Some(2666),
            base_freq_mhz: Some(2400),
            ..OcPostureInput::default()
        });
        assert_eq!(partial.status, OcPostureStatus::Stock);
        assert_eq!(partial.power_baseline_observed, Some(false));
        assert_eq!(
            partial.signals,
            vec!["partial_baseline_no_power_telemetry".to_string()]
        );

        // With RAPL/power baseline observed, full Stock has no partial signal.
        let full = evaluate_oc_posture(&OcPostureInput {
            spec_tdp_w: Some(205.0),
            mem_rated_mts: Some(2666),
            mem_configured_mts: Some(2666),
            ..OcPostureInput::default()
        });
        assert_eq!(full.status, OcPostureStatus::Stock);
        assert_eq!(full.power_baseline_observed, Some(true));
        assert!(full.signals.is_empty());

        // Overclocked memory without power telemetry stays Overclocked without partial stock signal.
        let mem_oc = evaluate_oc_posture(&OcPostureInput {
            mem_rated_mts: Some(4800),
            mem_configured_mts: Some(6400),
            ..OcPostureInput::default()
        });
        assert_eq!(mem_oc.status, OcPostureStatus::Overclocked);
        assert_eq!(mem_oc.power_baseline_observed, Some(false));
        assert_eq!(mem_oc.signals, vec!["mem_oc".to_string()]);

        // Empty input stays Unknown with power_baseline_observed == Some(false) and no signals.
        let unk = evaluate_oc_posture(&OcPostureInput::default());
        assert_eq!(unk.status, OcPostureStatus::Unknown);
        assert_eq!(unk.power_baseline_observed, Some(false));
        assert!(unk.signals.is_empty());

        // RT-04: Empty ProviderOcMetadata::default() (no OC fields) stays partial stock (Some(false)).
        let empty_meta = evaluate_oc_posture(&OcPostureInput {
            mem_rated_mts: Some(4800),
            mem_configured_mts: Some(4800),
            provider_meta: Some(ProviderOcMetadata {
                provider_name: Some("sim_provider".to_string()),
                observed_wall_s: Some(1_700_000_000),
                ..ProviderOcMetadata::default()
            }),
            ..OcPostureInput::default()
        });
        assert_eq!(empty_meta.status, OcPostureStatus::Stock);
        assert_eq!(empty_meta.power_baseline_observed, Some(false));
        assert_eq!(
            empty_meta.signals,
            vec!["partial_baseline_no_power_telemetry".to_string()]
        );
    }
}
