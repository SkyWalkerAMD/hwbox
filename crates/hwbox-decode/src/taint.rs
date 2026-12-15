//! Linux `/proc/sys/kernel/tainted` bitmask decoder.

use serde::Serialize;

/// Bit index for `TAINT_PROPRIETARY_MODULE` (`P`).
pub const TAINT_BIT_PROPRIETARY_MODULE: u8 = 0;
/// Bit index for `TAINT_CPU_OUT_OF_SPEC` (`S`).
pub const TAINT_BIT_CPU_OUT_OF_SPEC: u8 = 2;
/// Bit index for `TAINT_MACHINE_CHECK` (`M`).
pub const TAINT_BIT_MACHINE_CHECK: u8 = 4;
/// Bit index for `TAINT_BAD_PAGE` (`B`).
pub const TAINT_BIT_BAD_PAGE: u8 = 5;
/// Bit index for `TAINT_DIE` (`D` — kernel oops/BUG).
pub const TAINT_BIT_DIE: u8 = 7;
/// Bit index for `TAINT_WARN` (`W` — kernel warning).
pub const TAINT_BIT_WARN: u8 = 9;
/// Bit index for `TAINT_SOFTLOCKUP` (`L` — kernel soft lockup).
pub const TAINT_BIT_SOFTLOCKUP: u8 = 14;

/// Decoded single bit from Linux `/proc/sys/kernel/tainted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TaintFlag {
    pub bit: u8,
    pub letter: char,
    pub name: &'static str,
    pub description: &'static str,
}

/// Official Linux kernel taint bit definitions (`Documentation/admin-guide/tainted-kernels.rst`, bits 0..=18).
const KNOWN_TAINT_FLAGS: [TaintFlag; 19] = [
    TaintFlag {
        bit: 0,
        letter: 'P',
        name: "proprietary_module",
        description: "Proprietary module was loaded",
    },
    TaintFlag {
        bit: 1,
        letter: 'F',
        name: "forced_module",
        description: "Module was force loaded",
    },
    TaintFlag {
        bit: 2,
        letter: 'S',
        name: "cpu_out_of_spec",
        description: "Kernel running on an out of specification system",
    },
    TaintFlag {
        bit: 3,
        letter: 'R',
        name: "forced_rmmod",
        description: "Module was force unloaded",
    },
    TaintFlag {
        bit: 4,
        letter: 'M',
        name: "machine_check",
        description: "Processor reported a Machine Check Exception (MCE)",
    },
    TaintFlag {
        bit: 5,
        letter: 'B',
        name: "bad_page",
        description: "Bad page referenced or unexpected page flags",
    },
    TaintFlag {
        bit: 6,
        letter: 'U',
        name: "user",
        description: "Taint requested by userspace application",
    },
    TaintFlag {
        bit: 7,
        letter: 'D',
        name: "die",
        description: "Kernel died recently (OOPS or BUG)",
    },
    TaintFlag {
        bit: 8,
        letter: 'A',
        name: "overridden_acpi_table",
        description: "ACPI table overridden by user",
    },
    TaintFlag {
        bit: 9,
        letter: 'W',
        name: "warn",
        description: "Kernel issued a warning",
    },
    TaintFlag {
        bit: 10,
        letter: 'C',
        name: "staging_driver",
        description: "Staging driver was loaded",
    },
    TaintFlag {
        bit: 11,
        letter: 'I',
        name: "firmware_workaround",
        description: "Workaround for bug in platform firmware applied",
    },
    TaintFlag {
        bit: 12,
        letter: 'O',
        name: "out_of_tree_module",
        description: "Externally-built out-of-tree module was loaded",
    },
    TaintFlag {
        bit: 13,
        letter: 'E',
        name: "unsigned_module",
        description: "Unsigned module was loaded",
    },
    TaintFlag {
        bit: 14,
        letter: 'L',
        name: "softlockup",
        description: "Soft lockup occurred",
    },
    TaintFlag {
        bit: 15,
        letter: 'K',
        name: "livepatch",
        description: "Kernel has been live patched",
    },
    TaintFlag {
        bit: 16,
        letter: 'X',
        name: "auxiliary",
        description: "Auxiliary taint defined and used by distribution",
    },
    TaintFlag {
        bit: 17,
        letter: 'T',
        name: "randstruct",
        description: "Kernel was built with struct randomization plugin",
    },
    TaintFlag {
        bit: 18,
        letter: 'N',
        name: "test",
        description: "In-kernel test has been run",
    },
];

/// Bitmask covering hardware-error, memory-corruption, kernel-die, and soft-lockup taint flags:
/// `M` (4), `B` (5), `D` (7), and `L` (14).
const HARDWARE_OR_CRASH_TAINT_MASK: u64 = (1u64 << TAINT_BIT_MACHINE_CHECK)
    | (1u64 << TAINT_BIT_BAD_PAGE)
    | (1u64 << TAINT_BIT_DIE)
    | (1u64 << TAINT_BIT_SOFTLOCKUP);

/// Decode a Linux `/proc/sys/kernel/tainted` integer mask into ordered [`TaintFlag`] entries.
///
/// Known bits `0..=18` map to standard kernel taint letters and names; any set higher bits
/// (`19..=63`) are preserved with `letter: '?'` and `name: "unknown"` so newer kernel flags are
/// never silently dropped.
pub fn decode_kernel_taint(mask: u64) -> Vec<TaintFlag> {
    if mask == 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    for flag in KNOWN_TAINT_FLAGS {
        if (mask & (1u64 << flag.bit)) != 0 {
            out.push(flag);
        }
    }

    for bit in (KNOWN_TAINT_FLAGS.len() as u8)..64 {
        if (mask & (1u64 << bit)) != 0 {
            out.push(TaintFlag {
                bit,
                letter: '?',
                name: "unknown",
                description: "Unknown or newer kernel taint bit",
            });
        }
    }

    out
}

/// Return human- and machine-readable taint flag identifiers for `mask`
/// (e.g. `"M:machine_check"`, `"D:die"`, `"L:softlockup"`, `"unknown_bit_20"`).
pub fn taint_flag_names(mask: u64) -> Vec<String> {
    decode_kernel_taint(mask)
        .into_iter()
        .map(|f| {
            if f.letter == '?' {
                format!("unknown_bit_{}", f.bit)
            } else {
                format!("{}:{}", f.letter, f.name)
            }
        })
        .collect()
}

/// Returns `true` when `mask` indicates a hardware exception or kernel crash/lockup
/// (`M` bit 4, `B` bit 5, `D` bit 7, or `L` bit 14).
pub fn has_hardware_or_crash_taint(mask: u64) -> bool {
    (mask & HARDWARE_OR_CRASH_TAINT_MASK) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_mask_returns_empty_and_not_crash() {
        assert!(decode_kernel_taint(0).is_empty());
        assert!(taint_flag_names(0).is_empty());
        assert!(!has_hardware_or_crash_taint(0));
    }

    #[test]
    fn decodes_all_known_bits_0_through_18_in_order() {
        let all_known: u64 = (1u64 << 19) - 1;
        let flags = decode_kernel_taint(all_known);
        assert_eq!(flags.len(), 19);

        let letters: String = flags.iter().map(|f| f.letter).collect();
        assert_eq!(letters, "PFSRMBUDAWCIOELKXTN");

        for (idx, flag) in flags.iter().enumerate() {
            assert_eq!(flag.bit as usize, idx);
            assert!(!flag.name.is_empty());
            assert!(!flag.description.is_empty());
        }
    }

    #[test]
    fn detects_mce_bad_page_die_and_softlockup_as_hardware_or_crash() {
        // M (4) + D (7) + L (14)
        let mask = (1u64 << 4) | (1u64 << 7) | (1u64 << 14);
        assert!(has_hardware_or_crash_taint(mask));
        let names = taint_flag_names(mask);
        assert_eq!(names, vec!["M:machine_check", "D:die", "L:softlockup"]);

        // B (5) bad page alone
        assert!(has_hardware_or_crash_taint(1u64 << 5));
        assert_eq!(taint_flag_names(1u64 << 5), vec!["B:bad_page"]);

        // W (9) warning alone is decoded accurately without claiming crash/MCE
        let warn_mask = 1u64 << 9;
        assert!(!has_hardware_or_crash_taint(warn_mask));
        assert_eq!(taint_flag_names(warn_mask), vec!["W:warn"]);

        // Typical GPU driver taint: P (0) + O (12) + E (13) => not a hardware/crash taint
        let gpu_driver_mask = (1u64 << 0) | (1u64 << 12) | (1u64 << 13);
        assert!(!has_hardware_or_crash_taint(gpu_driver_mask));
        assert_eq!(
            taint_flag_names(gpu_driver_mask),
            vec![
                "P:proprietary_module",
                "O:out_of_tree_module",
                "E:unsigned_module"
            ]
        );
    }

    #[test]
    fn preserves_unknown_high_bits_without_panicking() {
        let mask = (1u64 << 4) | (1u64 << 19) | (1u64 << 63);
        let flags = decode_kernel_taint(mask);
        assert_eq!(flags.len(), 3);
        assert_eq!(flags[0].bit, 4);
        assert_eq!(flags[0].letter, 'M');
        assert_eq!(flags[1].bit, 19);
        assert_eq!(flags[1].letter, '?');
        assert_eq!(flags[1].name, "unknown");
        assert_eq!(flags[2].bit, 63);
        assert_eq!(flags[2].letter, '?');

        assert_eq!(
            taint_flag_names(mask),
            vec!["M:machine_check", "unknown_bit_19", "unknown_bit_63"]
        );
        assert!(has_hardware_or_crash_taint(mask));

        // High bits alone do not count as hardware/crash
        assert!(!has_hardware_or_crash_taint((1u64 << 19) | (1u64 << 63)));
    }
}
