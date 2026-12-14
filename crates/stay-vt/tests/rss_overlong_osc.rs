//! Isolated-process RSS test for #80: feeding tens of MiB of unclosed OSC floods into
//! `ShadowTerminal` must keep `vte`'s internal `osc_raw` and process `VmRSS` strictly bounded.

use stay_vt::{ScrollbackLimit, ShadowTerminal};

fn read_vm_rss_kib() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let num = rest.split_whitespace().next()?;
            return num.parse().ok();
        }
    }
    None
}

#[test]
fn overlong_unclosed_osc_rss_stays_bounded() {
    let mut st = ShadowTerminal::new(80, 24, ScrollbackLimit::Lines(0));
    let chunk = vec![b'x'; 64 * 1024];

    // Warm up allocator with one 12 MiB unclosed OSC flood + recovery.
    st.process_output(b"\x1b]2;");
    for _ in 0..192 {
        st.process_output(&chunk);
    }
    st.process_output(b"\x07HELLO\x1b]2;warm\x07");
    assert_eq!(st.stats().title.as_deref(), Some("warm"));

    let rss_baseline = read_vm_rss_kib();

    // Feed 36 MiB more across 3 unclosed OSC floods (2 normal + 1 inside `?2026h`).
    for round in 0..3 {
        if round == 1 {
            st.process_output(b"\x1b[?2026h\x1b]2;");
        } else {
            st.process_output(b"\x1b]2;");
        }
        for _ in 0..192 {
            st.process_output(&chunk);
        }
        let snap = st.serialize_snapshot();
        assert!(
            snap.len() < 2048,
            "snapshot must stay compact during overlong OSC, got {} B",
            snap.len()
        );
        if round == 1 {
            st.process_output(b"\x07\x1b[?2026l");
        } else {
            st.process_output(b"\x07");
        }
    }

    st.process_output(b"\x1b]2;final-title\x07");
    assert_eq!(st.stats().title.as_deref(), Some("final-title"));

    if let (Some(before), Some(after)) = (rss_baseline, read_vm_rss_kib()) {
        assert!(
            after.saturating_sub(before) < 4 * 1024,
            "VmRSS grew unexpectedly across 36 MiB of unclosed OSC floods: before={before} KiB, after={after} KiB"
        );
    }
}
