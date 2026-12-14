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

fn read_vm_hwm_kib() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next()?;
            return num.parse().ok();
        }
    }
    None
}

#[test]
fn consecutive_empty_sync_frames_have_flat_memory_and_no_recursion() {
    let mut st = ShadowTerminal::new(80, 24, ScrollbackLimit::Lines(0));

    let mut payload = Vec::with_capacity(16_384 * 16 + 16);
    payload.extend_from_slice(b"HEAD:");
    for _ in 0..16_384 {
        payload.extend_from_slice(b"\x1b[?2026h\x1b[?2026l");
    }
    payload.extend_from_slice(b"TAIL");

    let hwm_before = read_vm_hwm_kib();
    for _ in 0..4 {
        st.process_output(&payload);
    }
    assert!(!st.cleanup_state().sync_output);

    if let (Some(before), Some(after)) = (hwm_before, read_vm_hwm_kib()) {
        // Previously 2048 empty sync frames spiked VmHWM by ~36 MiB; iterative slicing must keep
        // peak memory growth well below 4 MiB even across 4 x 16,384 = 65,536 sync frames!
        assert!(
            after.saturating_sub(before) < 4 * 1024,
            "VmHWM spiked across 65,536 consecutive empty sync frames: before={before} KiB, after={after} KiB"
        );
    }
}
