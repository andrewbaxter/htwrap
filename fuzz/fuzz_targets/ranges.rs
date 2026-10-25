#![no_main]

use {
    htwrap::htserve::responses::{
        MAX_RANGES,
        parse_ranges,
    },
    libfuzzer_sys::fuzz_target,
};

fuzz_target!(|data: &[u8]| {
    let Some((total, header)) = data.split_first_chunk::<8>() else {
        return;
    };
    let total = u64::from_le_bytes(*total);
    let Ok(header) = std::str::from_utf8(header) else {
        return;
    };
    let Ok(ranges) = parse_ranges(header, total) else {
        return;
    };
    assert!(!ranges.is_empty());
    assert!(ranges.len() <= MAX_RANGES);
    for (s, e) in ranges {
        assert!(s < e);
        assert!(e <= total);
    }
});
