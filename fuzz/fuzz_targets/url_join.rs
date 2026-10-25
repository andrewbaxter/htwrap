#![no_main]

use {
    htwrap::url::{
        UriJoin,
        new_abs_url,
    },
    libfuzzer_sys::fuzz_target,
};

// Input is `base\0other`
fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let Some((base, other)) = s.split_once('\0') else {
        return;
    };
    let Ok(base) = new_abs_url(base) else {
        return;
    };
    let _ = base.trim_suffix(other);
    let Ok(joined) = base.join(other) else {
        return;
    };
    assert!(joined.scheme().is_some());
    assert!(joined.authority().is_some());
    let path = joined.path();
    assert!(path.starts_with('/'), "{}", path);

    // Only the relative part is normalized; the base path is kept as-is, and an
    // absolute `other` is returned as-is
    let is_dot = |seg: &str| seg == "." || seg == "..";
    if !base.path().split('/').any(is_dot) && !other.contains("://") {
        for seg in path.split('/').skip(1) {
            assert!(!is_dot(seg), "{}", path);
        }
    }

    let rejoined = base.join(joined.to_string()).unwrap();
    assert_eq!(rejoined, joined);
});
