#![no_main]

use {
    htwrap::htserve::forwarded::{
        parse_forwarded,
        parse_node,
        render_to_forwarded,
    },
    http::{
        HeaderMap,
        HeaderValue,
        header::FORWARDED,
    },
    libfuzzer_sys::fuzz_target,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(n) = parse_node(s) {
            assert_eq!(parse_node(&n.to_string()).unwrap(), n);
        }
    }
    let Ok(v) = HeaderValue::from_bytes(data) else {
        return;
    };
    let Ok(hops) = parse_forwarded(&v) else {
        return;
    };

    let mut m = HeaderMap::new();
    render_to_forwarded(&mut m, &hops).unwrap();
    let hops2 = parse_forwarded(m.get(FORWARDED).unwrap()).unwrap();
    assert_eq!(hops, hops2);
});
