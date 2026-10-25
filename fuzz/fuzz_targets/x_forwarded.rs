#![no_main]

use {
    htwrap::htserve::forwarded::{
        FORWARDED_FOR,
        FORWARDED_HOST,
        FORWARDED_PATH,
        FORWARDED_PROTO,
        get_original_base_url,
        get_original_peer_ip,
        parse_all_forwarded,
        render_to_x_forwarded,
        trusted_hops,
    },
    http::{
        HeaderMap,
        HeaderValue,
        Uri,
    },
    libfuzzer_sys::fuzz_target,
    std::net::IpAddr,
};

// Input is a sequence of (tag, value) entries separated by 0 bytes; the tag byte
// selects which header the value goes in.
fuzz_target!(|data: &[u8]| {
    let mut m = HeaderMap::new();
    for entry in data.split(|b| *b == 0) {
        let Some((tag, value)) = entry.split_first() else {
            continue;
        };
        let Ok(v) = HeaderValue::from_bytes(value) else {
            continue;
        };
        let name = match tag % 5 {
            0 => http::header::FORWARDED,
            1 => http::header::HeaderName::from_static("x-forwarded-for"),
            2 => http::header::HeaderName::from_static("x-forwarded-proto"),
            3 => http::header::HeaderName::from_static("x-forwarded-host"),
            _ => http::header::HeaderName::from_static("x-forwarded-path"),
        };
        m.append(name, v);
    }
    let Ok(hops) = parse_all_forwarded(&m) else {
        return;
    };
    let peer = IpAddr::from([10, 0, 0, 1]);
    let t = trusted_hops(&hops, peer, |a| match a {
        IpAddr::V4(a) => a.octets()[0] == 10,
        IpAddr::V6(_) => false,
    });
    assert!(t.len() <= hops.len());
    let _ = get_original_peer_ip(t, peer);
    let _ = get_original_base_url(&Uri::from_static("http://internal/x"), t);
    let _ = get_original_base_url(&Uri::from_static("http://internal/x"), &hops);

    let mut m2 = HeaderMap::new();
    render_to_x_forwarded(&mut m2, &hops).unwrap();
    let _ = (FORWARDED_FOR, FORWARDED_HOST, FORWARDED_PATH, FORWARDED_PROTO);
});
