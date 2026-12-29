#![cfg(test)]

use {
    http::{
        HeaderMap,
        HeaderValue,
        Uri,
        header::FORWARDED,
    },
    std::{
        net::IpAddr,
        str::FromStr,
    },
    super::forwarded::{
        FORWARDED_FOR,
        FORWARDED_HOST,
        FORWARDED_PROTO,
        ForwardedHop,
        Node,
        NodeName,
        NodePort,
        get_original_base_url,
        get_original_peer_ip,
        parse_all_forwarded,
        parse_forwarded,
        parse_forwarded_for,
        parse_node,
        render_to_forwarded,
        trusted_hops,
    },
};

fn do_test_forwarded(want_str: &str, want_hop: Vec<ForwardedHop>) {
    let want_str = HeaderValue::from_str(want_str).unwrap();
    let got_hop = parse_forwarded(&want_str).unwrap();
    assert_eq!(got_hop, want_hop);
    let mut m = HeaderMap::new();
    render_to_forwarded(&mut m, &got_hop).unwrap();
    let got_str = m.get(FORWARDED).unwrap();
    assert_eq!(got_str, want_str);
}

#[test]
fn forwarded_takes_precedence() {
    let mut m = HeaderMap::new();
    m.append(FORWARDED_FOR, HeaderValue::from_static("9.9.9.9"));
    m.append(FORWARDED, HeaderValue::from_static("for=1.2.3.4"));
    let hops = parse_all_forwarded(&m).unwrap();
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].for_, Some(Node::new(ip("1.2.3.4"), None)));
}

fn ip(s: &str) -> IpAddr {
    return IpAddr::from_str(s).unwrap();
}

#[test]
fn no_forwarded() {
    let m = HeaderMap::new();
    let hops = parse_all_forwarded(&m).unwrap();
    assert!(hops.is_empty());
    assert_eq!(get_original_peer_ip(&hops, ip("127.0.0.1")), ip("127.0.0.1"));
    assert_eq!(
        get_original_base_url(&Uri::from_static("http://internal/x?y"), &hops).unwrap(),
        Uri::from_static("http://internal")
    );
}

#[test]
fn obfuscated_nodes() {
    assert_eq!(parse_node("unknown").unwrap(), Node {
        name: NodeName::Unknown,
        port: None,
    });
    assert_eq!(parse_node("_hidden:_p1").unwrap(), Node {
        name: NodeName::Obfuscated("_hidden".to_string()),
        port: Some(NodePort::Obfuscated("_p1".to_string())),
    });
    assert_eq!(parse_node("[::1]:_p1").unwrap(), Node {
        name: NodeName::Ip(ip("::1")),
        port: Some(NodePort::Obfuscated("_p1".to_string())),
    });
    assert!(parse_node("_").is_err());
    assert!(parse_node("_bad!").is_err());
    do_test_forwarded("for=unknown, for=\"_SEVKISEK:_p\"; proto=http", vec![ForwardedHop {
        for_: Some(Node {
            name: NodeName::Unknown,
            port: None,
        }),
        proto: None,
        host: None,
        path: None,
    }, ForwardedHop {
        for_: Some(Node {
            name: NodeName::Obfuscated("_SEVKISEK".to_string()),
            port: Some(NodePort::Obfuscated("_p".to_string())),
        }),
        proto: Some(b"http".into()),
        host: None,
        path: None,
    }]);

    // Non-address first hop falls back to the direct peer
    let v = HeaderValue::from_static("for=unknown, for=1.2.3.4");
    let hops = parse_forwarded(&v).unwrap();
    assert_eq!(get_original_peer_ip(&hops, ip("127.0.0.1")), ip("127.0.0.1"));
}

#[test]
fn parse_forwarded_lenient_unquoted() {
    // Accept unquoted values even where the RFC requires quotes
    let v = HeaderValue::from_static("for=1.2.3.4:5;proto=https;path=/a/b , for=[::1]");
    let hops = parse_forwarded(&v).unwrap();
    assert_eq!(hops.len(), 2);
    assert_eq!(hops[0].for_, Some(Node::new(ip("1.2.3.4"), Some(5))));
    assert_eq!(hops[0].path.as_deref(), Some(b"/a/b" as &[u8]));
    assert_eq!(hops[1].for_, Some(Node::new(ip("::1"), None)));
}

#[test]
fn quoted_separators_and_escapes() {
    let v = HeaderValue::from_static("for=\"[::1]:5\"; host=\"a;b,c\"; path=\"q\\\"x\\\\y\", for=1.2.3.4");
    let hops = parse_forwarded(&v).unwrap();
    assert_eq!(hops.len(), 2);
    assert_eq!(hops[0].for_, Some(Node::new(ip("::1"), Some(5))));
    assert_eq!(hops[0].host.as_deref(), Some(b"a;b,c" as &[u8]));
    assert_eq!(hops[0].path.as_deref(), Some(b"q\"x\\y" as &[u8]));
    assert_eq!(hops[1].for_, Some(Node::new(ip("1.2.3.4"), None)));
}

#[test]
fn rt_forwarded1() {
    do_test_forwarded(
        "for=\"[::1]:59954\"; proto=https; host=xyz.abc; path=\"/.well-known/openid-configuration\"",
        vec![ForwardedHop {
            for_: Some(Node::new(ip("::1"), Some(59954))),
            proto: Some(b"https".into()),
            host: Some(b"xyz.abc".into()),
            path: Some(b"/.well-known/openid-configuration".into()),
        }],
    );
}

#[test]
fn rt_forwarded_multi_hop() {
    do_test_forwarded(
        "for=\"1.2.3.4:100\"; proto=https; host=a.b, for=10.0.0.1; proto=http; host=\"c:8080\"",
        vec![ForwardedHop {
            for_: Some(Node::new(ip("1.2.3.4"), Some(100))),
            proto: Some(b"https".into()),
            host: Some(b"a.b".into()),
            path: None,
        }, ForwardedHop {
            for_: Some(Node::new(ip("10.0.0.1"), None)),
            proto: Some(b"http".into()),
            host: Some(b"c:8080".into()),
            path: None,
        }],
    );
}

#[test]
fn trusted_hops_by_address() {
    let trusted = |a: IpAddr| match a {
        IpAddr::V4(a) => a.octets()[0] == 10,
        IpAddr::V6(_) => false,
    };

    // Attacker-supplied hop, then gateway (10.0.0.1) and inner proxy (10.0.0.2)
    let v =
        HeaderValue::from_static(
            "for=6.6.6.6;host=evil, for=1.2.3.4;proto=https;host=real;path=/app, for=10.0.0.1;host=inner",
        );
    let hops = parse_forwarded(&v).unwrap();
    let t = trusted_hops(&hops, ip("10.0.0.2"), trusted);
    assert_eq!(t.len(), 2);
    assert_eq!(get_original_peer_ip(t, ip("10.0.0.2")), ip("1.2.3.4"));
    assert_eq!(
        get_original_base_url(&Uri::from_static("http://internal/"), t).unwrap(),
        Uri::from_static("https://real/app")
    );

    // Server at the edge: direct peer untrusted, headers ignored
    let t = trusted_hops(&hops, ip("1.2.3.4"), trusted);
    assert!(t.is_empty());
    assert_eq!(get_original_peer_ip(t, ip("1.2.3.4")), ip("1.2.3.4"));

    // Everything trusted: all hops kept
    let v = HeaderValue::from_static("for=10.0.0.9, for=10.0.0.1");
    let hops = parse_forwarded(&v).unwrap();
    assert_eq!(trusted_hops(&hops, ip("10.0.0.2"), trusted).len(), 2);

    // Non-address for stops the walk but the hop itself is kept
    let v = HeaderValue::from_static("for=1.1.1.1, for=unknown, for=10.0.0.1");
    let hops = parse_forwarded(&v).unwrap();
    assert_eq!(trusted_hops(&hops, ip("10.0.0.2"), trusted).len(), 2);
}

#[test]
fn x_forwarded_mismatch() {
    let mut m = HeaderMap::new();
    m.append(FORWARDED_FOR, HeaderValue::from_static("1.2.3.4, 10.0.0.1, 10.0.0.2"));
    m.append(FORWARDED_PROTO, HeaderValue::from_static("https"));
    m.append(FORWARDED_PROTO, HeaderValue::from_static("http"));
    assert!(parse_all_forwarded(&m).is_err());
}

#[test]
fn x_forwarded_single_proto_multi_for() {
    let mut m = HeaderMap::new();
    m.append(FORWARDED_FOR, HeaderValue::from_static("1.2.3.4, 10.0.0.1"));
    m.append(FORWARDED_PROTO, HeaderValue::from_static("https"));
    m.append(FORWARDED_HOST, HeaderValue::from_static("a.b"));
    let hops = parse_all_forwarded(&m).unwrap();
    assert_eq!(hops, vec![ForwardedHop {
        for_: Some(Node::new(ip("1.2.3.4"), None)),
        proto: Some(b"https".into()),
        host: Some(b"a.b".into()),
        path: None,
    }, ForwardedHop {
        for_: Some(Node::new(ip("10.0.0.1"), None)),
        proto: None,
        host: None,
        path: None,
    }]);
    assert_eq!(get_original_peer_ip(&hops, ip("127.0.0.1")), ip("1.2.3.4"));
    assert_eq!(
        get_original_base_url(&Uri::from_static("http://internal/x"), &hops).unwrap(),
        Uri::from_static("https://a.b")
    );
}

#[test]
fn xff_bare_ipv6() {
    assert_eq!(
        parse_forwarded_for(&HeaderValue::from_static("2001:db8::1, ::1")).unwrap(),
        vec![Node::new(ip("2001:db8::1"), None), Node::new(ip("::1"), None)]
    );
}

#[test]
fn xff_trim_and_ports() {
    assert_eq!(
        parse_forwarded_for(&HeaderValue::from_static("1.2.3.4, 5.6.7.8:99 ,[::1]:7")).unwrap(),
        vec![Node::new(ip("1.2.3.4"), None), Node::new(ip("5.6.7.8"), Some(99)), Node::new(ip("::1"), Some(7))]
    );
    assert!(parse_forwarded_for(&HeaderValue::from_static("1.2.3.4.5")).is_err());
}
