//! Property tests for the `Forwarded`/`X-Forwarded-*` parsers and renderers.
#![cfg(test)]

use {
    http::{
        HeaderMap,
        HeaderValue,
        header::FORWARDED,
    },
    proptest::prelude::*,
    std::{
        borrow::Cow,
        net::IpAddr,
    },
    super::forwarded::{
        FORWARDED_FOR,
        ForwardedHop,
        Node,
        NodeName,
        NodePort,
        parse_all_forwarded,
        parse_forwarded,
        parse_forwarded_for,
        parse_node,
        render_to_forwarded,
        render_to_x_forwarded,
        trusted_hops,
    },
};

/// Arbitrary bytes that are legal in a header value.
fn header_bytes() -> impl Strategy<Value = Vec<u8>> {
    return prop::collection::vec(
        prop_oneof![
            // Bias towards the syntax characters the parser cares about
            5 => prop:: sample:: select(b",;=\"\\[]:_ \t".to_vec()),
            5 => b'0'..= b'9',
            3 => b'a'..= b'z',
            1 => 0x20u8 ..= 0x7e,
            1 => 0x80u8 ..= 0xff,
        ],
        0 .. 64,
    );
}

fn header_value() -> impl Strategy<Value = HeaderValue> {
    return header_bytes().prop_filter_map("Not a valid header value", |b| HeaderValue::from_bytes(&b).ok());
}

fn obfuscated() -> impl Strategy<Value = String> {
    return "_[A-Za-z0-9._-]{1,8}";
}

fn node() -> impl Strategy<Value = Node> {
    let name =
        prop_oneof![
            any::<IpAddr>().prop_map(NodeName::Ip),
            obfuscated().prop_map(NodeName::Obfuscated),
            Just(NodeName::Unknown)
        ];
    let port =
        prop::option::of(
            prop_oneof![any::<u16>().prop_map(NodePort::Port), obfuscated().prop_map(NodePort::Obfuscated)],
        );
    return (name, port).prop_map(|(name, port)| Node {
        name: name,
        port: port,
    });
}

/// A value for `proto`/`host`/`path`, anything that's legal in a header value.
fn param() -> impl Strategy<Value = Cow<'static, [u8]>> {
    return prop::collection::vec(
        prop_oneof![5 => b'a'..= b'z', 2 => prop:: sample:: select(b"/.:-_ ,;=\"\\".to_vec()), 1 => 0x21u8 ..= 0x7e,],
        1 .. 16,
    ).prop_map(Cow::Owned);
}

fn hop() -> impl Strategy<Value = ForwardedHop<'static>> {
    return (
        prop::option::of(node()),
        prop::option::of(param()),
        prop::option::of(param()),
        prop::option::of(param()),
    ).prop_map(|(for_, proto, host, path)| ForwardedHop {
        for_: for_,
        proto: proto,
        host: host,
        path: path,
    });
}

fn hops() -> impl Strategy<Value = Vec<ForwardedHop<'static>>> {
    return prop::collection::vec(hop(), 0 .. 5);
}

proptest!{
    #[test] fn parse_forwarded_never_panics(v in header_value()) {
        let _ = parse_forwarded(&v);
    }
    #[test] fn parse_forwarded_for_never_panics(v in header_value()) {
        let _ = parse_forwarded_for(&v);
    }
    #[test] fn parse_node_never_panics(s in "\\PC{0,40}") {
        let _ = parse_node(&s);
    }
    #[
        test
    ] fn parse_all_forwarded_never_panics(
        forwarded in prop:: collection:: vec(header_value(), 0 .. 3),
        for_ in prop:: collection:: vec(header_value(), 0 .. 3),
        proto in prop:: collection:: vec(header_value(), 0 .. 3),
        host in prop:: collection:: vec(header_value(), 0 .. 3),
        path in prop:: collection:: vec(header_value(), 0 .. 3),
    ) {
        let mut m = HeaderMap::new();
        for v in forwarded {
            m.append(FORWARDED, v);
        }
        for v in for_ {
            m.append(FORWARDED_FOR, v);
        }
        for v in proto {
            m.append(super::forwarded::FORWARDED_PROTO, v);
        }
        for v in host {
            m.append(super::forwarded::FORWARDED_HOST, v);
        }
        for v in path {
            m.append(super::forwarded::FORWARDED_PATH, v);
        }
        let _ = parse_all_forwarded(&m);
    }
    #[test] fn node_round_trip(n in node()) {
        prop_assert_eq!(parse_node(&n.to_string()).unwrap(), n);
    }
    #[test] fn forwarded_round_trip(hops in hops()) {
        let mut m = HeaderMap::new();
        render_to_forwarded(&mut m, &hops).unwrap();
        let v = m.get(FORWARDED).unwrap();
        let got = parse_forwarded(v).unwrap();

        // An empty list renders as an empty header, which parses as one empty hop
        if hops.is_empty() {
            prop_assert_eq!(got, vec![ForwardedHop {
                for_: None,
                proto: None,
                host: None,
                path: None,
            }]);
        } else {
            prop_assert_eq!(got, hops);
        }
    }
    #[test] fn forwarded_render_is_stable(hops in hops()) {
        let mut m1 = HeaderMap::new();
        render_to_forwarded(&mut m1, &hops).unwrap();
        let parsed = parse_forwarded(m1.get(FORWARDED).unwrap()).unwrap();
        let mut m2 = HeaderMap::new();
        render_to_forwarded(&mut m2, &parsed).unwrap();
        prop_assert_eq!(m1.get(FORWARDED), m2.get(FORWARDED));
    }
    #[
        test
    ] fn x_forwarded_round_trip(
        hops in prop:: collection:: vec(
            (node(), param(), param(), param()).prop_map(|(n, proto, host, path)| ForwardedHop {
                for_: Some(n),
                proto: Some(proto),
                host: Some(host),
                path: Some(path),
            }),
            1 .. 5,
        )
    ) {
        // X-Forwarded-For can't carry ports, so drop them before comparing
        let hops = hops.into_iter().map(|mut h| {
            h.for_.as_mut().unwrap().port = None;
            return h;
        }).collect::<Vec<_>>();
        let mut m = HeaderMap::new();
        render_to_x_forwarded(&mut m, &hops).unwrap();
        let got = parse_all_forwarded(&m).unwrap();
        prop_assert_eq!(got, hops);
    }
    #[
        test
    ] fn trusted_hops_is_trusted_suffix(hops in hops(), peer in any::< IpAddr >(), trusted_peer in any::< bool >()) {
        let trusted = |a: IpAddr| match a {
            IpAddr::V4(a) => a.octets()[0] == 10,
            IpAddr::V6(_) => false,
        };
        let peer = if trusted_peer {
            IpAddr::from([10, 0, 0, 1])
        } else {
            peer
        };
        let t = trusted_hops(&hops, peer, trusted);
        if !trusted(peer) {
            prop_assert!(t.is_empty());
            return Ok(());
        }

        prop_assert_eq!(t, &hops[hops.len() - t.len()..]);

        // Every hop except the last was written by the proxy named in the following
        // hop's `for`, which must be trusted
        for i in 1 .. t.len() {
            let ip = t[i].for_.as_ref().and_then(|n| n.ip()).unwrap();
            prop_assert!(trusted(ip));
        }

        // The walk stopped for a reason: either everything was taken, or the hop before
        // the result wasn't written by a trusted proxy
        if t.len() < hops.len() {
            let before = &hops[hops.len() - t.len() - 1];
            prop_assert!(before.for_.as_ref().and_then(|n| n.ip()).map(|ip| !trusted(ip)).unwrap_or(true));
        }
    }
}
