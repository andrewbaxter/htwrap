#![cfg(test)]

use {
    crate::url::{
        Error,
        UriJoin,
        new_abs_url,
    },
    proptest::prelude::*,
};

fn segment() -> impl Strategy<Value = String> {
    return prop_oneof![6 => "[a-z0-9._~-]{1,6}", 1 => Just(".".to_string()), 1 => Just("..".to_string()),];
}

fn base() -> impl Strategy<Value = http::Uri> {
    return (
        prop::collection::vec("[a-z0-9]{1,6}", 0 .. 4),
        prop::option::of("[a-z=&]{0,8}"),
    ).prop_map(|(segs, query)| {
        let mut s = "https://a.b".to_string();
        for seg in segs {
            s.push('/');
            s.push_str(&seg);
        }
        if let Some(q) = query {
            s.push('?');
            s.push_str(&q);
        }
        return new_abs_url(s).unwrap();
    });
}

fn relative() -> impl Strategy<Value = String> {
    return (
        any::<bool>(),
        prop::collection::vec(segment(), 0 .. 5),
        prop::option::of("[a-z=&/:.]{0,8}"),
    ).prop_map(|(abs, segs, query)| {
        let mut s = segs.join("/");
        if abs {
            s.insert(0, '/');
        }
        if let Some(q) = query {
            s.push('?');
            s.push_str(&q);
        }
        return s;
    });
}

proptest!{
    #[test] fn join_never_panics(base in "\\PC{0,40}", other in "\\PC{0,40}") {
        if let Ok(base) = new_abs_url(&base) {
            let _ = base.join(&other);
            let _ = base.trim_suffix(&other);
        }
    }
    #[test] fn join_normalizes(base in base(), other in relative()) {
        match base.join(&other) {
            Ok(joined) => {
                prop_assert_eq!(joined.scheme(), base.scheme());
                prop_assert_eq!(joined.authority(), base.authority());

                let path = joined.path();
                prop_assert!(path.starts_with('/'), "{}", path);
                for seg in path.split('/').skip(1) {
                    prop_assert!(seg != "." && seg != "..", "{}", path);
                }

                let other_query = other.split_once('?').map(|(_, q)| q);
                prop_assert_eq!(joined.query(), other_query);
            },
            Err(Error::PathEscapesRoot) => {
                prop_assert!(other.contains(".."));
            },
            Err(e) => prop_assert!(false, "Unexpected error: {}", e),
        }
    }
    #[test] fn join_absolute_path_replaces(base in base(), segs in prop:: collection:: vec("[a-z0-9]{1,6}", 1 .. 4)) {
        let other = format!("/{}", segs.join("/"));
        let joined = base.join(&other).unwrap();
        prop_assert_eq!(joined.path(), other);
    }
    #[test] fn join_then_trim_suffix(base in base(), seg in "[a-z0-9]{1,6}") {
        // Query would be dropped by join, so compare without it
        let base = new_abs_url(format!("https://a.b{}", base.path())).unwrap();
        let joined = base.join(&seg).unwrap();
        let trimmed = joined.trim_suffix(&format!("/{}", seg)).unwrap();
        prop_assert_eq!(trimmed, Some(base));
    }
}
