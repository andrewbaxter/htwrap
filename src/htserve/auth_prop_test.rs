#![cfg(test)]

use {
    proptest::prelude::*,
    super::auth::{
        AuthTokenHash,
        check_auth_token_hash,
        hash_auth_token,
    },
};

proptest!{
    #[test] fn hex_round_trip(b in any::<[
        u8;
        32
    ] >()) {
        let h = AuthTokenHash::from_bytes(b);
        prop_assert_eq!(AuthTokenHash::from_hex(&h.to_hex()), Some(h));
    }
    #[test] fn from_hex_never_panics(s in "\\PC{0,70}") {
        let _ = AuthTokenHash::from_hex(&s);
    }
    #[test] fn from_hex_rejects_non_hex(s in "[0-9a-f]{64}", i in 0usize ..64, c in "[^0-9a-fA-F]") {
        let mut s = s;
        s.replace_range(i .. i + 1, &c);
        prop_assert_eq!(AuthTokenHash::from_hex(&s), None);
    }
    #[test] fn check_matches_only_same_token(a in "\\PC{0,20}", b in "\\PC{0,20}") {
        let h = hash_auth_token(&a);
        prop_assert!(check_auth_token_hash(&h, &a));
        prop_assert_eq!(check_auth_token_hash(&h, &b), a == b);
    }
}
