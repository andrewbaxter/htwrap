#![cfg(test)]

use {
    proptest::prelude::*,
    super::responses::{
        MAX_RANGES,
        RangeError,
        parse_ranges,
    },
};

proptest!{
    #[test] fn parse_ranges_never_panics(header in "\\PC{0,64}", total in any::< u64 >()) {
        let _ = parse_ranges(&header, total);
    }
    #[test] fn parse_ranges_syntax_never_panics(header in "bytes=[0-9, -]{0,64}", total in any::< u64 >()) {
        let _ = parse_ranges(&header, total);
    }
    #[
        test
    ] fn parse_ranges_output_in_bounds(
        specs in prop:: collection:: vec(spec(), 1 .. MAX_RANGES + 4),
        total in 0u64 ..300
    ) {
        let header = render(&specs);
        match parse_ranges(&header, total) {
            Ok(ranges) => {
                prop_assert!(!ranges.is_empty());
                prop_assert!(ranges.len() <= specs.len());
                prop_assert!(specs.len() <= MAX_RANGES);
                for (s, e) in ranges {
                    prop_assert!(s < e, "{} < {}", s, e);
                    prop_assert!(e <= total, "{} <= {}", e, total);
                }
            },
            Err(RangeError::Invalid(_)) => {
                let bad_spec = specs.iter().any(|(s, e)| match (s, e) {
                    (None, None) => true,
                    (None, Some(0)) => true,
                    (Some(s), Some(e)) => e < s,
                    _ => false,
                });
                prop_assert!(specs.len() > MAX_RANGES || bad_spec);
            },
            Err(RangeError::Unsatisfiable) => {
                // Every spec was individually unsatisfiable
                for (s, e) in &specs {
                    match (s, e) {
                        (Some(s), _) => prop_assert!(*s >= total),
                        (None, Some(_)) => prop_assert!(total == 0),
                        (None, None) => unreachable!(),
                    }
                }
            },
        }
    }
    #[test] fn parse_ranges_single_valid(start in 0u64 ..100, len in 1u64 ..100, total in 1u64 ..300) {
        let end = start + len - 1;
        let got = parse_ranges(&format!("bytes={}-{}", start, end), total);
        if start >= total {
            prop_assert_eq!(got, Err(RangeError::Unsatisfiable));
        } else {
            prop_assert_eq!(got, Ok(vec![(start, (end + 1).min(total))]));
        }
    }
    #[test] fn parse_ranges_suffix(len in 1u64 ..300, total in 0u64 ..300) {
        let got = parse_ranges(&format!("bytes=-{}", len), total);
        if total == 0 {
            prop_assert_eq!(got, Err(RangeError::Unsatisfiable));
        } else {
            prop_assert_eq!(got, Ok(vec![(total.saturating_sub(len), total)]));
        }
    }
}

/// Render a `Range` header from `(start, end)` pairs where `None` is an omitted
/// bound.
fn render(specs: &[(Option<u64>, Option<u64>)]) -> String {
    let mut out = "bytes=".to_string();
    for (i, (s, e)) in specs.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        if let Some(s) = s {
            out.push_str(&s.to_string());
        }
        out.push('-');
        if let Some(e) = e {
            out.push_str(&e.to_string());
        }
    }
    return out;
}

fn spec() -> impl Strategy<Value = (Option<u64>, Option<u64>)> {
    let bound = prop_oneof![3 =>(0u64 .. 200).prop_map(Some), 1 => any::< u64 >().prop_map(Some), 1 => Just(None),];
    return (bound.clone(), bound);
}
