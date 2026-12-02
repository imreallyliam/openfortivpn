// SPDX-License-Identifier: GPL-3.0-or-later
use std::net::Ipv4Addr;

use anyhow::{Result, ensure};

type Route = (Ipv4Addr, u8);

// Half-open intervals let 255.255.255.255 + 1 be represented without wrapping.
fn ranges(routes: Vec<Route>) -> Vec<(u64, u64)> {
    let mut ranges: Vec<_> = routes
        .into_iter()
        .map(|(ip, prefix)| {
            let start = u64::from(u32::from(ip));
            (start, start + (1u64 << (32 - prefix)))
        })
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        if let Some(prev) = merged.last_mut().filter(|prev| prev.1 >= start) {
            prev.1 = prev.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn append(routes: &mut Vec<Route>, mut start: u64, end: u64) {
    while start < end {
        let bits = start.trailing_zeros().min((end - start).ilog2());
        routes.push((Ipv4Addr::from(start as u32), (32 - bits) as u8));
        start += 1u64 << bits;
    }
}

// Express FortiOS split exclusions as ordinary interface routes. No new
// routes outside the requested ranges, and no edits to the physical adapter.
pub(super) fn subtract(mut included: Vec<Route>, excluded: Vec<Route>) -> Result<Vec<Route>> {
    if included.is_empty() {
        included.push((Ipv4Addr::UNSPECIFIED, 0));
    }
    let excluded = ranges(excluded);
    let mut i = 0;
    let mut allowed = Vec::new();
    for (mut start, end) in ranges(included) {
        while i < excluded.len() && excluded[i].0 < end {
            let (from, to) = excluded[i];
            if from > start {
                append(&mut allowed, start, from);
            }
            start = start.max(to);
            if to >= end {
                break;
            }
            i += 1;
        }
        append(&mut allowed, start, end);
    }
    ensure!(
        !allowed.is_empty(),
        "gateway split exclusions leave no permitted IPv4 network"
    );
    Ok(allowed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusions_can_span_disjoint_networks_or_split_the_default() {
        let ip = |i: u32| Ipv4Addr::from(i);
        assert_eq!(
            subtract(
                vec![(ip(0), 29), (ip(24), 29), (ip(64), 28)],
                vec![(ip(0), 27), (ip(72), 30)]
            )
            .unwrap(),
            vec![(ip(64), 29), (ip(76), 30)]
        );
        assert_eq!(
            subtract(vec![], vec![(ip(0), 1)]).unwrap(),
            vec![(ip(0x8000_0000_u32), 1)]
        );
    }
}
