//! Splitting one scan over machines that don't talk to each other:
//! `--shard INDEX/TOTAL`.
//!
//! The user guide is `docs/sharding.md`. In short: the addresses to scan and
//! the ports to scan, after exclusions, are sorted by address and by number,
//! and dealt out to the shards in turn. When there are at least as many
//! addresses as shards, each shard gets whole addresses with every port;
//! otherwise each shard gets every address with its share of the ports.
//!
//! There is no hash and no random seed: the partition depends only on the set
//! of addresses and the set of ports, not on the order they were given in, on
//! the machine, or on the version of any library.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::str::FromStr;

/// The value of `--shard`: `INDEX/TOTAL`, counted from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shard {
    index: NonZeroUsize,
    total: NonZeroUsize,
}

impl Shard {
    /// The shard's number, from 1 to [`Shard::total`].
    pub fn index(&self) -> usize {
        self.index.get()
    }

    /// How many shards the scan is split into.
    pub fn total(&self) -> usize {
        self.total.get()
    }

    /// The addresses and ports that this shard scans.
    ///
    /// `ips` and `ports` are the whole scan's addresses and ports, in scan
    /// order, already without the excluded ones. The addresses and ports of
    /// every shard of `total` are disjoint, and together they are all of them.
    pub fn split(&self, ips: &[IpAddr], ports: &[u16]) -> ShardSplit {
        let index = self.index.get() - 1;
        let total = self.total.get();
        if ips.len() >= total {
            // Enough addresses for each shard to take whole ones: every port
            // of its own addresses is scanned, so Nmap, scripts and the
            // per-host open-port limit see each host as they would alone.
            let mut sorted: Vec<IpAddr> = ips.to_vec();
            sorted.sort_by_key(address_bytes);
            let chosen: HashSet<IpAddr> =
                sorted.iter().skip(index).step_by(total).copied().collect();
            let kept: Vec<IpAddr> = ips
                .iter()
                .copied()
                .filter(|ip| chosen.contains(ip))
                .collect();
            ShardSplit {
                ips: kept,
                ports: ports.to_vec(),
                by: SplitBy::Addresses,
                all_ips: ips.len(),
                all_ports: ports.len(),
            }
        } else {
            // Fewer addresses than shards (one host with many ports, say):
            // every shard scans every address, on its share of the ports.
            let mut sorted: Vec<u16> = ports.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            let chosen: HashSet<u16> = sorted.iter().skip(index).step_by(total).copied().collect();
            let kept: Vec<u16> = ports
                .iter()
                .copied()
                .filter(|port| chosen.contains(port))
                .collect();
            ShardSplit {
                ips: ips.to_vec(),
                ports: kept,
                by: SplitBy::Ports,
                all_ips: ips.len(),
                all_ports: ports.len(),
            }
        }
    }
}

impl fmt::Display for Shard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.index.get(), self.total.get())
    }
}

impl FromStr for Shard {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let Some((index_text, total_text)) = text.split_once('/') else {
            return Err(format!("expected INDEX/TOTAL, such as 1/4, got {text:?}"));
        };
        let index = parse_number(index_text, "the shard index", text)?;
        let total = parse_number(total_text, "the number of shards", text)?;
        if index == 0 {
            return Err("the index is counted from 1, not 0".to_owned());
        }
        if total == 0 {
            return Err("the number of shards must be at least 1".to_owned());
        }
        let (Some(index), Some(total)) = (NonZeroUsize::new(index), NonZeroUsize::new(total))
        else {
            unreachable!("both were just checked to be at least 1");
        };
        if index > total {
            return Err(format!(
                "shard {index} of {total} is out of range: the index is a number from 1 to {total}"
            ));
        }
        Ok(Self { index, total })
    }
}

impl<'de> serde::Deserialize<'de> for Shard {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Parses `--shard`'s value, for clap's `value_parser`.
///
/// # Errors
///
/// Returns a message for the user when `text` is not `INDEX/TOTAL` with
/// `1 <= INDEX <= TOTAL`.
pub fn parse_shard(text: &str) -> Result<Shard, String> {
    text.parse()
}

/// One part of an integer that `parse_number` accepts, without signs or spaces.
fn parse_number(part: &str, what: &str, whole: &str) -> Result<usize, String> {
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("expected INDEX/TOTAL, such as 1/4, got {whole:?}"));
    }
    part.parse::<usize>()
        .map_err(|_| format!("{what} in {whole:?} is too large"))
}

/// The addresses and ports that one shard scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardSplit {
    /// The addresses this shard scans, in the order they were given.
    pub ips: Vec<IpAddr>,
    /// The ports this shard scans, in the order they were given (the scan
    /// order), without the excluded ones.
    pub ports: Vec<u16>,
    /// Whether the addresses or the ports were split.
    pub by: SplitBy,
    /// How many addresses the whole scan covers, before the split.
    pub all_ips: usize,
    /// How many ports the whole scan covers, before the split.
    pub all_ports: usize,
}

/// What `--shard` split: whole addresses, or the ports of every address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitBy {
    /// Each shard scans whole addresses, on every port.
    Addresses,
    /// Each shard scans every address, on its share of the ports.
    Ports,
}

/// Address bytes in a fixed order: IPv4 first, then IPv6, each by value.
///
/// This is the order [`IpAddr`] itself compares in, written out so that the
/// assignment of addresses to shards is stated in one place and stays fixed.
fn address_bytes(ip: &IpAddr) -> (u8, [u8; 16]) {
    match ip {
        IpAddr::V4(v4) => {
            let mut bytes = [0_u8; 16];
            bytes[..4].copy_from_slice(&v4.octets());
            (4, bytes)
        }
        IpAddr::V6(v6) => (6, v6.octets()),
    }
}

#[cfg(test)]
mod tests {
    use super::{Shard, SplitBy};
    use std::collections::HashSet;
    use std::convert::TryFrom;
    use std::net::IpAddr;

    fn shard(index: usize, total: usize) -> Shard {
        format!("{index}/{total}").parse().unwrap()
    }

    fn addresses(count: u8) -> Vec<IpAddr> {
        (1..=count)
            .map(|last| IpAddr::from([192, 0, 2, last]))
            .collect()
    }

    /// The (address, port) pairs that a shard scans.
    fn pairs(index: usize, total: usize, ips: &[IpAddr], ports: &[u16]) -> Vec<(IpAddr, u16)> {
        let split = shard(index, total).split(ips, ports);
        let mut pairs = Vec::new();
        for ip in &split.ips {
            for port in &split.ports {
                pairs.push((*ip, *port));
            }
        }
        pairs
    }

    #[test]
    fn parses_an_index_and_a_total() {
        let parsed: Shard = "1/4".parse().unwrap();
        assert_eq!((parsed.index(), parsed.total()), (1, 4));
        assert_eq!(parsed.to_string(), "1/4");

        // One shard of one scans everything, the same as no --shard.
        let one: Shard = "1/1".parse().unwrap();
        assert_eq!((one.index(), one.total()), (1, 1));
    }

    #[test]
    fn refuses_bad_values() {
        for (text, hint) in [
            ("0/4", "counted from 1"),
            ("5/4", "out of range"),
            ("1/0", "at least 1"),
            ("1", "INDEX/TOTAL"),
            ("1/2/3", "INDEX/TOTAL"),
            ("", "INDEX/TOTAL"),
            ("/4", "INDEX/TOTAL"),
            ("1/", "INDEX/TOTAL"),
            ("a/4", "INDEX/TOTAL"),
            ("1/b", "INDEX/TOTAL"),
            (" 1/4", "INDEX/TOTAL"),
            ("+1/4", "INDEX/TOTAL"),
            ("-1/4", "INDEX/TOTAL"),
            ("1.0/4", "INDEX/TOTAL"),
            ("1\\4", "INDEX/TOTAL"),
        ] {
            let error = text
                .parse::<Shard>()
                .expect_err(&format!("{text:?} parsed"));
            assert!(error.contains(hint), "{:?}: {}", text, error);
        }
        // Too large for the number type.
        assert!("99999999999999999999999999/4".parse::<Shard>().is_err());
    }

    #[test]
    fn every_pair_is_scanned_exactly_once() {
        let ip_sets: Vec<Vec<IpAddr>> = [0_u8, 1, 2, 3, 4, 5, 8, 9, 12, 17]
            .iter()
            .map(|count| addresses(*count))
            .collect();
        let port_sets: Vec<Vec<u16>> = [0_usize, 2, 3, 4, 5, 8, 13, 31]
            .iter()
            .map(|count| (1..=u16::try_from(*count).unwrap()).collect())
            .collect();
        for total in 1..=9_usize {
            for ips in &ip_sets {
                for ports in &port_sets {
                    let mut seen: HashSet<(IpAddr, u16)> = HashSet::new();
                    for index in 1..=total {
                        let found = pairs(index, total, ips, ports);
                        // Nothing twice within one shard either.
                        let unique: HashSet<_> = found.iter().copied().collect();
                        assert_eq!(
                            unique.len(),
                            found.len(),
                            "shard {index}/{total} repeated a pair"
                        );
                        for pair in found {
                            assert!(
                                seen.insert(pair),
                                "{:?} was in more than one shard of {}",
                                pair,
                                total
                            );
                        }
                    }
                    assert_eq!(
                        seen.len(),
                        ips.len() * ports.len(),
                        "{total} shards of {} addresses and {} ports",
                        ips.len(),
                        ports.len()
                    );
                }
            }
        }
    }

    #[test]
    fn whole_addresses_are_split_when_there_are_enough_of_them() {
        let ips = addresses(10);
        let ports: Vec<u16> = (1..=5).collect();
        let sizes: Vec<usize> = (1..=4)
            .map(|index| {
                let split = shard(index, 4).split(&ips, &ports);
                assert_eq!(split.by, SplitBy::Addresses);
                assert_eq!(split.ports, ports);
                assert_eq!(split.all_ips, 10);
                assert_eq!(split.all_ports, 5);
                split.ips.len()
            })
            .collect();
        // 10 addresses over 4 shards: 3, 3, 2, 2.
        assert_eq!(sizes, [3, 3, 2, 2]);

        // Sorted by address, dealt out in turn: shard 1 gets the 1st, 5th and
        // 9th address, and so on.
        let third = shard(1, 3).split(&ips, &ports);
        assert_eq!(third.ips, vec![ips[0], ips[3], ips[6], ips[9]]);
    }

    #[test]
    fn ports_are_split_when_there_are_fewer_addresses_than_shards() {
        let ips = addresses(1);
        let ports: Vec<u16> = (1..=10).collect();
        let shares: Vec<Vec<u16>> = (1..=4)
            .map(|index| {
                let split = shard(index, 4).split(&ips, &ports);
                assert_eq!(split.by, SplitBy::Ports);
                assert_eq!(split.ips, ips);
                assert_eq!(split.all_ips, 1);
                assert_eq!(split.all_ports, 10);
                split.ports
            })
            .collect();
        assert_eq!(
            shares,
            [vec![1, 5, 9], vec![2, 6, 10], vec![3, 7], vec![4, 8],]
        );

        // Two addresses and four shards: the addresses are still fewer than
        // the shards, so every shard scans both of them on its ports.
        let two = addresses(2);
        let split = shard(2, 4).split(&two, &ports);
        assert_eq!(split.by, SplitBy::Ports);
        assert_eq!(split.ips, two);
        assert_eq!(split.ports, vec![2, 6, 10]);
    }

    #[test]
    fn the_split_does_not_depend_on_the_order_of_the_targets_or_the_ports() {
        let ips = addresses(7);
        let ports: Vec<u16> = vec![22, 80, 443, 8080, 9000, 1, 2, 3, 4, 5, 6, 7];
        let mut reversed_ips = ips.clone();
        reversed_ips.reverse();
        let mut reversed_ports = ports.clone();
        reversed_ports.reverse();
        let mut sorted_ports = ports.clone();
        sorted_ports.sort_unstable();
        let shuffled_ports = vec![80, 1, 443, 7, 22, 2, 9000, 6, 8080, 5, 4, 3];

        for total in [1_usize, 2, 3, 4, 7, 8, 12] {
            for index in 1..=total {
                let reference = shard(index, total).split(&ips, &ports);
                let reference_ips: HashSet<IpAddr> = reference.ips.iter().copied().collect();
                let reference_ports: HashSet<u16> = reference.ports.iter().copied().collect();
                for (other_ips, other_ports) in [
                    (&reversed_ips, &ports),
                    (&ips, &reversed_ports),
                    (&ips, &sorted_ports),
                    (&ips, &shuffled_ports),
                    (&reversed_ips, &shuffled_ports),
                ] {
                    let split = shard(index, total).split(other_ips, other_ports);
                    assert_eq!(
                        split.ips.iter().copied().collect::<HashSet<_>>(),
                        reference_ips,
                        "addresses for {index}/{total}"
                    );
                    assert_eq!(
                        split.ports.iter().copied().collect::<HashSet<_>>(),
                        reference_ports,
                        "ports for {index}/{total}"
                    );
                    assert_eq!(split.by, reference.by);
                }
            }
        }
    }

    #[test]
    fn a_host_with_every_port_can_be_split() {
        let ips = addresses(1);
        let ports: Vec<u16> = (1..=65_535).collect();
        let mut seen: HashSet<u16> = HashSet::new();
        let mut sizes = Vec::new();
        for index in 1..=4 {
            let split = shard(index, 4).split(&ips, &ports);
            assert_eq!(split.by, SplitBy::Ports);
            assert_eq!(split.ips.len(), 1);
            sizes.push(split.ports.len());
            for port in split.ports {
                assert!(seen.insert(port), "port {} in two shards", port);
            }
        }
        assert_eq!(sizes, [16_384, 16_384, 16_384, 16_383]);
        assert_eq!(seen.len(), 65_535);
        assert!(seen.contains(&1) && seen.contains(&65_535));
    }

    #[test]
    fn ipv4_comes_before_ipv6_and_each_is_sorted_by_value() {
        let ips: Vec<IpAddr> = vec![
            "2001:db8::2".parse().unwrap(),
            "192.0.2.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "192.0.2.9".parse().unwrap(),
        ];
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let split = shard(1, 2).split(&ips, &[80]);
        assert_eq!(split.ips, vec![ip("2001:db8::1"), ip("192.0.2.9")]);
        let split = shard(2, 2).split(&ips, &[80]);
        assert_eq!(split.ips, vec![ip("2001:db8::2"), ip("192.0.2.10")]);
    }

    #[test]
    fn a_shard_with_nothing_left_has_no_addresses_or_no_ports() {
        // Three addresses over five shards: the ports are split, over all
        // three addresses.
        let split = shard(5, 5).split(&addresses(3), &[80, 443]);
        assert_eq!(split.by, SplitBy::Ports);
        assert!(split.ports.is_empty());
        assert_eq!(split.ips.len(), 3);

        // No ports at all: every shard has nothing to scan.
        let split = shard(2, 2).split(&addresses(4), &[]);
        assert_eq!(split.by, SplitBy::Addresses);
        assert!(split.ports.is_empty());
        assert_eq!(split.ips.len(), 2);
    }
}
