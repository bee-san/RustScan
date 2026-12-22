use itertools::{iproduct, Product};
use std::iter::FusedIterator;
use std::net::{IpAddr, SocketAddr};
use std::slice;

/// An iterator that receives a slice of IPs and ports and returns a
/// [`SocketAddr`] for each IP/port pair until all combinations are exhausted.
///
/// The goal of this iterator is to walk every IP and port combination
/// *without* allocating a big intermediate buffer — the alternative would be
/// materialising a `Vec<SocketAddr>` of every pair up front.
///
/// # Ordering
///
/// The IP/port order is intentionally reversed inside `product_it`: we want
/// `iproduct!` to iterate *all IPs for one port* before advancing to the next
/// port ("hold the port, go through all the IPs, then advance the port").
///
/// # Example
///
/// `SocketIterator` lives in a private module, so this example is not run as
/// a doctest; `goes_through_every_ip_port_combination` checks the same order.
///
/// ```ignore
/// # use std::net::IpAddr;
/// let ips = [
///     "127.0.0.1".parse::<IpAddr>().unwrap(),
///     "192.168.0.1".parse::<IpAddr>().unwrap(),
/// ];
/// let ports = [80u16, 443];
///
/// let mut it = SocketIterator::new(&ips, &ports);
/// assert_eq!(it.next(), Some("127.0.0.1:80".parse().unwrap()));
/// assert_eq!(it.next(), Some("192.168.0.1:80".parse().unwrap()));
/// assert_eq!(it.next(), Some("127.0.0.1:443".parse().unwrap()));
/// assert_eq!(it.next(), Some("192.168.0.1:443".parse().unwrap()));
/// assert_eq!(it.next(), None);
/// ```
#[derive(Clone)]
pub struct SocketIterator<'s> {
    // No boxing: the iterator owns the concrete slice iterators directly.
    // This keeps `SocketIterator` allocation-free and makes `Clone` free too.
    product_it: Product<slice::Iter<'s, u16>, slice::Iter<'s, IpAddr>>,
}

impl<'s> SocketIterator<'s> {
    pub fn new(ips: &'s [IpAddr], ports: &'s [u16]) -> Self {
        Self {
            // `iproduct!` calls `.into_iter()` on each argument; `slice::Iter`
            // is already an iterator, so this is a no-op (no allocation).
            product_it: iproduct!(ports.iter(), ips.iter()),
        }
    }
}

impl Iterator for SocketIterator<'_> {
    type Item = SocketAddr;

    /// Returns the next socket, or `None` when all combinations are exhausted.
    /// Every IP is paired with the same port until the port advances.
    fn next(&mut self) -> Option<Self::Item> {
        self.product_it
            .next()
            .map(|(port, ip)| SocketAddr::new(*ip, *port))
    }

    // Delegate the size hint so callers like `collect()` can pre-size buffers.
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.product_it.size_hint()
    }
}

// `Product` and `slice::Iter` are both fused, so we are too.
impl FusedIterator for SocketIterator<'_> {}

/// Goes through every port of the first group of IPs like [`SocketIterator`],
/// then through every port of the next group, and so on.
pub struct GroupedSocketIterator<'s> {
    groups: slice::Chunks<'s, IpAddr>,
    ports: &'s [u16],
    current: SocketIterator<'s>,
}

impl<'s> GroupedSocketIterator<'s> {
    pub fn new(groups: slice::Chunks<'s, IpAddr>, ports: &'s [u16]) -> Self {
        Self {
            groups,
            ports,
            current: SocketIterator::new(&[], ports),
        }
    }
}

impl Iterator for GroupedSocketIterator<'_> {
    type Item = SocketAddr;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(socket) = self.current.next() {
                return Some(socket);
            }
            self.current = SocketIterator::new(self.groups.next()?, self.ports);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{GroupedSocketIterator, SocketIterator};
    use std::net::{IpAddr, SocketAddr};

    #[test]
    fn goes_through_every_ip_port_combination() {
        let addrs = vec![
            "127.0.0.1".parse::<IpAddr>().unwrap(),
            "192.168.0.1".parse::<IpAddr>().unwrap(),
        ];
        let ports: Vec<u16> = vec![22, 80, 443];
        let mut it = SocketIterator::new(&addrs, &ports);

        assert_eq!(Some(SocketAddr::new(addrs[0], ports[0])), it.next());
        assert_eq!(Some(SocketAddr::new(addrs[1], ports[0])), it.next());
        assert_eq!(Some(SocketAddr::new(addrs[0], ports[1])), it.next());
        assert_eq!(Some(SocketAddr::new(addrs[1], ports[1])), it.next());
        assert_eq!(Some(SocketAddr::new(addrs[0], ports[2])), it.next());
        assert_eq!(Some(SocketAddr::new(addrs[1], ports[2])), it.next());
        assert_eq!(None, it.next());
    }

    #[test]
    fn groups_are_finished_one_after_another() {
        let ips: Vec<IpAddr> = (1..=3).map(|i| IpAddr::from([192, 0, 2, i])).collect();
        let ports = [22, 80];
        let sockets = |group: usize| -> Vec<(usize, u16)> {
            GroupedSocketIterator::new(ips.chunks(group), &ports)
                .map(|socket| {
                    let host = ips.iter().position(|ip| *ip == socket.ip()).unwrap();
                    (host, socket.port())
                })
                .collect()
        };

        assert_eq!(
            sockets(2),
            [(0, 22), (1, 22), (0, 80), (1, 80), (2, 22), (2, 80)]
        );
        assert_eq!(
            sockets(3),
            [(0, 22), (1, 22), (2, 22), (0, 80), (1, 80), (2, 80)]
        );
        assert_eq!(GroupedSocketIterator::new(ips.chunks(2), &[]).next(), None);
    }

    #[test]
    fn size_hint_is_exact() {
        let addrs = ["127.0.0.1".parse::<IpAddr>().unwrap()];
        let ports: Vec<u16> = vec![22, 80, 443];
        let mut it = SocketIterator::new(&addrs, &ports);

        assert_eq!(it.size_hint(), (3, Some(3)));
        it.next();
        assert_eq!(it.size_hint(), (2, Some(2)));
    }

    #[test]
    fn clone_resumes_independently() {
        let addrs = [
            "127.0.0.1".parse::<IpAddr>().unwrap(),
            "192.168.0.1".parse::<IpAddr>().unwrap(),
        ];
        let ports: Vec<u16> = vec![22, 80];

        let mut a = SocketIterator::new(&addrs, &ports);
        assert_eq!(a.next(), Some(SocketAddr::new(addrs[0], ports[0])));
        let b = a.clone(); // b starts where a is now

        // 2 IPs x 2 ports = 4 sockets, one of which was consumed before cloning.
        let rest = [
            SocketAddr::new(addrs[1], ports[0]),
            SocketAddr::new(addrs[0], ports[1]),
            SocketAddr::new(addrs[1], ports[1]),
        ];
        assert_eq!(a.collect::<Vec<_>>(), rest);
        assert_eq!(b.collect::<Vec<_>>(), rest);
    }

    #[test]
    fn empty_inputs_yield_nothing() {
        let addrs = ["127.0.0.1".parse::<IpAddr>().unwrap()];
        let ports = [22u16];

        for mut it in [
            SocketIterator::new(&[], &ports),
            SocketIterator::new(&addrs, &[]),
        ] {
            assert_eq!(it.size_hint(), (0, Some(0)));
            assert_eq!(it.next(), None);
            // Stays exhausted, as promised by the `FusedIterator` impl.
            assert_eq!(it.next(), None);
        }
    }
}
