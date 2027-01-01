//! A scan in flight that can be dropped when its host is stopped.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

/// One socket's scan while it is in flight.
///
/// The scans keep these in a `FuturesUnordered`. When a host reaches the
/// open-port limit (`Scanner::with_max_open_ports_per_host`),
/// [`Self::cancel`] wakes its scans, and on their next poll the future inside
/// is dropped — the connection attempt goes with it — and the outcome is
/// `None` instead of the result.
pub(super) struct InFlight<F> {
    ip: IpAddr,
    cancelled: bool,
    /// The waker of the last poll, to wake a scan that is cancelled.
    waker: Option<Waker>,
    scan: F,
}

impl<F: Future> InFlight<F> {
    pub(super) fn new(ip: IpAddr, scan: F) -> Self {
        Self {
            ip,
            cancelled: false,
            waker: None,
            scan,
        }
    }

    /// The host this scan belongs to.
    pub(super) fn ip(&self) -> IpAddr {
        self.ip
    }

    /// Stops waiting for this scan: its future is dropped on the next poll,
    /// which this wakes. Cancelling a scan that is already cancelled, or that
    /// has finished, does nothing.
    pub(super) fn cancel(self: Pin<&mut Self>) {
        // SAFETY: nothing is moved out of the struct, so the future stays
        // where it was pinned.
        let this = unsafe { self.get_unchecked_mut() };
        this.cancelled = true;
        if let Some(waker) = this.waker.take() {
            waker.wake();
        }
    }
}

impl<F: Future> Future for InFlight<F> {
    /// The result of the scan and the host it is for, or `None` when the scan
    /// was cancelled.
    type Output = Option<(IpAddr, F::Output)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: the fields other than `scan` are `Unpin` and are the only
        // ones changed here, and `scan` is never moved out: it only exists
        // inside a `Pin` once polled.
        let this = unsafe { self.get_unchecked_mut() };
        if this.cancelled {
            return Poll::Ready(None);
        }
        // SAFETY: `scan` is pinned as `self` is: it is not moved anywhere.
        let scan = unsafe { Pin::new_unchecked(&mut this.scan) };
        match scan.poll(cx) {
            Poll::Ready(output) => Poll::Ready(Some((this.ip, output))),
            Poll::Pending => {
                // The scan is polled by the task that owns the set around it,
                // which can change; clone the waker only when it is another.
                let is_same = this
                    .waker
                    .as_ref()
                    .is_some_and(|waker| waker.will_wake(cx.waker()));
                if !is_same {
                    this.waker = Some(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::{ready, BoxFuture};
    use futures::stream::{FuturesUnordered, StreamExt};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::RawWakerVTable;

    /// The scans in these tests all have the same type, as those of one scan
    /// do. `open` is what a finished scan would have found.
    type Scan = BoxFuture<'static, &'static str>;
    const OPEN: &str = "open";

    /// A future that never finishes, and says when it is dropped.
    struct Waiting {
        dropped: Arc<AtomicBool>,
        polls: Arc<AtomicUsize>,
    }

    impl Future for Waiting {
        type Output = &'static str;

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<&'static str> {
            self.polls.fetch_add(1, Ordering::Relaxed);
            Poll::Pending
        }
    }

    impl Drop for Waiting {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Relaxed);
        }
    }

    /// A waker that counts how often it is woken.
    static WAKES: AtomicUsize = AtomicUsize::new(0);

    fn clone(_: *const ()) -> std::task::RawWaker {
        std::task::RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn wake(_: *const ()) {
        WAKES.fetch_add(1, Ordering::Relaxed);
    }
    fn wake_by_ref(_: *const ()) {
        WAKES.fetch_add(1, Ordering::Relaxed);
    }
    fn drop_waker(_: *const ()) {}

    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop_waker);

    fn counting_waker() -> Waker {
        // SAFETY: the vtable's functions only touch `WAKES`, which is static.
        unsafe { Waker::from_raw(std::task::RawWaker::new(std::ptr::null(), &VTABLE)) }
    }

    fn waiting() -> (Scan, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let dropped = Arc::new(AtomicBool::new(false));
        let polls = Arc::new(AtomicUsize::new(0));
        let future = Waiting {
            dropped: dropped.clone(),
            polls: polls.clone(),
        };
        (Box::pin(future), dropped, polls)
    }

    #[test]
    fn a_cancelled_scan_never_finishes_and_is_dropped() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let (scan, dropped, polls) = waiting();
        let mut set = FuturesUnordered::new();
        set.push(InFlight::new(ip, scan));
        let waker = counting_waker();
        let mut cx = Context::from_waker(&waker);

        assert!(set.poll_next_unpin(&mut cx).is_pending());
        assert_eq!(polls.load(Ordering::Relaxed), 1);

        // Cancelling wakes the scan.
        WAKES.store(0, Ordering::Relaxed);
        for item in Pin::new(&mut set).iter_pin_mut() {
            assert_eq!(item.ip(), ip);
            item.cancel();
        }
        assert_eq!(WAKES.load(Ordering::Relaxed), 1);

        // Its next poll has no outcome, and the future inside is dropped.
        match set.poll_next_unpin(&mut cx) {
            Poll::Ready(Some(None)) => {}
            other => panic!("expected the cancelled scan, got {:?}", other),
        }
        assert!(dropped.load(Ordering::Relaxed));
        assert_eq!(polls.load(Ordering::Relaxed), 1, "polled after the cancel");
        assert!(set.is_empty());
    }

    #[test]
    fn other_scans_go_on_when_one_host_is_cancelled() {
        let stopped: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let (scan, dropped, _) = waiting();
        let mut set = FuturesUnordered::new();
        set.push(InFlight::new(stopped, scan));
        set.push(InFlight::new(other, Box::pin(ready(OPEN))));
        let waker = counting_waker();
        let mut cx = Context::from_waker(&waker);

        // Only the host that reached its limit is cancelled.
        for item in Pin::new(&mut set).iter_pin_mut() {
            if item.ip() == stopped {
                item.cancel();
            }
        }
        let mut outcomes = Vec::new();
        loop {
            match set.poll_next_unpin(&mut cx) {
                Poll::Ready(Some(outcome)) => outcomes.push(outcome),
                Poll::Ready(None) => break,
                Poll::Pending => panic!("a scan should have been ready"),
            }
        }
        assert_eq!(outcomes.len(), 2, "{:?}", outcomes);
        assert!(outcomes.contains(&None));
        assert!(outcomes.contains(&Some((other, OPEN))));
        assert!(dropped.load(Ordering::Relaxed));
        assert!(set.is_empty());
    }

    #[test]
    fn a_scan_cancelled_before_it_starts_never_runs() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let mut set = FuturesUnordered::new();
        set.push(InFlight::new(ip, Box::pin(ready(OPEN)) as Scan));
        let waker = counting_waker();
        let mut cx = Context::from_waker(&waker);

        for item in Pin::new(&mut set).iter_pin_mut() {
            item.cancel();
        }
        assert_eq!(set.poll_next_unpin(&mut cx), Poll::Ready(Some(None)));
    }
}
