//! Adaptive timing: how long to wait for an answer, whether to try a port
//! again, and how many ports to scan at the same time.
//!
//! [`Timing`] decides that from what the scan has seen so far. It opens no
//! socket and never looks at the clock, so the same events always lead to the
//! same decisions.

use log::debug;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

/// The shortest time to wait for an answer. Nmap has the same limit.
const MIN_TIMEOUT: Duration = Duration::from_millis(100);

/// The shortest wait from the second try on: enough for a round trip to the
/// other side of the world. The answers so far may have come from something
/// closer than the target, such as a firewall.
const MIN_RETRY_TIMEOUT: Duration = Duration::from_millis(300);

/// The system sends a SYN again after a second. An answer that comes later is
/// probably to that one, so the first one was lost, and the time does not tell
/// how long a round trip takes.
const SYN_SENT_AGAIN: Duration = Duration::from_secs(1);

/// The batch size is not lowered below this.
const MIN_BATCH: usize = 64;

/// How many answers it takes to judge a batch size.
const MIN_ANSWERS: usize = 20;

/// What the batch size is divided by when many answers are lost. Ports only
/// have a try or two left by then, so it has to help at once.
const CUT: usize = 8;

/// A port that is being scanned.
#[derive(Debug, Clone, Copy)]
pub(super) struct Probe {
    /// Which try this is, starting at 1.
    attempt: u8,
    /// How long the earlier tries took.
    waited: Duration,
    /// The round that this port counts for, if any.
    round: Option<u32>,
}

/// The timing of one scan.
#[derive(Debug)]
pub(super) struct Timing {
    /// Without it, the settings of the user are used as they are.
    adaptive: bool,
    timeout: Duration,
    tries: u8,
    /// Hosts that have answered.
    hosts: HashMap<IpAddr, Host>,
    batch: Batch,
}

impl Timing {
    pub(super) fn new(batch_size: usize, timeout: Duration, tries: u8, adaptive: bool) -> Self {
        Self {
            adaptive,
            timeout,
            tries,
            hosts: HashMap::new(),
            batch: Batch::new(batch_size, timeout * u32::from(tries)),
        }
    }

    /// How many ports may wait for an answer at the same time.
    pub(super) fn batch_size(&self) -> usize {
        self.batch.size()
    }

    /// Registers a port that is about to be scanned.
    pub(super) fn start(&mut self) -> Probe {
        Probe {
            attempt: 1,
            waited: Duration::ZERO,
            round: self.batch.round.join(),
        }
    }

    /// Whether a try is over that has lasted for `elapsed` (`None`), or else
    /// when to ask again, counted from the start of the try.
    ///
    /// That can be before the timeout, because the timeout gets shorter once
    /// the host has answered on another port.
    pub(super) fn next_check(
        &self,
        ip: IpAddr,
        probe: &Probe,
        elapsed: Duration,
    ) -> Option<Duration> {
        let timeout = self.timeout_for(ip, probe);
        if elapsed >= timeout {
            return None;
        }
        let mut check = timeout;
        if self.adaptive {
            check = MIN_TIMEOUT;
            while check <= elapsed {
                check *= 2;
            }
        }
        Some(check.min(timeout))
    }

    fn timeout_for(&self, ip: IpAddr, probe: &Probe) -> Duration {
        let longest = self.timeout * u32::from(self.tries);
        let left = longest.saturating_sub(probe.waited);

        let Some(first) = self.hosts.get(&ip).and_then(Host::timeout) else {
            return self.timeout.min(left);
        };
        let retry = (first * 2).max(MIN_RETRY_TIMEOUT);

        // Several short tries have to be faster than what the user asked for.
        let retries = u32::from(self.short_tries(ip)) - 1;
        let timeout = if first + retry * retries > longest {
            self.timeout
        } else if probe.attempt == 1 {
            first
        } else {
            retry
        };
        timeout.min(left)
    }

    /// How often to try a port with a shorter timeout than the user's: twice
    /// at least, because the system has no time to send a lost SYN again.
    fn short_tries(&self, ip: IpAddr) -> u8 {
        let loses_answers = self.hosts.get(&ip).is_some_and(Host::loses_answers);
        self.tries.max(2).saturating_add(loses_answers.into())
    }

    /// The port turned out to be open or closed, `rtt` after the try began.
    pub(super) fn answered(&mut self, ip: IpAddr, probe: Probe, rtt: Duration) {
        if !self.adaptive {
            return;
        }
        let lost = probe.attempt > 1 || rtt >= SYN_SENT_AGAIN;
        self.hosts.entry(ip).or_default().answered(rtt, lost);
        self.batch.finished(&probe, rtt, Some(lost));
    }

    /// The port did not answer within `waited`. Returns the next try, or
    /// `None` if there is none left.
    pub(super) fn unanswered(
        &mut self,
        ip: IpAddr,
        probe: Probe,
        waited: Duration,
    ) -> Option<Probe> {
        let tries = if waited < self.timeout {
            self.short_tries(ip)
        } else {
            self.tries
        };
        self.next_try(probe, waited, tries)
    }

    /// The try ended with an error that says nothing about the timing. Returns
    /// the next try, or `None` if there is none left.
    pub(super) fn failed(&mut self, probe: Probe, waited: Duration) -> Option<Probe> {
        self.next_try(probe, waited, self.tries)
    }

    fn next_try(&mut self, probe: Probe, waited: Duration, tries: u8) -> Option<Probe> {
        if probe.attempt >= tries {
            self.batch.finished(&probe, waited, None);
            return None;
        }
        Some(Probe {
            attempt: probe.attempt + 1,
            waited: probe.waited + waited,
            ..probe
        })
    }

    /// The system has no file descriptor left, with `in_flight` ports being
    /// scanned.
    pub(super) fn out_of_files(&mut self, in_flight: usize) {
        self.batch.limit(in_flight - in_flight / 10);
    }
}

/// What is known about a host that has answered.
#[derive(Debug, Default)]
struct Host {
    /// The smoothed round-trip time and how much it varies, as TCP computes
    /// them (RFC 6298).
    round_trip: Option<(Duration, Duration)>,
    answers: u32,
    /// Answers that took more than one try, or a second SYN.
    lost: u32,
}

impl Host {
    fn answered(&mut self, rtt: Duration, lost: bool) {
        self.answers += 1;
        self.lost += u32::from(lost);
        if rtt >= SYN_SENT_AGAIN {
            return;
        }
        self.round_trip = Some(match self.round_trip {
            None => (rtt, rtt / 2),
            Some((mean, deviation)) => (
                (mean * 7 + rtt) / 8,
                (deviation * 3 + mean.abs_diff(rtt)) / 4,
            ),
        });
    }

    fn timeout(&self) -> Option<Duration> {
        let (mean, deviation) = self.round_trip?;
        Some((mean + deviation * 4).max(MIN_TIMEOUT))
    }

    /// Whether more than 1% of the answers took a second try.
    fn loses_answers(&self) -> bool {
        self.lost > self.answers / 100
    }
}

/// Finds the batch size.
///
/// It starts with the one the user asked for. If many answers are lost there,
/// something on the way or the target itself may be overloaded, so it goes
/// down a lot, and then up again as long as few answers are lost.
///
/// Losing answers does not always mean that the scan is too fast, though. Some
/// systems only refuse a few hundred connections per second, for example, and
/// no reasonable batch size changes that. If a small batch does not help, the
/// scan goes on with the full one.
#[derive(Debug)]
struct Batch {
    max: usize,
    chosen: usize,
    /// The size at which many answers were lost.
    too_big: Option<usize>,
    /// Whether smaller batches turned out not to help.
    keep_max: bool,
    round: Round,
    /// The average time a port was being scanned.
    port_time: Duration,
    /// The longest time a port may take.
    max_port_time: Duration,
}

impl Batch {
    fn new(max: usize, max_port_time: Duration) -> Self {
        let max = max.max(1);
        Self {
            max,
            chosen: max,
            too_big: None,
            keep_max: false,
            round: Round::new(0, max),
            port_time: Duration::ZERO,
            max_port_time,
        }
    }

    fn size(&self) -> usize {
        self.chosen.max(self.smallest())
    }

    /// The batch size that is needed to scan at a quarter of the speed of a
    /// normal scan in which no port answers. Without this limit, a small batch
    /// would take forever once it gets to ports that don't answer.
    fn smallest(&self) -> usize {
        let share = self.port_time.as_secs_f64() / self.max_port_time.as_secs_f64();
        let size = (self.max as f64 * share) as usize / 4;
        size.max(MIN_BATCH).min(self.max)
    }

    /// Takes a port that is done. `lost` tells whether the first answer was
    /// lost, and is `None` if it never did.
    fn finished(&mut self, probe: &Probe, waited: Duration, lost: Option<bool>) {
        self.port_time = (self.port_time * 63 + probe.waited + waited) / 64;

        if probe.round != Some(self.round.id) {
            return;
        }
        self.round.waiting -= 1;
        if let Some(lost) = lost {
            self.round.answers += 1;
            self.round.lost += usize::from(lost);
        }

        let Round { answers, lost, .. } = self.round;
        if lost >= MIN_ANSWERS && lost * 4 >= answers {
            self.decrease();
        } else if self.round.is_over() {
            if answers < MIN_ANSWERS {
                self.round.to_start = self.size();
            } else if lost * 20 <= answers {
                self.increase();
            } else {
                self.resize(self.size());
            }
        }
    }

    fn decrease(&mut self) {
        let size = self.size();
        let smaller = (size / CUT).max(self.smallest());
        if self.keep_max || smaller > size / 4 * 3 {
            self.keep_max = true;
            self.resize(self.max);
        } else {
            self.too_big = Some(size);
            self.resize(smaller);
        }
    }

    fn increase(&mut self) {
        let size = self.size();
        let bigger = (size * 2).min(self.max);
        // Stay clear of the size that was too big.
        let is_safe = self.too_big.is_none_or(|limit| bigger <= limit / 4 * 3);
        self.resize(if is_safe { bigger } else { size });
    }

    /// Changes the size and starts a new round to see how well it works.
    fn resize(&mut self, size: usize) {
        if size != self.chosen {
            debug!("Adaptive timing: batch size {} -> {size}", self.size());
        }
        self.chosen = size;
        self.round = Round::new(self.round.id.wrapping_add(1), size);
    }

    fn limit(&mut self, max: usize) {
        let max = max.max(1);
        if max < self.max {
            debug!("Out of file descriptors, batch size at most {max}");
            self.max = max;
            self.chosen = self.chosen.min(max);
        }
    }
}

/// Counts the lost answers for the next ports that are started, as many as fit
/// in a batch. Ports from before say nothing about the current batch size, and
/// ports whose answer was lost take the longest, so the count is only complete
/// when all of them are done.
#[derive(Debug)]
struct Round {
    id: u32,
    to_start: usize,
    waiting: usize,
    answers: usize,
    /// Answers that took more than one try, or a second SYN.
    lost: usize,
}

impl Round {
    fn new(id: u32, batch_size: usize) -> Self {
        Self {
            id,
            to_start: batch_size,
            waiting: 0,
            answers: 0,
            lost: 0,
        }
    }

    /// Adds a port, unless the round is full.
    fn join(&mut self) -> Option<u32> {
        self.to_start = self.to_start.checked_sub(1)?;
        self.waiting += 1;
        Some(self.id)
    }

    fn is_over(&self) -> bool {
        self.to_start == 0 && self.waiting == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    const TIMEOUT: Duration = Duration::from_millis(1500);

    fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    fn timing(batch_size: usize, tries: u8) -> Timing {
        Timing::new(batch_size, TIMEOUT, tries, true)
    }

    /// Goes through every try of a port that never answers, and returns how
    /// long each of them took.
    fn scan_silent_port(timing: &mut Timing) -> Vec<Duration> {
        let mut probe = timing.start();
        let mut waits = Vec::new();
        loop {
            let mut elapsed = Duration::ZERO;
            while let Some(check) = timing.next_check(HOST, &probe, elapsed) {
                assert!(check > elapsed);
                elapsed = check;
            }
            waits.push(elapsed);
            match timing.unanswered(HOST, probe, elapsed) {
                Some(next) => probe = next,
                None => return waits,
            }
        }
    }

    /// Scans `ports` ports, of which every `every`-th only answers on the
    /// second try.
    fn scan_with_loss(timing: &mut Timing, ports: usize, every: usize) {
        for i in 0..ports {
            let probe = timing.start();
            if i % every == 0 {
                let next = timing.unanswered(HOST, probe, ms(100)).unwrap();
                timing.answered(HOST, next, ms(20));
            } else {
                timing.answered(HOST, probe, ms(20));
            }
        }
    }

    /// Scans just enough ports to see that the batch size is too big.
    fn lose_every_second_answer(timing: &mut Timing) {
        scan_with_loss(timing, MIN_ANSWERS * 2 - 1, 2);
    }

    #[test]
    fn hosts_without_answers_get_the_full_timeout() {
        assert_eq!(scan_silent_port(&mut timing(4500, 1)), [TIMEOUT]);
        assert_eq!(scan_silent_port(&mut timing(4500, 3)), [TIMEOUT; 3]);
    }

    #[test]
    fn nothing_changes_without_adaptive_timing() {
        let mut timing = Timing::new(4500, TIMEOUT, 1, false);
        scan_with_loss(&mut timing, 0, 1);
        for _ in 0..10_000 {
            let probe = timing.start();
            timing.answered(HOST, probe, ms(1));
        }

        let probe = timing.start();
        assert_eq!(
            timing.next_check(HOST, &probe, Duration::ZERO),
            Some(TIMEOUT)
        );
        assert_eq!(scan_silent_port(&mut timing), [TIMEOUT]);
        assert_eq!(timing.batch_size(), 4500);
    }

    #[test]
    fn answers_shorten_the_timeout_of_the_same_host() {
        let mut timing = timing(4500, 1);
        let probe = timing.start();
        timing.answered(HOST, probe, ms(60));

        // The mean plus four times the deviation, which is half the mean
        // after the first answer. The second try gets twice as long.
        assert_eq!(scan_silent_port(&mut timing), [ms(180), ms(360)]);

        let other = IpAddr::from([192, 0, 2, 1]);
        assert_eq!(timing.timeout_for(other, &probe), TIMEOUT);
    }

    #[test]
    fn short_timeouts_have_a_lower_limit() {
        let mut timing = timing(4500, 1);
        for _ in 0..100 {
            let probe = timing.start();
            timing.answered(HOST, probe, ms(1));
        }
        assert_eq!(scan_silent_port(&mut timing), [ms(100), ms(300)]);
    }

    #[test]
    fn slow_hosts_get_the_full_timeout() {
        // Two tries of 600 and 1200 ms would take longer than one of 1500 ms.
        let mut timing = timing(4500, 1);
        let probe = timing.start();
        timing.answered(HOST, probe, ms(200));
        assert_eq!(scan_silent_port(&mut timing), [TIMEOUT]);
    }

    #[test]
    fn a_silent_port_never_takes_longer_than_without_adaptive_timing() {
        for tries in [1, 2, 3, 255] {
            for rtt in (0..3000).step_by(23) {
                for lost in [false, true] {
                    let mut timing = timing(4500, tries);
                    let mut probe = timing.start();
                    if lost {
                        probe.attempt += 1;
                    }
                    timing.answered(HOST, probe, ms(rtt));
                    let total: Duration = scan_silent_port(&mut timing).iter().sum();
                    assert!(total <= TIMEOUT * u32::from(tries), "{} ms", rtt);
                }
            }
        }
    }

    #[test]
    fn tries_do_not_add_up_to_more_if_the_host_gets_slower() {
        let mut timing = timing(4500, 1);
        let probe = timing.start();
        timing.answered(HOST, probe, ms(1));

        let waiting = timing.start();
        let waiting = timing.unanswered(HOST, waiting, ms(100)).unwrap();
        let probe = timing.start();
        timing.answered(HOST, probe, ms(900));
        assert_eq!(timing.timeout_for(HOST, &waiting), ms(1400));
    }

    #[test]
    fn answers_to_a_repeated_syn_count_as_lost_and_not_as_round_trips() {
        let mut timing = timing(4500, 1);
        for i in 0..MIN_ANSWERS * 2 {
            assert_eq!(timing.batch_size(), 4500);
            let probe = timing.start();
            let rtt = if i % 2 == 0 { 20 } else { 1020 };
            timing.answered(HOST, probe, ms(rtt));
        }
        assert_eq!(scan_silent_port(&mut timing), [ms(100), ms(300), ms(300)]);
        assert_eq!(timing.batch_size(), 562);
    }

    #[test]
    fn a_shorter_timeout_applies_to_ports_already_waiting() {
        let mut timing = timing(4500, 1);
        let waiting = timing.start();
        let check = |timing: &Timing, elapsed| timing.next_check(HOST, &waiting, ms(elapsed));
        assert_eq!(check(&timing, 0), Some(ms(100)));
        assert_eq!(check(&timing, 100), Some(ms(200)));
        assert_eq!(check(&timing, 850), Some(TIMEOUT));

        let probe = timing.start();
        timing.answered(HOST, probe, ms(60));
        assert_eq!(check(&timing, 100), Some(ms(180)));
        assert_eq!(check(&timing, 180), None);
    }

    #[test]
    fn hosts_that_lose_answers_get_one_more_try() {
        let mut timing = timing(4500, 1);
        scan_with_loss(&mut timing, 200, 200);
        assert_eq!(scan_silent_port(&mut timing).len(), 2, "0.5% lost");

        scan_with_loss(&mut timing, 200, 50);
        assert_eq!(scan_silent_port(&mut timing).len(), 3, "over 1% lost");
    }

    #[test]
    fn errors_use_the_tries_of_the_user() {
        let mut timing = timing(4500, 2);
        let probe = timing.start();
        let probe = timing.failed(probe, ms(1)).unwrap();
        assert!(timing.failed(probe, ms(1)).is_none());
    }

    #[test]
    fn batch_size_stays_if_few_answers_are_lost() {
        let mut timing = timing(4500, 1);
        for every in [100, 10, 5] {
            scan_with_loss(&mut timing, 20_000, every);
            assert_eq!(timing.batch_size(), 4500, "one in {} lost", every);
        }
    }

    #[test]
    fn batch_size_goes_down_if_many_answers_are_lost_and_recovers() {
        let mut timing = timing(4500, 1);
        lose_every_second_answer(&mut timing);
        assert_eq!(timing.batch_size(), 562);

        // One clean batch each.
        scan_with_loss(&mut timing, 562, 1000);
        assert_eq!(timing.batch_size(), 1124);
        scan_with_loss(&mut timing, 1124, 1000);
        assert_eq!(timing.batch_size(), 2248);

        // Doubling again would be too close to the size that was too big.
        scan_with_loss(&mut timing, 20_000, 1000);
        assert_eq!(timing.batch_size(), 2248);
    }

    #[test]
    fn ports_started_before_a_change_do_not_count_after_it() {
        let mut timing = timing(4500, 1);
        let before: Vec<Probe> = (0..200).map(|_| timing.start()).collect();
        for probe in before {
            let probe = timing.unanswered(HOST, probe, ms(100)).unwrap();
            timing.answered(HOST, probe, ms(20));
        }
        assert_eq!(timing.batch_size(), 562, "lowered once, not ten times");
    }

    #[test]
    fn batch_size_is_restored_if_a_smaller_one_does_not_help() {
        let mut timing = timing(4500, 1);
        let mut sizes = Vec::new();
        for _ in 0..5 {
            lose_every_second_answer(&mut timing);
            sizes.push(timing.batch_size());
        }
        assert_eq!(sizes, [562, 70, 4500, 4500, 4500]);
    }

    #[test]
    fn a_small_batch_grows_if_no_port_answers() {
        let mut timing = timing(4500, 1);
        lose_every_second_answer(&mut timing);
        lose_every_second_answer(&mut timing);
        assert_eq!(timing.batch_size(), 70);

        // A quarter of the speed at which 4500 ports take 1500 ms each.
        for _ in 0..1000 {
            let mut probe = timing.start();
            probe.attempt = u8::MAX;
            assert!(timing.unanswered(HOST, probe, ms(400)).is_none());
        }
        assert!((295..=300).contains(&timing.batch_size()));
    }

    #[test]
    fn small_batches_stay_as_they_are() {
        for size in [1, 10, MIN_BATCH] {
            let mut timing = timing(size, 1);
            scan_with_loss(&mut timing, 1000, 1);
            assert_eq!(timing.batch_size(), size);
        }
        assert_eq!(timing(0, 1).batch_size(), 1);
    }

    #[test]
    fn running_out_of_files_limits_the_batch_size_for_good() {
        let mut timing = timing(4500, 1);
        timing.out_of_files(1000);
        assert_eq!(timing.batch_size(), 900);
        timing.out_of_files(2000);
        assert_eq!(timing.batch_size(), 900);

        scan_with_loss(&mut timing, 20_000, 1000);
        assert_eq!(timing.batch_size(), 900);

        timing.out_of_files(1);
        assert_eq!(timing.batch_size(), 1);
    }
}
