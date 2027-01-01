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

/// How long the system waits for an answer before it sends a SYN again. An
/// answer that comes later is probably to the second one, so the first one was
/// lost, and the time does not tell how long a round trip takes.
pub(super) const RESEND_AFTER: Duration = Duration::from_secs(1);

/// An answer that takes this much longer than one and a half times the fastest
/// one of its host is late: packets are queueing up somewhere, and will get lost
/// next.
const QUEUE_TIME: Duration = Duration::from_millis(25);

/// The batch size is not lowered below this.
const MIN_BATCH: usize = 64;

/// How many answers it takes to judge a batch size.
const MIN_ANSWERS: usize = 20;

/// The fewest ports to judge a batch size by.
const MIN_ROUND: usize = 512;

/// What the batch size is divided by when many answers are late. Ports only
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
        self.batch.size
    }

    /// Whether to start new ports before trying others again.
    ///
    /// Thousands of ports may have to be tried again by the time the batch
    /// size is lowered. New ports show whether that helps, so they go first.
    pub(super) fn wants_new_ports(&self) -> bool {
        self.batch.is_reduced() && self.batch.round.to_start > 0
    }

    /// Whether to try this port again before others, for the same reason.
    pub(super) fn is_urgent(&self, probe: &Probe) -> bool {
        self.batch.is_reduced() && probe.round == Some(self.batch.round.id)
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

    /// How long to wait after a try that took `waited` before the next one,
    /// `probe`. The port does not count towards the batch size meanwhile.
    ///
    /// A connection can fail for a moment. The system would send the second
    /// SYN after a second, so don't do it any earlier, unless the port would
    /// then take longer than the user's timeout.
    pub(super) fn pause(&self, ip: IpAddr, probe: &Probe, waited: Duration) -> Duration {
        if !self.adaptive {
            return Duration::ZERO;
        }
        let latest = self.timeout.saturating_sub(self.timeout_for(ip, probe));
        RESEND_AFTER.min(latest).saturating_sub(waited)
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
        let lost = probe.attempt > 1 || rtt >= RESEND_AFTER;
        let host = self.hosts.entry(ip).or_default();
        host.answered(rtt, lost);
        let late = lost || rtt > host.fastest * 3 / 2 + QUEUE_TIME;
        self.batch.finished(&probe, probe.waited + rtt, Some(late));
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
            self.batch.finished(&probe, probe.waited + waited, None);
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

    /// A port that was dropped before it could be judged, because its host
    /// reached the open-port limit: its round counts it as done, without an
    /// answer and without time.
    pub(super) fn cancelled(&mut self, probe: &Probe) {
        self.batch.finished(probe, Duration::ZERO, None);
    }
}

/// What is known about a host that has answered.
#[derive(Debug, Default)]
struct Host {
    /// The smoothed round-trip time and how much it varies, as TCP computes
    /// them (RFC 6298).
    round_trip: Option<(Duration, Duration)>,
    /// The shortest round trip.
    fastest: Duration,
    answers: u32,
    /// Answers that took more than one try, or a second SYN.
    lost: u32,
}

impl Host {
    fn answered(&mut self, rtt: Duration, lost: bool) {
        self.answers += 1;
        self.lost += u32::from(lost);
        if rtt >= RESEND_AFTER {
            return;
        }
        if let Some((mean, deviation)) = &mut self.round_trip {
            *deviation = (*deviation * 3 + mean.abs_diff(rtt)) / 4;
            *mean = (*mean * 7 + rtt) / 8;
            self.fastest = self.fastest.min(rtt);
        } else {
            self.round_trip = Some((rtt, rtt / 2));
            self.fastest = rtt;
        }
    }

    /// How long to wait for an answer. That is some time longer than usual,
    /// also if every round trip so far took the same time.
    fn timeout(&self) -> Option<Duration> {
        let (mean, deviation) = self.round_trip?;
        let timeout = mean + (deviation * 4).max(mean / 2);
        Some(timeout.max(MIN_TIMEOUT))
    }

    /// Whether more than 1% of the answers took a second try.
    fn loses_answers(&self) -> bool {
        self.lost > self.answers / 100
    }
}

/// Finds the batch size.
///
/// It starts with the one the user asked for. If many answers are late there,
/// something on the way or the target itself may be overloaded, so it goes
/// down a lot, and then up again as long as few answers are late.
///
/// Late answers do not always mean that the scan is too fast, though. Some
/// systems only refuse a few hundred connections per second, for example, and
/// no reasonable batch size changes that. If a small batch does not help, the
/// scan goes on with the full one.
#[derive(Debug)]
struct Batch {
    max: usize,
    size: usize,
    /// How low the size may go, which depends on how long the ports of the last
    /// round took.
    smallest: usize,
    /// The size at which many answers were late.
    too_big: Option<usize>,
    /// Whether smaller batches turned out not to help.
    keep_max: bool,
    round: Round,
    /// The longest time a port may take.
    max_port_time: Duration,
}

impl Batch {
    fn new(max: usize, max_port_time: Duration) -> Self {
        let max = max.max(1);
        Self {
            max,
            size: max,
            smallest: MIN_BATCH,
            too_big: None,
            keep_max: false,
            round: Round::new(0, max),
            max_port_time,
        }
    }

    fn is_reduced(&self) -> bool {
        self.size < self.max
    }

    /// Takes a port that is done after `time`. `late` tells whether its answer
    /// was late, and is `None` if there was no answer.
    fn finished(&mut self, probe: &Probe, time: Duration, late: Option<bool>) {
        if probe.round != Some(self.round.id) {
            return;
        }
        self.round.waiting -= 1;
        self.round.time += time;
        if let Some(late) = late {
            self.round.answers += 1;
            self.round.late += usize::from(late);
        }

        if self.round.waiting == 0 && self.round.to_start == 0 {
            self.end_round();
        } else if self.round.late >= MIN_ANSWERS && self.round.are_many_late() {
            // More of them can only make it worse.
            self.decrease();
        }
    }

    /// Chooses the size of the next round.
    fn end_round(&mut self) {
        // Scan at a quarter of the speed of a normal scan in which no port
        // answers, or faster. A small batch would take forever otherwise once
        // it gets to ports that don't answer.
        let max_time = self.max_port_time.as_nanos() * self.round.ports as u128;
        let size = (self.round.time.as_nanos() * self.max as u128)
            .checked_div(max_time * 4)
            .unwrap_or(0);
        self.smallest = (size as usize).max(MIN_BATCH);

        let is_known = self.round.answers >= MIN_ANSWERS;
        let bigger = self.size.saturating_mul(2);
        let size = if is_known && self.round.are_many_late() {
            if self.decrease() {
                return;
            }
            self.keep_max = true;
            self.max
        } else if !is_known || (self.round.are_few_late() && self.is_safe(bigger)) {
            bigger
        } else {
            self.size
        };
        self.resize(size.max(self.smallest));
    }

    /// Returns whether there was a lower size to go to.
    fn decrease(&mut self) -> bool {
        let smaller = (self.size / CUT).max(self.smallest);
        let is_possible = !self.keep_max && smaller <= self.size / 4 * 3;
        if is_possible {
            self.too_big = Some(self.size);
            self.resize(smaller);
        }
        is_possible
    }

    /// Whether `size` is well below the one that was too big.
    fn is_safe(&self, size: usize) -> bool {
        self.too_big.is_none_or(|too_big| size <= too_big / 4 * 3)
    }

    /// Starts a new round with this size, or the largest one possible.
    fn resize(&mut self, size: usize) {
        let size = size.min(self.max);
        if size != self.size {
            debug!("Adaptive timing: batch size {} -> {size}", self.size);
        }
        self.size = size;
        self.round = Round::new(self.round.id.wrapping_add(1), size);
    }

    fn limit(&mut self, max: usize) {
        let max = max.max(1);
        if max < self.max {
            debug!("Out of file descriptors, batch size at most {max}");
            self.max = max;
            self.size = self.size.min(max);
        }
    }
}

/// Counts the late answers for the next ports that are started. Ports from
/// before say nothing about the current batch size, and ports whose answer was
/// lost take the longest, so the count is only complete when all are done.
#[derive(Debug)]
struct Round {
    id: u32,
    ports: usize,
    to_start: usize,
    waiting: usize,
    /// How long all ports that are done took together.
    time: Duration,
    answers: usize,
    late: usize,
}

impl Round {
    fn new(id: u32, batch_size: usize) -> Self {
        let ports = batch_size.max(MIN_ROUND);
        Self {
            id,
            ports,
            to_start: ports,
            waiting: 0,
            time: Duration::ZERO,
            answers: 0,
            late: 0,
        }
    }

    /// Adds a port, unless the round is full.
    fn join(&mut self) -> Option<u32> {
        self.to_start = self.to_start.checked_sub(1)?;
        self.waiting += 1;
        Some(self.id)
    }

    fn are_many_late(&self) -> bool {
        self.late * 10 >= self.answers
    }

    fn are_few_late(&self) -> bool {
        self.late * 20 <= self.answers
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
    fn timeouts_are_longer_than_the_usual_round_trip() {
        let mut timing = timing(4500, 1);
        for _ in 0..100 {
            let probe = timing.start();
            timing.answered(HOST, probe, ms(200));
        }
        assert_eq!(scan_silent_port(&mut timing), [ms(300), ms(600)]);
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
    fn the_second_try_starts_a_second_after_the_first() {
        let pause = |timeout, adaptive, waited| {
            let mut timing = Timing::new(4500, ms(timeout), 1, adaptive);
            let probe = timing.start();
            timing.answered(HOST, probe, ms(20));
            let probe = timing.start();
            let next = timing.unanswered(HOST, probe, ms(100)).unwrap();
            timing.pause(HOST, &next, ms(waited))
        };
        assert_eq!(pause(1500, true, 100), ms(900));
        assert_eq!(pause(1500, true, 1200), ms(0));
        // The second try takes 300 ms.
        assert_eq!(pause(800, true, 100), ms(400));

        let timing = Timing::new(4500, TIMEOUT, 2, false);
        let probe = Probe {
            attempt: 2,
            waited: ms(100),
            round: None,
        };
        assert_eq!(timing.pause(HOST, &probe, ms(100)), ms(0));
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
        for every in [100, 20, 11] {
            scan_with_loss(&mut timing, 20_000, every);
            assert_eq!(timing.batch_size(), 4500, "one in {} lost", every);
        }
    }

    #[test]
    fn batch_size_goes_down_if_many_answers_are_lost_and_recovers() {
        let mut timing = timing(4500, 1);
        lose_every_second_answer(&mut timing);
        assert_eq!(timing.batch_size(), 562);

        // One good batch each.
        scan_with_loss(&mut timing, 562, 1000);
        assert_eq!(timing.batch_size(), 1124);
        scan_with_loss(&mut timing, 1124, 1000);
        assert_eq!(timing.batch_size(), 2248);

        // Doubling again would be too close to the size that was too big.
        scan_with_loss(&mut timing, 20_000, 1000);
        assert_eq!(timing.batch_size(), 2248);
    }

    #[test]
    fn batch_size_goes_down_if_packets_are_queueing_up() {
        let mut timing = timing(4500, 1);
        let mut answer = |rtt, ports| {
            for _ in 0..ports {
                let probe = timing.start();
                timing.answered(HOST, probe, ms(rtt));
            }
            timing.batch_size()
        };

        assert_eq!(answer(40, 10), 4500);
        assert_eq!(answer(85, 100), 4500, "not long enough");
        assert_eq!(answer(86, 19), 4500, "not enough of them");
        assert_eq!(answer(86, 1), 562);
    }

    #[test]
    fn ports_that_judge_a_smaller_batch_size_go_first() {
        let mut timing = timing(4500, 1);
        let old = timing.start();
        assert!(!timing.wants_new_ports());
        assert!(!timing.is_urgent(&old));

        lose_every_second_answer(&mut timing);
        for _ in 0..562 {
            assert!(timing.wants_new_ports());
            let new = timing.start();
            assert!(timing.is_urgent(&new));
        }
        assert!(!timing.wants_new_ports());
        let next = timing.start();
        assert!(!timing.is_urgent(&next));
        assert!(!timing.is_urgent(&old));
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
        lose_every_second_answer(&mut timing);
        assert_eq!(timing.batch_size(), 562);
        lose_every_second_answer(&mut timing);
        assert_eq!(timing.batch_size(), 70);

        scan_with_loss(&mut timing, MIN_ROUND - 1, 2);
        assert_eq!(timing.batch_size(), 70);
        scan_with_loss(&mut timing, 1, 2);
        assert_eq!(timing.batch_size(), 4500);
        scan_with_loss(&mut timing, 20_000, 2);
        assert_eq!(timing.batch_size(), 4500);
    }

    #[test]
    fn small_batches_that_are_too_slow_do_not_help_either() {
        let mut timing = timing(4500, 1);
        lose_every_second_answer(&mut timing);
        lose_every_second_answer(&mut timing);
        assert_eq!(timing.batch_size(), 70);

        // No answer is late, but with 300 ms per port 70 are too few.
        let slow_host = IpAddr::from([192, 0, 2, 1]);
        for _ in 0..MIN_ROUND {
            let probe = timing.start();
            timing.answered(slow_host, probe, ms(300));
        }
        assert_eq!(timing.batch_size(), 225);

        for i in 0..MIN_ROUND {
            let mut probe = timing.start();
            if i % 2 == 0 {
                probe = timing.unanswered(slow_host, probe, ms(450)).unwrap();
            }
            timing.answered(slow_host, probe, ms(300));
        }
        assert_eq!(timing.batch_size(), 4500);
    }

    #[test]
    fn small_batches_grow_if_no_port_answers() {
        let mut timing = timing(4500, 1);
        lose_every_second_answer(&mut timing);
        lose_every_second_answer(&mut timing);

        let mut sizes = vec![timing.batch_size()];
        while timing.batch_size() < 4500 {
            for _ in 0..timing.batch_size().max(MIN_ROUND) {
                let mut probe = timing.start();
                probe.attempt = u8::MAX;
                assert!(timing.unanswered(HOST, probe, ms(400)).is_none());
            }
            sizes.push(timing.batch_size());
        }
        // First to a quarter of the speed at which 4500 ports take 1500 ms.
        assert_eq!(sizes, [70, 300, 600, 1200, 2400, 4500]);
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
