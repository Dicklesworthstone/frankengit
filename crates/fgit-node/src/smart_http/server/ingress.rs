//! Pre-request non-blocking HTTP head staging pool and per-peer failed
//! authentication rate limiter (`frankengit-http-idle-connection-lockout-sd5kt`).
//!
//! Idle or slow unauthenticated TCP connections stay in [`PreHeadPool`] without
//! consuming any `max_in_flight` worker slot. Each connection carries a short
//! head deadline separate from the full session timeout; when the pre-head pool
//! reaches its per-peer (direct mode) or total bound, an old incomplete
//! connection is closed and evicted so new honest clients are never locked out.
//!
//! Many clients can share one address and connect together, so the pool reads
//! what a connection has already sent before it closes it, and new connections
//! do not count towards the per-peer bound yet. While a full pool holds only
//! new connections, the listener leaves further clients in the kernel's queue
//! (`frankengit-82bb7`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use fgit_wire::smart_http::{HttpLimits, head};

use super::{IO_CHUNK, Status, append_bounded};
use crate::HttpIngressPolicy;

/// How long a new connection may take to send its head before it counts towards
/// the per-peer bound. The request of an honest client follows its connection
/// at once, but an office or a proxy sends many clients from one address.
const PER_PEER_GRACE: Duration = Duration::from_secs(1);

/// How long a connection may be silent before a full pool closes it to make
/// room. Long enough for one lost packet to be sent again. Short enough that
/// silent connections cannot hold up the others: they give way at a rate of the
/// total bound per this time.
const FULL_POOL_GRACE: Duration = Duration::from_millis(250);

/// How many connected clients the kernel keeps for the listener. The standard
/// library asks for 128. When that queue is full, the kernel drops a client's
/// request and takes it only when the client repeats it, up to seconds later:
/// by then the connection looks silent, or the client has been reset.
/// Linux lowers the value to `net.core.somaxconn` (4096 by default).
#[cfg(unix)]
const LISTEN_QUEUE: i32 = 4_096;

const MAX_READ_STEPS_PER_TICK: usize = 4;
const MAX_TRACKED_AUTH_PEERS: usize = 4_096;

/// One connection that has delivered a complete, valid HTTP request head and is
/// ready for a blocking worker slot without re-reading the head bytes.
pub(super) struct ReadyConn {
    pub(super) stream: TcpStream,
    pub(super) peer_ip: IpAddr,
    pub(super) prefetched_head: Vec<u8>,
}

struct PreHeadConn {
    stream: TcpStream,
    peer_ip: IpAddr,
    accepted_at: Instant,
    head_deadline: Instant,
    buf: Vec<u8>,
}

/// Counts emitted by a single [`PreHeadPool::admit`] call.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct PreHeadAdmitCounts {
    pub(super) evicted: usize,
    pub(super) rejected: usize,
}

/// Counts emitted by a single [`PreHeadPool::poll`] tick.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct PreHeadPollCounts {
    pub(super) promoted: usize,
    pub(super) head_timeouts: usize,
    pub(super) pre_request_refusals: usize,
}

/// Lets more clients wait in the kernel's queue than the listener was opened
/// with. Calling `listen` again on a listening socket changes only that.
#[cfg(unix)]
pub(super) fn lengthen_listen_queue(listener: &std::net::TcpListener) -> io::Result<()> {
    Ok(rustix::net::listen(listener, LISTEN_QUEUE)?)
}

/// Bounded non-blocking staging pool for TCP connections that have not yet sent
/// a complete HTTP request head.
pub(super) struct PreHeadPool {
    policy: HttpIngressPolicy,
    /// In the order of arrival. Taking one out must keep that order: requests
    /// that arrived together are answered in it.
    waiting: Vec<PreHeadConn>,
    ready: VecDeque<ReadyConn>,
    /// What [`Self::admit`] did besides evicting; the next [`Self::poll`]
    /// reports it.
    unreported: PreHeadPollCounts,
}

impl PreHeadPool {
    #[must_use]
    pub(super) fn new(policy: HttpIngressPolicy) -> Self {
        Self {
            policy,
            waiting: Vec::new(),
            ready: VecDeque::new(),
            unreported: PreHeadPollCounts::default(),
        }
    }

    #[must_use]
    pub(super) const fn waiting_len(&self) -> usize {
        self.waiting.len()
    }

    #[must_use]
    pub(super) fn ready_len(&self) -> usize {
        self.ready.len()
    }

    /// Whether the listener may accept one more connection. If not, further
    /// clients wait in the kernel's queue and take no file descriptor of this
    /// process. That is so while as many complete requests queue here as the
    /// pool may hold, and while the pool is full and the connection that
    /// [`Self::admit`] would close is younger than [`FULL_POOL_GRACE`].
    #[must_use]
    pub(super) fn can_admit(&self, now: Instant, trusted_proxy_active: bool) -> bool {
        let limit = self.policy.max_pre_head_total();
        if self.ready.len() >= limit {
            return false;
        }
        self.waiting.len() < limit
            || self
                .oldest(self.crowded_peer(trusted_proxy_active))
                .is_some_and(|index| {
                    let accepted_at = self.waiting[index].accepted_at;
                    now.saturating_duration_since(accepted_at) >= FULL_POOL_GRACE
                })
    }

    #[must_use]
    pub(super) fn total_len(&self) -> usize {
        self.waiting.len() + self.ready.len()
    }

    #[must_use]
    pub(super) fn is_empty(&self) -> bool {
        self.waiting.is_empty() && self.ready.is_empty()
    }

    /// Admits a newly accepted TCP connection into the pre-head pool.
    ///
    /// When the peer has as many connections older than [`PER_PEER_GRACE`] as
    /// the per-peer bound allows, its oldest one is cleanly closed and evicted.
    /// When the pool is full, that happens to the oldest one of the peer with
    /// the most, so one peer cannot push out the others. Under trusted-proxy
    /// mode all clients arrive via one proxy IP: only the total bound applies,
    /// to the oldest connection of all. A connection that has sent its complete
    /// head by then becomes ready instead.
    pub(super) fn admit(
        &mut self,
        stream: TcpStream,
        peer_ip: IpAddr,
        now: Instant,
        trusted_proxy_active: bool,
        limits: HttpLimits,
    ) -> PreHeadAdmitCounts {
        if stream.set_nonblocking(true).is_err() {
            let _ = stream.shutdown(Shutdown::Both);
            return PreHeadAdmitCounts {
                evicted: 0,
                rejected: 1,
            };
        }
        let mut evicted = 0_usize;
        if !trusted_proxy_active {
            let per_peer_limit = self.policy.max_pre_head_per_peer();
            while self
                .waiting
                .iter()
                .filter(|entry| {
                    entry.peer_ip == peer_ip
                        && now.saturating_duration_since(entry.accepted_at) >= PER_PEER_GRACE
                })
                .count()
                >= per_peer_limit
            {
                evicted += self.retire_oldest(Some(peer_ip), limits, now);
            }
        }
        while self.waiting.len() >= self.policy.max_pre_head_total() {
            evicted += self.retire_oldest(self.crowded_peer(trusted_proxy_active), limits, now);
        }
        let head_deadline = now.checked_add(self.policy.head_timeout()).unwrap_or(now);
        self.waiting.push(PreHeadConn {
            stream,
            peer_ip,
            accepted_at: now,
            head_deadline,
            buf: Vec::new(),
        });
        PreHeadAdmitCounts {
            evicted,
            rejected: 0,
        }
    }

    /// The peer that a full pool takes a connection from: the one with the most
    /// waiting connections and, of several such peers, the one whose oldest
    /// connection has waited longest. Behind a proxy all share one address, so
    /// there is no such peer.
    fn crowded_peer(&self, trusted_proxy_active: bool) -> Option<IpAddr> {
        if trusted_proxy_active {
            return None;
        }
        let mut peers = BTreeMap::new();
        for entry in &self.waiting {
            let since = Reverse(entry.accepted_at);
            let (count, oldest) = peers.entry(entry.peer_ip).or_insert((0_usize, since));
            *count += 1;
            *oldest = since.max(*oldest);
        }
        let busiest = peers.into_iter().max_by_key(|(_, load)| *load);
        busiest.map(|(peer, _)| peer)
    }

    /// The oldest waiting connection of `peer`, or of all.
    fn oldest(&self, peer: Option<IpAddr>) -> Option<usize> {
        self.waiting
            .iter()
            .enumerate()
            .filter(|(_, entry)| peer.is_none_or(|peer| entry.peer_ip == peer))
            .min_by_key(|(_, entry)| entry.accepted_at)
            .map(|(index, _)| index)
    }

    /// Takes the oldest waiting connection (of `peer`, or of all) out of the
    /// waiting list and returns how many were closed for lack of room: none
    /// when its complete head has arrived. The listener accepts several
    /// connections in a row before [`Self::poll`] looks at any of them.
    fn retire_oldest(&mut self, peer: Option<IpAddr>, limits: HttpLimits, now: Instant) -> usize {
        if let Some(index) = self.oldest(peer)
            && self.advance(index, &mut [0_u8; IO_CHUNK], limits, now)
        {
            close_silently(self.waiting.remove(index).stream);
            return 1;
        }
        0
    }

    /// Non-blockingly advances every waiting connection, promoting completed
    /// heads into the ready queue and retiring timed-out or malformed peers.
    pub(super) fn poll(&mut self, limits: HttpLimits, now: Instant) -> PreHeadPollCounts {
        let mut buffer = [0_u8; IO_CHUNK];
        let mut index = 0_usize;
        while index < self.waiting.len() {
            if self.advance(index, &mut buffer, limits, now) {
                index += 1;
            }
        }
        std::mem::take(&mut self.unreported)
    }

    /// Reads what one waiting connection has received, without blocking, and
    /// returns whether it still waits. Otherwise it has left the waiting list.
    fn advance(
        &mut self,
        index: usize,
        buffer: &mut [u8; IO_CHUNK],
        limits: HttpLimits,
        now: Instant,
    ) -> bool {
        enum Step {
            KeepWaiting,
            Ready,
            TimedOut,
            Refused(Option<Status>),
        }

        let step = {
            let entry = &mut self.waiting[index];
            let mut outcome = Step::KeepWaiting;
            for _ in 0..MAX_READ_STEPS_PER_TICK {
                match head::parse(&entry.buf, limits) {
                    Ok(Some(_)) => {
                        outcome = Step::Ready;
                        break;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        outcome = Step::Refused(Some(Status::from(err)));
                        break;
                    }
                }
                let count = buffer
                    .len()
                    .min(limits.max_head_bytes.saturating_sub(entry.buf.len()));
                if count == 0 {
                    outcome = Step::Refused(Some(Status::HeaderTooLarge));
                    break;
                }
                match entry.stream.read(&mut buffer[..count]) {
                    Ok(0) => {
                        outcome = Step::Refused(None);
                        break;
                    }
                    Ok(read) => {
                        if let Err(status) = append_bounded(
                            &mut entry.buf,
                            &buffer[..read],
                            limits.max_head_bytes as u64,
                        ) {
                            outcome = Step::Refused(Some(status));
                            break;
                        }
                        match head::parse(&entry.buf, limits) {
                            Ok(Some(_)) => {
                                outcome = Step::Ready;
                                break;
                            }
                            Ok(None) => {}
                            Err(err) => {
                                outcome = Step::Refused(Some(Status::from(err)));
                                break;
                            }
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        outcome = Step::Refused(None);
                        break;
                    }
                }
            }
            if matches!(outcome, Step::KeepWaiting) && now >= entry.head_deadline {
                outcome = Step::TimedOut;
            }
            outcome
        };

        match step {
            Step::KeepWaiting => return true,
            Step::Ready => {
                let entry = self.waiting.remove(index);
                self.ready.push_back(ReadyConn {
                    stream: entry.stream,
                    peer_ip: entry.peer_ip,
                    prefetched_head: entry.buf,
                });
                self.unreported.promoted += 1;
            }
            Step::TimedOut => {
                let mut entry = self.waiting.remove(index);
                write_best_effort_status(&mut entry.stream, Status::Timeout);
                close_silently(entry.stream);
                self.unreported.head_timeouts += 1;
            }
            Step::Refused(status) => {
                let mut entry = self.waiting.remove(index);
                if let Some(code) = status {
                    write_best_effort_status(&mut entry.stream, code);
                }
                close_silently(entry.stream);
                self.unreported.pre_request_refusals += 1;
            }
        }
        false
    }

    pub(super) fn pop_ready(&mut self) -> Option<ReadyConn> {
        self.ready.pop_front()
    }

    /// Closes and drops every still-waiting (incomplete head) connection during
    /// listener shutdown, returning the number of closed connections so caller
    /// accounting stays exact (`accepted == completed + refused`).
    pub(super) fn close_waiting(&mut self) -> usize {
        let count = self.waiting.len();
        for entry in self.waiting.drain(..) {
            close_silently(entry.stream);
        }
        count
    }

    /// Closes and drops every queued ready connection during immediate stop.
    pub(super) fn close_ready(&mut self) -> usize {
        let count = self.ready.len();
        for entry in self.ready.drain(..) {
            close_silently(entry.stream);
        }
        count
    }
}

fn write_best_effort_status(stream: &mut TcpStream, status: Status) {
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        status.line()
    );
    let _ = stream.write(response.as_bytes());
}

fn close_silently(stream: TcpStream) {
    let _ = stream.shutdown(Shutdown::Both);
    drop(stream);
}

/// Bounded per-peer sliding-window rate limiter for failed authentication
/// attempts (`SECURITY_THREAT_MODEL.md` §7.5a).
#[derive(Debug)]
pub(super) struct AuthFailureLimiter {
    max_per_window: u32,
    window: Duration,
    peers: Mutex<BTreeMap<IpAddr, VecDeque<Instant>>>,
}

impl AuthFailureLimiter {
    #[must_use]
    pub(super) const fn new(max_per_window: u32, window: Duration) -> Self {
        Self {
            max_per_window,
            window,
            peers: Mutex::new(BTreeMap::new()),
        }
    }

    /// Returns `true` iff `peer` has already reached `max_per_window` failed
    /// authentication attempts within `window` ending at `now`.
    #[must_use]
    pub(super) fn is_limited(&self, peer: IpAddr, now: Instant) -> bool {
        let mut table = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entries) = table.get_mut(&peer) else {
            return false;
        };
        prune_expired(entries, now, self.window);
        if entries.is_empty() {
            table.remove(&peer);
            return false;
        }
        entries.len() >= self.max_per_window as usize
    }

    /// Records one failed authentication attempt for `peer` at `now`, returning
    /// `true` if `peer` is now at or above the rate-limit threshold.
    pub(super) fn record_failure(&self, peer: IpAddr, now: Instant) -> bool {
        let mut table = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !table.contains_key(&peer) && table.len() >= MAX_TRACKED_AUTH_PEERS {
            // Prune expired buckets first; if still full, evict the peer with
            // the oldest most-recent attempt so memory remains O(1) bounded.
            table.retain(|_, entries| {
                prune_expired(entries, now, self.window);
                !entries.is_empty()
            });
            if table.len() >= MAX_TRACKED_AUTH_PEERS
                && let Some(oldest_peer) = table
                    .iter()
                    .min_by_key(|(_, entries)| entries.back().copied().unwrap_or(now))
                    .map(|(ip, _)| *ip)
            {
                table.remove(&oldest_peer);
            }
        }
        let entries = table.entry(peer).or_default();
        prune_expired(entries, now, self.window);
        if entries.len() < (self.max_per_window as usize).saturating_add(1) {
            entries.push_back(now);
        }
        entries.len() >= self.max_per_window as usize
    }
}

fn prune_expired(entries: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while let Some(&front) = entries.front() {
        if now.saturating_duration_since(front) >= window {
            let _ = entries.pop_front();
        } else {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn transient_accept_errors_classify_aborted_and_fd_exhaustion_without_masking_fatal() {
        assert!(crate::is_transient_accept_error(&io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "peer aborted before accept",
        )));
        assert!(crate::is_transient_accept_error(&io::Error::new(
            io::ErrorKind::ConnectionReset,
            "peer reset",
        )));
        #[cfg(unix)]
        {
            assert!(crate::is_transient_accept_error(
                &io::Error::from_raw_os_error(24)
            ));
            assert!(crate::is_transient_accept_error(
                &io::Error::from_raw_os_error(23)
            ));
            assert!(crate::is_transient_accept_error(
                &io::Error::from_raw_os_error(12)
            ));
        }
        assert!(!crate::is_transient_accept_error(&io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a socket",
        )));
        assert!(!crate::is_transient_accept_error(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission denied",
        )));
    }

    #[test]
    fn pre_head_pool_evicts_oldest_under_per_peer_and_trusted_proxy_total_bounds() {
        let policy = HttpIngressPolicy::default()
            .with_max_pre_head_per_peer(2)
            .unwrap()
            .with_max_pre_head_total(4)
            .unwrap();
        let peer_a = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let peer_b = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let t0 = Instant::now();

        // Direct mode: per-peer limit of 2 evicts oldest from peer_a on 3rd admission,
        // once the two others have been waiting for longer than the grace time.
        let mut direct = PreHeadPool::new(policy);
        let (mut c1, s1) = socket_pair();
        let (_c2, s2) = socket_pair();
        let (_c3, s3) = socket_pair();
        assert_eq!(
            direct
                .admit(s1, peer_a, t0, false, HttpLimits::default())
                .evicted,
            0
        );
        assert_eq!(
            direct
                .admit(
                    s2,
                    peer_a,
                    t0 + Duration::from_millis(10),
                    false,
                    HttpLimits::default()
                )
                .evicted,
            0
        );
        assert_eq!(
            direct
                .admit(
                    s3,
                    peer_a,
                    t0 + PER_PEER_GRACE + Duration::from_millis(10),
                    false,
                    HttpLimits::default()
                )
                .evicted,
            1
        );
        assert_eq!(direct.waiting_len(), 2);
        // c1 (the oldest) was shut down by eviction.
        let mut probe = [0_u8; 8];
        let _ = c1.set_read_timeout(Some(Duration::from_millis(200)));
        assert_eq!(c1.read(&mut probe).unwrap(), 0);
        // Different peer_b is still admitted without evicting peer_a up to total=4.
        let (_cb1, sb1) = socket_pair();
        assert_eq!(
            direct
                .admit(
                    sb1,
                    peer_b,
                    t0 + PER_PEER_GRACE + Duration::from_millis(30),
                    false,
                    HttpLimits::default()
                )
                .evicted,
            0
        );
        assert_eq!(direct.waiting_len(), 3);
        let _ = direct.close_waiting();

        // Trusted-proxy mode: all connections share peer_a; per-peer limit (2) is
        // ignored and only total limit (4) applies, evicting oldest on 5th.
        let mut proxied = PreHeadPool::new(policy);
        let mut clients = Vec::new();
        for step in 0..4 {
            let (c, s) = socket_pair();
            clients.push(c);
            assert_eq!(
                proxied
                    .admit(
                        s,
                        peer_a,
                        t0 + Duration::from_millis(step * 10),
                        true,
                        HttpLimits::default()
                    )
                    .evicted,
                0
            );
        }
        assert_eq!(proxied.waiting_len(), 4);
        let (_c5, s5) = socket_pair();
        assert_eq!(
            proxied
                .admit(
                    s5,
                    peer_a,
                    t0 + Duration::from_millis(50),
                    true,
                    HttpLimits::default()
                )
                .evicted,
            1
        );
        assert_eq!(proxied.waiting_len(), 4);
        let _ = clients[0].set_read_timeout(Some(Duration::from_millis(200)));
        assert_eq!(clients[0].read(&mut probe).unwrap(), 0);
        let _ = proxied.close_waiting();
    }

    #[test]
    fn a_burst_of_complete_requests_is_never_closed_for_lack_of_room() {
        const HEAD: &[u8] = b"GET /repo.git/info/refs HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t0 = Instant::now();
        // The total bound applies in direct mode and behind a proxy.
        for (trusted_proxy, per_peer, total) in [(false, 2, 2), (true, 1, 2)] {
            let policy = HttpIngressPolicy::default()
                .with_max_pre_head_per_peer(per_peer)
                .unwrap()
                .with_max_pre_head_total(total)
                .unwrap();
            let mut pool = PreHeadPool::new(policy);
            // The listener admits the whole burst before anything polls the
            // pool. One client in the middle has sent only part of its head.
            let mut clients = Vec::new();
            let mut evicted = 0;
            for step in 0..12_u64 {
                let (mut client, server) = socket_pair();
                let sent = if step == 5 { &HEAD[..10] } else { HEAD };
                client.write_all(sent).unwrap();
                clients.push(client);
                let now = t0 + Duration::from_millis(step);
                evicted += pool
                    .admit(server, peer, now, trusted_proxy, HttpLimits::default())
                    .evicted;
            }
            assert_eq!(evicted, 1, "only the incomplete request may be closed");
            assert_eq!((pool.ready_len(), pool.waiting_len()), (9, 2));
            let polled = pool.poll(HttpLimits::default(), t0 + Duration::from_millis(20));
            assert_eq!(
                polled,
                PreHeadPollCounts {
                    promoted: 11,
                    ..PreHeadPollCounts::default()
                },
                "poll reports what admit promoted as well"
            );
            assert_eq!(pool.ready_len(), 11);
            let later = t0 + Duration::from_secs(60);
            assert!(!pool.can_admit(later, trusted_proxy), "the queue is full");
        }
    }

    /// Nothing accepts here. With the queue of the standard library the kernel
    /// drops the 130th client, and connecting times out.
    #[cfg(target_os = "linux")]
    #[test]
    fn more_clients_than_the_default_queue_connect_while_nobody_accepts() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        lengthen_listen_queue(&listener).unwrap();
        let address = listener.local_addr().unwrap();
        let clients: Vec<_> = (0..200)
            .map(|n| {
                TcpStream::connect_timeout(&address, Duration::from_millis(900))
                    .unwrap_or_else(|error| panic!("client {n}: {error}"))
            })
            .collect();
        // They really waited: the listener still hands out every one of them.
        for _ in &clients {
            listener.accept().unwrap();
        }
    }

    #[test]
    fn a_full_pool_leaves_new_clients_in_the_kernel_queue_until_one_has_been_silent() {
        const HEAD: &[u8] = b"GET /repo.git/info/refs HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let limits = HttpLimits::default();
        let policy = HttpIngressPolicy::default()
            .with_max_pre_head_total(3)
            .unwrap();
        let t0 = Instant::now();
        for trusted_proxy in [false, true] {
            let mut pool = PreHeadPool::new(policy);
            let mut clients = Vec::new();
            for step in 0..3 {
                let now = t0 + Duration::from_millis(step);
                assert!(pool.can_admit(now, trusted_proxy));
                let (client, server) = socket_pair();
                clients.push(client);
                assert_eq!(
                    pool.admit(server, peer, now, trusted_proxy, limits).evicted,
                    0
                );
            }
            let just_before = t0 + FULL_POOL_GRACE - Duration::from_millis(1);
            assert!(!pool.can_admit(just_before, trusted_proxy));
            assert!(pool.can_admit(t0 + FULL_POOL_GRACE, trusted_proxy));
            // A request that arrives makes room without closing anything.
            clients[1].write_all(HEAD).unwrap();
            assert_eq!(pool.poll(limits, just_before).promoted, 1);
            assert!(pool.can_admit(just_before, trusted_proxy));
        }
    }

    #[test]
    fn requests_that_arrive_together_are_answered_in_the_order_of_arrival() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let limits = HttpLimits::default();
        let now = Instant::now();
        let mut pool = PreHeadPool::new(HttpIngressPolicy::default());
        let mut clients = Vec::new();
        for n in 0..6 {
            let (mut client, server) = socket_pair();
            // The third one has not finished its request.
            let end = if n == 2 { "" } else { "\r\n" };
            write!(client, "GET /{n} HTTP/1.1\r\nHost: 127.0.0.1\r\n{end}").unwrap();
            clients.push(client);
            pool.admit(server, peer, now, false, limits);
        }
        // On loopback the bytes are there as soon as the write has returned.
        assert_eq!(pool.poll(limits, now).promoted, 5);
        clients[2].write_all(b"\r\n").unwrap();
        assert_eq!(pool.poll(limits, now).promoted, 1);
        let order: Vec<_> = std::iter::from_fn(|| pool.pop_ready())
            .map(|ready| char::from(ready.prefetched_head[5]))
            .collect();
        assert_eq!(order, ['0', '1', '3', '4', '5', '2']);
    }

    #[test]
    fn clients_that_connect_together_and_send_later_are_not_closed() {
        const HEAD: &[u8] = b"GET /repo.git/info/refs HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let office = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let policy = HttpIngressPolicy::default()
            .with_max_pre_head_per_peer(2)
            .unwrap()
            .with_max_pre_head_total(12)
            .unwrap();
        let t0 = Instant::now();
        let mut pool = PreHeadPool::new(policy);
        let mut clients = Vec::new();
        for step in 0..12 {
            let (client, server) = socket_pair();
            clients.push(client);
            let now = t0 + Duration::from_millis(step);
            let counts = pool.admit(server, office, now, false, HttpLimits::default());
            assert_eq!(counts.evicted, 0, "client {step}");
        }
        for client in &mut clients {
            client.write_all(HEAD).unwrap();
        }
        let polled = pool.poll(HttpLimits::default(), t0 + Duration::from_millis(20));
        assert_eq!(polled.promoted, 12);
    }

    #[test]
    fn a_full_pool_closes_a_connection_of_the_peer_that_holds_the_most() {
        let limits = HttpLimits::default();
        let policy = HttpIngressPolicy::default()
            .with_max_pre_head_total(4)
            .unwrap();
        let [single, crowd, late] =
            [1, 2, 3].map(|last| IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)));
        let t0 = Instant::now();
        let mut pool = PreHeadPool::new(policy);
        let mut clients = Vec::new();
        // The oldest connection of all belongs to a peer that has only one.
        for (step, peer) in [single, crowd, crowd, crowd, late].into_iter().enumerate() {
            let (client, server) = socket_pair();
            clients.push(client);
            let now = t0 + Duration::from_millis(step as u64);
            let counts = pool.admit(server, peer, now, false, limits);
            assert_eq!(counts.evicted, usize::from(peer == late));
        }
        let waiting = pool.waiting.iter().map(|entry| entry.peer_ip);
        let mut waiting = waiting.collect::<Vec<_>>();
        waiting.sort_unstable();
        assert_eq!(waiting, [single, crowd, crowd, late]);
        // It was the oldest one of that peer.
        let mut probe = [0_u8; 1];
        clients[1]
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(clients[1].read(&mut probe).unwrap(), 0);
    }

    #[test]
    fn pre_head_pool_reassembles_fragmented_head_preserves_body_and_times_out_idle() {
        let policy = HttpIngressPolicy::default()
            .with_head_timeout(Duration::from_millis(100))
            .unwrap();
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t0 = Instant::now();
        let mut pool = PreHeadPool::new(policy);

        // Fragmented honest client + trailing body bytes in final chunk.
        let (mut honest_c, honest_s) = socket_pair();
        let (mut idle_c, idle_s) = socket_pair();
        pool.admit(honest_s, peer, t0, false, HttpLimits::default());
        pool.admit(idle_s, peer, t0, false, HttpLimits::default());

        honest_c
            .write_all(b"POST /repo.git/git-receive-pack ")
            .unwrap();
        let p1 = pool.poll(HttpLimits::default(), t0 + Duration::from_millis(20));
        assert_eq!(p1.promoted, 0);
        assert_eq!(p1.head_timeouts, 0);

        honest_c
            .write_all(b"HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\n\r\nBODY")
            .unwrap();
        let p2 = pool.poll(HttpLimits::default(), t0 + Duration::from_millis(40));
        assert_eq!(p2.promoted, 1);
        let ready = pool.pop_ready().expect("honest client promoted");
        assert!(ready.prefetched_head.ends_with(b"\r\n\r\nBODY"));
        assert_eq!(pool.waiting_len(), 1);

        // Idle peer exceeds head_timeout -> receives 408 Request Timeout & closes.
        let p3 = pool.poll(HttpLimits::default(), t0 + Duration::from_millis(150));
        assert_eq!(p3.head_timeouts, 1);
        assert!(pool.is_empty());
        let mut reply = Vec::new();
        let _ = idle_c.set_read_timeout(Some(Duration::from_millis(200)));
        let _ = idle_c.read_to_end(&mut reply);
        let text = String::from_utf8_lossy(&reply);
        assert!(
            text.contains("408 Request Timeout"),
            "unexpected reply: {text}"
        );
    }

    #[test]
    fn auth_failure_limiter_enforces_per_peer_window_and_recovers_after_expiry() {
        let limiter = AuthFailureLimiter::new(3, Duration::from_secs(60));
        let peer_a = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let peer_b = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let t0 = Instant::now();

        assert!(!limiter.is_limited(peer_a, t0));
        assert!(!limiter.record_failure(peer_a, t0));
        assert!(!limiter.record_failure(peer_a, t0 + Duration::from_secs(1)));
        assert!(limiter.record_failure(peer_a, t0 + Duration::from_secs(2)));
        assert!(limiter.is_limited(peer_a, t0 + Duration::from_secs(10)));
        // Separate peer stays completely unaffected.
        assert!(!limiter.is_limited(peer_b, t0 + Duration::from_secs(10)));
        // After window elapses, peer_a is unblocked cleanly.
        assert!(!limiter.is_limited(peer_a, t0 + Duration::from_secs(65)));
    }
}
