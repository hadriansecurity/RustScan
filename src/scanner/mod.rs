//! Core functionality for actual scanning behaviour.
use crate::generated::payloads_for;
use crate::port_strategy::PortStrategy;
use crate::tui::println_safe;
use log::debug;

mod socket_iterator;
use socket_iterator::SocketIterator;

mod errors;
use errors::{diagnostic_error, is_descriptor_exhaustion, ScanErrors};

use colored::Colorize;
use futures::stream::{FuturesUnordered, StreamExt};
use rand::RngExt;
use std::future::poll_fn;
use std::sync::LazyLock;
use std::task::Poll;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr},
    num::NonZeroU8,
    time::Duration,
};
use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{sleep, timeout, timeout_at, Instant};

/// How many sockets the scan starts or finishes (counted together) between
/// two polls of the runtime's I/O driver; see `Scanner::scan_sockets`.
///
/// Every round ends with a non-blocking poll of the OS selector, so this
/// keeps the overhead far below 1% while bounding the time between two
/// polls to about a millisecond on Linux.
const WORK_PER_TURN: usize = 128;

/// Keeps the generated order, including duplicate ports, while removing exclusions.
// Keep the bitmap out of the async polling frame, which runs on every wake.
#[inline(never)]
fn filter_excluded_ports(mut ports: Vec<u16>, excluded: &[u16]) -> Vec<u16> {
    if excluded.is_empty() {
        return ports;
    }

    // Bitmap setup costs more than membership checks on short port lists.
    if ports.len() < 64 {
        ports.retain(|port| !excluded.contains(port));
        return ports;
    }

    // The complete u16 port space fits in an 8 KiB bitmap.
    let mut excluded_bits = [0_u64; 1024];
    for &port in excluded {
        excluded_bits[usize::from(port) / 64] |= 1 << (port % 64);
    }
    ports.retain(|&port| excluded_bits[usize::from(port) / 64] & (1 << (port % 64)) == 0);
    ports
}

/// The class for the scanner
/// IP is data type IpAddr and is the IP address
/// start & end is where the port scan starts and ends
/// batch_size is how many ports at a time should be scanned
/// Timeout is the time RustScan should wait before declaring a port closed. As datatype Duration.
/// greppable is whether or not RustScan should print things, or wait until the end to print only the ip and open ports.
///
/// # Runtime
///
/// The futures returned by [`Scanner::run`] and [`Scanner::run_with_status`]
/// use Tokio sockets and timers, so they must be polled from within a
/// [Tokio](https://docs.rs/tokio) runtime that has both the I/O and the time
/// drivers enabled (for example `#[tokio::main]`, or a runtime built with
/// `enable_all()`). Polling them from another executor panics.
///
/// The scan never spawns tasks: every socket is driven from the one future
/// you await, so a current-thread runtime is enough (it is what the
/// `rustscan` binary uses), and the future is `Send` if you prefer to spawn
/// it on a multi-threaded runtime.
#[cfg(not(tarpaulin_include))]
#[derive(Debug)]
pub struct Scanner {
    ips: Vec<IpAddr>,
    batch_size: usize,
    timeout: Duration,
    tries: NonZeroU8,
    greppable: bool,
    port_strategy: PortStrategy,
    accessible: bool,
    exclude_ports: Vec<u16>,
    udp: bool,
    print_open_ports: bool,
    report_closed: bool,
    interval: Duration,
}

/// The outcome for a single socket, as returned by [`Scanner::run_with_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortStatus {
    /// The TCP connection succeeded, or the UDP target answered.
    Open(SocketAddr),
    /// The target actively refused the TCP connection (for example with a
    /// RST). Only reported when [`Scanner::with_closed_ports`] is enabled.
    Closed(SocketAddr),
}

// Allowing too many arguments for clippy.
#[allow(clippy::too_many_arguments)]
impl Scanner {
    pub fn new(
        ips: &[IpAddr],
        batch_size: usize,
        timeout: Duration,
        tries: u8,
        greppable: bool,
        port_strategy: PortStrategy,
        accessible: bool,
        exclude_ports: Vec<u16>,
        udp: bool,
    ) -> Self {
        Self {
            batch_size,
            timeout,
            tries: NonZeroU8::new(std::cmp::max(tries, 1)).unwrap(),
            greppable,
            port_strategy,
            ips: ips.iter().map(ToOwned::to_owned).collect(),
            accessible,
            exclude_ports,
            udp,
            print_open_ports: false,
            report_closed: false,
            interval: Duration::ZERO,
        }
    }

    /// Enables the CLI's incremental open-port output.
    ///
    /// Library callers are quiet by default and can inspect the sockets returned by [`Self::run`].
    #[must_use]
    pub fn with_open_port_output(mut self) -> Self {
        self.print_open_ports = true;
        self
    }

    /// Also reports TCP ports that actively refuse the connection, as
    /// [`PortStatus::Closed`] from [`Self::run_with_status`].
    ///
    /// Ports that time out are still treated as filtered and are not reported.
    /// UDP scans never report closed ports.
    #[must_use]
    pub fn with_closed_ports(mut self) -> Self {
        self.report_closed = true;
        self
    }

    /// Waits `interval` after scanning one port (on every address) before
    /// scanning the next port, for slow, low-noise scans.
    ///
    /// Within a port, up to `batch_size` addresses are still scanned
    /// concurrently. A zero interval (the default) scans all sockets in
    /// batches without any delay.
    #[must_use]
    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Runs scan_range with chunk sizes
    /// If you want to run RustScan normally, this is the entry point used
    /// Returns all open sockets.
    pub async fn run(&self) -> Vec<SocketAddr> {
        self.run_with_status()
            .await
            .into_iter()
            .filter_map(|status| match status {
                PortStatus::Open(socket) => Some(socket),
                PortStatus::Closed(_) => None,
            })
            .collect()
    }

    /// Like [`Self::run`], but returns the status of every socket that gave a
    /// definitive answer: open sockets, plus closed sockets when
    /// [`Self::with_closed_ports`] is enabled.
    pub async fn run_with_status(&self) -> Vec<PortStatus> {
        // Every in-flight socket is polled from this single future through a
        // `FuturesUnordered`. Under Tokio's cooperative budget the future
        // would be forced to yield after ~128 sockets made progress, and the
        // `FuturesUnordered` would then re-poll every other ready socket just
        // to have it return `Pending` again. Opt out; `scan_sockets` yields to
        // the runtime by itself, in rounds of `WORK_PER_TURN` sockets.
        tokio::task::unconstrained(self.scan()).await
    }

    async fn scan(&self) -> Vec<PortStatus> {
        let ports = filter_excluded_ports(self.port_strategy.order(), &self.exclude_ports);
        let mut found_sockets: Vec<PortStatus> = Vec::new();
        let mut errors =
            ScanErrors::new(log::log_enabled!(log::Level::Debug), self.ips.len() * 1000);

        debug!("Start scanning sockets. \nBatch size {}\nNumber of ip-s {}\nNumber of ports {}\nTargets all together {}\nInterval between ports {:?}",
            self.batch_size,
            self.ips.len(),
            ports.len(),
            (self.ips.len() * ports.len()),
            self.interval);

        if self.interval.is_zero() {
            let sockets = SocketIterator::new(&self.ips, &ports);
            self.scan_sockets(sockets, &mut found_sockets, &mut errors)
                .await;
        } else {
            // Scan one port (on every address) at a time and wait `interval`
            // before moving on to the next port.
            for (i, port) in ports.iter().enumerate() {
                if i > 0 {
                    sleep(self.interval).await;
                }
                let sockets = SocketIterator::new(&self.ips, std::slice::from_ref(port));
                self.scan_sockets(sockets, &mut found_sockets, &mut errors)
                    .await;
            }
        }

        debug!("Typical socket connection errors {:?}", errors.messages());
        debug!("Sockets found: {:?}", found_sockets);
        found_sockets
    }

    /// Scans every socket yielded by `sockets`, keeping at most `batch_size`
    /// connection attempts in flight.
    ///
    /// Starts sockets and handles finished ones in rounds of at most
    /// [`WORK_PER_TURN`] of either, and lets the runtime poll for I/O and fire
    /// timers between rounds. One poll of the scan future otherwise lasts
    /// until no socket is ready, which can take long: starting a whole large
    /// batch at once, or a run of UDP probes that all finish straight away.
    /// Sockets that finish in the meantime are only noticed once the poll
    /// ends, so their results come late, and if the poll outlasts the timeout
    /// their timers fire before their answers are seen.
    async fn scan_sockets(
        &self,
        mut sockets: SocketIterator<'_>,
        found_sockets: &mut Vec<PortStatus>,
        errors: &mut ScanErrors,
    ) {
        let mut ftrs = FuturesUnordered::new();

        loop {
            let mut work = 0;
            while work < WORK_PER_TURN {
                let mut started = false;
                if ftrs.len() < self.batch_size {
                    if let Some(socket) = sockets.next() {
                        ftrs.push(self.scan_socket(socket));
                        started = true;
                        work += 1;
                    }
                }

                // Poll once without waiting; this starts the new socket.
                match poll_fn(|cx| Poll::Ready(ftrs.poll_next_unpin(cx))).await {
                    Poll::Ready(Some(result)) => {
                        self.record(result, found_sockets, errors);
                        work += 1;
                    }
                    // Nothing in flight and nothing left to start.
                    Poll::Ready(None) => return,
                    // Nothing has finished; keep starting sockets while there is room.
                    Poll::Pending if started => {}
                    Poll::Pending => break,
                }
            }

            if work >= WORK_PER_TURN {
                tokio::task::yield_now().await;
            } else {
                // The batch is full (or complete) and every socket in it is
                // waiting on the network.
                match ftrs.next().await {
                    Some(result) => self.record(result, found_sockets, errors),
                    None => return,
                }
            }
        }
    }

    /// Records the outcome of one socket.
    fn record(
        &self,
        result: io::Result<PortStatus>,
        found_sockets: &mut Vec<PortStatus>,
        errors: &mut ScanErrors,
    ) {
        match result {
            Ok(status) => found_sockets.push(status),
            Err(error) => errors.record(error),
        }
    }

    /// Given a socket, scan it self.tries times.
    /// Turns the address into a SocketAddr
    /// Deals with the `<result>` type
    /// Panics if the OS reports descriptor exhaustion.
    /// Other failures retain their I/O error, with target context for debug diagnostics.
    /// If no errors occur, it returns the port number in Result to signify the port is open.
    /// This function mainly deals with the logic of Results handling.
    /// # Example
    ///
    /// ```compile_fail
    /// scanner.scan_socket(socket)
    /// ```
    ///
    /// Note: `self` must contain `self.ip`.
    async fn scan_socket(&self, socket: SocketAddr) -> io::Result<PortStatus> {
        if self.udp {
            return self
                .scan_udp_socket(socket, udp_payloads(socket.port()))
                .await;
        }

        let tries = self.tries.get();
        for nr_try in 1..=tries {
            match self.connect(socket).await {
                Ok(tcp_stream) => {
                    debug!("Connection was successful, shutting down stream {}", socket);
                    if let Err(e) = shutdown_both(tcp_stream) {
                        debug!("Shutdown stream error {}", e);
                    }
                    self.fmt_ports(socket);

                    debug!("Return Ok after {nr_try} tries");
                    return Ok(PortStatus::Open(socket));
                }
                Err(e) => {
                    // A refused connection is a definitive answer, so there is
                    // no point in retrying it.
                    if self.report_closed && e.kind() == io::ErrorKind::ConnectionRefused {
                        self.fmt_closed_port(socket);
                        return Ok(PortStatus::Closed(socket));
                    }

                    assert!(!is_descriptor_exhaustion(&e), "Too many open files. Please reduce batch size. The default is 5000. Try -b 2500.");

                    if nr_try == tries {
                        return Err(diagnostic_error(
                            e,
                            socket.ip(),
                            log::log_enabled!(log::Level::Debug),
                        ));
                    }
                }
            };
        }
        unreachable!();
    }

    /// Sends every probe variant for the port back-to-back, then waits for a
    /// reply, with one timeout per attempt covering both. The socket is kept
    /// across attempts, so a late reply to an earlier attempt still counts.
    /// An explicit rejection ends the scan without waiting or retrying.
    async fn scan_udp_socket(
        &self,
        socket: SocketAddr,
        payloads: &[&[u8]],
    ) -> io::Result<PortStatus> {
        const EMPTY_PROBE: &[&[u8]] = &[b""];
        let payloads = if payloads.is_empty() {
            EMPTY_PROBE
        } else {
            payloads
        };

        let udp_socket = Self::udp_bind(socket).inspect_err(|e| {
            debug!("Error binding UDP socket: {e:?}");
        })?;
        udp_socket.connect(socket)?;
        let mut buf = [0u8; 1024];
        let mut refusals = UdpSendRefusals::new(payloads.len() > 1);
        let first_deadline = Instant::now() + self.timeout;

        // Send the probes and try the first receive straight away, as
        // async-std did. Tokio's readiness-based I/O would first wait for the
        // reactor to report the socket ready, costing every probe extra trips
        // through the event loop, while the probes can almost always be sent
        // immediately and, on the local host, the answer (often an ICMP "port
        // unreachable", seen as a refused connection) is usually already
        // there when the sends return. The socket is only registered with
        // Tokio when we really have to wait.
        let unsent = send_probes(|probe| udp_socket.send(probe), payloads, &mut refusals)?;
        refusals.finish()?;
        if unsent.is_empty() {
            match udp_socket.recv(&mut buf) {
                Ok(size) => return Ok(self.udp_open(socket, size)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }

        let udp_socket = UdpSocket::from_std(udp_socket)?;
        for attempt in 0..self.tries.get() {
            let (probes, deadline) = if attempt == 0 {
                (unsent, first_deadline)
            } else {
                (payloads, Instant::now() + self.timeout)
            };
            let exchange = udp_exchange(&udp_socket, probes, &mut refusals, &mut buf);
            let result = timeout_at(deadline, exchange).await;
            // A timeout while sending must not retry a known rejection.
            refusals.finish()?;
            match result {
                Ok(Ok(size)) => return Ok(self.udp_open(socket, size)),
                Ok(Err(e)) if e.kind() != io::ErrorKind::TimedOut => return Err(e),
                _ => {}
            }
        }

        Err(io::Error::other(format!(
            "UDP scan timed-out for all tries on socket {socket}"
        )))
    }

    fn udp_open(&self, socket: SocketAddr, size: usize) -> PortStatus {
        debug!("Received {size} bytes");
        self.fmt_ports(socket);
        PortStatus::Open(socket)
    }

    /// Performs the connection to the socket with timeout
    /// # Example
    ///
    /// ```compile_fail
    /// # use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    /// let port: u16 = 80;
    /// // ip is an IpAddr type
    /// let ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1));
    /// let socket = SocketAddr::new(ip, port);
    /// scanner.connect(socket);
    /// // returns Result which is either Ok(stream) for port is open, or Er for port is closed.
    /// // Timeout occurs after self.timeout seconds
    /// ```
    ///
    async fn connect(&self, socket: SocketAddr) -> io::Result<TcpStream> {
        timeout(self.timeout, TcpStream::connect(socket))
            .await
            .unwrap_or_else(|_elapsed| Err(timed_out()))
    }

    /// Binds a non-blocking UDP socket on the unspecified address of the
    /// target's address family, so we can send and receive packets.
    fn udp_bind(socket: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let local_addr = match socket {
            SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };

        let udp_socket = std::net::UdpSocket::bind(local_addr)?;
        udp_socket.set_nonblocking(true)?;
        Ok(udp_socket)
    }

    /// Formats and prints the port status
    fn fmt_ports(&self, socket: SocketAddr) {
        if self.print_open_ports && !self.greppable {
            if self.accessible {
                println_safe(format_args!("Open {socket}"));
            } else {
                println_safe(format_args!("Open {}", socket.to_string().purple()));
            }
        }
    }

    /// Prints a closed port (CLI output only, never in greppable mode).
    fn fmt_closed_port(&self, socket: SocketAddr) {
        if self.print_open_ports && !self.greppable {
            if self.accessible {
                println_safe(format_args!("Closed {socket}"));
            } else {
                println_safe(format_args!("Closed {}", socket.to_string().red()));
            }
        }
    }
}

/// Sends `probes` back-to-back until they are all sent or the socket would
/// block, and returns the probes left unsent.
///
/// A connected UDP socket can surface an earlier probe's ICMP rejection on a
/// later send, before that payload leaves the socket. Such a send is retried a
/// bounded number of times, so a peer that keeps rejecting cannot stall it.
fn send_probes<'a>(
    mut send: impl FnMut(&[u8]) -> io::Result<usize>,
    probes: &'a [&'a [u8]],
    refusals: &mut UdpSendRefusals,
) -> io::Result<&'a [&'a [u8]]> {
    let mut unsent = probes;
    while let Some((probe, rest)) = unsent.split_first() {
        for _ in 0..=probes.len() {
            match send(probe) {
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(unsent),
                Err(e) => refusals.record(e)?,
            }
        }
        unsent = rest;
    }
    Ok(unsent)
}

/// Sends `probes` on a connected UDP socket, then waits for a reply or the
/// error the peer answers with.
async fn udp_exchange(
    socket: &UdpSocket,
    probes: &[&[u8]],
    refusals: &mut UdpSendRefusals,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut unsent = probes;
    while !unsent.is_empty() {
        socket.writable().await?;
        unsent = send_probes(|probe| socket.try_send(probe), unsent, refusals)?;
    }
    refusals.finish()?;
    recv_or_error(socket, buf).await
}

/// Remembers an ICMP rejection surfaced by a send while the rest of a
/// multi-probe burst goes out, so the scan can stop on it afterwards.
/// Single-probe scans and local or resource errors fail straight away.
struct UdpSendRefusals {
    multiple: bool,
    last: Option<io::Error>,
}

impl UdpSendRefusals {
    fn new(multiple: bool) -> Self {
        Self {
            multiple,
            last: None,
        }
    }

    fn record(&mut self, error: io::Error) -> io::Result<()> {
        if self.multiple && Self::is_refusal(&error) {
            self.last = Some(error);
            Ok(())
        } else {
            Err(error)
        }
    }

    fn finish(&mut self) -> io::Result<()> {
        self.last.take().map_or(Ok(()), Err)
    }

    fn is_refusal(error: &io::Error) -> bool {
        // Winsock reports an ICMP port-unreachable as ConnectionReset.
        matches!(
            error.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
        )
    }
}

/// Shuts down both halves of a connected stream before it is closed, as the
/// async-std implementation did (`TcpStream::shutdown(Shutdown::Both)`).
///
/// Tokio only offers an asynchronous write-side shutdown, so take the socket
/// back from the reactor and shut it down synchronously instead.
fn shutdown_both(stream: TcpStream) -> io::Result<()> {
    stream.into_std()?.shutdown(Shutdown::Both)
}

/// Waits for a datagram on a connected UDP socket, or for the error the
/// system queued for it: an ICMP "port unreachable" is reported as a refused
/// connection, which is how closed UDP ports are told apart from filtered
/// ones.
///
/// `UdpSocket::recv` alone does not do this on Linux: a queued ICMP error
/// only raises `EPOLLERR`, which Tokio does not count as readable, so `recv`
/// would sleep until the timeout. async-io treated `EPOLLERR` as readable.
async fn recv_or_error(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let ready = socket.ready(Interest::READABLE | Interest::ERROR).await?;

        if ready.is_readable() {
            match socket.try_recv(buf) {
                // A spurious wake-up; wait again (unless the socket is closed
                // for reading, which would wake us up forever).
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && !ready.is_read_closed() => {}
                received => return received,
            }
        }

        if ready.is_error() {
            // Take (and clear) the queued error. `WouldBlock` when there is
            // none makes Tokio clear the error readiness, so this cannot spin.
            let queued = socket.try_io(Interest::ERROR, || {
                socket
                    .take_error()?
                    .map_or_else(|| Err(io::ErrorKind::WouldBlock.into()), Ok)
            });
            match queued {
                Ok(error) => return Err(error),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// The error reported for a connection attempt that hit the timeout; the same
/// kind and message async-std's `io::timeout` used.
fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "future timed out")
}

const WS_DISCOVERY_PORT: u16 = 3702;

/// Spec-following WS-Discovery targets drop a Probe whose MessageID they have
/// already seen, until they reboot, so every run sends its own.
static WS_DISCOVERY_PROBE: LazyLock<Vec<u8>> =
    LazyLock::new(|| with_message_id(payloads_for(WS_DISCOVERY_PORT)[0], rand::rng().random()));
static WS_DISCOVERY_PAYLOADS: LazyLock<[&[u8]; 1]> =
    LazyLock::new(|| [WS_DISCOVERY_PROBE.as_slice()]);

fn udp_payloads(port: u16) -> &'static [&'static [u8]] {
    if port == WS_DISCOVERY_PORT {
        return WS_DISCOVERY_PAYLOADS.as_slice();
    }
    payloads_for(port)
}

/// Replaces the UUID of the probe's `wsa:MessageID` with a version 4 UUID.
fn with_message_id(template: &[u8], mut uuid: [u8; 16]) -> Vec<u8> {
    const PREFIX: &[u8] = b"<wsa:MessageID>urn:uuid:";
    let start = template
        .windows(PREFIX.len())
        .position(|window| window == PREFIX)
        .expect("the WS-Discovery probe has no MessageID")
        + PREFIX.len();
    uuid[6] = uuid[6] & 0x0f | 0x40;
    uuid[8] = uuid[8] & 0x3f | 0x80;
    let hex: Vec<String> = uuid.iter().map(|byte| format!("{byte:02x}")).collect();
    let id = [&hex[..4], &hex[4..6], &hex[6..8], &hex[8..10], &hex[10..]]
        .map(|group| group.concat())
        .join("-");
    let mut probe = template.to_vec();
    probe[start..start + id.len()].copy_from_slice(id.as_bytes());
    probe
}

#[cfg(test)]
mod udp_socket_tests;

#[cfg(test)]
mod tests {
    use super::*;

    use crate::input::{PortRanges, ScanOrder};
    use std::collections::HashSet;

    // These tests never open sockets: they only build a `Scanner` (and its
    // futures), run a scan that has no socket to scan, or inspect the payload
    // table generated by build.rs.

    fn test_scanner() -> Scanner {
        let addrs = vec!["127.0.0.1".parse::<IpAddr>().unwrap()];
        let strategy = PortStrategy::pick(&Some(PortRanges(vec![(1, 1)])), None, ScanOrder::Serial);
        Scanner::new(
            &addrs,
            1,
            Duration::from_millis(100),
            1,
            false,
            strategy,
            false,
            Vec::new(),
            false,
        )
    }

    #[test]
    fn port_exclusions_preserve_order_duplicates_and_boundaries() {
        let inputs = [
            Vec::new(),
            vec![65535, 0, 80, 443, 80, 65535, 1],
            (0..=65535).collect(),
            PortStrategy::pick(&Some(PortRanges(vec![(0, 1023)])), None, ScanOrder::Random).order(),
        ];
        let exclusions = [
            Vec::new(),
            vec![0],
            vec![0, 65535, 0, 443],
            (0..1024).collect(),
            (0..=65535).collect(),
        ];

        for ports in inputs {
            for excluded in &exclusions {
                let excluded_set: HashSet<_> = excluded.iter().copied().collect();
                let expected: Vec<u16> = ports
                    .iter()
                    .filter(|&port| !excluded_set.contains(port))
                    .copied()
                    .collect();
                assert_eq!(filter_excluded_ports(ports.clone(), excluded), expected);
            }
        }
    }

    #[test]
    fn library_scanner_is_quiet_by_default() {
        let scanner = test_scanner();

        assert!(!scanner.print_open_ports);
    }

    #[test]
    fn cli_can_enable_open_port_output() {
        let scanner = test_scanner().with_open_port_output();

        assert!(scanner.print_open_ports);
    }

    #[test]
    fn closed_ports_are_not_reported_by_default() {
        assert!(!test_scanner().report_closed);
    }

    #[test]
    fn closed_port_reporting_is_opt_in() {
        assert!(test_scanner().with_closed_ports().report_closed);
    }

    #[test]
    fn no_interval_by_default() {
        assert!(test_scanner().interval.is_zero());
    }

    #[test]
    fn with_interval_sets_the_delay_between_ports() {
        let scanner = test_scanner().with_interval(Duration::from_millis(250));

        assert_eq!(scanner.interval, Duration::from_millis(250));
    }

    /// Embedders may spawn the scan on a multi-threaded runtime, which needs
    /// `Send` futures. The futures are only created here, never polled, so
    /// no socket is opened.
    #[test]
    fn scan_futures_are_send() {
        fn assert_send<T: Send>(_: &T) {}

        let scanner = test_scanner();
        assert_send(&scanner.run());
        assert_send(&scanner.run_with_status());
    }

    /// Drives a scan on the same kind of runtime the CLI builds. Every port
    /// is excluded, so the scan has no socket to open and returns at once.
    #[test]
    fn scan_without_sockets_completes_on_a_current_thread_runtime() {
        let addrs = vec!["127.0.0.1".parse::<IpAddr>().unwrap()];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        for interval in [Duration::ZERO, Duration::from_millis(10)] {
            let scanner = Scanner::new(
                &addrs,
                10,
                Duration::from_millis(100),
                1,
                true,
                PortStrategy::Manual(vec![1, 2]),
                true,
                vec![1, 2],
                false,
            )
            .with_interval(interval);

            assert!(runtime.block_on(scanner.run_with_status()).is_empty());
        }
    }

    #[test]
    fn send_refusals_are_kept_only_for_multi_probe_bursts() {
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
        ] {
            let mut multiple = UdpSendRefusals::new(true);
            assert!(multiple.record(kind.into()).is_ok());
            assert_eq!(multiple.finish().unwrap_err().kind(), kind);
            assert!(multiple.finish().is_ok());

            let mut single = UdpSendRefusals::new(false);
            assert_eq!(single.record(kind.into()).unwrap_err().kind(), kind);
        }
    }

    #[test]
    fn local_send_errors_fail_a_burst_straight_away() {
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::AddrNotAvailable,
        ] {
            let mut multiple = UdpSendRefusals::new(true);
            assert_eq!(multiple.record(kind.into()).unwrap_err().kind(), kind);
            assert!(multiple.finish().is_ok());
        }
    }

    #[test]
    fn timeouts_are_reported_as_timed_out_errors() {
        let error = timed_out();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "future timed out");
    }

    /// Preserve literal community bytes alongside escaped BER fields in Nmap's
    /// current SNMPv1 GetRequest. Regression coverage for the old decoder that
    /// discarded non-hex text (https://github.com/bee-san/RustScan/issues/933).
    #[test]
    fn udp_snmp_probe_bytes_match_nmap() {
        let expected: &[u8] = b"0\x82\0/\x02\x01\0\x04\x06public\xa0\x82\0\x20\x02\x04\x4c\x33\xa7\x56\x02\x01\0\x02\x01\0\x30\x82\0\x10\x30\x82\0\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x05\0\x05\0";
        assert!(payloads_for(161).contains(&expected));
    }

    /// The service probe mixes escaped bytes and literal SSDP headers.
    #[test]
    fn udp_ssdp_probe_decodes_escapes_and_literal_text() {
        let payload = payloads_for(1900)
            .first()
            .expect("no UDP payload registered for port 1900");
        let expected =
            b"M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nMan: \"ssdp:discover\"\r\nMX: 5\r\nST: ssdp:all\r\n\r\n"
                .to_vec();
        assert_eq!(*payload, expected);
    }

    #[test]
    fn udp_ssdp_rootdevice_probe_follows_nmap() {
        let expected: &[u8] =
            b"M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nMan: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n";
        assert_eq!(payloads_for(1900).len(), 2);
        assert_eq!(payloads_for(1900).last(), Some(&expected));
    }

    #[test]
    fn ws_discovery_probe_matches_every_type() {
        let template = payloads_for(WS_DISCOVERY_PORT);
        assert_eq!(template.len(), 1);
        assert!(contains(template[0], b"<wsd:Probe></wsd:Probe>"));
        assert!(!contains(template[0], b"Types"));
    }

    #[test]
    fn ws_discovery_message_id_is_a_random_uuid_per_run() {
        let template = payloads_for(WS_DISCOVERY_PORT)[0];
        let probe = udp_payloads(WS_DISCOVERY_PORT)[0];
        assert_eq!(probe.len(), template.len());
        assert_ne!(probe, template);
        assert!(std::ptr::eq(probe, udp_payloads(WS_DISCOVERY_PORT)[0]));
        let changed: Vec<usize> = (0..probe.len())
            .filter(|&i| probe[i] != template[i])
            .collect();
        let id_start = template
            .windows(9)
            .position(|window| window == b"urn:uuid:")
            .unwrap()
            + 9;
        assert!(changed
            .iter()
            .all(|&i| (id_start..id_start + 36).contains(&i)));

        let ones = with_message_id(template, [0xff; 16]);
        assert!(contains(
            &ones,
            b"urn:uuid:ffffffff-ffff-4fff-bfff-ffffffffffff</wsa:MessageID>"
        ));
        let zeros = with_message_id(template, [0; 16]);
        assert!(contains(
            &zeros,
            b"urn:uuid:00000000-0000-4000-8000-000000000000</wsa:MessageID>"
        ));
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }
}
