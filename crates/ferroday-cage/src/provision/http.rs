//! The default fetcher: a minimal HTTP/1.1 client plus `file://`.
//!
//! It speaks just enough HTTP to retrieve static files from a distribution
//! mirror over plain `http://` — a single `GET` for the resource's own bytes,
//! content-length or chunked bodies, capped redirects, connect and read
//! timeouts — with no dependency beyond `std::net`. Authenticity of what it fetches comes from the archive
//! signature, verified above this layer, not from the transport; a consumer
//! who needs HTTPS or a proxy supplies their own [`Fetch`]. `file://` URLs
//! read a local path, which serves local mirrors and the test suite.
//!
//! A URL's host may be a DNS name, an IPv4 literal, or a bracketed IPv6
//! literal (`http://[::1]:8080/debian`), so an IPv6-only local mirror is
//! addressable.

mod deadline;
mod url;
mod wire;

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{FileType, Mode, OFlags};

use super::fetch::{Fetch, FetchError, FetchJob, FetchRequest};
use deadline::{DEADLINE_ELAPSED, DeadlineReader, deadline_elapsed, expired, step_timeout};
#[cfg(any(test, fuzzing))]
use url::split_query;
use url::{HttpUrl, after_scheme, parse_http_url, resolve_redirect};
use wire::{read_body, read_headers, read_status, set_aside};

/// The ceiling on a single response body, whatever the request states.
///
/// A request that states a size is held to that size, and to this where it
/// states more; one that states none is held to this alone. The body streams to
/// the caller's sink, which may be memory or a staging file, and its digest is
/// checked only once the bytes are spent. It sits far above any Debian index or
/// `.deb`, so it never bites a legitimate fetch, and bounds what a hostile
/// mirror can make a caller write by announcing a huge framing or never closing
/// the stream. A consumer that must fetch something larger supplies their own
/// [`Fetch`].
const MAX_BODY: u64 = 2 * 1024 * 1024 * 1024;

/// How many interim (`1xx`) responses are read past before the peer is treated
/// as never intending to send a final one. A server sends at most a handful,
/// and each costs a round trip's worth of parsing.
const MAX_INTERIM_RESPONSES: u32 = 8;

/// How to fetch from an `https://` mirror, which this client cannot.
///
/// Named in a refusal, because a caller who has just typed a perfectly good
/// `https://` address otherwise reads the refusal as a malformed URL.
const TLS_REMEDY: &str =
    "an https:// mirror needs a Fetch implementation of your own, set with the builder's fetcher";

/// The default HTTP and `file://` fetcher.
#[derive(Debug)]
pub struct HttpFetch {
    /// How long one connection attempt may wait, or `None` for no bound of
    /// its own.
    connect_timeout: Option<Duration>,
    /// How long one read or write may wait, or `None` for no bound of its own.
    io_timeout: Option<Duration>,
    request_timeout: Option<Duration>,
    max_redirects: u32,
    cross_host_redirects: bool,
    concurrency: usize,
    /// The connection the last request left open, held for the next one.
    ///
    /// A bootstrap fetches a few hundred resources from one host, so a
    /// connection per resource is a few hundred DNS lookups, handshakes and
    /// slow-start ramps against a peer that was already answering. HTTP/1.1
    /// keeps a connection open by default and this client already does the
    /// hard part -- it reads `Content-Length` and chunked framing, which is
    /// what tells it where a response ends without waiting for the socket to
    /// close.
    ///
    /// One connection rather than a pool: `fetch` takes `&mut self` and so
    /// runs one request at a time, and [`fetch_all`](Fetch::fetch_all) gives
    /// each of its workers a fetcher of its own.
    idle: Option<Kept>,
}

/// A connection held open between requests, with the reader the last response
/// was read through.
#[derive(Debug)]
struct Kept {
    host: String,
    port: u16,
    reader: BufReader<DeadlineReader>,
}

impl Kept {
    /// Whether nothing waits to be read on the connection, so that what is read
    /// next is the answer to the next request.
    ///
    /// Each response is read before the next request is sent, so nothing this
    /// client asked for can be waiting. Bytes that are, whether the reader
    /// buffered them with the last response or they arrived since, are what RFC
    /// 9112 section 9.2 has a user agent never take for a response: the two ends
    /// disagree about where the last one ended, or the peer is saying something
    /// of its own, as the `408` sent down a connection it is about to close. So
    /// is the end of the stream a peer that has closed leaves, which the next
    /// request would fail on.
    fn is_quiet(&self) -> bool {
        use rustix::net::RecvFlags;

        self.reader.buffer().is_empty()
            && matches!(
                rustix::net::recv(
                    &self.reader.get_ref().inner,
                    &mut [0u8; 1],
                    RecvFlags::PEEK | RecvFlags::DONTWAIT,
                ),
                Err(rustix::io::Errno::AGAIN)
            )
    }
}

impl Clone for HttpFetch {
    /// A clone is a fetcher with the same settings and no connection: a
    /// connection belongs to whoever is using it, and two fetchers reading one
    /// socket would interleave their responses.
    fn clone(&self) -> HttpFetch {
        HttpFetch {
            connect_timeout: self.connect_timeout,
            io_timeout: self.io_timeout,
            request_timeout: self.request_timeout,
            max_redirects: self.max_redirects,
            cross_host_redirects: self.cross_host_redirects,
            concurrency: self.concurrency,
            idle: None,
        }
    }
}

impl Default for HttpFetch {
    fn default() -> Self {
        HttpFetch {
            idle: None,
            connect_timeout: Some(Duration::from_secs(30)),
            io_timeout: Some(Duration::from_secs(120)),
            // A whole-request wall-clock ceiling. The per-read timeout alone
            // does not bound total time: a mirror that trickles the body one
            // byte just under each read timeout resets the clock indefinitely.
            // One hour per file sits far above any real Debian index or `.deb`
            // fetch — each is a separate request, not a whole bootstrap — while
            // turning an endless trickle into a bounded failure.
            request_timeout: Some(Duration::from_secs(3600)),
            max_redirects: 5,
            cross_host_redirects: false,
            // Four connections hide almost all of the per-request round trip
            // against one host without asking much of a volunteer mirror.
            concurrency: 4,
        }
    }
}

impl HttpFetch {
    /// A fetcher with the default timeouts and redirect limit.
    pub fn new() -> Self {
        HttpFetch::default()
    }

    /// Sets the connection and per-read timeouts. The defaults are 30 seconds
    /// to connect and two minutes for each read or write.
    ///
    /// A timeout of zero is no timeout, as zero is for the kernel's own socket
    /// timeouts: a wait that ended before it began could never succeed, so it
    /// is not a value anything asks for on purpose. Either step is still held
    /// to the [`request_timeout`](Self::request_timeout), which bounds every
    /// connection attempt and every read whether or not a timeout of its own
    /// does.
    pub fn timeouts(mut self, connect: Duration, io: Duration) -> Self {
        self.connect_timeout = (!connect.is_zero()).then_some(connect);
        self.io_timeout = (!io.is_zero()).then_some(io);
        self
    }

    /// Sets the whole-request deadline bounding the total time one fetch may
    /// take, or `None` to remove the bound. The default is one hour per file;
    /// raise it only to fetch an unusually large artifact over a slow link.
    ///
    /// One fetch means one call, whatever it takes to answer: a redirect chain,
    /// the retry a connection reused from an earlier fetch is allowed, and the
    /// walk over the addresses a host resolves to all come out of this budget
    /// rather than starting a fresh one. The one step of an `http://` fetch it
    /// cannot bound is the address resolution itself, which the platform's
    /// resolver answers on a timeout of its own.
    ///
    /// A `file://` fetch is held to it as well. Its open never waits on what
    /// holds the path, and the deadline is checked before the open and before
    /// each read of the file. A single read the filesystem itself holds up, as a
    /// stalled network filesystem can, is the one wait it cannot cut short.
    ///
    /// A timeout beyond what the clock can express removes the bound as well:
    /// there is no faithful deadline for one, and asking to wait that long is
    /// asking to wait.
    pub fn request_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Sets how many resources [`fetch_all`](Fetch::fetch_all) fetches at once
    /// (the default is 4, and 0 means 1).
    ///
    /// The ceiling is deliberately low. An archive mirror is usually somebody
    /// else's bandwidth and somebody else's connection table, and the win here
    /// is in overlapping latency rather than in saturating a link: four
    /// connections hide almost all of the per-request round trip, and more of
    /// them mostly asks a volunteer mirror for more.
    pub fn concurrency(mut self, at_once: usize) -> Self {
        self.concurrency = at_once.max(1);
        self
    }

    /// Allows a redirect to send the client to a different host.
    ///
    /// By default a redirect must stay on the same host. Authenticity comes
    /// from the archive signature, so a redirect can never substitute content;
    /// an unconstrained redirect host is nonetheless a blind, GET-only SSRF
    /// primitive, letting a hostile mirror steer the client's request at an
    /// arbitrary internal `http://` endpoint. Enable this only for a mirror
    /// that legitimately redirects to a separate CDN host.
    pub fn cross_host_redirects(mut self, allow: bool) -> Self {
        self.cross_host_redirects = allow;
        self
    }
}

impl Fetch for HttpFetch {
    fn fetch(
        &mut self,
        request: &FetchRequest<'_>,
        sink: &mut dyn Write,
    ) -> Result<(), FetchError> {
        let url = request.url();
        // The signed release states the length of every index, and the index
        // the length of every package, so most requests arrive with a ceiling
        // far below `MAX_BODY`. Where one does, it is what the body is held to:
        // a mirror that answers a request for a few megabytes with gigabytes is
        // not serving the resource that was asked for, and the digest check
        // that catches the substitution runs only after the bytes are spent.
        let cap = request.size().map_or(MAX_BODY, |size| size.min(MAX_BODY));
        // Bound the whole fetch rather than each request inside it: the
        // deadline covers the redirect chain and the one retry a reused
        // connection is allowed, so `request_timeout` is the ceiling its
        // documentation states rather than a per-attempt budget that a chain
        // multiplies by the hops it takes. A `file://` fetch is held to it too.
        //
        // A timeout the clock cannot express is a fetch without a deadline,
        // which is what a caller asking to wait some hundreds of billions of
        // years asked for; the addition would otherwise overflow and panic.
        let deadline = self
            .request_timeout
            .and_then(|timeout| Instant::now().checked_add(timeout));
        if let Some(path) = after_scheme(url, "file") {
            return fetch_file(url, path, sink, cap, deadline);
        }
        let mut current = url.to_string();
        for _ in 0..=self.max_redirects {
            match self.request(&current, sink, cap, deadline)? {
                Step::Done => return Ok(()),
                Step::Redirect(next) => current = next,
            }
        }
        // A chain that never arrives at a resource is this mirror's state, not
        // a URL the caller spelled wrong, so a walk over interchangeable
        // mirrors advances past it rather than failing outright.
        Err(FetchError::io(
            "following redirects",
            url,
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("more than {} redirects", self.max_redirects),
            ),
        ))
    }

    /// Fetches up to [`concurrency`](HttpFetch::concurrency) of the jobs at
    /// once, each on a connection of its own.
    ///
    /// A cold bootstrap is nearly all network: a few hundred small files from
    /// one host, each costing a round trip that nothing overlaps. Workers take
    /// the next job as they finish one, so a batch holding one large package
    /// and a hundred small ones does not wait on the large one.
    ///
    /// Each worker carries a fetcher of its own, cloned from this one, and so
    /// keeps its own connection open across the jobs it takes. This fetcher's
    /// own connection is not shared with them: one socket carrying two
    /// interleaved responses is not HTTP.
    ///
    /// A worker the host will not start a thread for is one fewer at once. The
    /// process's or the service's task limit (`RLIMIT_NPROC`, a cgroup's
    /// `pids.max`) refuses a thread with `EAGAIN`, and a batch is an
    /// optimization that has no business failing a run over it. The calling
    /// thread then takes jobs too, in the place of the workers that did not
    /// start, so a host that starts none still fetches every job, one at a
    /// time.
    fn fetch_all(&mut self, jobs: &mut [FetchJob<'_>]) -> Vec<Result<(), FetchError>> {
        let workers = self.concurrency.min(jobs.len());
        if workers <= 1 {
            return jobs
                .iter_mut()
                .map(|job| {
                    let (request, sink) = job.parts();
                    self.fetch(request, sink)
                })
                .collect();
        }

        // Each outcome is written by whichever worker took that job, so the
        // slots are handed out one per job and never shared.
        let mut outcomes: Vec<Option<Result<(), FetchError>>> =
            (0..jobs.len()).map(|_| None).collect();
        let queue = Mutex::new(
            jobs.iter_mut()
                .zip(outcomes.iter_mut())
                .collect::<Vec<_>>()
                .into_iter(),
        );

        thread::scope(|scope| {
            let mut started = 0;
            for _ in 0..workers {
                let queue = &queue;
                let mut fetcher = self.clone();
                let worker = thread::Builder::new()
                    .spawn_scoped(scope, move || take_jobs(&mut fetcher, queue));
                if worker.is_err() {
                    break;
                }
                started += 1;
            }
            if started < workers {
                take_jobs(self, &queue);
            }
        });

        outcomes
            .into_iter()
            .map(|outcome| outcome.expect("every job was taken by a worker"))
            .collect()
    }
}

/// Fetches the jobs `queue` holds with `fetcher` until none is left, recording
/// each outcome in the slot that came with its job.
///
/// What each worker of a batch runs, and the calling thread too when the host
/// would not start every worker.
fn take_jobs<'j, 'a: 'j, Q>(fetcher: &mut HttpFetch, queue: &Mutex<Q>)
where
    Q: Iterator<Item = (&'j mut FetchJob<'a>, &'j mut Option<Result<(), FetchError>>)>,
{
    loop {
        // The lock is held only long enough to take the next job, never across
        // a fetch.
        let next = queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .next();
        let Some((job, outcome)) = next else {
            return;
        };
        let (request, sink) = job.parts();
        *outcome = Some(fetcher.fetch(request, sink));
    }
}

/// The result of one request: the body was delivered, or a redirect target.
enum Step {
    Done,
    Redirect(String),
}

/// Where in an exchange a failure happened.
///
/// The distinction exists for one reason: a connection reused from a previous
/// request may have been closed by the peer while it was idle, and a peer says
/// nothing when it does. That failure is indistinguishable from a mirror that
/// closed mid-request, so a reused connection gets one fresh attempt -- but
/// only where nothing has reached the caller's sink yet, since a retry cannot
/// unwrite what was already delivered.
enum Exchange {
    /// The request was not answered, or was answered only by the `408` a
    /// closing connection sends: nothing has been written to the sink.
    BeforeBody(FetchError),
    /// The response had begun, so a retry would deliver a second copy of
    /// whatever the first attempt already wrote.
    AfterBody(FetchError),
}

impl Exchange {
    /// The failure itself, once where it happened has been acted on.
    fn into_error(self) -> FetchError {
        match self {
            Exchange::BeforeBody(err) | Exchange::AfterBody(err) => err,
        }
    }
}

impl HttpFetch {
    /// Performs one HTTP request, streaming a 2xx body to `sink` and refusing
    /// one that runs past `cap` bytes.
    ///
    /// Reuses the connection the last request left open where it goes to the
    /// same host and port, and where nothing has arrived on it since
    /// ([`Kept::is_quiet`]). A peer is free to close an idle connection at any
    /// time, and the close may be on its way as the request goes out, so a
    /// reused connection that fails before the body has begun is retried once
    /// on a fresh one -- which is what makes reuse safe, since that failure is
    /// indistinguishable from a peer that closed while the request was in
    /// flight. A peer that says so, with a `408` sent as it closes, is retried
    /// the same way.
    fn request(
        &mut self,
        url: &str,
        sink: &mut dyn Write,
        cap: u64,
        deadline: Option<Instant>,
    ) -> Result<Step, FetchError> {
        let parsed = parse_http_url(url).map_err(|reason| FetchError::url(url, reason))?;

        let kept = self
            .idle
            .take()
            .filter(|kept| kept.host.eq_ignore_ascii_case(&parsed.host) && kept.port == parsed.port)
            .filter(Kept::is_quiet);
        let reused = kept.is_some();
        match self.exchange(url, &parsed, kept, sink, cap, deadline) {
            Err(Exchange::BeforeBody(_)) if reused => self
                .exchange(url, &parsed, None, sink, cap, deadline)
                .map_err(Exchange::into_error),
            outcome => outcome.map_err(Exchange::into_error),
        }
    }

    /// One request-and-response over `kept`, or over a fresh connection where
    /// there is none to reuse.
    fn exchange(
        &mut self,
        url: &str,
        parsed: &HttpUrl,
        kept: Option<Kept>,
        sink: &mut dyn Write,
        cap: u64,
        deadline: Option<Instant>,
    ) -> Result<Step, Exchange> {
        let io = |op: &'static str| FetchError::at(op, url);

        let mut reader = match kept {
            Some(mut kept) => {
                // The deadline is this fetch's, not the one the connection was
                // opened under, and the timeout is this fetcher's as it stands.
                let held = kept.reader.get_mut();
                held.deadline = deadline;
                held.io_timeout = self.io_timeout;
                kept.reader
            }
            None => {
                // The deadline bounds the whole fetch, so it is checked before
                // the work rather than only once bytes are moving. Address
                // resolution is the one step inside it that cannot be bounded
                // here: `to_socket_addrs` uses the platform's resolver, which
                // takes no deadline of its own and answers on its own timeout.
                if expired(deadline) {
                    return Err(Exchange::BeforeBody(deadline_elapsed(
                        "resolving the address",
                        url,
                    )));
                }
                let addrs = (parsed.host.as_str(), parsed.port)
                    .to_socket_addrs()
                    .map_err(io("resolving the address"))
                    .map_err(Exchange::BeforeBody)?;
                let stream = self
                    .connect(url, addrs, deadline)
                    .map_err(Exchange::BeforeBody)?;
                BufReader::new(DeadlineReader {
                    inner: stream,
                    deadline,
                    io_timeout: self.io_timeout,
                })
            }
        };
        // Each read sets its own timeout; the request's write is the one write.
        step_timeout(self.io_timeout, deadline)
            .and_then(|timeout| reader.get_ref().inner.set_write_timeout(timeout))
            .map_err(io("sending the request"))
            .map_err(Exchange::BeforeBody)?;

        let host_header = if parsed.port == 80 {
            parsed.authority_host().into_owned()
        } else {
            format!("{}:{}", parsed.authority_host(), parsed.port)
        };
        // No `Connection:` header at all, which is HTTP/1.1's own default of
        // keeping the connection open. A peer that will not is required to say
        // so, and `Headers::close` is what reads that back.
        //
        // `Accept-Encoding: identity` asks for the resource's own bytes, which
        // are what its digest is computed over. A server or a CDN left to its
        // own defaults may compress a response on the way out, and a body
        // compressed on the fly is a different sequence of bytes from the
        // resource however faithfully it decodes. A response that applies a
        // content coding regardless is refused below.
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: ferroday-cage\r\n\
             Accept: */*\r\nAccept-Encoding: identity\r\n\r\n",
            parsed.path,
        );
        (&reader.get_ref().inner)
            .write_all(request.as_bytes())
            .map_err(io("sending the request"))
            .map_err(Exchange::BeforeBody)?;

        let mut status = read_status(&mut reader)
            .map_err(io("reading the response"))
            .map_err(Exchange::BeforeBody)?;
        let mut headers = read_headers(&mut reader)
            .map_err(io("reading the response"))
            .map_err(Exchange::BeforeBody)?;

        // An interim response is not the answer to the request. RFC 9110
        // section 15.2 requires a client to read past one it never asked for,
        // which a server may send at any time — `103 Early Hints` is the one in
        // use — and a client that took the first status line for the final one
        // reports the hint as a status failure. An interim response ends at its
        // own blank line and carries no body, so reading the next status and
        // headers is the whole of skipping it.
        //
        // `101` is not interim in that sense: it says the connection has left
        // HTTP/1.1 for a protocol nothing here asked for, so it falls through
        // to the unexpected statuses below rather than being read past.
        let mut interim = 0;
        while (100..=199).contains(&status.code) && status.code != 101 {
            interim += 1;
            if interim > MAX_INTERIM_RESPONSES {
                return Err(Exchange::BeforeBody(FetchError::io(
                    "reading the response",
                    url,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("more than {MAX_INTERIM_RESPONSES} interim responses"),
                    ),
                )));
            }
            status = read_status(&mut reader)
                .map_err(io("reading the response"))
                .map_err(Exchange::BeforeBody)?;
            headers = read_headers(&mut reader)
                .map_err(io("reading the response"))
                .map_err(Exchange::BeforeBody)?;
        }

        // Whether the connection can serve another request. A response with no
        // definite framing ends at end of stream, so there is nothing after it
        // to read; a peer that said `Connection: close` is about to close; and
        // a peer speaking anything older than HTTP/1.1 promised nothing either
        // way, since a persistent connection is 1.1's own default and nothing
        // earlier's. `Connection: close` is how 1.1 departs from that default,
        // so its absence from a 1.0 response says nothing at all.
        let framed = headers.chunked || headers.content_length.is_some();
        let persistent = framed && !headers.close && status.version >= (1, 1);
        let mut keep = |reader| {
            if persistent {
                self.idle = Some(Kept {
                    host: parsed.host.clone(),
                    port: parsed.port,
                    reader,
                });
            }
        };

        match status.code {
            // A content coding this client asked not to receive and does not
            // decode: the body is not the resource's own bytes, and handed on
            // it would fail the digest check above this layer as a corrupt
            // resource, which no other mirror is asked about. It is this
            // mirror's answer instead, a transport failure a walk advances
            // past. The coding is the server's string, named with `{:?}` as
            // every server-supplied string in an error is.
            200 if headers.content_coding.is_some() => {
                let coding = headers.content_coding.take().unwrap_or_default();
                if persistent && set_aside(&mut reader, status.code, &headers) {
                    keep(reader);
                }
                return Err(Exchange::AfterBody(FetchError::io(
                    "reading the response",
                    url,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "the response applied the content coding {coding:?}, which this \
                             client asked not to receive and does not decode"
                        ),
                    ),
                )));
            }
            200 => {}
            301 | 302 | 303 | 307 | 308 => {
                let location = headers
                    .location
                    .clone()
                    .ok_or_else(|| FetchError::status(url, status.code))
                    .map_err(Exchange::AfterBody)?;
                // Its page is not held to the resource's cap: a request for a
                // signed index of a few hundred bytes would otherwise be failed
                // by the mirror's own redirect page. One past even the cap
                // `set_aside` holds it to costs the connection and nothing
                // more, and the redirect is still followed.
                if persistent && set_aside(&mut reader, status.code, &headers) {
                    keep(reader);
                }
                let next = resolve_redirect(url, &location);
                self.check_redirect(url, &next)
                    .map_err(Exchange::AfterBody)?;
                return Ok(Step::Redirect(next));
            }
            // A server closing a connection it held idle may first send a
            // `408 Request Timeout` nobody asked for (RFC 9110 section
            // 15.5.9), and a request sent down that connection reads it as its
            // answer. It says the connection went stale rather than anything
            // about the resource, and nothing has reached the sink, so it is
            // the failure a reused connection is retried for.
            408 => {
                return Err(Exchange::BeforeBody(FetchError::status(url, 408)));
            }
            // `101` says the connection has left HTTP/1.1, so nothing more is
            // asked of it.
            101 => {
                return Err(Exchange::AfterBody(FetchError::status(url, 101)));
            }
            // A refusal's page is read off as a redirect's is. A missing
            // resource is the refusal a layer answers by asking the same host
            // for another spelling of it, a by-hash path or another
            // compression, so it is the common one to keep a connection for.
            other => {
                if persistent && set_aside(&mut reader, other, &headers) {
                    keep(reader);
                }
                return Err(Exchange::AfterBody(match other {
                    404 => FetchError::not_found(url),
                    other => FetchError::status(url, other),
                }));
            }
        }

        // Every body path streams through a writer capped at what this resource
        // may weigh — the signed length where one is stated, `MAX_BODY`
        // otherwise — so a hostile mirror cannot drive unbounded buffering by
        // announcing a huge framing or never closing the connection.
        read_body(&mut reader, &headers, sink, cap)
            .map_err(io("reading the body"))
            .map_err(Exchange::AfterBody)?;
        keep(reader);
        Ok(Step::Done)
    }

    /// Connects to the first of `addrs` that accepts, in resolver order.
    ///
    /// A CDN-fronted mirror resolves to several A and AAAA records, and a host
    /// whose IPv6 egress is broken — a common CI and container condition — can
    /// reach only some of them. Trying each address in turn, and reporting the
    /// last failure only once none is left, keeps a bootstrap working there
    /// instead of making it depend on the order the resolver returned. The
    /// connect timeout applies to each attempt, as it does for every client
    /// that walks a resolved address list.
    ///
    /// The walk is held to the fetch's deadline as well, and that is what stops
    /// the two bounds from multiplying: eight black-holed addresses at the
    /// default connect timeout would otherwise wait eight times it, whatever
    /// ceiling the caller set on the fetch as a whole. Each attempt gets
    /// whichever of the two is nearer, and a deadline already reached ends the
    /// walk rather than starting an attempt that cannot finish inside it.
    fn connect(
        &self,
        url: &str,
        addrs: impl Iterator<Item = SocketAddr>,
        deadline: Option<Instant>,
    ) -> Result<TcpStream, FetchError> {
        let mut last = None;
        for addr in addrs {
            let timeout = step_timeout(self.connect_timeout, deadline)
                .map_err(FetchError::at("connecting", url))?;
            let attempt = match timeout {
                Some(timeout) => TcpStream::connect_timeout(&addr, timeout),
                None => TcpStream::connect(addr),
            };
            match attempt {
                Ok(stream) => return Ok(stream),
                Err(source) => last = Some(source),
            }
        }
        Err(match last {
            Some(source) => FetchError::io("connecting", url, source),
            None => FetchError::url(url, "the host resolved to no addresses"),
        })
    }

    /// Refuses a redirect this client will not follow: one to a URL it cannot
    /// fetch, and, unless cross-host redirects are allowed, one that leaves the
    /// host *and port* of the URL it came from. The second closes the blind,
    /// GET-only SSRF an unconstrained redirect target would otherwise allow —
    /// including the port scan a same-host, different-port redirect amounts to.
    ///
    /// Either refusal is carried as a transport failure, for the reason a
    /// redirect chain that never arrives is: where a mirror sends a request is
    /// that mirror's own arrangement rather than a URL the caller spelled
    /// wrong, so a walk over interchangeable mirrors asks the next one. One
    /// mirror redirecting to `https://`, or to a CDN, would otherwise abort the
    /// whole walk. The target is judged here rather than by the request that
    /// would follow it, which would report it as a URL the caller spelled.
    ///
    /// A refusal names `from`, the URL that was fetched, since the target never
    /// was. The target is the mirror's own string, and anyone on a plain-HTTP
    /// path can write it, so it is named the way every string a server supplies
    /// is named in an error: rendered with `{:?}`, which writes a control
    /// character as an escape rather than handing it to the terminal the error
    /// is printed on. An escape sequence there could rewrite the screen or set
    /// the clipboard.
    fn check_redirect(&self, from: &str, to: &str) -> Result<(), FetchError> {
        let refuse = |reason: String| {
            FetchError::io(
                "following a redirect",
                from,
                io::Error::new(io::ErrorKind::InvalidData, reason),
            )
        };
        if after_scheme(to, "http").is_none() {
            return Err(refuse(format!(
                "the redirect leads to {to:?}, and a redirect is followed only to another \
                 http:// URL; {TLS_REMEDY}"
            )));
        }
        let to_url = parse_http_url(to).map_err(|reason| {
            refuse(format!(
                "the redirect target {to:?} cannot be fetched: {reason}"
            ))
        })?;
        if self.cross_host_redirects {
            return Ok(());
        }
        let Ok(from_url) = parse_http_url(from) else {
            // Not reached: `from` is the URL the request was just made to.
            return Ok(());
        };
        if from_url.host.eq_ignore_ascii_case(&to_url.host) && from_url.port == to_url.port {
            Ok(())
        } else {
            Err(refuse(format!(
                "the redirect to {to:?} leaves for a different host ({}:{}) than {}:{}; enable \
                 cross-host redirects to follow it",
                to_url.host, to_url.port, from_url.host, from_url.port
            )))
        }
    }
}

/// The `file://` URL naming a local path — the URL form of a repository that
/// lives on this machine.
///
/// This is the construction side of what this module's own fetcher reads back,
/// and the two are stated together so a change to either is made against the
/// other.
/// A relative path is made absolute against the current directory, since a
/// `file://` URL has no way to carry one: the authority is the machine and what
/// follows it is a path from the root. The path need not exist, so the URL for
/// a repository is available before it is written.
///
/// Every byte outside the letters, the digits, `-`, `.`, `_`, `~`, and the
/// separator is written as a percent escape. A path holding a space, a newline,
/// or a byte that is not UTF-8 is therefore still one URL, and one word of the
/// apt source line a Debian root names its repository by; this module's
/// fetcher and apt both decode the escapes back into the path.
///
/// A caller reaches this for any repository that lives on this machine —
/// a Debian pool, which answers for itself through `Pool::mirror_url`, or an
/// apk repository assembled some other way; the result goes to the mirror
/// setting of whichever repository builder is being configured.
///
/// # Errors
///
/// Returns [`FetchError::Io`] when the current directory cannot be read to
/// make a relative path absolute. The failure is the transport's because the
/// locator is: a path that cannot be named is a resource that cannot be
/// addressed, whichever layer wanted to address it.
pub fn file_url(path: &Path) -> Result<String, FetchError> {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt as _;

    let absolute = std::path::absolute(path).map_err(|source| {
        FetchError::io(
            "resolving a path for its file:// URL",
            path.display().to_string(),
            source,
        )
    })?;
    let mut escaped = String::with_capacity(absolute.as_os_str().len());
    for &byte in absolute.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            escaped.push(char::from(byte));
        } else {
            // Writing to a `String` cannot fail.
            let _ = write!(escaped, "%{byte:02X}");
        }
    }
    Ok(format!("file://{escaped}"))
}

/// Reads a local file for a `file://` URL, refusing one that runs past `cap`
/// bytes, and holding the open and every read to the fetch's `deadline`.
fn fetch_file(
    url: &str,
    rest: &str,
    sink: &mut dyn Write,
    cap: u64,
    deadline: Option<Instant>,
) -> Result<(), FetchError> {
    let path = decode_file_path(url, local_file_path(url, rest)?)?;
    if expired(deadline) {
        return Err(deadline_elapsed("opening the file", url));
    }
    let file = open_local_file(&path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            FetchError::not_found(url)
        } else {
            FetchError::io("opening the file", url, source)
        }
    })?;
    let mut sink = super::LimitedWriter::new(sink, cap);
    io::copy(&mut LocalReader { file, deadline }, &mut sink)
        .map_err(FetchError::at("reading the file", url))?;
    Ok(())
}

/// Opens the regular file at `path` for a `file://` fetch, without waiting on
/// anything else that holds the path.
///
/// A local mirror is a tree an `rsync` from an upstream fills, and nothing stops
/// that upstream from leaving a named pipe where a file belongs. An ordinary open
/// of one waits until something opens its other end, and no deadline reaches a
/// wait inside `open`. So the open does not wait (`O_NONBLOCK`, with `O_NOCTTY`
/// keeping a terminal from becoming the caller's), and the descriptor is then
/// held to being a regular file. A pipe, a directory, a device, or a socket is
/// refused. `O_NONBLOCK` is cleared again once the descriptor is known to be a
/// regular file, as [`Rooted`](super::rooted::Rooted) clears it, so a filesystem
/// that does not ignore it on a file reads normally.
///
/// This is a second answer beside [`cache::open_entry`](super::cache::open_entry),
/// which refuses a symbolic link at the final component as well. A URL's path
/// is resolved as a server resolves it, links and all, and a local mirror is
/// entitled to hold a link where a file is served: a suite named by its
/// codename and by its alias, or a file shared between two of its paths. What
/// is held here is the descriptor the path reached, which is what decides
/// whether the read can wait.
fn open_local_file(path: &Path) -> io::Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path names something other than a regular file",
        ));
    }
    rustix::fs::fcntl_setfl(&fd, rustix::fs::fcntl_getfl(&fd)? - OFlags::NONBLOCK)?;
    Ok(File::from(fd))
}

/// A local file's reader, holding each read to the fetch's deadline.
///
/// The counterpart of [`DeadlineReader`] for a `file://` fetch. A read of a
/// regular file cannot be given a timeout, so the deadline is checked before
/// each one, and a fetch that reaches it fails at the next read rather than
/// copying on to the end of the file.
struct LocalReader {
    file: File,
    deadline: Option<Instant>,
}

impl Read for LocalReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if expired(self.deadline) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, DEADLINE_ELAPSED));
        }
        self.file.read(buf)
    }
}

/// The local path a `file://` URL's path spells, its percent escapes decoded.
///
/// [`file_url`] escapes every byte outside a small safe set, and this reads such
/// a path back. A component holding an escape must decode to an
/// [ordinary component](crate::path::is_ordinary_component): an escape may
/// spell any byte of a name, but not a separator the written URL does not show,
/// a NUL that would end the path, or a whole `.` or `..` that would step through
/// the tree where the written URL names an entry. Each of those is refused
/// rather than decoded, so decoding never lets a URL reach a path its written
/// form does not. A component written without an escape is taken as written.
///
/// A layer joins an index-supplied name onto a `file://` mirror as the index
/// spells it, so the name is decoded once here, as an HTTP server decodes the
/// same name in a request line. The refusal above is what keeps an escape in
/// such a name from reaching anything its written form does not.
fn decode_file_path(url: &str, path: &str) -> Result<std::path::PathBuf, FetchError> {
    use std::os::unix::ffi::OsStringExt as _;

    let refuse = |reason: &str| FetchError::url(url, reason);
    let mut decoded = Vec::with_capacity(path.len());
    for (index, component) in path.split('/').enumerate() {
        if index > 0 {
            decoded.push(b'/');
        }
        let name = super::fetch::percent_decode(component.as_bytes())
            .ok_or_else(|| refuse("the path carries a malformed percent escape"))?;
        if name != component.as_bytes() && !crate::path::is_ordinary_component(&name) {
            return Err(refuse(
                "a percent escape spells a separator, a NUL, or a `.` or `..` component, which \
                 would change the path rather than name an entry in it",
            ));
        }
        decoded.extend_from_slice(&name);
    }
    Ok(std::path::PathBuf::from(std::ffi::OsString::from_vec(
        decoded,
    )))
}

/// The local path a `file://` URL names, refusing one that names another
/// machine.
///
/// `rest` is the URL with `file://` already stripped, so it is an authority
/// followed by the path. RFC 8089 gives the authority two spellings for the
/// machine the URL is read on — empty, as in `file:///srv/pool`, and
/// `localhost`, as in `file://localhost/srv/pool` — and anything else names a
/// different host.
///
/// This library has no way to read a file from another machine, so such a URL is
/// refused rather than reinterpreted. Without the check the authority stays on
/// the front of the string and `File::open` resolves what is left relative to
/// the process's current directory, so `file://otherhost/srv/pool` would quietly
/// read `./otherhost/srv/pool` — a different file, on this machine, reported as
/// though the URL had been honoured.
///
/// The authority is split at the first `/` rather than matched by prefix, so
/// `file://localhostile/x` is the remote host `localhostile` and not the
/// relative path `ile/x`.
fn local_file_path<'a>(url: &str, rest: &'a str) -> Result<&'a str, FetchError> {
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        // No separator at all: the whole of it is the authority, and the URL
        // names no path.
        None => (rest, ""),
    };
    if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
        return Err(FetchError::url(
            url,
            format!(
                "the authority {authority:?} names another host, and a file:// URL this library \
                 reads names a path on this one",
            ),
        ));
    }
    if path.is_empty() {
        return Err(FetchError::url(url, "the URL names no path"));
    }
    Ok(path)
}

/// Reads `bytes` as the responses a server sends down one connection, for a
/// fuzz target: none may panic, deliver more than the cap on its body, or
/// redirect to a URL whose path the next request would name otherwise than it
/// is written.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(bytes: &[u8]) {
    const CAP: u64 = 4096;
    let mut reader = bytes;
    while let Ok(status) = read_status(&mut reader) {
        let Ok(headers) = read_headers(&mut reader) else {
            return;
        };
        if let Some(location) = &headers.location {
            for base in ["http://mirror.example/a/b/c?d", "http://[::1]:8080"] {
                let Ok(target) = parse_http_url(&resolve_redirect(base, location)) else {
                    continue;
                };
                let (path, _) = split_query(&target.path);
                assert!(path.starts_with('/') && !target.path.contains('#'));
                assert!(
                    !["/./", "/../"]
                        .iter()
                        .any(|dots| format!("{path}/").contains(dots)),
                    "{location:?} leads to {path:?}",
                );
                assert!(!target.host.is_empty() && target.port != 0);
            }
        }
        let mut body = Vec::new();
        let _ = read_body(&mut { reader }, &headers, &mut body, CAP);
        assert!(body.len() as u64 <= CAP);
        if !set_aside(&mut reader, status.code, &headers) {
            return;
        }
    }
}

#[cfg(test)]
mod tests;
