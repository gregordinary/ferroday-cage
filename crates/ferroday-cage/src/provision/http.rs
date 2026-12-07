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

use std::borrow::Cow;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{FileType, Mode, OFlags};

use super::fetch::{Fetch, FetchError, FetchJob, FetchRequest};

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

/// How much of a response's own body is read off, where the response is a
/// redirect or a refusal rather than the resource, so the connection can serve
/// the next request. Nothing here reads it, so the only question the number
/// answers is how large a page is worth keeping a connection for; a redirect
/// or error page is a few hundred bytes of HTML and this is far above any of
/// them.
const MAX_SET_ASIDE_BODY: u64 = 64 * 1024;

/// The ceiling on a single framing line — the status line, a header line, or a
/// chunk-size line. Real ones are a few hundred bytes at most; a larger one is
/// a hostile or broken mirror, not a legitimate response. Bounding each line
/// keeps a mirror from driving unbounded buffering with one enormous line,
/// which the body cap alone does not cover.
const MAX_LINE: usize = 16 * 1024;

/// The most lines a field section is read for, the blank line that ends it
/// included, so at most 255 field lines. Bounds a slowloris mirror that
/// dribbles endless headers within the per-read timeout.
const MAX_HEADERS: usize = 256;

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

/// A parsed `http://` URL.
struct HttpUrl {
    /// The host as it is resolved and compared: a DNS name, an IPv4 literal,
    /// or an IPv6 literal with its URL brackets removed.
    host: String,
    port: u16,
    /// The path and query, as the request line names them.
    path: String,
}

impl HttpUrl {
    /// The host as a URL and a `Host:` header spell it: an IPv6 literal
    /// re-bracketed, anything else unchanged.
    ///
    /// The brackets are URL syntax, present to keep the literal's colons from
    /// reading as a port separator, so they belong wherever the authority is
    /// written out and nowhere else.
    fn authority_host(&self) -> Cow<'_, str> {
        if self.host.contains(':') {
            Cow::Owned(format!("[{}]", self.host))
        } else {
            Cow::Borrowed(&self.host)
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

/// The scheme a URL reference begins with, or `None` for a relative one (RFC
/// 3986 section 4.1): what stands before its first `:`, where that is the
/// spelling of a scheme and no `/`, `?` or `#` comes before it.
///
/// A second answer beside [`scheme_of`](super::fetch::scheme_of), which asks
/// what scheme a URL names and takes one only with the `://` every URL this
/// crate fetches has. A reference is another grammar: `mailto:x` is a URL of
/// another scheme, and not a path on the server that sent it.
fn reference_scheme(reference: &str) -> Option<&str> {
    let end = reference.find([':', '/', '?', '#'])?;
    let (scheme, rest) = reference.split_at(end);
    (rest.starts_with(':') && super::fetch::is_scheme(scheme)).then_some(scheme)
}

/// `url` without its fragment, which names a place in the resource for whoever
/// reads it and is no part of what a server is asked for (RFC 9110 section
/// 7.1).
fn without_fragment(url: &str) -> &str {
    url.split_once('#').map_or(url, |(url, _)| url)
}

/// Resolves a redirect `location` against the `base` URL it was returned for,
/// as RFC 3986 section 5.2 resolves a reference.
///
/// A reference naming a scheme is a URL of its own, and a scheme other than
/// `http` is then refused by [`HttpFetch::check_redirect`], so a redirect cannot
/// escape to `file://`. A network-path reference (`//host/x`) carries an
/// authority of its own and inherits only the scheme. Any other resolves against
/// the base's `http://host[:port]`: an absolute path (`/x`) replaces the base's
/// path, a relative one (`x`) replaces what follows its last `/`, and a query
/// alone (`?x`) replaces its query. The `.` and `..` segments of the result's
/// path are resolved, as a server asked for them as they stand need not. A
/// fragment is dropped.
///
/// This resolves the target only; the same-host redirect policy is applied
/// separately by [`HttpFetch::check_redirect`], and a redirected response is
/// still checked against the signed digest, so a redirect can never substitute
/// content.
fn resolve_redirect(base: &str, location: &str) -> String {
    let reference = without_fragment(location);
    // What follows the `//` of a reference with an authority of its own.
    let hierarchy = match reference_scheme(reference) {
        Some(_) => match after_scheme(reference, "http") {
            Some(rest) => Some(rest),
            None => return reference.to_string(),
        },
        None => reference.strip_prefix("//"),
    };
    if let Some(rest) = hierarchy {
        let (authority, path) = split_authority(rest);
        return format!("http://{authority}{}", without_dot_segments(path));
    }
    let Ok(parsed) = parse_http_url(base) else {
        return reference.to_string();
    };
    let origin = if parsed.port == 80 {
        format!("http://{}", parsed.authority_host())
    } else {
        format!("http://{}:{}", parsed.authority_host(), parsed.port)
    };
    let (base_path, base_query) = split_query(&parsed.path);
    let (path, query) = split_query(reference);
    if path.is_empty() {
        let query = if query.is_empty() { base_query } else { query };
        return format!("{origin}{base_path}{query}");
    }
    let dir = match base_path.rfind('/') {
        Some(slash) if !path.starts_with('/') => &base_path[..=slash],
        _ => "",
    };
    format!(
        "{origin}{}",
        without_dot_segments(&format!("{dir}{path}{query}"))
    )
}

/// The path of a URL or a reference, and its query with the `?` that begins
/// it, empty where there is none.
fn split_query(path: &str) -> (&str, &str) {
    path.split_at(path.find('?').unwrap_or(path.len()))
}

/// The authority that `rest`, a URL past its `scheme://`, begins with, and the
/// path and query after it.
fn split_authority(rest: &str) -> (&str, &str) {
    rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()))
}

/// The absolute path and query `target`, the path's `.` and `..` segments
/// resolved (RFC 3986 section 5.2.4). A `..` at the top stays there.
fn without_dot_segments(target: &str) -> String {
    let (path, query) = split_query(target);
    let mut kept: Vec<&str> = Vec::new();
    let mut segments = path.split('/').skip(1).peekable();
    while let Some(segment) = segments.next() {
        match segment {
            "." | ".." => {
                if segment == ".." {
                    kept.pop();
                }
                // A path ending in one of them names a directory.
                if segments.peek().is_none() {
                    kept.push("");
                }
            }
            segment => kept.push(segment),
        }
    }
    let mut resolved = String::new();
    for segment in kept {
        resolved.push('/');
        resolved.push_str(segment);
    }
    resolved.push_str(query);
    resolved
}

/// What follows `scheme` and its `://` in `url`, where `url` names that
/// scheme as [`scheme_of`](super::fetch::scheme_of) reads one, compared
/// case-insensitively.
///
/// Only the scheme is case-insensitive; the rest of the URL is returned exactly
/// as written, since a path is not.
fn after_scheme<'u>(url: &'u str, scheme: &str) -> Option<&'u str> {
    let named = super::fetch::scheme_of(url)?;
    named
        .eq_ignore_ascii_case(scheme)
        .then(|| &url[named.len() + "://".len()..])
}

/// Parses an `http://host[:port][/path][?query]` URL, or answers why it is not
/// one this client fetches. A fragment is left out: a request does not carry
/// one.
///
/// The scheme is matched case-insensitively, as RFC 3986 §3.1 requires and as
/// [`scheme_of`](super::fetch::scheme_of) documents. A literal comparison would
/// let `HTTP://` be a URL one check in this crate accepts and another refuses,
/// with the second refusing it for the wrong reason.
///
/// A URL carrying anything outside printable ASCII is refused whole, and that
/// refusal is this client's request-line boundary. [`request`](HttpFetch::request)
/// interpolates the parsed path verbatim into `GET <path> HTTP/1.1`, and every
/// other URL this crate composes has already passed a check of its own —
/// `coordinate::check` for a layer's own coordinates, `is_safe_pool_path` for a
/// pool path, `Algorithm::is_hex` for a digest. `coordinate::check` holds a
/// coordinate to a subset of what this accepts, so a value it accepts reaches
/// the server as it was written. A redirect `Location` has passed none: it is
/// a hostile mirror's string, and one holding a CR or an LF would otherwise
/// write headers of its own into the follow-up request. Refusing here covers
/// the whole URL rather than the path alone, since the host reaches the
/// request line too, through the `Host:` header.
fn parse_http_url(url: &str) -> Result<HttpUrl, String> {
    let bad = |reason: &str| reason.to_string();
    if !url.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(bad(
            "the URL carries a space, a control character, or a character outside ASCII, none \
             of which a request line can hold as written",
        ));
    }
    let rest = after_scheme(without_fragment(url), "http")
        .ok_or_else(|| format!("this fetcher speaks only http:// and file://; {TLS_REMEDY}"))?;
    let (authority, path) = split_authority(rest);
    // The request line names a path however the URL does: an empty one is the
    // root, before a query as at the end.
    let path = match path.strip_prefix('/') {
        Some(_) => path.to_string(),
        None => format!("/{path}"),
    };
    // An authority that ends in `:` names no port (RFC 3986 section 3.2.3), and
    // port zero is none a connection is made to.
    let port = |port: &str| match port {
        "" => Ok(80),
        port => match super::number::digits(port) {
            Some(0) => Err(bad("the port is zero")),
            Some(port) => Ok(port),
            None => Err(bad("the port is not a number")),
        },
    };
    // An IPv6 literal is bracketed precisely so its colons cannot be read as
    // the port separator, so it is split off before the port is looked for. The
    // brackets are stripped here: they are URL syntax, and the host is carried
    // in the form that resolves and compares.
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (literal, after) = rest
            .split_once(']')
            .ok_or_else(|| bad("the bracketed host literal is unterminated"))?;
        let port = match after.strip_prefix(':') {
            Some(stated) => port(stated)?,
            None if after.is_empty() => 80,
            None => return Err(bad("the bracketed host is followed by junk")),
        };
        if literal.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad("the bracketed host is not an IPv6 literal"));
        }
        (literal.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, stated)) => (host.to_string(), port(stated)?),
            None => (authority.to_string(), 80),
        }
    };
    if host.is_empty() {
        return Err(bad("the host is empty"));
    }
    Ok(HttpUrl { host, port, path })
}

/// The response headers this client acts on.
#[derive(Debug, Default)]
struct Headers {
    content_length: Option<u64>,
    chunked: bool,
    location: Option<String>,
    /// The first content coding the response applied other than `identity`,
    /// as the server spelled it, where it applied one.
    content_coding: Option<String>,
    /// Whether the peer said it will close the connection after this response.
    ///
    /// HTTP/1.1 keeps a connection open unless a response says otherwise, so
    /// this is what decides whether the connection can be held for the next
    /// request.
    close: bool,
}

/// Reads one line through its newline into `line`, capping its length at
/// [`MAX_LINE`]. Returns the bytes read, zero at end of stream. A line over the
/// cap is a hostile or broken mirror, refused rather than buffered.
///
/// A byte that is not UTF-8 is read as U+FFFD rather than refused. RFC 9110
/// permits such bytes, obs-text, in a field's value and in a status line's
/// reason phrase, and treats the value as opaque. No field this client acts on
/// can hold one and still be read as a value it acts on: a number or a coding
/// with U+FFFD in it is refused as malformed, a `Location` holding one is a URL
/// no request line can carry, and `Connection` matches `close` alone.
fn read_line_limited<R: BufRead>(reader: &mut R, line: &mut String) -> io::Result<usize> {
    // Reading one byte past the cap distinguishes a line exactly at the cap
    // from one that overruns it.
    let mut bytes = Vec::new();
    let read = reader
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', &mut bytes)?;
    if bytes.len() > MAX_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a response line exceeded the length cap",
        ));
    }
    line.push_str(&String::from_utf8_lossy(&bytes));
    Ok(read)
}

/// Reads one line of a response's head or of a trailer section, without its
/// line terminator. `part` names what it is read from, in a failure.
///
/// The terminator is CRLF, or a bare LF, which RFC 9112 section 2.2 has a
/// recipient take for one and a script that writes its own head sends. Nothing
/// else is taken off the line. Whitespace a line ends with is the line's, and a
/// line of nothing but whitespace is not the blank line that ends a section.
///
/// A CR or a NUL anywhere else in the line is refused, as RFC 9110 section 5.5
/// has it: two readers that disagree on whether a CR ends the line disagree on
/// where the head ends, and so on where the next response begins.
fn read_head_line<R: BufRead>(reader: &mut R, part: &str) -> io::Result<String> {
    let mut line = String::new();
    read_line_limited(reader, &mut line)?;
    let Some(text) = line.strip_suffix('\n') else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("the response ended inside the {part}"),
        ));
    };
    let text = text.strip_suffix('\r').unwrap_or(text);
    if text.contains(['\r', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the {part} holds a bare CR or a NUL"),
        ));
    }
    line.truncate(text.len());
    Ok(line)
}

/// The whitespace a field line may hold around its value, RFC 9110's `OWS`,
/// and nothing a Unicode reading of whitespace adds to it.
const OWS: [char; 2] = [' ', '\t'];

/// Whether `name` is a field name: a non-empty token (RFC 9110 section 5.6.2).
fn is_field_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// The members of a comma-separated list a field's value holds, empty ones left
/// out (RFC 9110 section 5.6.1.2).
fn tokens(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(|member| member.trim_matches(OWS))
        .filter(|member| !member.is_empty())
}

/// A response's status line.
#[derive(Debug, PartialEq, Eq)]
struct Status {
    /// Major and minor, as `HTTP/<major>.<minor>` spells them.
    version: (u8, u8),
    code: u16,
}

/// Reads and parses the status line.
///
/// The version token is parsed, not merely skipped over. Reading the second
/// word of any line that happens to parse as a number would take a mail or SSH
/// server's greeting for a response — the digest chain makes that harmless, but
/// a mirror URL pointed at the wrong port then fails somewhere further on
/// instead of saying what it found. The version itself is acted on in one
/// place: whether the connection can be held for another request. The code is
/// three digits and nothing else, since whether a body follows turns on it.
fn read_status<R: BufRead>(reader: &mut R) -> io::Result<Status> {
    let line = read_head_line(reader, "status line")?;
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed status line");
    let mut words = line.split_whitespace();
    let version = words.next().and_then(parse_version).ok_or_else(malformed)?;
    let code = words
        .next()
        .filter(|code| code.len() == 3)
        .and_then(super::number::digits)
        .ok_or_else(malformed)?;
    Ok(Status { version, code })
}

/// Parses an `HTTP/<major>.<minor>` version token, which RFC 9112 spells with
/// exactly one digit on each side of the dot.
fn parse_version(token: &str) -> Option<(u8, u8)> {
    // Split as bytes: the token is arbitrary input, and slicing a `str` at a
    // fixed index would panic where that index is not a character boundary.
    let (name, version) = token.as_bytes().split_at_checked(5)?;
    if !name.eq_ignore_ascii_case(b"HTTP/") {
        return None;
    }
    match version {
        [major, b'.', minor] if major.is_ascii_digit() && minor.is_ascii_digit() => {
            Some((major - b'0', minor - b'0'))
        }
        _ => None,
    }
}

/// Reads a field section, handing each field's name and value to `field` and
/// stopping at the blank line that ends it. `section` names it in a failure.
///
/// A response has two: the headers, and the trailer section that follows a
/// chunked body. They are the same grammar and carry the same hazards, so they
/// are read the same way — all that differs is what a caller does with a line.
///
/// Only the blank separator ends a section. A stream that ends inside one is
/// a truncated response — an overloaded backend, a proxy that dropped the
/// response — and is refused rather than read as a complete section with no
/// framing, which would deliver an empty body as a successful fetch.
///
/// A line that is no field line is refused rather than passed over: one without
/// a colon, or with anything but a token for its name, whitespace before the
/// colon included. RFC 9112 section 5.1 allows none there. A reader that passed
/// over `Content-Length : 5`, and one that read it, would frame two bodies from
/// one response. The value is handed on without the whitespace around it.
///
/// A line beginning with a space or a tab continues the field before it, the
/// obsolete line folding RFC 9112 section 5.2 has a recipient replace with a
/// space before reading the value. Read as a field of its own, a folded line
/// holding a colon would be a header the server did not send, framing
/// included. A field is therefore handed on only once the next line shows it
/// is not continued, and a continuation with nothing before it is refused.
fn read_field_section<R: BufRead>(
    reader: &mut R,
    section: &str,
    mut field: impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<()> {
    let malformed = |reason: &str| io::Error::new(io::ErrorKind::InvalidData, reason.to_string());
    let mut complete = |line: &str| match line.split_once(':') {
        Some((name, value)) if is_field_name(name) => field(name, value.trim_matches(OWS)),
        _ => Err(malformed(&format!(
            "the {section} holds a line that is no field line"
        ))),
    };
    // The field line read last, held until the next line shows whether it is
    // continued.
    let mut held: Option<String> = None;
    for _ in 0..MAX_HEADERS {
        let line = read_head_line(reader, section)?;
        if line.starts_with(OWS) {
            let Some(continued) = held.as_mut() else {
                return Err(malformed(&format!(
                    "the {section} begins with a continuation line"
                )));
            };
            continued.push(' ');
            continued.push_str(line.trim_matches(OWS));
            if continued.len() > MAX_LINE {
                return Err(malformed(&format!(
                    "a folded line of the {section} exceeded the length cap"
                )));
            }
            continue;
        }
        if let Some(held) = held.take() {
            complete(&held)?;
        }
        if line.is_empty() {
            return Ok(());
        }
        held = Some(line);
    }
    // More field lines than the cap without a blank separator: a hostile or
    // broken mirror, refused rather than read on.
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("the response sent more lines in the {section} than the cap"),
    ))
}

/// Reads the response headers up to the blank separator line.
fn read_headers<R: BufRead>(reader: &mut R) -> io::Result<Headers> {
    let mut headers = Headers::default();
    // Whether the response carries a Transfer-Encoding at all.
    let mut coded = false;
    read_field_section(reader, "header section", |name, value| {
        if name.eq_ignore_ascii_case("content-length") {
            // Content-Length is framing, not decoration: a value that does
            // not parse, or a repeat that contradicts the first, leaves the
            // body's extent unknown. Reading such a response to end of
            // stream would turn a truncation into a short, successful body,
            // so it is refused instead.
            let length = super::number::digits::<u64>(value).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed Content-Length")
            })?;
            if headers.content_length.is_some_and(|first| first != length) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the response repeated Content-Length with a different value",
                ));
            }
            headers.content_length = Some(length);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // A list of codings, which repeated field lines extend. This
            // client offers to read none but `chunked`, and a server may
            // apply no other unless offered. Any other coding, or `chunked`
            // twice, leaves the body unreadable here, so it is refused
            // rather than handed on as the resource. Matched by token: a
            // substring match would take `notchunked` for the one coding
            // that is understood.
            coded = true;
            for coding in tokens(value) {
                if !coding.eq_ignore_ascii_case("chunked") || headers.chunked {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the response applied a transfer coding other than one chunked \
                         coding, which this client does not read",
                    ));
                }
                headers.chunked = true;
            }
        } else if name.eq_ignore_ascii_case("location") {
            headers.location = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("content-encoding") {
            // A list of codings, which repeated field lines extend. Only the
            // first one that is not `identity` is kept: one is enough to
            // say the body is not the resource's own bytes.
            if headers.content_coding.is_none() {
                headers.content_coding = tokens(value)
                    .find(|coding| !coding.eq_ignore_ascii_case("identity"))
                    .map(str::to_string);
            }
        } else if name.eq_ignore_ascii_case("connection")
            && tokens(value).any(|token| token.eq_ignore_ascii_case("close"))
        {
            // The peer will close after this response, so the connection is
            // not one to hold for the next request. A comma-separated list
            // is legal here and `close` may be anywhere in it.
            headers.close = true;
        }
        Ok(())
    })?;
    // A Transfer-Encoding says that something other than a Content-Length frames
    // the body, whatever it names. One that names no coding says nothing about
    // what does, and reading on by a Content-Length beside it, or to end of
    // stream, would be a guess.
    if coded && !headers.chunked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the response carried a Transfer-Encoding that names no transfer coding",
        ));
    }
    // Two framings in one response are two answers to where the body ends.
    // This client would take the chunked one, as it is required to, but an
    // intermediary that took the other disagrees about where the *next*
    // response begins — and a connection held across that disagreement serves
    // the following request whatever the two left behind. It is the shape a
    // response-splitting attack has, and it is refused for the same reason a
    // self-contradicting Content-Length is: framing a recipient has to guess at
    // is not framing.
    if headers.chunked && headers.content_length.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the response declared both chunked framing and a Content-Length",
        ));
    }
    Ok(headers)
}

/// Reads the trailer section that ends a chunked body, discarding its fields.
///
/// The section is there even when it carries none: RFC 9112 ends it with a
/// blank line either way, so a chunked response is not fully read until that
/// line has been. Stopping at the last chunk costs nothing on a connection
/// about to be closed and poisons one held for the next request, whose status
/// line is then read from what this response left on the socket.
///
/// The fields themselves are discarded because nothing here acts on one, and
/// the fields that would matter — framing above all — are not allowed to appear
/// in a trailer.
fn read_trailers<R: BufRead>(reader: &mut R) -> io::Result<()> {
    read_field_section(reader, "trailer section", |_, _| Ok(()))
}

/// Reads off the body of a response that is not the resource, a redirect or a
/// refusal, answering whether the connection it came on can serve the next
/// request.
///
/// Such a body is framed like any other, and the connection is reusable only
/// once it has been read: a reader left part way through a body reads the next
/// response from the middle of this one. It is neither delivered nor held to
/// the resource's cap, only to [`MAX_SET_ASIDE_BODY`], and a longer one costs
/// the connection and nothing more.
///
/// A `204` or a `304` carries no body whatever its framing headers say (RFC
/// 9112 section 6.3), so there is nothing to read. Reading the length a `304`
/// states would wait on bytes the server never sends.
fn set_aside<R: BufRead>(reader: &mut R, code: u16, headers: &Headers) -> bool {
    match code {
        204 | 304 => true,
        _ => read_body(reader, headers, &mut io::sink(), MAX_SET_ASIDE_BODY).is_ok(),
    }
}

/// Reads one response body, however it is framed, into `sink`.
///
/// `cap` is what this resource may weigh -- the signed length where one is
/// stated, `MAX_BODY` otherwise -- and every path streams through a writer held
/// to it, so a hostile mirror cannot drive unbounded buffering by announcing a
/// huge framing or never closing the connection.
fn read_body<R: BufRead>(
    reader: &mut R,
    headers: &Headers,
    sink: &mut dyn Write,
    cap: u64,
) -> io::Result<()> {
    let mut sink = super::LimitedWriter::new(sink, cap);
    if headers.chunked {
        read_chunked(reader, &mut sink)
    } else if let Some(length) = headers.content_length {
        if length > cap {
            // The refusal `LimitedWriter` makes when a body runs past the cap,
            // made here before a byte is read because this response said in
            // advance how big it was. Reported identically, so which of the two
            // a mirror meets -- and whether a walk over several of them
            // advances past it -- does not depend on the framing that mirror
            // chose.
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the response is {length} bytes, over the {cap}-byte cap"),
            ));
        }
        read_sized(reader, length, &mut sink)
    } else {
        // No framing: the body runs to end of stream, which the peer's own
        // `Connection: close` is what promises.
        io::copy(reader, &mut sink).map(|_| ())
    }
}

/// Copies exactly `length` bytes from `reader` to `sink`, refusing a stream
/// that ends before them as a truncated body.
fn read_sized<R: Read>(reader: &mut R, length: u64, sink: &mut dyn Write) -> io::Result<()> {
    let copied = io::copy(&mut reader.take(length), sink)?;
    if copied != length {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the body ended before Content-Length",
        ));
    }
    Ok(())
}

/// What the line stating a chunk's size may hold before it counts against
/// [`MAX_CHUNK_OVERHEAD`]: room for the digits of any size a chunk has, padded
/// as some servers pad one, and for a short extension.
const CHUNK_LINE_FREE: u64 = 16;

/// The most that a chunked body's size lines may hold, over the whole body,
/// past what its chunks account for.
///
/// A chunk accounts for [`CHUNK_LINE_FREE`] bytes of its own line and for twice
/// its size, so a server that signs each chunk in an extension spends none of
/// this, and neither does one that sends small chunks. What does is padding: a
/// line of [`MAX_LINE`] for each byte of body, in extensions or in the leading
/// zeros of a size, is sixteen thousand times the body, read and discarded
/// where the cap on the body counts none of it.
const MAX_CHUNK_OVERHEAD: u64 = 16 * 1024;

/// Decodes a chunked transfer-encoded body into `sink`.
///
/// The lines a chunk is framed by end in CRLF and nothing else: the bare LF a
/// head's line may end in is not one RFC 9112 lets a recipient take for the end
/// of a chunk's, and a reader that took one for part of an extension would find
/// the chunk beginning somewhere else. What an extension says is not read, and
/// what it costs is counted ([`MAX_CHUNK_OVERHEAD`]).
fn read_chunked<R: BufRead>(reader: &mut R, sink: &mut dyn Write) -> io::Result<()> {
    let malformed = |reason: &str| io::Error::new(io::ErrorKind::InvalidData, reason.to_string());
    let cut_short = || {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the body ended inside its chunked framing",
        )
    };
    let mut overhead = 0u64;
    loop {
        let mut line = String::new();
        read_line_limited(reader, &mut line)?;
        if !line.ends_with('\n') {
            return Err(cut_short());
        }
        let stated = line
            .strip_suffix("\r\n")
            .filter(|stated| !stated.contains(['\r', '\0']))
            .ok_or_else(|| malformed("a chunk's size is not a line of its own"))?;
        // The chunk size is hex, before any `;`-delimited extension. A server
        // may pad it, and the whitespace an extension may begin with reads as
        // such padding.
        let size = stated.split(';').next().unwrap_or("").trim_end_matches(OWS);
        let size =
            super::number::digits_in(size, 16).ok_or_else(|| malformed("malformed chunk size"))?;
        overhead = (overhead + stated.len() as u64)
            .saturating_sub(size.saturating_mul(2).saturating_add(CHUNK_LINE_FREE));
        if overhead > MAX_CHUNK_OVERHEAD {
            return Err(malformed(
                "the body's chunks are framed in more bytes than they hold",
            ));
        }
        if size == 0 {
            // The last chunk is followed by the trailer section, which is part
            // of this response and not of the next one.
            return read_trailers(reader);
        }
        // Stream the chunk body in bounded pieces (`io::copy` uses a fixed
        // internal buffer) rather than allocating the whole announced size up
        // front, so a huge chunk-size line cannot force a large allocation.
        let copied = io::copy(&mut reader.take(size), sink)?;
        if copied != size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the chunk ended before its declared size",
            ));
        }
        // Each chunk body is followed by a bare CRLF, which is all that is read
        // of what stands where it belongs.
        let mut terminator = [0u8; 2];
        match reader.read_exact(&mut terminator) {
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Err(cut_short()),
            read => read?,
        }
        if terminator != *b"\r\n" {
            return Err(malformed("a chunk was not terminated by a bare CRLF"));
        }
    }
}

/// A connection's reader, holding each read to the fetch's wall-clock deadline
/// as well as to the per-read timeout.
///
/// The per-read timeout alone does not bound a response: a mirror that trickles
/// bytes just inside it keeps every read alive. So each read waits at most
/// whichever is nearer, the timeout or what is left of the deadline, and one
/// started after the deadline fails at once. Total time is therefore bounded
/// by the deadline, with or without a timeout of the read's own. `None` for
/// either removes that bound.
#[derive(Debug)]
struct DeadlineReader {
    inner: TcpStream,
    deadline: Option<Instant>,
    io_timeout: Option<Duration>,
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = step_timeout(self.io_timeout, self.deadline)?;
        self.inner.set_read_timeout(timeout)?;
        match self.inner.read(buf) {
            // A read the deadline cut short reports the deadline, in the words
            // every other step it bounds uses, and one its own timeout ended
            // reports that, each rather than the bare `EAGAIN` a socket timeout
            // reads as. The fetch's error names the URL around either.
            Err(err) if is_timeout(&err) && expired(self.deadline) => {
                Err(io::Error::new(io::ErrorKind::TimedOut, DEADLINE_ELAPSED))
            }
            Err(err) if is_timeout(&err) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "no data arrived within the read timeout{}",
                    timeout.map_or(String::new(), |timeout| format!(" of {timeout:?}")),
                ),
            )),
            read => read,
        }
    }
}

/// Whether a socket operation failed because its timeout ran out, which Linux
/// reports as `EAGAIN` for a read and `std` may report as either kind.
fn is_timeout(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// How long one step of a fetch may wait: its own timeout or what is left of
/// the fetch's deadline, whichever is nearer, or `None` where neither bounds
/// it.
///
/// A deadline already reached fails the step before it starts, since it could
/// not finish inside it. The failure is the one [`deadline_elapsed`] reports.
fn step_timeout(own: Option<Duration>, deadline: Option<Instant>) -> io::Result<Option<Duration>> {
    match (own, remaining(deadline)) {
        (_, Some(Duration::ZERO)) => Err(io::Error::new(io::ErrorKind::TimedOut, DEADLINE_ELAPSED)),
        (Some(own), Some(left)) => Ok(Some(own.min(left))),
        (own, left) => Ok(own.or(left)),
    }
}

/// What a fetch reports when its whole-request deadline has passed. One wording
/// for every step it bounds, so a caller reads the same sentence whether the
/// deadline was reached before the connection or part way through the body.
const DEADLINE_ELAPSED: &str = "the overall fetch deadline elapsed";

/// How much of `deadline` is left, or `None` where there is no deadline at all.
/// A deadline already reached leaves [`Duration::ZERO`].
fn remaining(deadline: Option<Instant>) -> Option<Duration> {
    deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()))
}

/// Whether `deadline` is set and has passed.
fn expired(deadline: Option<Instant>) -> bool {
    remaining(deadline) == Some(Duration::ZERO)
}

/// The deadline failure, named for the step that could not be started.
///
/// A transport failure rather than a `Url` one, because a deadline reached is
/// what this exchange did rather than how the caller spelled it, and a walk over
/// interchangeable mirrors is right to ask the next.
fn deadline_elapsed(op: &'static str, url: &str) -> FetchError {
    FetchError::io(
        op,
        url,
        io::Error::new(io::ErrorKind::TimedOut, DEADLINE_ELAPSED),
    )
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
