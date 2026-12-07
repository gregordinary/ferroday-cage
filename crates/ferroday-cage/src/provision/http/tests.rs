use super::*;
use crate::failure::ErrorChain;
use crate::scratch::Scratch;

/// Serves one canned response to each of `connections` requests on a
/// loopback port, and answers the URL to fetch from it.
///
/// The client is the thing under test, so the server does the least that
/// keeps it honest: it reads the request through its blank separator line,
/// so the client's write completes, and writes the bytes the test chose.
/// The thread ends when it has served them all, which is what makes the
/// count part of the assertion — a client that made more requests than the
/// test expected meets a closed port.
fn serving(connections: usize, response: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("a loopback listener binds");
    let url = format!(
        "http://{}/x",
        listener.local_addr().expect("the listener is bound"),
    );
    let served = std::thread::spawn(move || {
        for _ in 0..connections {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut request = BufReader::new(stream.try_clone().expect("the stream clones"));
            let mut line = String::new();
            while request.read_line(&mut line).is_ok_and(|read| read > 0) {
                if line == "\r\n" {
                    break;
                }
                line.clear();
            }
            let _ = stream.write_all(&response);
        }
    });
    (url, served)
}

/// Serves `responses` in order down *one* connection, and reports how many
/// connections were accepted.
///
/// The count is the whole point: a client that reuses its connection
/// accepts one, and a client that opens a fresh one per request accepts as
/// many as it made.
fn serving_one_connection(
    responses: Vec<Vec<u8>>,
) -> (
    String,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::thread::JoinHandle<()>,
) {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("a loopback listener binds");
    let url = format!(
        "http://{}/x",
        listener.local_addr().expect("the listener is bound"),
    );
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&accepted);
    let served = std::thread::spawn(move || {
        let mut remaining = responses.into_iter().peekable();
        'accept: while remaining.peek().is_some() {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut request = BufReader::new(stream.try_clone().expect("the stream clones"));
            loop {
                let mut line = String::new();
                // End of input means the client is done with this
                // connection; whatever is left goes to the next one.
                match request.read_line(&mut line) {
                    Ok(0) | Err(_) => continue 'accept,
                    Ok(_) => {}
                }
                if line != "\r\n" {
                    continue;
                }
                let Some(response) = remaining.next() else {
                    return;
                };
                if stream.write_all(&response).is_err() {
                    continue 'accept;
                }
                // Serving the last one ends the thread, so a test that
                // joins it does not wait for a connection nobody will make.
                if remaining.peek().is_none() {
                    return;
                }
            }
        }
    });
    (url, accepted, served)
}

/// Serves one canned response to every request it is asked, on as many
/// connections as the client opens, and reports how many that was.
///
/// [`serving_one_connection`] cannot ask what a *failure* of reuse costs:
/// it stops once its scripted responses run out, so a client that discards
/// an answer and asks again meets a closed listener rather than a peer that
/// is still there, and the test then fails on the retry's `ConnectionReset`
/// instead of on the connection count. What a reuse failure actually costs
/// is a second request against a peer that is still answering.
///
/// Stops when it is dropped, which is why the test drops the fetcher first:
/// a connection the client still holds is one this is still reading.
struct Serving {
    url: String,
    port: u16,
    accepted: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    served: Option<std::thread::JoinHandle<()>>,
}

impl Serving {
    fn new(response: Vec<u8>) -> Serving {
        Serving::answering(move |_| Some(response.clone()))
    }

    /// As [`Serving::new`], with the response chosen per request from the
    /// count of requests already answered on this listener.
    fn answering(respond: impl FnMut(usize) -> Option<Vec<u8>> + Send + 'static) -> Serving {
        let mut respond = respond;
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("a loopback listener binds");
        let addr = listener.local_addr().expect("the listener is bound");
        let url = format!("http://{addr}/x");
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (counter, halt) = (
            std::sync::Arc::clone(&accepted),
            std::sync::Arc::clone(&stop),
        );
        let served = std::thread::spawn(move || {
            let stopping = || halt.load(std::sync::atomic::Ordering::SeqCst);
            let mut answered = 0;
            'accept: while !stopping() {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                if stopping() {
                    // The connection that woke the accept, not a client's.
                    return;
                }
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // So a connection the client is holding idle does not park
                // this thread past the point the test wants it to stop.
                let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                let mut request = BufReader::new(stream.try_clone().expect("the stream clones"));
                loop {
                    let mut line = String::new();
                    match request.read_line(&mut line) {
                        Ok(0) => continue 'accept,
                        Ok(_) => {}
                        Err(error) if is_timeout(&error) => match stopping() {
                            true => return,
                            false => continue,
                        },
                        Err(_) => continue 'accept,
                    }
                    if line != "\r\n" {
                        continue;
                    }
                    let Some(response) = respond(answered) else {
                        return;
                    };
                    answered += 1;
                    if stream.write_all(&response).is_err() {
                        continue 'accept;
                    }
                }
            }
        });
        Serving {
            url,
            port: addr.port(),
            accepted,
            stop,
            served: Some(served),
        }
    }

    fn connections(&self) -> usize {
        self.accepted.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        // Wakes the thread where it is parked in `accept`; the connection
        // is never answered, and the thread counts it as none.
        let _ = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, self.port));
        if let Some(served) = self.served.take() {
            let _ = served.join();
        }
    }
}

/// Fetches `url` `times` over one fetcher, asserting each answer.
fn fetch_repeatedly(fetcher: &mut HttpFetch, url: &str, times: usize, body: &[u8]) {
    for _ in 0..times {
        let mut out = Vec::new();
        fetcher
            .fetch(&FetchRequest::new(url), &mut out)
            .expect("each fetch answers");
        assert_eq!(out, body);
    }
}

#[test]
fn a_chunked_response_leaves_the_connection_reusable() {
    // A chunked body ends with a trailer section, which is empty here and
    // is still two bytes of this response. Leaving them on the socket puts
    // them where the next response's status line is read from, which costs
    // a wasted request and the reconnect it was already paying -- so a
    // mirror that chunks would be slower with reuse than without it.
    let served = Serving::new(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              5\r\nfirst\r\n0\r\n\r\n"
            .to_vec(),
    );
    let mut fetcher = HttpFetch::new();
    fetch_repeatedly(&mut fetcher, &served.url, 3, b"first");
    assert_eq!(
        served.connections(),
        1,
        "three fetches down one held connection, as a framed body already manages",
    );
    drop(fetcher);
}

#[test]
fn a_chunked_trailer_leaves_the_connection_reusable() {
    // The same, for the section a mirror actually puts fields in. Nothing
    // here reads them; what matters is that they are read *off*.
    let served = Serving::new(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              5\r\nfirst\r\n0\r\nExpires: never\r\nX-Checksum: 00\r\n\r\n"
            .to_vec(),
    );
    let mut fetcher = HttpFetch::new();
    fetch_repeatedly(&mut fetcher, &served.url, 3, b"first");
    assert_eq!(served.connections(), 1, "a trailer section is read off too");
    drop(fetcher);
}

#[test]
fn an_http_1_0_peer_is_not_held_open() {
    // A persistent connection is HTTP/1.1's default and nothing earlier's,
    // so a 1.0 peer that did not say `Connection: close` has still promised
    // nothing -- holding it buys a wasted request per fetch.
    let served = Serving::new(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nfirst".to_vec());
    let mut fetcher = HttpFetch::new();
    fetch_repeatedly(&mut fetcher, &served.url, 1, b"first");
    assert!(
        fetcher.idle.is_none(),
        "a peer older than HTTP/1.1 is not held open",
    );
    drop(fetcher);
}

#[test]
fn a_response_framed_two_ways_is_refused() {
    // Chunked framing wins over a Content-Length by rule, but an
    // intermediary that read the other one disagrees about where the next
    // response starts. Nothing is served from a connection held across that
    // disagreement, so the response is refused instead.
    let served = Serving::new(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n\
              5\r\nfirst\r\n0\r\n\r\n"
            .to_vec(),
    );
    let mut fetcher = HttpFetch::new();
    let mut out = Vec::new();
    let err = fetcher
        .fetch(&FetchRequest::new(&served.url), &mut out)
        .expect_err("two framings in one response are refused");
    assert!(err.to_string().contains("reading the response"), "{err}");
    assert!(out.is_empty(), "nothing is delivered from it");
    drop(fetcher);
}

#[test]
fn one_fetch_shares_one_deadline_with_the_redirects_it_follows() {
    // `request_timeout` is documented as the ceiling on one fetch. A
    // deadline computed per request instead would give each hop of a chain
    // a fresh budget, so a chain of them could run to several times the
    // ceiling -- five redirects being what the default allows.
    //
    // Each hop here waits, and their waits together pass the ceiling while
    // no single one comes near it.
    const HOP: Duration = Duration::from_millis(60);
    let served = Serving::answering(|answered| {
        std::thread::sleep(HOP);
        Some(
            match answered {
                // Same host and port, which the same-origin rule requires.
                0..=2 => format!(
                    "HTTP/1.1 302 Found\r\nContent-Length: 0\r\nLocation: /{answered}\r\n\r\n"
                ),
                _ => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst".to_string(),
            }
            .into_bytes(),
        )
    });
    let mut fetcher = HttpFetch::new().request_timeout(Some(HOP * 5 / 2));
    let mut out = Vec::new();
    let err = fetcher
        .fetch(&FetchRequest::new(&served.url), &mut out)
        .expect_err("the chain runs past the fetch's deadline");
    assert!(
        ErrorChain::new(&err).to_string().contains("deadline"),
        "{err}"
    );
    drop(fetcher);
}

#[test]
fn a_zero_timeout_is_no_timeout() {
    // `std` refuses a zero socket timeout, so taken as written it failed
    // every connection, on every mirror in turn.
    let served = Serving::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst".to_vec());
    let mut fetcher = HttpFetch::new().timeouts(Duration::ZERO, Duration::ZERO);
    fetch_repeatedly(&mut fetcher, &served.url, 2, b"first");
    drop(fetcher);
}

#[test]
fn a_read_with_no_timeout_of_its_own_is_held_to_the_deadline() {
    // A peer that accepts the request and never answers. With no per-read
    // timeout, the read waits on the fetch's deadline alone, which has to
    // end it: one checked only between reads would wait forever.
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("a loopback listener binds");
    let url = format!(
        "http://{}/x",
        listener.local_addr().expect("the listener is bound"),
    );
    let (done, waited) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut fetcher = HttpFetch::new()
            .timeouts(Duration::ZERO, Duration::ZERO)
            .request_timeout(Some(Duration::from_millis(200)));
        let outcome = fetcher.fetch(&FetchRequest::new(&url), &mut Vec::new());
        let _ = done.send(outcome.map_err(|err| ErrorChain::new(&err).to_string()));
    });
    let outcome = waited
        .recv_timeout(Duration::from_secs(30))
        .expect("the fetch ended at its deadline rather than waiting on the peer");
    let err = outcome.expect_err("the peer never answers");
    assert!(err.contains(DEADLINE_ELAPSED), "{err}");
    drop(listener);
}

#[test]
fn a_read_that_outlasts_its_own_timeout_is_reported_as_one() {
    // A peer that accepts the request and never answers, read with a
    // timeout of its own well inside the fetch's deadline. The socket
    // reports the timeout as `EAGAIN`, "Resource temporarily unavailable",
    // which says nothing of a timeout to the reader of the error.
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("a loopback listener binds");
    let url = format!(
        "http://{}/x",
        listener.local_addr().expect("the listener is bound"),
    );
    let err = HttpFetch::new()
        .timeouts(Duration::from_secs(5), Duration::from_millis(100))
        .request_timeout(Some(Duration::from_secs(60)))
        .fetch(&FetchRequest::new(&url), &mut Vec::new())
        .expect_err("the peer never answers");
    let chain = ErrorChain::new(&err).to_string();
    assert!(chain.contains("read timeout of 100ms"), "{chain}");
    assert!(chain.contains(&url), "{chain}");
    assert!(!chain.contains(DEADLINE_ELAPSED), "{chain}");
    assert!(err.is_failover(), "{err}");
    drop(listener);
}

#[test]
fn a_field_value_outside_utf8_is_read_as_opaque_bytes() {
    // RFC 9110 permits obs-text in a field's value and a reason phrase.
    // None of the mirrors this client is pointed at sends any, but one
    // that did would have failed every fetch on a header nothing reads.
    let mut response = b"HTTP/1.1 200 Gr\xfc\xdfe\r\nX-Note: caf\xe9\r\n".to_vec();
    response.extend_from_slice(b"Content-Length: 5\r\n\r\nfirst");
    let (url, served) = serving(1, response);
    let mut out = Vec::new();
    HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut out)
        .expect("the response is read");
    assert_eq!(out, b"first");
    served.join().expect("the server finishes");

    // A field the client acts on is still refused where it holds one.
    for field in [
        &b"Content-Length: 5\xff"[..],
        b"Location: http://mirror.example/caf\xe9",
    ] {
        let mut response = b"HTTP/1.1 301 Moved\r\n".to_vec();
        response.extend_from_slice(field);
        response.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let (url, served) = serving(1, response);
        let err = HttpFetch::new()
            .fetch(&FetchRequest::new(&url), &mut Vec::new())
            .expect_err("the field is refused");
        assert!(err.is_failover(), "{err}");
        served.join().expect("the server finishes");
    }
}

#[test]
fn a_second_fetch_reuses_the_connection_the_first_left_open() {
    // The win this buys: a bootstrap fetches a few hundred resources from
    // one host, and a connection per resource is a few hundred handshakes
    // and slow-start ramps against a peer that was already answering.
    let response = |body: &str| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
        )
        .into_bytes()
    };
    let (url, accepted, served) =
        serving_one_connection(vec![response("first"), response("second")]);

    let mut fetcher = HttpFetch::new();
    let mut first = Vec::new();
    fetcher
        .fetch(&FetchRequest::new(&url), &mut first)
        .expect("the first fetch answers");
    let mut second = Vec::new();
    fetcher
        .fetch(&FetchRequest::new(&url), &mut second)
        .expect("the second fetch answers");

    assert_eq!(first, b"first");
    assert_eq!(second, b"second");
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the second request should have gone down the first connection",
    );
    drop(fetcher);
    served.join().expect("the server thread ends");
}

#[test]
fn a_peer_that_says_it_will_close_is_not_held_open() {
    // `Connection: close` is the peer saying this connection serves one
    // response. Holding it would make the next request fail and retry,
    // which is correct but wasteful, so it is not held.
    let body = "only";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    )
    .into_bytes();
    let (url, served) = serving(2, response);

    let mut fetcher = HttpFetch::new();
    for _ in 0..2 {
        let mut out = Vec::new();
        fetcher
            .fetch(&FetchRequest::new(&url), &mut out)
            .expect("each fetch answers");
        assert_eq!(out, b"only");
    }
    assert!(fetcher.idle.is_none(), "a closing peer is not held open");
    served.join().expect("the server thread ends");
}

#[test]
fn a_connection_the_peer_closed_while_idle_is_retried_once() {
    // The failure reuse has to survive: a peer may close an idle connection
    // at any time and says nothing when it does, so the second request goes
    // out on a socket the peer has already gone from. Nothing has reached
    // the caller's sink at that point, so one fresh attempt is safe -- and
    // it is what keeps reuse from turning a working bootstrap into a flaky
    // one.
    let body = "served";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len(),
    )
    .into_bytes();
    // Each connection serves exactly one response and is then dropped,
    // while the client believes both are reusable.
    let (url, served) = serving(2, response);

    let mut fetcher = HttpFetch::new();
    let mut first = Vec::new();
    fetcher
        .fetch(&FetchRequest::new(&url), &mut first)
        .expect("the first fetch answers");
    let mut second = Vec::new();
    fetcher
        .fetch(&FetchRequest::new(&url), &mut second)
        .expect("the retry on a fresh connection answers");
    assert_eq!(first, b"served");
    assert_eq!(second, b"served");
    served.join().expect("the server thread ends");
}

#[test]
fn bytes_that_follow_a_response_are_not_read_as_the_next_ones() {
    // A response nobody asked for, sent with the one that was. Read as the
    // answer to the next request, it hands that request's caller a resource it
    // did not name, and leaves the connection one answer behind for good.
    let unasked = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwrong";
    // One response that leaves what follows it in the reader's buffer, and one
    // that fills the buffer to its last byte, leaving what follows in the
    // socket.
    let head = |length: usize| format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
    let filling = 8192 - head(8151).len();
    assert_eq!(filling, 8151, "the head's length is the body's it states");
    for body in [&b"first"[..], &vec![b'x'; filling]] {
        let mut answer = head(body.len()).into_bytes();
        answer.extend_from_slice(body);
        answer.extend_from_slice(unasked);
        let served = Serving::new(answer);
        let mut fetcher = HttpFetch::new();
        fetch_repeatedly(&mut fetcher, &served.url, 3, body);
        assert_eq!(
            served.connections(),
            3,
            "a connection something waits on is not asked anything more"
        );
        drop(fetcher);
    }
}

#[test]
fn a_request_goes_down_no_connection_its_peer_has_closed() {
    // The peer's close has arrived by the time the second request goes out, so
    // nothing is sent down the connection it closed: the request is asked once,
    // of a fresh one.
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst".to_vec();
    let (url, served) = serving(1, response);
    let mut fetcher = HttpFetch::new();
    fetch_repeatedly(&mut fetcher, &url, 1, b"first");
    served.join().expect("the server thread ends");
    let kept = fetcher.idle.as_ref().expect("the connection was kept");
    ferroday_cage_testkit::fd::readable_by(
        &kept.reader.get_ref().inner,
        Instant::now() + Duration::from_secs(30),
    );
    assert!(!kept.is_quiet(), "the peer has closed the connection");
}

/// Serves `refusal` and then the resource, down whatever connection the
/// client keeps, and asserts the client asked both of one connection.
fn the_connection_survives(refusal: &[u8]) -> FetchError {
    let refusal = refusal.to_vec();
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst".to_vec();
    let served = Serving::answering(move |answered| {
        Some(if answered == 0 {
            refusal.clone()
        } else {
            ok.clone()
        })
    });
    // Short timeouts, so a client that waits on a body the server never
    // sends fails here in seconds rather than minutes.
    let mut fetcher = HttpFetch::new().timeouts(Duration::from_secs(5), Duration::from_secs(5));
    let err = fetcher
        .fetch(&FetchRequest::new(&served.url), &mut Vec::new())
        .expect_err("the first answer is a refusal");
    fetch_repeatedly(&mut fetcher, &served.url, 1, b"first");
    assert_eq!(served.connections(), 1, "the refusal kept its connection");
    drop(fetcher);
    err
}

#[test]
fn a_refusal_with_a_framed_page_leaves_the_connection_reusable() {
    // A missing index encoding is answered by asking the same host for
    // the next one, so the connection the 404 came on is worth keeping
    // once its page has been read off.
    let err =
        the_connection_survives(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found");
    assert!(matches!(err, FetchError::NotFound { .. }), "{err}");
    let err = the_connection_survives(
        b"HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\n\r\n\
              4\r\nbusy\r\n0\r\n\r\n",
    );
    assert!(matches!(err, FetchError::Status { code: 503, .. }), "{err}");
}

#[test]
fn a_304_is_read_as_carrying_no_body() {
    // The length a `304` states is its representation's, not a body that
    // follows; reading it would wait on bytes the server never sends.
    let err = the_connection_survives(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 1234\r\n\r\n");
    assert!(matches!(err, FetchError::Status { code: 304, .. }), "{err}");
}

#[test]
fn a_408_on_a_reused_connection_is_retried_on_a_fresh_one() {
    // A server closing a connection it held idle may send a `408` nobody
    // asked for, which the next request on that connection reads as its
    // answer. It is the stale connection speaking, so the request is asked
    // again on a fresh one.
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst".to_vec();
    let served = Serving::answering(move |answered| {
        Some(match answered {
            1 => b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
            _ => ok.clone(),
        })
    });
    let mut fetcher = HttpFetch::new();
    fetch_repeatedly(&mut fetcher, &served.url, 2, b"first");
    assert_eq!(
        served.connections(),
        2,
        "the retry took a connection of its own"
    );

    // On a connection opened for the request, a `408` is that request's
    // answer, and it is reported as one.
    let timed_out =
        Serving::new(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n".to_vec());
    let err = HttpFetch::new()
        .fetch(&FetchRequest::new(&timed_out.url), &mut Vec::new())
        .expect_err("a fresh connection's 408 is its answer");
    assert!(matches!(err, FetchError::Status { code: 408, .. }), "{err}");
    assert_eq!(timed_out.connections(), 1, "and is not retried");
    drop(fetcher);
}

#[test]
fn a_batch_fetches_several_at_once() {
    // The property, measured rather than asserted structurally: the server
    // holds every response back until it has seen `at_once` requests, so a
    // client that fetched them one at a time would deadlock on the first
    // and this test would time out rather than fail. What it proves is that
    // several are in flight together.
    const AT_ONCE: usize = 4;
    const JOBS: usize = 8;

    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("a loopback listener binds");
    let url = format!(
        "http://{}/x",
        listener.local_addr().expect("the listener is bound"),
    );
    let gate = std::sync::Arc::new((std::sync::Mutex::new(0usize), std::sync::Condvar::new()));
    let held = std::sync::Arc::clone(&gate);
    let served = std::thread::spawn(move || {
        let mut streams = Vec::new();
        for _ in 0..AT_ONCE {
            let (stream, _) = listener.accept().expect("a connection arrives");
            let mut request = BufReader::new(stream.try_clone().expect("the stream clones"));
            let mut line = String::new();
            while request.read_line(&mut line).is_ok_and(|read| read > 0) {
                if line == "\r\n" {
                    break;
                }
                line.clear();
            }
            streams.push(stream);
        }
        // Every worker is now blocked on a response, which is the thing
        // being proved. Release them, then serve the rest one per request.
        {
            let (lock, notify) = &*held;
            *lock.lock().expect("the gate is not poisoned") = AT_ONCE;
            notify.notify_all();
        }
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        for mut stream in streams {
            let _ = stream.write_all(response);
        }
        for _ in AT_ONCE..JOBS {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut request = BufReader::new(stream.try_clone().expect("the stream clones"));
            let mut line = String::new();
            while request.read_line(&mut line).is_ok_and(|read| read > 0) {
                if line == "\r\n" {
                    break;
                }
                line.clear();
            }
            let _ = stream.write_all(response);
        }
    });

    let mut sinks: Vec<Vec<u8>> = (0..JOBS).map(|_| Vec::new()).collect();
    let outcomes = {
        let mut jobs: Vec<FetchJob<'_>> = sinks
            .iter_mut()
            .map(|sink| FetchJob::new(FetchRequest::new(&url), sink))
            .collect();
        HttpFetch::new().concurrency(AT_ONCE).fetch_all(&mut jobs)
    };

    assert_eq!(outcomes.len(), JOBS);
    for outcome in &outcomes {
        assert!(outcome.is_ok(), "{outcome:?}");
    }
    for sink in &sinks {
        assert_eq!(sink, b"ok");
    }
    let (lock, _) = &*gate;
    assert_eq!(
        *lock.lock().expect("the gate is not poisoned"),
        AT_ONCE,
        "the server released the workers only once all four had asked",
    );
    served.join().expect("the server thread ends");
}

/// The marker the task-limit test's child process finds its files by.
const TASK_LIMITED: &str = "FERRODAY_CAGE_TEST_HTTP_TASK_LIMIT";

#[test]
fn a_batch_the_host_starts_no_thread_for_still_fetches_every_job() {
    // A task limit refuses a new thread with `EAGAIN`. A batch is an
    // optimization, so a host that starts no worker has every job fetched
    // on the calling thread instead. The limit counts every task the user
    // runs, so it is lowered in a child process of its own, where nothing
    // else this suite runs is held to it.
    if let Some(dir) = std::env::var_os(TASK_LIMITED) {
        let dir = std::path::PathBuf::from(dir);
        let limit = rustix::process::Rlimit {
            current: Some(1),
            maximum: Some(1),
        };
        rustix::process::setrlimit(rustix::process::Resource::Nproc, limit)
            .expect("the task limit lowers");
        if std::thread::Builder::new().spawn(|| ()).is_ok() {
            ferroday_cage_testkit::require::premise_unmet(
                "the task limit does not hold this caller, as it does not hold root",
            );
            std::fs::write(dir.join("unheld"), b"").expect("the marker is written");
            return;
        }
        let urls: Vec<String> = (0..3)
            .map(|at| file_url(&dir.join(format!("body-{at}"))).expect("the URL is built"))
            .collect();
        let mut bodies = vec![Vec::new(); urls.len()];
        let outcomes = {
            let mut jobs: Vec<FetchJob<'_>> = urls
                .iter()
                .zip(bodies.iter_mut())
                .map(|(url, body)| FetchJob::new(FetchRequest::new(url), body))
                .collect();
            HttpFetch::new().concurrency(4).fetch_all(&mut jobs)
        };
        assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
        for (at, body) in bodies.iter().enumerate() {
            assert_eq!(body, format!("body {at}").as_bytes());
        }
        std::fs::write(dir.join("done"), b"").expect("the marker is written");
        return;
    }

    let dir = Scratch::new("http-task-limit");
    for at in 0..3 {
        std::fs::write(dir.join(format!("body-{at}")), format!("body {at}")).unwrap();
    }
    let child = ferroday_cage_testkit::process::run_bounded(
        ferroday_cage_testkit::process::rerun(
            "provision::http::tests::a_batch_the_host_starts_no_thread_for_still_fetches_every_job",
        )
        .env(TASK_LIMITED, dir.path()),
        std::time::Duration::from_secs(60),
    );
    assert!(
        child.status.success(),
        "the child process failed: {}\n{}{}",
        child.status,
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr),
    );
    // A child that matched no test would succeed having asserted nothing.
    assert!(
        dir.join("done").exists() || dir.join("unheld").exists(),
        "the child ran the test",
    );
}

#[test]
fn a_batch_answers_per_job_so_one_failure_does_not_take_the_rest() {
    // What the per-job answer is for: a caller retries what did not arrive
    // against the next mirror and keeps what did.
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
    let missing =
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (found_url, found) = serving(1, ok);
    let (absent_url, absent) = serving(1, missing);

    let mut first = Vec::new();
    let mut second = Vec::new();
    let outcomes = {
        let mut jobs = vec![
            FetchJob::new(FetchRequest::new(&found_url), &mut first),
            FetchJob::new(FetchRequest::new(&absent_url), &mut second),
        ];
        // One at a time, which is the default body every other transport
        // inherits: the answer must be per job there too.
        HttpFetch::new().concurrency(1).fetch_all(&mut jobs)
    };

    assert!(outcomes[0].is_ok(), "{:?}", outcomes[0]);
    assert!(
        matches!(outcomes[1], Err(FetchError::NotFound { .. })),
        "{:?}",
        outcomes[1],
    );
    assert_eq!(first, b"ok");
    found.join().expect("the server thread ends");
    absent.join().expect("the server thread ends");
}

#[test]
fn an_over_cap_answer_is_the_mirrors_state_whichever_framing_it_chose() {
    // A mirror that answers a request for sixteen bytes with four kilobytes
    // is not serving the resource that was asked for -- and that is the
    // mirror's state, so a walk over interchangeable mirrors asks the next
    // one. The two framings are the point: the declared length is refused
    // before a byte is read and a chunked body is refused as it arrives,
    // and a caller must not get a different answer depending on which the
    // mirror sent.
    let body = vec![b'x'; 4096];
    let declared = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len(),
        )
        .into_bytes(),
        body.clone(),
    ]
    .concat();
    let chunked = [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec(),
        format!("{:x}\r\n", body.len()).into_bytes(),
        body,
        b"\r\n0\r\n\r\n".to_vec(),
    ]
    .concat();

    for (framing, response) in [("declared", declared), ("chunked", chunked)] {
        let (url, served) = serving(1, response);
        let err = HttpFetch::new()
            .fetch(&FetchRequest::new(&url).sized(16), &mut Vec::new())
            .expect_err("the answer is over the cap");
        assert!(matches!(err, FetchError::Io { .. }), "{framing}: {err:?}");
        assert!(err.is_failover(), "{framing}: {err}");
        served.join().expect("the server thread ends");
    }
}

#[test]
fn a_connect_walk_is_held_to_the_fetch_deadline() {
    // A host resolving to several addresses tried at the connect timeout
    // each waits that timeout per address, which multiplies past whatever
    // ceiling the caller put on the fetch. With the deadline already
    // reached, no attempt is started at all.
    let fetch = HttpFetch::new();
    let addrs = [
        SocketAddr::from(([192, 0, 2, 1], 80)),
        SocketAddr::from(([192, 0, 2, 2], 80)),
    ];
    let past = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("a monotonic clock a second past its start");
    let err = fetch
        .connect("http://mirror.example/x", addrs.into_iter(), Some(past))
        .expect_err("the deadline ends the walk");
    assert!(matches!(err, FetchError::Io { .. }), "{err:?}");
    assert!(
        ErrorChain::new(&err).to_string().contains(DEADLINE_ELAPSED),
        "{err}"
    );
    // The mirror walk is right to ask the next mirror about it.
    assert!(err.is_failover(), "{err}");
}

#[test]
fn an_interim_response_is_read_past_rather_than_reported() {
    // A server may send `103 Early Hints` before the response it was asked
    // for, whether or not the client asked for hints. Reading the first
    // status line as the final one turned the hint into a status failure.
    let body = b"Suite: trixie\n";
    let mut response =
        b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n".to_vec();
    response.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    response.extend_from_slice(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    response.extend_from_slice(body);
    let (url, served) = serving(1, response);

    let mut out = Vec::new();
    HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut out)
        .expect("the final response is the one delivered");
    assert_eq!(out, body);
    served.join().expect("the server thread ends");
}

#[test]
fn a_peer_that_only_ever_sends_interim_responses_is_refused() {
    // A final response has to arrive. Reading past interim ones forever
    // would let a mirror hold a fetch open for the whole deadline.
    let mut response = Vec::new();
    for _ in 0..MAX_INTERIM_RESPONSES + 2 {
        response.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
    }
    let (url, served) = serving(1, response);
    let err = HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut Vec::new())
        .expect_err("a peer that never answers is refused");
    assert!(
        ErrorChain::new(&err)
            .to_string()
            .contains("interim responses"),
        "{err}, expected the interim-response refusal"
    );
    assert!(err.is_failover(), "{err}");
    served.join().expect("the server thread ends");
}

#[test]
fn an_unrequested_protocol_switch_is_not_read_past() {
    // A 101 says the connection has left HTTP/1.1 for something nothing
    // here asked for, so it is a status failure rather than an interim
    // response to skip.
    let (url, served) = serving(
        1,
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".to_vec(),
    );
    let err = HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut Vec::new())
        .expect_err("an unrequested protocol switch is refused");
    assert!(
        matches!(err, FetchError::Status { code: 101, .. }),
        "{err:?}"
    );
    served.join().expect("the server thread ends");
}

#[test]
fn a_redirects_own_page_is_not_held_to_the_resources_cap() {
    // A request for a signed index states its size, and the body cap is
    // that size. A mirror answering with an HTML redirect page larger than
    // the index it points at is ordinary, and reading the page against the
    // index's cap failed the fetch before the redirect was followed.
    let page = "<html>redirecting</html>".repeat(64);
    let redirect = format!(
        "HTTP/1.1 302 Found\r\nLocation: /moved\r\nContent-Length: {}\r\n\r\n{page}",
        page.len(),
    );
    let body = b"Suite: trixie\n";
    let (url, accepted, served) = serving_one_connection(vec![
        redirect.into_bytes(),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes()
        .into_iter()
        .chain(body.iter().copied())
        .collect(),
    ]);

    let mut out = Vec::new();
    HttpFetch::new()
        .fetch(&FetchRequest::new(&url).sized(body.len() as u64), &mut out)
        .expect("the redirect is followed and the resource delivered");
    assert_eq!(out, body);
    // The page was read off, so the redirect was followed on the same
    // connection rather than a new one.
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    served.join().expect("the server thread ends");
}

#[test]
fn a_redirect_chain_with_no_end_is_the_mirrors_state_too() {
    // The same question one step earlier: a mirror that answers every
    // request with another redirect has not served the resource, and the
    // URL it was asked for was spelled fine. The default limit is five, so
    // the client makes six requests before it gives up.
    let (url, served) = serving(
        6,
        b"HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
    );
    let err = HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut Vec::new())
        .expect_err("the chain never arrives at a body");
    assert!(matches!(err, FetchError::Io { .. }), "{err:?}");
    assert!(err.is_failover(), "{err}");
    assert!(
        ErrorChain::new(&err)
            .to_string()
            .contains("more than 5 redirects"),
        "{err}"
    );
    served.join().expect("the server thread ends");
}

#[test]
fn urls_parse() {
    let url = parse_http_url("http://deb.debian.org/debian/dists/trixie/InRelease").unwrap();
    assert_eq!(url.host, "deb.debian.org");
    assert_eq!(url.port, 80);
    assert_eq!(url.path, "/debian/dists/trixie/InRelease");

    let url = parse_http_url("http://localhost:8080/repo").unwrap();
    assert_eq!(url.port, 8080);
    assert_eq!(url.path, "/repo");

    // A bare host with no path fetches the root.
    assert_eq!(parse_http_url("http://host").unwrap().path, "/");

    // So does one with a query and no path: the authority ends at the query,
    // and the request line names the root's.
    let url = parse_http_url("http://host?x=1").unwrap();
    assert_eq!((url.host.as_str(), url.port), ("host", 80));
    assert_eq!(url.path, "/?x=1");
    let url = parse_http_url("http://host:8080?a=/b").unwrap();
    assert_eq!((url.host.as_str(), url.port), ("host", 8080));
    assert_eq!(url.path, "/?a=/b");

    // A fragment is the reader's, and reaches no request line and no host.
    for (url, path) in [
        ("http://host/x#frag", "/x"),
        ("http://host/x?q=1#frag?no/t", "/x?q=1"),
        ("http://host#frag", "/"),
        ("http://host?q#frag", "/?q"),
    ] {
        let parsed = parse_http_url(url).unwrap_or_else(|reason| panic!("{url}: {reason}"));
        assert_eq!(parsed.host, "host", "{url}");
        assert_eq!(parsed.path, path, "{url}");
    }

    // An authority may end in its colon, which names no port. Port zero is a
    // port, and none that anything listens on.
    assert_eq!(parse_http_url("http://host:/x").unwrap().port, 80);
    assert_eq!(parse_http_url("http://[::1]:/x").unwrap().port, 80);
    for url in ["http://host:0/x", "http://[::1]:0/x", "http://host:00000/x"] {
        let reason = parse_http_url(url).err().expect("port zero is refused");
        assert_eq!(reason, "the port is zero", "{url}");
    }
}

#[test]
fn a_fragment_reaches_no_request_line() {
    let (url, served) =
        serving_and_recording(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd".to_vec());
    HttpFetch::new()
        .fetch(
            &FetchRequest::new(&format!("{url}?q=1#place")),
            &mut Vec::new(),
        )
        .expect("the resource is delivered");
    let request = served.join().expect("the server thread ends");
    assert_eq!(request[0], "GET /x?q=1 HTTP/1.1");
}

#[test]
fn a_host_named_in_another_case_is_the_same_connections() {
    // A host is compared without its case, as the redirect policy compares
    // one, so a mirror spelled two ways keeps the one connection.
    let served = Serving::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst".to_vec());
    let mut fetcher = HttpFetch::new();
    for host in ["localhost", "LOCALHOST", "LocalHost"] {
        let url = format!("http://{host}:{}/x", served.port);
        fetch_repeatedly(&mut fetcher, &url, 1, b"first");
    }
    assert_eq!(served.connections(), 1);
    drop(fetcher);
}

#[test]
fn bracketed_ipv6_authorities_parse() {
    // The brackets are URL syntax keeping the literal's colons from
    // reading as a port separator; the host is carried without them, in
    // the form that resolves, and written back with them.
    let url = parse_http_url("http://[::1]:8080/repo/InRelease").unwrap();
    assert_eq!(url.host, "::1");
    assert_eq!(url.port, 8080);
    assert_eq!(url.path, "/repo/InRelease");
    assert_eq!(url.authority_host(), "[::1]");

    let url = parse_http_url("http://[2001:db8::1]/x").unwrap();
    assert_eq!(url.host, "2001:db8::1");
    assert_eq!(url.port, 80);

    // A host that needs no brackets keeps none.
    assert_eq!(
        parse_http_url("http://deb.debian.org/x")
            .unwrap()
            .authority_host(),
        "deb.debian.org"
    );
}

#[test]
fn malformed_bracketed_authorities_are_rejected() {
    for url in [
        "http://[::1/x",         // unterminated
        "http://[::1]junk/x",    // junk after the literal
        "http://[::1]:notaport", // a port that is not a number
        "http://[nonsense]/x",   // not an IPv6 literal
        "http://[]/x",           // empty
    ] {
        assert!(parse_http_url(url).is_err(), "{url} should be refused");
    }
}

#[test]
fn a_url_that_could_write_a_request_line_of_its_own_is_refused() {
    // The one URL source that reaches the request line having passed no
    // boundary of its own is a redirect `Location`, which is a hostile
    // mirror's string. A CRLF in one would otherwise append headers to the
    // follow-up request, turning the documented cross-host redirect into a
    // request the caller did not compose.
    for url in [
        "http://mirror.example/x\r\nX-Injected: 1",
        "http://mirror.example/x\nX-Injected: 1",
        "http://mirror.example/x HTTP/1.1",
        "http://mirror.example/x\0",
        "http://mirror.exam\rple/x",
    ] {
        assert!(parse_http_url(url).is_err(), "{url:?} should be refused");
    }
    // And a redirect carrying one is refused as the URL it resolves to,
    // rather than reaching the request line.
    let injected = resolve_redirect("http://mirror.example/debian/x", "/pool/y\r\nX-Injected: 1");
    assert!(parse_http_url(&injected).is_err());
}

#[test]
fn a_coordinate_the_check_accepts_reaches_the_request_line_as_written() {
    // The two boundaries answer one question between them: a coordinate
    // `check` accepts is one this client writes into the request line
    // unchanged, and one this client would refuse never gets past `check`.
    use super::super::coordinate::{Nesting, check};
    let accepted = [
        "trixie",
        "buster/updates",
        "main/debian-installer",
        "extra-repos/systemd",
        "dev-libs/libsigc++/libsigc++-2.12.1-1.gpkg.tar",
        "a-b.c_d~e!f$g&h'i(j)k*l+m,n;o=p:q@r",
    ];
    for value in accepted {
        check("the archive's component", value, Nesting::Nested)
            .unwrap_or_else(|reason| panic!("{reason}"));
        let url = super::super::mirror_url("http://mirror.example/debian", value);
        let parsed = parse_http_url(&url).unwrap_or_else(|reason| panic!("{url}: {reason}"));
        assert_eq!(parsed.path, format!("/debian/{value}"));
    }
    for value in ["caf\u{e9}", "a b", "a\u{7f}"] {
        let url = super::super::mirror_url("http://mirror.example/debian", value);
        assert!(parse_http_url(&url).is_err(), "{value:?}");
        assert!(
            check("the archive's component", value, Nesting::Nested).is_err(),
            "{value:?}",
        );
    }
}

#[test]
fn a_network_path_redirect_carries_its_own_authority() {
    // `//host/path` names a host of its own and inherits only the scheme,
    // where an absolute path names a path on the base's host. Reading the
    // first as the second composed a doubled-slash path on the base host,
    // which the same-host policy admits because the host never changed.
    let base = "http://mirror.example/debian/dists/trixie/Release";
    assert_eq!(
        resolve_redirect(base, "//cdn.example/x"),
        "http://cdn.example/x",
    );
    assert_eq!(
        resolve_redirect(base, "//cdn.example:8080/x"),
        "http://cdn.example:8080/x",
    );
    // And it is then a cross-host redirect, which the default policy
    // refuses rather than following.
    let refused = HttpFetch::new()
        .check_redirect(base, &resolve_redirect(base, "//cdn.example/x"))
        .expect_err("a network-path redirect leaves the host");
    assert!(refused.is_failover(), "{refused}");
}

#[test]
fn a_redirect_resolves_against_a_bracketed_origin() {
    // The origin is rebuilt from the parsed host, so the brackets have to
    // come back or the next request would not parse.
    assert_eq!(
        resolve_redirect("http://[::1]:8080/a/b", "/c"),
        "http://[::1]:8080/c"
    );
    assert_eq!(
        resolve_redirect("http://[::1]/a/b", "c"),
        "http://[::1]/a/c"
    );
}

/// A scheme is case-insensitive (RFC 3986 §3.1), and every check in the
/// crate agrees about that.
///
/// `scheme_of` documented it and the authenticated-transport allow-list
/// honoured it, while the parser matched `http://` literally — so
/// `HTTP://host/x` passed the transport check and was then refused by the
/// parser as though it were `https://`, with a message telling the caller
/// to supply a TLS transport for a URL that names no TLS.
#[test]
fn the_scheme_is_matched_case_insensitively() {
    for url in [
        "HTTP://deb.debian.org/debian/x",
        "Http://deb.debian.org/debian/x",
    ] {
        let parsed = parse_http_url(url).unwrap_or_else(|err| panic!("{url}: {err}"));
        assert_eq!(parsed.host, "deb.debian.org");
        assert_eq!(parsed.path, "/debian/x");
    }
    // The path keeps its case; only the scheme is folded.
    assert_eq!(
        parse_http_url("HTTP://host/Mixed/Case").unwrap().path,
        "/Mixed/Case",
    );
}

#[test]
fn non_http_schemes_are_rejected() {
    let err = HttpFetch::new()
        .fetch(&FetchRequest::new("https://host/x"), &mut Vec::new())
        .expect_err("https is not this fetcher's scheme");
    assert!(matches!(err, FetchError::Url { .. }), "{err:?}");
    // The refusal points at the transport a TLS mirror needs rather than
    // reading as a malformed URL, which is the whole of the diagnosis for a
    // caller who has just typed a perfectly good https:// address. It names
    // no one layer's builder, since every layer takes a transport the same
    // way.
    let rendered = err.to_string();
    assert!(
        rendered.contains(TLS_REMEDY),
        "the scheme refusal must name the remedy, got {rendered}",
    );
}

#[test]
fn a_redirect_to_a_url_this_client_cannot_follow_is_the_mirrors_state() {
    // An http:// mirror redirecting to https:// is common, and this client
    // speaks no TLS. Where a mirror sends a request is its own arrangement
    // rather than a URL the caller spelled wrong, so the refusal is a
    // transport failure and a walk over mirrors asks the next one. Allowing
    // cross-host redirects widens where a redirect may go, not what this
    // client can fetch, so it changes nothing here.
    let moved = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://mirror.example/x\r\n\
                      Content-Length: 0\r\nConnection: close\r\n\r\n";
    for cross_host in [false, true] {
        let (url, served) = serving(1, moved.to_vec());
        let err = HttpFetch::new()
            .cross_host_redirects(cross_host)
            .fetch(&FetchRequest::new(&url), &mut Vec::new())
            .expect_err("an https:// target cannot be followed");
        assert!(matches!(err, FetchError::Io { .. }), "{err:?}");
        assert!(err.is_failover(), "{err}");
        assert!(
            ErrorChain::new(&err).to_string().contains(TLS_REMEDY),
            "{err}"
        );
        served.join().expect("the server thread ends");
    }

    // The same for a target that cannot be fetched at all, and for one that
    // names the local filesystem.
    let fetch = HttpFetch::new();
    for target in ["file:///etc/passwd", "http://mirror.example:port/x"] {
        let refused = fetch
            .check_redirect("http://mirror.example/x", target)
            .expect_err("the target is refused");
        assert!(matches!(refused, FetchError::Io { .. }), "{refused:?}");
        assert!(refused.is_failover(), "{refused}");
    }
}

#[test]
fn a_redirect_target_reaches_an_error_with_its_control_characters_escaped() {
    // The target is the mirror's string, and anyone on a plain-HTTP path can
    // write it. An escape sequence carried into the operator's terminal
    // through an error chain could rewrite the screen or, as OSC 52 does,
    // set the clipboard, so a refusal renders it as `{:?}` renders it.
    let hostile = crate::failure::hostile::TEXT;
    let fetch = HttpFetch::new();
    for target in [
        format!("https://mirror.example/{hostile}"),
        format!("http://mirror.example/{hostile}"),
        format!("http://elsewhere.example{hostile}"),
    ] {
        let refused = fetch
            .check_redirect("http://mirror.example/x", &target)
            .expect_err("the target is refused");
        let rendered = ErrorChain::new(&refused).to_string();
        crate::failure::hostile::assert_escaped(&rendered);
        assert!(
            rendered.starts_with("fetching http://mirror.example/x failed"),
            "the refusal names the URL fetched: {rendered:?}",
        );
    }

    // And end to end, from the header a server sent.
    let moved = format!(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: /{hostile}\r\nContent-Length: 0\r\n\
             Connection: close\r\n\r\n"
    );
    let (url, served) = serving(1, moved.into_bytes());
    let err = HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut Vec::new())
        .expect_err("the target cannot be fetched");
    let rendered = ErrorChain::new(&err).to_string();
    assert!(
        !rendered.contains(['\u{1b}', '\u{7}']),
        "a control character reached the error: {rendered:?}",
    );
    assert!(err.is_failover(), "{err}");
    served.join().expect("the server thread ends");
}

/// Serves one response to one request, and hands back the request's header
/// lines.
fn serving_and_recording(response: Vec<u8>) -> (String, std::thread::JoinHandle<Vec<String>>) {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("a loopback listener binds");
    let url = format!(
        "http://{}/x",
        listener.local_addr().expect("the listener is bound"),
    );
    let served = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("the client connects");
        let mut request = BufReader::new(stream.try_clone().expect("the stream clones"));
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            if request.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            lines.push(line.trim_end().to_string());
        }
        let _ = stream.write_all(&response);
        lines
    });
    (url, served)
}

#[test]
fn a_content_coded_body_is_refused_as_this_mirrors_failure() {
    // The request asks for the resource's own bytes, which are what its
    // digest covers. A response that compresses the body regardless is
    // refused before a byte reaches the sink, as a failure a walk over
    // mirrors advances past, rather than handed on to fail the digest.
    let coded = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\
                      Connection: close\r\n\r\nabcd";
    let (url, served) = serving_and_recording(coded.to_vec());
    let mut sink = Vec::new();
    let err = HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut sink)
        .expect_err("a content-coded body is not the resource");
    let request = served.join().expect("the server thread ends");
    assert!(
        request
            .iter()
            .any(|line| line == "Accept-Encoding: identity"),
        "the request asked for no particular coding: {request:?}",
    );
    assert!(matches!(err, FetchError::Io { .. }), "{err:?}");
    assert!(err.is_failover(), "{err}");
    assert!(sink.is_empty(), "the coded body reached the sink");
    assert!(
        ErrorChain::new(&err).to_string().contains("\"gzip\""),
        "{}",
        ErrorChain::new(&err),
    );

    // `identity` is the resource's own bytes, however it is spelled.
    let plain = b"HTTP/1.1 200 OK\r\nContent-Encoding: Identity\r\nContent-Length: 4\r\n\
                      Connection: close\r\n\r\nabcd";
    let (url, served) = serving_and_recording(plain.to_vec());
    let mut sink = Vec::new();
    HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut sink)
        .expect("an identity body is the resource");
    served.join().expect("the server thread ends");
    assert_eq!(sink, b"abcd");
}

#[test]
fn chunked_bodies_decode() {
    let body = "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
    let mut reader = BufReader::new(body.as_bytes());
    let mut out = Vec::new();
    read_chunked(&mut reader, &mut out).unwrap();
    assert_eq!(out, b"Wikipedia");
}

#[test]
fn a_limited_writer_stops_at_its_ceiling() {
    let mut out = Vec::new();
    let mut limited = crate::provision::LimitedWriter::new(&mut out, 4);
    assert!(limited.write_all(b"12345").is_err());
}

#[test]
fn an_oversized_chunk_is_capped_not_buffered() {
    // A chunk announces 16 MiB but only a little data follows. Decoding
    // fails at the sink's ceiling rather than allocating the announced
    // size, proving a hostile chunk framing cannot force a large buffer.
    let mut body = Vec::new();
    body.extend_from_slice(b"1000000\r\n"); // 0x1000000 = 16 MiB announced
    body.extend_from_slice(&[b'x'; 64]);
    let mut reader = BufReader::new(&body[..]);
    let mut out = Vec::new();
    let mut limited = crate::provision::LimitedWriter::new(&mut out, 8);
    let err = read_chunked(&mut reader, &mut limited).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(out.len() <= 8, "no more than the ceiling was buffered");
}

#[test]
fn an_oversized_chunk_terminator_is_rejected() {
    // A chunk body is followed by an unbounded run of bytes where the bare
    // CRLF terminator belongs. The decoder refuses it at the first two rather
    // than buffering without bound.
    let mut body = Vec::new();
    body.extend_from_slice(b"4\r\nWiki"); // one 4-byte chunk...
    body.extend_from_slice(&vec![b'x'; MAX_LINE + 10]); // ...then no terminator
    let mut reader = BufReader::new(&body[..]);
    let mut out = Vec::new();
    let err = read_chunked(&mut reader, &mut out).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn a_non_crlf_chunk_terminator_is_rejected() {
    // Even within the cap, the terminator must be a bare CRLF; stray bytes
    // there signal a broken or hostile framing.
    let body = "4\r\nWikiGARBAGE\r\n0\r\n\r\n";
    let mut reader = BufReader::new(body.as_bytes());
    let mut out = Vec::new();
    let err = read_chunked(&mut reader, &mut out).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    // A run of line ends is not the one line end, and a stream that stops
    // before it has not ended the chunk.
    for body in ["4\r\nWiki\r\r\n0\r\n\r\n", "4\r\nWiki\n0\r\n\r\n"] {
        let err = read_chunked(&mut BufReader::new(body.as_bytes()), &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{body:?}");
    }
    for body in ["", "4", "4\r", "4\r\nWi", "4\r\nWiki", "4\r\nWiki\r"] {
        let err = read_chunked(&mut BufReader::new(body.as_bytes()), &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{body:?}");
    }
}

#[test]
fn a_chunks_size_is_a_line_that_ends_in_crlf() {
    // A reader that takes a bare LF for the end of the line and one that takes
    // it for part of an extension find the chunk beginning in two places.
    for body in [
        "4\nWiki\r\n0\r\n\r\n",
        "4;name=value\nWiki\r\n0\r\n\r\n",
        "4;a\rb\r\nWiki\r\n0\r\n\r\n",
        "4\r\r\nWiki\r\n0\r\n\r\n",
        " 4\r\nWiki\r\n0\r\n\r\n",
        "4\u{a0}\r\nWiki\r\n0\r\n\r\n",
    ] {
        let err = read_chunked(&mut BufReader::new(body.as_bytes()), &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{body:?}");
    }
    // A size its server padded is read, and so is one before an extension set
    // off by whitespace.
    for body in [
        "4   \r\nWiki\r\n0\r\n\r\n",
        "0004 ; name=value\r\nWiki\r\n0\r\n\r\n",
    ] {
        let mut out = Vec::new();
        read_chunked(&mut BufReader::new(body.as_bytes()), &mut out)
            .unwrap_or_else(|err| panic!("{body:?}: {err}"));
        assert_eq!(out, b"Wiki", "{body:?}");
    }
}

#[test]
fn what_frames_a_chunked_body_is_held_to_the_body_it_frames() {
    /// A chunked body of `chunks` chunks of `size` bytes, each stated by
    /// `line` with `{}` as the size.
    fn body(chunks: usize, size: usize, line: &str) -> Vec<u8> {
        let mut body = Vec::new();
        for _ in 0..chunks {
            body.extend_from_slice(line.replace("{}", &format!("{size:x}")).as_bytes());
            body.extend_from_slice(b"\r\n");
            body.extend(std::iter::repeat_n(b'x', size));
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"0\r\n\r\n");
        body
    }
    // A byte of body for each line, in an extension or in leading zeros: the
    // cap on the body counts the byte and not what carried it.
    let padding = "p".repeat(MAX_LINE - 64);
    for line in [
        format!("{{}};{padding}"),
        format!("{}{{}}", "0".repeat(MAX_LINE - 64)),
    ] {
        let stream = body(1024, 1, &line);
        let mut reader = &stream[..];
        let err = read_chunked(&mut reader, &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let read = stream.len() - reader.len();
        assert!(read <= 3 * MAX_LINE, "{read} bytes were read for nothing");
    }

    // What servers send is under it however long the body: a signature on
    // each chunk, a short extension on small ones, and chunks of one byte.
    let signed = format!("{{}};chunk-signature={}", "0".repeat(64));
    for (chunks, size, line) in [
        (4096, 8192, signed.as_str()),
        (100_000, 1, "{};ieof"),
        (100_000, 1, "{}"),
        (10_000, 16, "{};name=\"a value of some length\""),
    ] {
        let mut out = Vec::new();
        read_chunked(&mut &body(chunks, size, line)[..], &mut out)
            .unwrap_or_else(|err| panic!("{line}: {err}"));
        assert_eq!(out.len(), chunks * size, "{line}");
    }
    // One long extension is under it too.
    let line = format!("{{}};note={}", "n".repeat(8 * 1024));
    let mut out = Vec::new();
    read_chunked(&mut &body(1, 1, &line)[..], &mut out).unwrap();
    assert_eq!(out, b"x");
}

#[test]
fn file_urls_read_local_paths() {
    let dir = Scratch::new("http");
    let path = dir.join("resource");
    std::fs::write(&path, b"contents").unwrap();
    let url = format!("file://{}", path.display());
    let mut out = Vec::new();
    HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut out)
        .unwrap();
    assert_eq!(out, b"contents");

    let missing = format!("file://{}", dir.join("absent").display());
    assert!(matches!(
        HttpFetch::new().fetch(&FetchRequest::new(&missing), &mut Vec::new()),
        Err(FetchError::NotFound { .. })
    ));

    // The other spelling of this machine reads the same file.
    let localhost = format!("file://localhost{}", path.display());
    let mut out = Vec::new();
    HttpFetch::new()
        .fetch(&FetchRequest::new(&localhost), &mut out)
        .unwrap();
    assert_eq!(out, b"contents");
}

#[test]
fn a_file_url_naming_anything_but_a_regular_file_is_refused_without_waiting() {
    // A local mirror is a tree an rsync from an upstream fills, and a named
    // pipe left where a file belongs would hold an ordinary open until
    // something opened its other end, outside any deadline. The open does
    // not wait, and the descriptor is refused for not being a file.
    use std::sync::mpsc;

    let dir = Scratch::new("http-file-fifo");
    let pipe = dir.join("Release");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &pipe,
        FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        0,
    )
    .expect("a named pipe is creatable");
    std::fs::create_dir(dir.join("a-directory")).unwrap();

    for name in ["Release", "a-directory"] {
        let url = format!("file://{}", dir.join(name).display());
        let (sent, received) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sent.send(HttpFetch::new().fetch(&FetchRequest::new(&url), &mut Vec::new()));
        });
        let outcome = received
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("the fetch of {name} waited on what holds the path"));
        let err = outcome.expect_err("only a regular file is read");
        assert!(matches!(err, FetchError::Io { .. }), "{name}: {err:?}");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("not a regular file")
                || ErrorChain::new(&err)
                    .to_string()
                    .contains("other than a regular file"),
            "{name}: {}",
            ErrorChain::new(&err),
        );
    }

    // A link to a file is followed, as a server follows one: a local mirror
    // may name one file by two paths.
    std::fs::write(dir.join("InRelease"), b"signed").unwrap();
    std::os::unix::fs::symlink("InRelease", dir.join("alias")).unwrap();
    let mut out = Vec::new();
    HttpFetch::new()
        .fetch(
            &FetchRequest::new(&format!("file://{}", dir.join("alias").display())),
            &mut out,
        )
        .expect("a link to a file is read through");
    assert_eq!(out, b"signed");
}

#[test]
fn a_file_fetch_is_held_to_the_request_deadline() {
    // `request_timeout` bounds one fetch whatever its scheme. A deadline
    // already reached fails the open, and one reached part way through
    // fails the next read rather than copying on.
    let dir = Scratch::new("http-file-deadline");
    let path = dir.join("resource");
    std::fs::write(&path, b"contents").unwrap();
    let url = format!("file://{}", path.display());
    let err = HttpFetch::new()
        .request_timeout(Some(Duration::ZERO))
        .fetch(&FetchRequest::new(&url), &mut Vec::new())
        .expect_err("a reached deadline ends the fetch");
    assert!(
        ErrorChain::new(&err).to_string().contains(DEADLINE_ELAPSED),
        "{}",
        ErrorChain::new(&err),
    );
    assert!(err.is_failover(), "{err}");

    let mut reader = LocalReader {
        file: File::open(&path).unwrap(),
        deadline: Some(Instant::now() - Duration::from_secs(1)),
    };
    let err = reader
        .read(&mut [0u8; 8])
        .expect_err("a read past the deadline fails");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn a_built_file_url_reads_back_as_the_path_it_was_built_from() {
    // The two directions of the same scheme: what `file_url` writes is what
    // the fetcher resolves, for a path that exists and for one that does
    // not yet.
    let dir = Scratch::new("http-file-url");
    let path = dir.join("resource");
    std::fs::write(&path, b"contents").unwrap();

    let url = file_url(&path).unwrap();
    let mut out = Vec::new();
    HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut out)
        .unwrap();
    assert_eq!(out, b"contents");

    let unwritten = file_url(&dir.join("pool")).unwrap();
    assert_eq!(
        local_file_path(&unwritten, unwritten.strip_prefix("file://").unwrap()).unwrap(),
        dir.join("pool").to_str().unwrap(),
    );
}

/// The local path the fetcher reads for `url`, or the refusal.
fn read_back(url: &str) -> Result<std::path::PathBuf, FetchError> {
    let rest = after_scheme(url, "file").expect("a file:// URL");
    decode_file_path(url, local_file_path(url, rest)?)
}

#[test]
fn a_relative_path_is_made_absolute_and_every_byte_is_nameable() {
    // A `file://` URL carries a path from a root, and carries it as text,
    // so a byte that is not text, or text a URL cannot hold as written, is
    // an escape.
    let url = file_url(Path::new("pool")).unwrap();
    let expected = std::env::current_dir().unwrap().join("pool");
    assert_eq!(read_back(&url).unwrap(), expected);

    use std::os::unix::ffi::OsStrExt as _;
    for (path, spelled) in [
        (&b"/srv/\xff\xfe"[..], "file:///srv/%FF%FE"),
        (b"/srv/My Pool/100%", "file:///srv/My%20Pool/100%25"),
        (b"/srv/a\nb", "file:///srv/a%0Ab"),
        (b"/srv/plain-name_1.0~rc", "file:///srv/plain-name_1.0~rc"),
    ] {
        let path = Path::new(std::ffi::OsStr::from_bytes(path));
        let url = file_url(path).unwrap();
        assert_eq!(url, spelled);
        assert!(!url.contains(char::is_whitespace), "{url:?}");
        assert_eq!(read_back(&url).unwrap(), path, "{url}");
    }
}

#[test]
fn a_path_a_url_must_escape_is_read_through_its_url() {
    // The pool a caller names by path is the one the fetcher reads, however
    // the path is spelled.
    let dir = Scratch::new("http-file-url-escaped");
    let pool = dir.join("My Pool 100%");
    std::fs::create_dir(&pool).unwrap();
    std::fs::write(pool.join("Release"), b"contents").unwrap();

    let url = crate::provision::mirror_url(&file_url(&pool).unwrap(), "Release");
    let mut out = Vec::new();
    HttpFetch::new()
        .fetch(&FetchRequest::new(&url), &mut out)
        .unwrap();
    assert_eq!(out, b"contents");
}

#[test]
fn an_escape_that_would_change_the_path_is_refused() {
    // Decoding is one pass over each component as written, and an escape
    // may spell a name but never the shape of the path: no separator the
    // written URL does not show, no NUL, and no dot segment.
    for url in [
        "file:///srv/pool/a%2F..%2F..%2Fetc/passwd",
        "file:///srv/pool/%2e%2e/%2E%2E/etc/passwd",
        "file:///srv/pool/.%2e/etc/passwd",
        "file:///srv/pool/x%00y",
        "file:///srv/pool/%zz",
        "file:///srv/pool/x%",
    ] {
        assert!(
            matches!(read_back(url), Err(FetchError::Url { .. })),
            "{url} should be refused",
        );
    }
    // A dot segment written as one is the caller's to write, as it was
    // before any escape was read: `std::path::absolute` keeps one.
    assert_eq!(
        read_back("file:///srv/pool/../other").unwrap(),
        Path::new("/srv/pool/../other"),
    );
}

#[test]
fn a_file_url_naming_another_host_is_refused_rather_than_read_relative() {
    // The authority sits between `file://` and the path. Left on the front
    // of the string it is not an authority at all: `File::open` resolves
    // what remains against the process's current directory, so a URL naming
    // a remote host would quietly read a different file on this one and
    // report it as though the URL had been honoured.
    for url in [
        "file://otherhost/srv/pool/Release",
        // The `localhost` prefix is matched as a whole authority, not as a
        // prefix of one: this is the host `localhostile`, and reading it as
        // the relative path `ile/x` is exactly the confusion above.
        "file://localhostile/x",
        "file://localhost",
        "file://",
    ] {
        match HttpFetch::new().fetch(&FetchRequest::new(url), &mut Vec::new()) {
            Err(FetchError::Url { .. }) => {}
            other => panic!("{url} should be refused, got {other:?}"),
        }
    }
}

#[test]
fn a_declared_size_caps_the_body_below_the_default_ceiling() {
    // The signed release states the length of every index and the index the
    // length of every package, so a request usually arrives with a ceiling
    // far below `MAX_BODY`. A source that answers with more must fail at
    // the stated length rather than at two gigabytes. The `file://` path
    // carries the same cap as the HTTP one, and is the one a unit test can
    // reach without a server.
    let dir = Scratch::new("http-cap");
    let path = dir.join("index");
    std::fs::write(&path, vec![b'x'; 4096]).unwrap();
    let url = format!("file://{}", path.display());

    let mut out = Vec::new();
    let err = HttpFetch::new()
        .fetch(&FetchRequest::new(&url).sized(16), &mut out)
        .expect_err("a body over the declared size is refused");
    assert!(matches!(err, FetchError::Io { .. }), "{err:?}");
    assert!(out.len() <= 16, "more than the ceiling was written");

    // The whole resource arrives when the declared size admits it, and a
    // request with no declared size is bounded by `MAX_BODY` alone.
    for request in [FetchRequest::new(&url).sized(4096), FetchRequest::new(&url)] {
        let mut out = Vec::new();
        HttpFetch::new().fetch(&request, &mut out).unwrap();
        assert_eq!(out.len(), 4096);
    }
}

#[test]
fn an_oversized_framing_line_is_rejected() {
    // A line longer than the cap with no newline is refused rather than
    // buffered without bound.
    let long = vec![b'a'; MAX_LINE + 10];
    let mut reader = BufReader::new(&long[..]);
    let mut line = String::new();
    let err = read_line_limited(&mut reader, &mut line).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn more_headers_than_the_cap_are_rejected() {
    let mut body = String::new();
    for i in 0..=MAX_HEADERS {
        body.push_str(&format!("X-Pad-{i}: v\r\n"));
    }
    // No blank separator: the section never ends.
    let mut reader = BufReader::new(body.as_bytes());
    let err = read_headers(&mut reader).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn only_an_http_status_line_is_read_as_one() {
    assert_eq!(
        read_status(&mut &b"HTTP/1.1 200 OK\r\n"[..]).unwrap(),
        Status {
            version: (1, 1),
            code: 200
        },
    );
    // The name is compared case-insensitively, and the version travels with
    // the code because whether the connection may be held turns on it.
    assert_eq!(
        read_status(&mut &b"http/1.0 404 x\r\n"[..]).unwrap(),
        Status {
            version: (1, 0),
            code: 404
        },
    );
    for line in [
        // A greeting whose second word parses as a number is not a status
        // line; a mirror URL pointed at the wrong port should say so here
        // rather than fail somewhere further on.
        &b"220 587 ESMTP ready\r\n"[..],
        &b"SSH-2.0-OpenSSH_9.9\r\n"[..],
        &b"HTTP/ 200 OK\r\n"[..],
        &b"HTTP/1.1\r\n"[..],
        &b"\r\n"[..],
        // RFC 9112 spells a version with one digit on each side of the
        // dot, and this client reads the digits, so a token that is not
        // one is refused rather than read as some version or other.
        &b"HTTP/11 200 OK\r\n"[..],
        &b"HTTP/1.x 200 OK\r\n"[..],
        &b"HTTP/1.10 200 OK\r\n"[..],
        // A non-ASCII first token must be refused, not panicked on.
        "\u{e9}\u{e9}\u{e9} 200 OK\r\n".as_bytes(),
        // A code is three digits: whether a body follows turns on it, and a
        // reader that took `0204` for another status would look for one.
        &b"HTTP/1.1 0204 No Content\r\n"[..],
        &b"HTTP/1.1 20 OK\r\n"[..],
    ] {
        let err = read_status(&mut { line }).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{line:?}");
    }
}

#[test]
fn a_complete_header_section_parses() {
    let body = "Content-Length: 9\r\nLocation: /elsewhere\r\n\r\nWikipedia";
    let mut reader = BufReader::new(body.as_bytes());
    let headers = read_headers(&mut reader).unwrap();
    assert_eq!(headers.content_length, Some(9));
    assert_eq!(headers.location.as_deref(), Some("/elsewhere"));
    assert!(!headers.chunked);
    // A repeat that agrees with the first is not a contradiction.
    let mut reader = BufReader::new("Content-Length: 9\r\nContent-Length: 9\r\n\r\n".as_bytes());
    assert_eq!(read_headers(&mut reader).unwrap().content_length, Some(9));
}

#[test]
fn a_truncated_header_section_is_rejected() {
    // A mirror that sends a status line and closes cleanly must not read as
    // a complete, unframed response: that would deliver an empty body as a
    // successful fetch.
    let mut reader = BufReader::new("Server: mirror\r\n".as_bytes());
    let err = read_headers(&mut reader).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn an_unusable_content_length_is_rejected() {
    for body in [
        "Content-Length: abc\r\n\r\n",                     // not a number
        "Content-Length: 18446744073709551616\r\n\r\n",    // past u64
        "Content-Length: 9\r\nContent-Length: 10\r\n\r\n", // contradictory
        "Content-Length: +9\r\n\r\n",                      // a sign
        "Content-Length:\r\n\r\n",                         // empty
        "Content-Length: 9\u{a0}\r\n\r\n",                 // not OWS
    ] {
        let mut reader = BufReader::new(body.as_bytes());
        let err = read_headers(&mut reader).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{body:?}");
    }
}

#[test]
fn a_chunk_size_is_hex_digits_and_nothing_else() {
    // A sign is no part of `1*HEXDIG`, and the size decides where the chunk
    // ends. An extension after a `;` is still read past.
    for body in ["+4\r\nWiki\r\n0\r\n\r\n", "\r\nWiki\r\n0\r\n\r\n"] {
        let mut reader = BufReader::new(body.as_bytes());
        let err = read_chunked(&mut reader, &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{body:?}");
    }
    let mut reader = BufReader::new("4;name=value\r\nWiki\r\n0\r\n\r\n".as_bytes());
    let mut out = Vec::new();
    read_chunked(&mut reader, &mut out).unwrap();
    assert_eq!(out, b"Wiki");
}

#[test]
fn transfer_codings_are_read_as_a_list_of_tokens() {
    // `chunked` is the one coding this client reads, and it is matched as
    // a token in the comma-separated list, across repeated field lines.
    for body in [
        "Transfer-Encoding: chunked\r\n\r\n",
        "Transfer-Encoding: Chunked\r\n\r\n",
        "Transfer-Encoding: , chunked\r\n\r\n",
    ] {
        let mut reader = BufReader::new(body.as_bytes());
        assert!(read_headers(&mut reader).unwrap().chunked, "{body:?}");
    }
    // A coding it does not read leaves the body unreadable, a substring is
    // not the token, and chunked twice is not a framing a sender may use.
    for body in [
        "Transfer-Encoding: gzip, chunked\r\n\r\n",
        "Transfer-Encoding: notchunked\r\n\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        "Transfer-Encoding: identity\r\n\r\n",
        // A field that names no coding at all still says that a
        // Content-Length does not frame the body, and not what does.
        "Transfer-Encoding:\r\n\r\n",
        "Transfer-Encoding: ,\r\nContent-Length: 5\r\n\r\n",
        // The whitespace around a token is a space or a tab, and U+00A0 is
        // no part of one.
        "Transfer-Encoding: \u{a0}chunked\r\n\r\n",
    ] {
        let mut reader = BufReader::new(body.as_bytes());
        let err = read_headers(&mut reader).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{body:?}");
    }
}

#[test]
fn a_folded_field_line_continues_the_field_before_it() {
    // A line beginning with whitespace continues the previous field's
    // value. Read as a field of its own, this one would be a framing header
    // the server did not send.
    let body = "X-Note: first\r\n Content-Length: 99\r\n\r\n";
    let mut reader = BufReader::new(body.as_bytes());
    let headers = read_headers(&mut reader).unwrap();
    assert_eq!(headers.content_length, None);

    // A folded value is read whole, so a framing field split across lines
    // is read as one.
    let mut reader = BufReader::new("Location: /a\r\n\t/b\r\n\r\n".as_bytes());
    assert_eq!(
        read_headers(&mut reader).unwrap().location.as_deref(),
        Some("/a /b")
    );

    // A continuation with no field before it continues nothing.
    let mut reader = BufReader::new(" Content-Length: 9\r\n\r\n".as_bytes());
    let err = read_headers(&mut reader).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn a_line_of_whitespace_continues_a_field_rather_than_ending_the_section() {
    // Only a line holding nothing at all ends a section. Taken for one, the
    // line of spaces here left the Content-Length after it to be read as the
    // body, which a response framed by it does not begin with.
    for blank in [" ", "   ", "\t", " \t "] {
        let body = format!("X-Note: first\r\n{blank}\r\nContent-Length: 9\r\n\r\nWikipedia");
        let mut reader = BufReader::new(body.as_bytes());
        let headers = read_headers(&mut reader).unwrap_or_else(|err| panic!("{blank:?}: {err}"));
        assert_eq!(headers.content_length, Some(9), "{blank:?}");
        let mut rest = String::new();
        reader.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "Wikipedia", "{blank:?}");
    }
    // Nor does one of what Unicode calls whitespace and HTTP does not, which
    // begins no continuation either.
    for blank in ["\u{b}", "\u{c}", "\u{85}", "\u{a0}"] {
        let body = format!("X-Note: first\r\n{blank}\r\nContent-Length: 9\r\n\r\nWikipedia");
        let err = read_headers(&mut BufReader::new(body.as_bytes())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{blank:?}");
    }
}

#[test]
fn a_line_that_is_no_field_line_is_refused() {
    // Each of these is a line one reader of the response passes over and
    // another reads as framing, so it is refused wherever it stands: a
    // connection held past it would serve the next request from a place the
    // two disagree about.
    for line in [
        "Content-Length : 5",
        "Content-Length\t: 5",
        "Content Length: 5",
        "Content-Length",
        "no colon at all",
        ": no name",
        "Content-L\u{e9}ngth: 5",
        "(Content-Length): 5",
    ] {
        let section = format!("X-Note: first\r\n{line}\r\n\r\n");
        let err = read_headers(&mut BufReader::new(section.as_bytes())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{line:?}");
        let err = read_trailers(&mut BufReader::new(section.as_bytes())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{line:?}");
    }
    // A field with no value is a field line, and so is one whose name holds
    // any character of a token.
    let section = "X-Empty:\r\nX-1_!#$%&'*+.^`|~:v\r\nContent-Length:9\r\n\r\n";
    let headers = read_headers(&mut BufReader::new(section.as_bytes())).unwrap();
    assert_eq!(headers.content_length, Some(9));
}

#[test]
fn a_head_holding_a_bare_cr_or_a_nul_is_refused() {
    // A reader that takes a bare CR for the end of a line reads another head
    // from these bytes than one that does not.
    for section in [
        "X-Note: first\r\n\r\r\nContent-Length: 9\r\n\r\n",
        "X-Note: first\rContent-Length: 9\r\n\r\n",
        "X-Note: first\r\r\n\r\n",
        "X-Note: fi\0rst\r\n\r\n",
    ] {
        let err = read_headers(&mut BufReader::new(section.as_bytes())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{section:?}");
    }
    let err = read_status(&mut &b"HTTP/1.1 200 OK\r\r\n"[..]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn a_head_cut_short_inside_its_last_line_is_rejected() {
    // The blank line ends the head once its terminator has arrived. Taken as
    // whole without it, a response cut there is an empty body, or none, where
    // a length or an end of stream frames it.
    for section in ["Content-Length: 0\r\n\r", "Content-Length: 0\r\n "] {
        let err = read_headers(&mut BufReader::new(section.as_bytes())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{section:?}");
    }
    for line in [&b""[..], b"HTTP/1.1 200 OK", b"HTTP/1.1 200 OK\r"] {
        let err = read_status(&mut { line }).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{line:?}");
    }
}

#[test]
fn a_head_of_bare_line_feeds_is_read() {
    // RFC 9112 section 2.2 has a recipient take a bare LF for a line's end,
    // and a script that writes its own head sends one.
    let response = b"HTTP/1.1 200 OK\nX-Note: a\n b\nContent-Length: 5\n\nfirst".to_vec();
    let served = Serving::new(response);
    let mut fetcher = HttpFetch::new();
    fetch_repeatedly(&mut fetcher, &served.url, 2, b"first");
    assert_eq!(served.connections(), 1);
    drop(fetcher);
}

#[test]
fn a_malformed_head_fails_the_fetch_and_costs_its_connection() {
    // Which of two readings the peer meant is not for this client to guess,
    // so the request fails as this mirror's failure, and nothing more is read
    // from a connection the next response's place on is in doubt.
    for head in [
        "HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\nfirst",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding:\r\n\r\nfirst",
        "HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\nnot a field\r\n\r\nfirst",
    ] {
        let served = Serving::new(head.as_bytes().to_vec());
        let mut fetcher = HttpFetch::new();
        let mut out = Vec::new();
        let err = fetcher
            .fetch(&FetchRequest::new(&served.url), &mut out)
            .expect_err("the head is refused");
        assert!(matches!(err, FetchError::Io { .. }), "{head:?}: {err:?}");
        assert!(err.is_failover(), "{head:?}: {err}");
        assert!(out.is_empty(), "{head:?}");
        assert!(fetcher.idle.is_none(), "{head:?}");
        assert_eq!(served.connections(), 1, "{head:?}");
        drop(fetcher);
    }
}

#[test]
fn relative_redirects_resolve_against_the_base() {
    let base = "http://mirror.example/debian/dists/trixie/InRelease";
    // An absolute path replaces the base path.
    assert_eq!(
        resolve_redirect(base, "/other/Release"),
        "http://mirror.example/other/Release"
    );
    // A relative path resolves against the base path's directory.
    assert_eq!(
        resolve_redirect(base, "Release.gpg"),
        "http://mirror.example/debian/dists/trixie/Release.gpg"
    );
    // An absolute URL is returned unchanged; a non-default port is kept.
    assert_eq!(
        resolve_redirect(base, "http://cdn.example/x"),
        "http://cdn.example/x"
    );
    assert_eq!(
        resolve_redirect("http://host:8080/a/b", "c"),
        "http://host:8080/a/c"
    );
}

#[test]
fn a_redirect_resolves_as_rfc_3986_resolves_a_reference() {
    // The normal and the abnormal examples of section 5.4, against its base,
    // but for the fragments, which no request carries, and for `http:g`, which
    // names an `http` URL without an authority and is refused below.
    let base = "http://a/b/c/d;p?q";
    for (reference, target) in [
        ("g", "http://a/b/c/g"),
        ("./g", "http://a/b/c/g"),
        ("g/", "http://a/b/c/g/"),
        ("/g", "http://a/g"),
        ("//g", "http://g"),
        ("?y", "http://a/b/c/d;p?y"),
        ("g?y", "http://a/b/c/g?y"),
        ("#s", "http://a/b/c/d;p?q"),
        ("g#s", "http://a/b/c/g"),
        ("g?y#s", "http://a/b/c/g?y"),
        (";x", "http://a/b/c/;x"),
        ("g;x", "http://a/b/c/g;x"),
        ("g;x?y#s", "http://a/b/c/g;x?y"),
        ("", "http://a/b/c/d;p?q"),
        (".", "http://a/b/c/"),
        ("./", "http://a/b/c/"),
        ("..", "http://a/b/"),
        ("../", "http://a/b/"),
        ("../g", "http://a/b/g"),
        ("../..", "http://a/"),
        ("../../", "http://a/"),
        ("../../g", "http://a/g"),
        ("../../../g", "http://a/g"),
        ("../../../../g", "http://a/g"),
        ("/./g", "http://a/g"),
        ("/../g", "http://a/g"),
        ("g.", "http://a/b/c/g."),
        (".g", "http://a/b/c/.g"),
        ("g..", "http://a/b/c/g.."),
        ("..g", "http://a/b/c/..g"),
        ("./../g", "http://a/b/g"),
        ("./g/.", "http://a/b/c/g/"),
        ("g/./h", "http://a/b/c/g/h"),
        ("g/../h", "http://a/b/c/h"),
        ("g;x=1/./y", "http://a/b/c/g;x=1/y"),
        ("g;x=1/../y", "http://a/b/c/y"),
        ("g?y/./x", "http://a/b/c/g?y/./x"),
        ("g?y/../x", "http://a/b/c/g?y/../x"),
        // An authority of the reference's own, its path resolved the same way
        // and its scheme read in any case.
        ("//g/a/../h?y", "http://g/h?y"),
        ("HTTP://g/a/./b/..", "http://g/a/"),
        ("http://g?y", "http://g?y"),
        ("http://g/x#s", "http://g/x"),
        // Another scheme's URL, and an `http` one with no authority, are the
        // redirect policy's to refuse as they stand.
        ("g:h", "g:h"),
        ("mailto:someone@host", "mailto:someone@host"),
        ("https://g/x", "https://g/x"),
        ("file:///etc/passwd", "file:///etc/passwd"),
        ("http:g", "http:g"),
        // A `:` a path reference holds past its first segment is not a scheme's.
        ("./g:h", "http://a/b/c/g:h"),
        ("g/h:i", "http://a/b/c/g/h:i"),
        ("?a:b", "http://a/b/c/d;p?a:b"),
    ] {
        assert_eq!(resolve_redirect(base, reference), target, "{reference:?}");
    }
    // A slash in the base's query is no directory of its path, and a base with
    // no path has the root's.
    assert_eq!(
        resolve_redirect("http://host/a/b?x=/c/d", "e"),
        "http://host/a/e",
    );
    assert_eq!(resolve_redirect("http://host", "e"), "http://host/e");
    assert_eq!(resolve_redirect("http://host?x", "e"), "http://host/e");
}

#[test]
fn a_redirect_to_a_scheme_without_an_authority_is_refused_and_not_requested() {
    // A `Location` naming another scheme has no `//` to tell it by, and read
    // as a relative path it is a request to the mirror for a file of that name.
    for location in ["mailto:someone@host", "http:x", "data:,x"] {
        let response =
            format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n");
        let served = Serving::new(response.into_bytes());
        let err = HttpFetch::new()
            .fetch(&FetchRequest::new(&served.url), &mut Vec::new())
            .expect_err("the redirect is refused");
        let chain = ErrorChain::new(&err).to_string();
        assert!(chain.contains(&format!("{location:?}")), "{chain}");
        assert!(err.is_failover(), "{chain}");
        assert_eq!(served.connections(), 1, "{location}");
    }
}

#[test]
fn cross_host_redirects_are_refused_by_default() {
    let fetch = HttpFetch::new();
    let from = "http://mirror.example/debian/pool/x.deb";
    // A same-host redirect (only the path changes) is allowed.
    assert!(
        fetch
            .check_redirect(from, "http://mirror.example/pool/y.deb")
            .is_ok()
    );
    // A redirect to another host is refused: it is the blind SSRF vector.
    // Carried as a transport failure, so a walk asks the next mirror rather
    // than aborting the list over where this one sends its requests.
    let refused = fetch
        .check_redirect(from, "http://169.254.169.254/latest/meta-data")
        .expect_err("a cross-host redirect is refused");
    assert!(matches!(refused, FetchError::Io { .. }), "{refused:?}");
    assert!(refused.is_failover(), "{refused}");
    // So is another port on the same host, which is the same vector aimed
    // at whatever else that host is running.
    let refused = fetch
        .check_redirect(from, "http://mirror.example:9000/pool/y.deb")
        .expect_err("a cross-port redirect is refused");
    assert!(matches!(refused, FetchError::Io { .. }), "{refused:?}");
    assert!(refused.is_failover(), "{refused}");
    // Opting in allows the cross-host CDN redirect.
    let permissive = HttpFetch::new().cross_host_redirects(true);
    assert!(
        permissive
            .check_redirect(from, "http://cdn.example/x.deb")
            .is_ok()
    );
}

#[test]
fn a_passed_deadline_fails_the_read() {
    // A reader whose deadline is already in the past fails before touching
    // the inner stream, so a trickling body cannot outlast the deadline.
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("a loopback listener binds");
    let stream = TcpStream::connect(listener.local_addr().expect("the listener is bound"))
        .expect("the loopback connection is made");
    let mut reader = DeadlineReader {
        inner: stream,
        deadline: Some(Instant::now() - Duration::from_secs(1)),
        io_timeout: None,
    };
    let mut buf = [0u8; 8];
    let err = reader.read(&mut buf).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn a_references_scheme_is_told_from_a_path() {
    assert_eq!(reference_scheme("http://host/x"), Some("http"));
    assert_eq!(reference_scheme("file:///etc/passwd"), Some("file"));
    assert_eq!(reference_scheme("mailto:x"), Some("mailto"));
    for path in [
        "/relative/path",
        "relative",
        "a/b:c",
        "?a:b",
        "#a:b",
        "1a:b",
        ":b",
        "",
    ] {
        assert_eq!(reference_scheme(path), None, "{path:?}");
    }
}
