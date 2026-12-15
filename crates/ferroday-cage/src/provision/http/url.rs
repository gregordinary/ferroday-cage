//! The URLs the client requests: an `http://` URL's authority and request
//! target ([`parse_http_url`]), and a redirect's location resolved against the
//! URL that answered with it ([`resolve_redirect`]).

use std::borrow::Cow;

use super::TLS_REMEDY;

/// A parsed `http://` URL.
pub(super) struct HttpUrl {
    /// The host as it is resolved and compared: a DNS name, an IPv4 literal,
    /// or an IPv6 literal with its URL brackets removed.
    pub(super) host: String,
    pub(super) port: u16,
    /// The path and query, as the request line names them.
    pub(super) path: String,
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

    /// The authority as a URL and a `Host:` header write it: the host as
    /// [`authority_host`](Self::authority_host) spells it, then the port after
    /// a `:`, left out where it is 80, which `http://` implies.
    pub(super) fn authority(&self) -> String {
        if self.port == 80 {
            self.authority_host().into_owned()
        } else {
            format!("{}:{}", self.authority_host(), self.port)
        }
    }
}

/// The scheme a URL reference begins with, or `None` for a relative one (RFC
/// 3986 section 4.1): what stands before its first `:`, where that is the
/// spelling of a scheme and no `/`, `?` or `#` comes before it.
///
/// A second answer beside [`scheme_of`](crate::provision::fetch::scheme_of),
/// which asks what scheme a URL names and takes one only with the `://` every
/// URL this crate fetches has. A reference is another grammar: `mailto:x` is a
/// URL of another scheme, and not a path on the server that sent it.
fn reference_scheme(reference: &str) -> Option<&str> {
    let end = reference.find([':', '/', '?', '#'])?;
    let (scheme, rest) = reference.split_at(end);
    (rest.starts_with(':') && crate::provision::fetch::is_scheme(scheme)).then_some(scheme)
}

/// `url` without its fragment, which names a place in the resource for whoever
/// reads it and is no part of what a server is asked for (RFC 9110 section
/// 7.1).
pub(super) fn without_fragment(url: &str) -> &str {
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
///
/// [`HttpFetch::check_redirect`]: crate::provision::http::HttpFetch::check_redirect
pub(super) fn resolve_redirect(base: &str, location: &str) -> String {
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
    let origin = format!("http://{}", parsed.authority());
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
pub(super) fn split_query(path: &str) -> (&str, &str) {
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
/// scheme as [`scheme_of`](crate::provision::fetch::scheme_of) reads one,
/// compared case-insensitively.
///
/// Only the scheme is case-insensitive; the rest of the URL is returned exactly
/// as written, since a path is not.
pub(super) fn after_scheme<'u>(url: &'u str, scheme: &str) -> Option<&'u str> {
    let named = crate::provision::fetch::scheme_of(url)?;
    named
        .eq_ignore_ascii_case(scheme)
        .then(|| &url[named.len() + "://".len()..])
}

/// Parses an `http://host[:port][/path][?query]` URL, or answers why it is not
/// one this client fetches. A fragment is left out: a request does not carry
/// one.
///
/// The scheme is matched case-insensitively, as RFC 3986 §3.1 requires and as
/// [`scheme_of`](crate::provision::fetch::scheme_of) documents. A literal
/// comparison would let `HTTP://` be a URL one check in this crate accepts and
/// another refuses, with the second refusing it for the wrong reason.
///
/// A URL carrying anything outside printable ASCII is refused whole, and that
/// refusal is this client's request-line boundary.
/// [`request`](crate::provision::http::HttpFetch::request) interpolates the
/// parsed path verbatim into `GET <path> HTTP/1.1`, and every other URL this
/// crate composes has already passed a check of its own — `coordinate::check`
/// for a layer's own coordinates, `is_safe_pool_path` for a pool path,
/// `Algorithm::is_hex` for a digest. `coordinate::check` holds a coordinate to
/// a subset of what this accepts, so a value it accepts reaches the server as
/// it was written. A redirect `Location` has passed none: it is a hostile
/// mirror's string, and one holding a CR or an LF would otherwise write headers
/// of its own into the follow-up request. Refusing here covers the whole URL
/// rather than the path alone, since the host reaches the request line too,
/// through the `Host:` header.
pub(super) fn parse_http_url(url: &str) -> Result<HttpUrl, String> {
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
    // Read as part of the host it would be a name no resolver answers, which is
    // the mirror's failure to whoever walks past it.
    if authority.contains('@') {
        return Err(bad(
            "the URL carries a user or a password, and this client sends no credentials",
        ));
    }
    // An authority that ends in `:` names no port (RFC 3986 section 3.2.3), and
    // port zero is none a connection is made to.
    let port = |port: &str| match port {
        "" => Ok(80),
        port => match crate::number::digits(port) {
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
            // No host name holds a colon, so more than one is an IPv6 literal.
            Some((host, _)) if host.contains(':') => {
                return Err(bad(
                    "the host holds a colon; an IPv6 literal is written in brackets, as \
                     http://[::1]:8080/",
                ));
            }
            Some((host, stated)) => (host.to_string(), port(stated)?),
            None => (authority.to_string(), 80),
        }
    };
    if host.is_empty() {
        return Err(bad("the host is empty"));
    }
    Ok(HttpUrl { host, port, path })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::http::HttpFetch;
    use crate::provision::{Fetch as _, FetchError, FetchRequest};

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
    fn an_authority_this_client_cannot_ask_is_the_caller_s_to_spell() {
        // Each would otherwise reach the resolver as a host name and fail there,
        // as a mirror that is down does.
        for (url, says) in [
            ("http://user:pw@mirror:8080/debian", "credentials"),
            ("http://user@mirror/debian", "credentials"),
            ("http://user@[::1]/debian", "credentials"),
            ("http://::1/debian", "brackets"),
            ("http://2001:db8::1:8080/debian", "brackets"),
        ] {
            let err = HttpFetch::new()
                .fetch(&FetchRequest::new(url), &mut Vec::new())
                .expect_err(url);
            assert!(
                matches!(&err, FetchError::Url { reason, .. } if reason.contains(says)),
                "{url}: {err:?}",
            );
            assert!(!err.is_failover(), "{url}: {err}");
        }
        // Past the authority, neither character means anything.
        let url = parse_http_url("http://mirror/a@b:c").unwrap();
        assert_eq!((url.host.as_str(), url.path.as_str()), ("mirror", "/a@b:c"));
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
    fn an_authority_names_its_port_unless_it_is_80() {
        for (url, authority) in [
            ("http://host/x", "host"),
            ("http://host:80/x", "host"),
            ("http://host:8080/x", "host:8080"),
            ("http://[::1]/x", "[::1]"),
            ("http://[::1]:8080/x", "[::1]:8080"),
        ] {
            assert_eq!(parse_http_url(url).unwrap().authority(), authority, "{url}");
        }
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
        let injected =
            resolve_redirect("http://mirror.example/debian/x", "/pool/y\r\nX-Injected: 1");
        assert!(parse_http_url(&injected).is_err());
    }

    #[test]
    fn a_coordinate_the_check_accepts_reaches_the_request_line_as_written() {
        // The two boundaries answer one question between them: a coordinate
        // `check` accepts is one this client writes into the request line
        // unchanged, and one this client would refuse never gets past `check`.
        use crate::provision::coordinate::{Nesting, check};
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
            let url = crate::provision::mirror_url("http://mirror.example/debian", value);
            let parsed = parse_http_url(&url).unwrap_or_else(|reason| panic!("{url}: {reason}"));
            assert_eq!(parsed.path, format!("/debian/{value}"));
        }
        for value in ["caf\u{e9}", "a b", "a\u{7f}"] {
            let url = crate::provision::mirror_url("http://mirror.example/debian", value);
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
}
