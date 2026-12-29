use super::super::pin::UnheldReason;
use super::*;

#[test]
fn pool_path_shapes_are_validated() {
    assert!(is_safe_pool_path("pool/p/pkg/pkg_1.0_amd64.deb"));
    assert!(!is_safe_pool_path(""));
    assert!(!is_safe_pool_path("/etc/passwd"));
    assert!(!is_safe_pool_path("pool/../../etc/passwd"));
    assert!(!is_safe_pool_path("pool/x\0y.deb"));
    // The pool path is interpolated into an HTTP request line, so nothing
    // that could end that line, start a header, or split the line's three
    // fields may pass. A folded deb822 value carries a real newline.
    assert!(!is_safe_pool_path("pool/p.deb\r\nX-Injected: 1"));
    assert!(!is_safe_pool_path("pool/p.deb\nX-Injected: 1"));
    assert!(!is_safe_pool_path("pool/p.deb HTTP/1.1"));
    assert!(!is_safe_pool_path("pool/\u{e9}clair.deb"));
}

#[test]
fn a_pool_path_that_asks_for_something_else_is_refused() {
    // A query and a fragment end the path where a URL is read, a backslash is a
    // separator to a server that reads one as such, and a path ending in a
    // separator or a `.` names a directory. Encoded, each is what the server
    // decodes it to.
    for path in [
        "pool/p.deb?signature=1",
        "pool/p.deb#fragment",
        "pool/..\\..\\etc\\passwd",
        "pool/p.deb%3fx=1",
        "pool/p.deb%23x",
        "pool/..%5cetc/passwd",
        "pool/p/",
        "pool/p.deb/.",
        ".",
        "./",
        "pool/p%2f",
    ] {
        assert!(!is_safe_pool_path(path), "{path} should be refused");
    }
}

#[test]
fn a_pool_path_an_archive_generator_writes_is_accepted() {
    // `dpkg-scanpackages .` and `apt-ftparchive packages .` write the leading
    // `./`, a directory given with its slash writes the doubled one, and the
    // rest are the characters a Debian package's file name holds.
    for path in [
        "./hello_2.10-3_amd64.deb",
        "pool/./hello_2.10-3_amd64.deb",
        "pool//hello_2.10-3_amd64.deb",
        "hello_2.10-3_amd64.deb",
        "pool/g++-14_14.2.0-19~deb13u1_amd64.deb",
        "pool/hello_1:2.10-3_amd64.deb",
    ] {
        assert!(is_safe_pool_path(path), "{path} should be accepted");
    }
}

#[test]
fn a_percent_encoded_traversal_is_refused() {
    // The literal path carries no `..` component, but the server that
    // resolves the request line decodes it first, so the check has to read
    // it the way the server will. Encoding the separator is the same trick
    // in another spelling, and `%25` is the one that would let a second
    // decoding pass reveal what this one did not see.
    for path in [
        "pool/%2e%2e/%2e%2e/etc/passwd",
        "pool/%2E%2E/etc/passwd",
        "pool/..%2fetc/passwd",
        "pool/%252e%252e/etc/passwd",
        // A malformed escape reaches a decoder that may read it either way.
        "pool/%2/x.deb",
        "pool/%zz/x.deb",
        "pool/x.deb%",
        // Decoded control characters would split the request line as surely
        // as literal ones.
        "pool/p.deb%0d%0aX-Injected:%201",
    ] {
        assert!(!is_safe_pool_path(path), "{path} should be refused");
    }
    // A path that decodes to itself is unaffected, encoded bytes included:
    // a pool path is free to carry an escape that names an ordinary
    // character.
    assert!(is_safe_pool_path("pool/p/pkg/pkg_1%3a2.0-1_amd64.deb"));
}

#[test]
fn a_stanza_reports_its_installed_size_and_source_package() {
    let text = format!(
        "Package: bind9-dnsutils\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/p.deb\n\
             SHA256: {}\nSize: 158742\nInstalled-Size: 412\nSource: bind9 (1:9.20.4-1)\n",
        "a".repeat(64),
    );
    let index = Index::parse(&text, "amd64");
    let package = index.get("bind9-dnsutils").expect("the stanza parses");
    // The archive's own unit, kibibytes, rather than bytes: a value that
    // differs from the mirror's is one more thing that can disagree with it.
    assert_eq!(package.installed_size, Some(412));
    // `Size:` is the wire length of the `.deb`, in bytes, and bounds what
    // the download may spend before its digest is checked.
    assert_eq!(package.size, Some(158_742));
    // The version belongs to the source package rather than to this binary
    // one, so only the name is kept.
    assert_eq!(package.source.as_deref(), Some("bind9"));
}

#[test]
fn a_source_naming_the_package_itself_reads_as_no_source() {
    // Debian says "the source package has this name" by omitting the field,
    // so a stanza that states it anyway is read the same way, leaving one
    // representation of that case rather than two.
    assert_eq!(source_name("hello", "hello"), None);
    assert_eq!(source_name("hello (2.10-3)", "hello"), None);
    assert_eq!(source_name("", "hello"), None);
    assert_eq!(source_name("hello", "hello-data").as_deref(), Some("hello"));
    assert_eq!(
        source_name("hello (2.10-3)", "libhello1").as_deref(),
        Some("hello")
    );
}

#[test]
fn a_stanza_stating_no_size_or_a_malformed_one_still_parses() {
    // Neither field is required by Debian Policy and nothing the bootstrap
    // does depends on either, so their absence is reported rather than
    // dropping a package the install needs.
    let base = format!(
        "Package: pp\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/p.deb\nSHA256: {}\n",
        "a".repeat(64),
    );
    let index = Index::parse(&base, "amd64");
    let package = index.get("pp").expect("the stanza parses");
    assert_eq!(package.installed_size, None);
    assert_eq!(package.size, None);
    assert_eq!(package.source, None);

    let malformed = format!("{base}Installed-Size: unknown\nSize: huge\n");
    let index = Index::parse(&malformed, "amd64");
    let package = index.get("pp").expect("the stanza still parses");
    assert_eq!(package.installed_size, None);
    assert_eq!(package.size, None);
}

#[test]
fn a_malformed_digest_or_pool_path_drops_the_stanza() {
    // A stanza whose digest is not 64 hex characters, or whose pool path
    // could traverse out of a mirror root, is dropped rather than parsed.
    let base = "Package: pp\nVersion: 1.0\nArchitecture: amd64\n";
    let traversing = format!(
        "{base}Filename: pool/../../../etc/passwd\nSHA256: {}\n",
        "a".repeat(64)
    );
    assert!(Index::parse(&traversing, "amd64").get("pp").is_none());

    let bad_digest = format!("{base}Filename: pool/p.deb\nSHA256: ../../../etc/foo\n");
    assert!(Index::parse(&bad_digest, "amd64").get("pp").is_none());

    let good = format!("{base}Filename: pool/p.deb\nSHA256: {}\n", "a".repeat(64));
    assert!(Index::parse(&good, "amd64").get("pp").is_some());
}

#[test]
fn a_stanza_is_kept_under_either_digest_and_held_to_each_one_s_shape() {
    let stanza = |digests: &str| {
        format!(
            "Package: held\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/p.deb\n\
                 {digests}\n"
        )
    };
    let sha256 = "a".repeat(64);
    let sha512 = "b".repeat(128);
    let read = |digests: &str| {
        Index::parse(&stanza(digests), "amd64")
            .get("held")
            .map(|package| package.digests.clone())
    };
    let both = read(&format!("SHA256: {sha256}\nSHA512: {sha512}")).expect("both read");
    assert_eq!(
        (both.sha256(), both.sha512()),
        (Some(sha256.as_str()), Some(sha512.as_str()))
    );
    let alone = read(&format!("SHA512: {sha512}")).expect("a SHA-512 alone reads");
    assert_eq!(
        (alone.sha256(), alone.sha512()),
        (None, Some(sha512.as_str()))
    );
    // Neither, or either in the wrong shape, drops the stanza.
    assert_eq!(read("MD5sum: d41d8cd98f00b204e9800998ecf8427e"), None);
    assert_eq!(read(&format!("SHA256: {sha256}\nSHA512: {sha256}")), None);
    assert_eq!(read(&format!("SHA512: {}", sha512.to_uppercase())), None);
}

#[test]
fn a_stanza_naming_a_package_outside_policy_is_dropped() {
    // The name goes on to progress reports and errors as written, so it is
    // held to policy's alphabet before anything reads it. The pool path is
    // a safe one throughout, so the name is what drops each stanza. dpkg
    // installs the upper-case, `_`, and one-character names; no archive
    // publishes one.
    let stanza = |name: &str| {
        format!(
            "Package: {name}\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/p.deb\n\
                 SHA256: {}\n\n",
            "a".repeat(64),
        )
    };
    let hostile = ferroday_cage_testkit::hostile::TEXT;
    for name in [
        hostile, "Upper", "lib_c", "x", "-lead", ".dot", "a/b", "a b",
    ] {
        let text = format!("{}{}", stanza(name), stanza("kept"));
        let index = Index::parse(&text, "amd64");
        assert!(index.get(name).is_none(), "{name:?} was kept");
        assert!(
            index.get("kept").is_some(),
            "{name:?} dropped its neighbour"
        );
        assert!(!index.into_available().contains(name), "{name:?}");
    }
}

#[test]
fn a_stanza_stating_a_version_outside_policy_is_dropped() {
    // A version reaches a pin's refusals as written, so it is held to
    // policy's alphabet as the index is read. dpkg refuses each of these.
    let stanza = |version: &str| {
        format!(
            "Package: held\nVersion: {version}\nArchitecture: amd64\nFilename: pool/p.deb\n\
                 SHA256: {}\n\n",
            "a".repeat(64),
        )
    };
    let hostile = ferroday_cage_testkit::hostile::TEXT;
    for version in [hostile, "1.0_1", "1.0/1", "1 0"] {
        let text = format!("{}{}", stanza(version), stanza("1.0"));
        let index = Index::parse(&text, "amd64");
        let kept = index.get("held").expect("the well-formed stanza is kept");
        assert_eq!(kept.version, "1.0", "{version:?}");
        assert_eq!(index.offers("held").len(), 1, "{version:?}");
        assert_eq!(index.skipped(), 1, "{version:?}");
    }
}

#[test]
fn policy_admits_every_shape_an_archive_name_takes() {
    for name in [
        "0ad",
        "g++",
        "libstdc++6",
        "lib32z1-dev",
        "python3.13",
        "x11-common",
        "e2fsprogs",
    ] {
        assert!(is_package_name(name), "{name:?}");
    }
    for name in [
        "", "a", "A", "Libc6", "lib_c", "-a", "+a", ".a", "a/b", "a\u{1b}b",
    ] {
        assert!(!is_package_name(name), "{name:?}");
    }
}

#[test]
fn stanzas_split_and_fold() {
    let text = "\
Package: one
Depends: a, b
Multi-Line:
 line one
 line two

Package: two
Version: 1.0
";
    let stanzas: Vec<_> = document::parse(text).collect();
    assert_eq!(stanzas.len(), 2);
    assert_eq!(stanzas[0].get("package").as_deref(), Some("one"));
    assert_eq!(
        stanzas[0].get("multi-line").as_deref(),
        Some("\nline one\nline two")
    );
    assert_eq!(stanzas[1].get("Version").as_deref(), Some("1.0"));

    // A whitespace-only line separates too, as it does for every other
    // deb822 reader; taken as a continuation it would fold the second
    // stanza into the first.
    let padded = "Package: one\n \nPackage: two\n";
    let stanzas: Vec<_> = document::parse(padded).collect();
    assert_eq!(stanzas.len(), 2);
    assert_eq!(stanzas[1].get("Package").as_deref(), Some("two"));
}

#[test]
fn relations_parse_alternatives_and_keep_constraints() {
    let deps = parse_relations("libc6 (>= 2.41), mawk | gawk | awk, foo:any", "amd64");
    assert_eq!(deps.len(), 3);
    assert_eq!(deps[0][0].name, "libc6");
    // The constraint is carried, not stripped: it is the question a layered
    // resolve has to put to the base's actual version.
    assert_eq!(
        deps[0][0].constraint.as_ref().unwrap().to_string(),
        ">= 2.41"
    );
    assert_eq!(
        deps[1].iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
        ["mawk", "gawk", "awk"]
    );
    // An unversioned alternative carries no constraint, which any version
    // of the name satisfies.
    assert!(deps[1][0].constraint.is_none());
    // An architecture qualifier is not a version clause.
    assert_eq!(deps[2][0].name, "foo");
    assert!(deps[2][0].constraint.is_none());
    assert_eq!(deps[2][0].qualifier, Qualifier::Any);
}

#[test]
fn what_a_stanza_states_is_settled_as_the_index_is_merged() {
    // A package is read from its stanza when it is first asked for, so what the
    // merge ranks, seeds and lists it by has to be what that read finds, and a
    // stanza that reads as no package has to be left out by the merge.
    let foreign = |fields: &str| {
        offer("foreign", "1.0", fields).replace("Architecture: amd64", "Architecture: arm64")
    };
    let text = [
        offer(
            "folded",
            "1.0",
            "Provides: aa,\n bb (= 2)\nBreaks: cc,\n dd (<< 1)",
        ),
        offer("seeded", "1.0", "Essential: YES\nPriority: Required"),
        offer("weird", "1.0", "Priority: weird\nConflicts: aa | dd"),
        offer("weird", "2.0", "Provides: ee"),
        foreign("Provides: ff"),
        // Counted, whatever architecture it states.
        foreign("").replace("SHA256: ", "SHA256: not-"),
        offer("folded-version", "1.0", "").replace("Version: 1.0", "Version: 1.0\n 2.0"),
    ]
    .concat();
    let index = Index::parse(&text, "amd64");
    index.read_all();
    assert_eq!((index.package_count(), index.skipped()), (3, 2));
    assert_eq!(index.providers("bb"), ["folded"]);
    assert_eq!(index.clashing("dd"), ["folded"], "weird 1.0 is not kept");
    assert_eq!(index.providers("ee"), ["weird"]);
    assert!(index.providers("ff").is_empty());
    assert_eq!(index.base_seed(Priority::Required), ["seeded"]);
}

#[test]
fn a_stanza_mentions_the_names_its_relations_parse_to() {
    let mentioned = |text: &str| -> Vec<String> {
        let mut names = Vec::new();
        let stanza = document::parse(text).next().expect("a stanza");
        Read::of(stanza, 0, "amd64", |name| names.push(name.to_string()));
        names
    };
    // The package's own name, then each field's in apt's order rather than the
    // stanza's, a name mentioned twice named twice.
    assert_eq!(
        mentioned(
            "Package: own\nProvides: prov (= 1)\nEnhances: enh\nReplaces: repl (<< 2)\n\
             Suggests: sugg | own\nRecommends: rec\nBreaks: brk:any\nConflicts: conf\n\
             Built-Using: src (= 1)\nDepends: dep (>= 1) | alt, own\nPre-Depends: pre\n"
        ),
        [
            "own", "pre", "dep", "alt", "own", "conf", "brk", "rec", "sugg", "own", "repl", "enh",
            "prov",
        ],
    );
    // What ends a name, what stands around one, and what names nothing.
    for (value, names) in [
        ("a", &["a"][..]),
        ("a (>= 1), b(= 2) ,c\t(<< 3)", &["a", "b", "c"]),
        ("a:any, b:i386 (>= 1), c:", &["a", "b", "c"]),
        ("a [amd64 !i386], b[arm64], c<!nocheck>", &["a", "b", "c"]),
        ("a|b | c|d:any(>= 1)|e", &["a", "b", "c", "d", "e"]),
        ("  a  , \u{a0}b\u{2003}c", &["a", "b"]),
        ("a b, c (", &["a", "c"]),
        ("a,\n b,\n  c\n | d", &["a", "b", "c", "d"]),
        (",, |a||, b|", &["a", "b"]),
        (
            "(>= 1), :any, [amd64], <nocheck>, \u{e9}=\u{1f4a9}",
            &["\u{e9}=\u{1f4a9}"],
        ),
        ("", &[]),
    ] {
        let stanza = format!("Depends: {value}\n");
        assert_eq!(mentioned(&stanza), names, "{value:?}");
        let atoms: Vec<String> = parse_relations(value, "amd64")
            .into_iter()
            .flatten()
            .map(|atom| atom.name)
            .collect();
        assert_eq!(atoms, names, "{value:?}");
    }

    // A name's place is that of its first mention, whatever mentions it later.
    let text = "Package: one\nDepends: two, three\n\nPackage: two\nDepends: four, one, three\n";
    let index = Index::parse(text, "amd64");
    let places = ["one", "two", "three", "four"].map(|name| index.mentioned(name));
    assert_eq!(places, [0, 1, 2, 3]);
}

#[test]
fn a_dependency_s_qualifier_is_read_against_the_native_architecture() {
    let read = |text: &str| -> Vec<(String, Qualifier)> {
        parse_relations(text, "amd64")
            .into_iter()
            .flatten()
            .map(|atom| (atom.to_string(), atom.qualifier))
            .collect()
    };
    assert_eq!(
        read("perl:any (>= 5.36), libc6:amd64, gcc:native, zlib1g:i386, data:all | plain"),
        [
            ("perl:any (>= 5.36)".to_string(), Qualifier::Any),
            ("libc6".to_string(), Qualifier::Native),
            ("gcc".to_string(), Qualifier::Native),
            (
                "zlib1g:i386".to_string(),
                Qualifier::Foreign("i386".to_string())
            ),
            (
                "data:all".to_string(),
                Qualifier::Foreign("all".to_string())
            ),
            ("plain".to_string(), Qualifier::Native),
        ],
    );
    // A group whose one alternative names nothing is kept, for nothing to
    // answer.
    assert_eq!(parse_relations("libc6:i386", "amd64").len(), 1);
    assert!(Qualifier::Any.admits(true) && !Qualifier::Any.admits(false));
    assert!(!Qualifier::Foreign("i386".to_string()).admits(true));
}

#[test]
fn provides_carry_the_version_they_declare() {
    let provided = parse_provides("awk, libz.so (= 1.0), mail-transport-agent");
    let names: Vec<&str> = provided.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["awk", "libz.so", "mail-transport-agent"]);
    // A bare provide has no version to compare, so it answers only an
    // unversioned dependency; `= 1.0` answers a versioned one too.
    assert_eq!(provided[0].version, None);
    assert_eq!(provided[1].version.as_deref(), Some("1.0"));
    assert_eq!(provided[2].version, None);
}

#[test]
fn conflicts_and_breaks_read_their_qualifiers_as_apt_does() {
    // Read as a dependency's qualifier is: an entry naming another
    // architecture is kept, and names nothing.
    let clashes = parse_clashes(
        Some("plain, old (<< 2), here:amd64, self:native, there:i386, indep:all"),
        Some("ma:any (>= 1.0), alt1 | alt2"),
        "amd64",
    );
    let read: Vec<String> = clashes.iter().map(ToString::to_string).collect();
    assert_eq!(
        read,
        [
            "Conflicts: plain",
            "Conflicts: old (<< 2)",
            "Conflicts: here",
            "Conflicts: self",
            "Conflicts: there:i386",
            "Conflicts: indep:all",
            "Breaks: ma:any (>= 1.0)",
            "Breaks: alt1",
            "Breaks: alt2",
        ],
    );
    assert_eq!(clashes[6].atom.qualifier, Qualifier::Any);
    assert!(!clashes[4].atom.qualifier.admits(true));
    assert!(parse_clashes(None, None, "amd64").is_empty());
}

#[test]
fn a_stanza_records_what_it_clashes_with_and_its_multi_arch() {
    let text = format!(
        "{}{}",
        fixture::stanza(
            "postfix",
            "3.10",
            &fixture::digest_of("postfix"),
            "Conflicts: mail-transport-agent\nBreaks: libfoo1 (<< 2)\n\
                 Provides: mail-transport-agent\nMulti-Arch: foreign",
        ),
        fixture::stanza(
            "perl",
            "5.40",
            &fixture::digest_of("perl"),
            "Multi-Arch: allowed"
        ),
    );
    let index = Index::parse(&text, "amd64");
    let postfix = index.get("postfix").unwrap();
    assert_eq!(postfix.clashes.len(), 2);
    assert!(!postfix.multi_arch_allowed);
    assert!(index.get("perl").unwrap().multi_arch_allowed);
    assert_eq!(index.clashing("mail-transport-agent"), ["postfix"]);
    assert_eq!(index.clashing("libfoo1"), ["postfix"]);
    assert!(index.clashing("perl").is_empty());
}

#[test]
fn a_provides_relation_other_than_equals_provides_nothing() {
    // Policy permits only `=` in a Provides, and apt reads a package stating
    // another as providing nothing by that entry: `Depends: vv` is unmet by a
    // package that `Provides: vv (>= 1)`. A version with no operator is `=`.
    let provided = parse_provides("weird (>= 2.0), plain, exact (= 1.0), bare (3.0)");
    let read: Vec<(&str, Option<&str>)> = provided
        .iter()
        .map(|provided| (provided.name.as_str(), provided.version.as_deref()))
        .collect();
    assert_eq!(
        read,
        [
            ("plain", None),
            ("exact", Some("1.0")),
            ("bare", Some("3.0"))
        ]
    );
}

#[test]
fn index_keeps_highest_version_and_filters_arch() {
    let text = "\
Package: pkg
Version: 1.0
Architecture: amd64
Filename: pool/p/pkg/pkg_1.0_amd64.deb
Size: 100
SHA256: 6161610000000000000000000000000000000000000000000000000000000000
Priority: required

Package: pkg
Version: 2.0
Architecture: amd64
Filename: pool/p/pkg/pkg_2.0_amd64.deb
Size: 100
SHA256: 6262620000000000000000000000000000000000000000000000000000000000
Priority: required

Package: other-arch
Version: 1.0
Architecture: arm64
Filename: pool/o/other/other.deb
Size: 1
SHA256: 6363630000000000000000000000000000000000000000000000000000000000
";
    let index = Index::parse(text, "amd64");
    assert_eq!(index.get("pkg").unwrap().version, "2.0");
    assert_eq!(
        index.get("pkg").unwrap().digests.sha256(),
        Some("6262620000000000000000000000000000000000000000000000000000000000")
    );
    assert!(index.get("other-arch").is_none());
    // Priority carried on the retained (highest) version.
    assert_eq!(index.base_seed(Priority::Required), ["pkg"]);
}

#[test]
fn base_seed_honors_the_priority_floor() {
    // Four packages across three priority bands plus one essential package
    // whose own priority is below every floor.
    let text = "\
Package: ess
Version: 1.0
Architecture: amd64
Filename: pool/ess.deb
SHA256: 6100000000000000000000000000000000000000000000000000000000000000
Priority: optional
Essential: yes

Package: req
Version: 1.0
Architecture: amd64
Filename: pool/req.deb
SHA256: 6200000000000000000000000000000000000000000000000000000000000000
Priority: required

Package: imp
Version: 1.0
Architecture: amd64
Filename: pool/imp.deb
SHA256: 6300000000000000000000000000000000000000000000000000000000000000
Priority: important

Package: std
Version: 1.0
Architecture: amd64
Filename: pool/std.deb
SHA256: 6400000000000000000000000000000000000000000000000000000000000000
Priority: standard
";
    let index = Index::parse(text, "amd64");
    // The default floor is required: the essential package (regardless of
    // its own low priority) and the required package seed, nothing lower.
    assert_eq!(index.base_seed(Priority::Required), ["ess", "req"]);
    // An important floor adds that band but not standard.
    assert_eq!(index.base_seed(Priority::Important), ["ess", "imp", "req"]);
    // A standard floor adds that band too.
    assert_eq!(
        index.base_seed(Priority::Standard),
        ["ess", "imp", "req", "std"],
    );
}

#[test]
fn priority_parses_case_insensitively() {
    // Case-insensitive both ways, and every name round-trips through the
    // rendering the archive itself writes.
    assert_eq!("required".parse(), Ok(Priority::Required));
    assert_eq!("Important".parse(), Ok(Priority::Important));
    assert_eq!("STANDARD".parse(), Ok(Priority::Standard));
    assert_eq!("optional".parse(), Ok(Priority::Optional));
    assert_eq!("extra".parse(), Ok(Priority::Extra));
    for &priority in Priority::ALL {
        let name = priority.as_str();
        assert_eq!(priority.to_string(), name);
        assert_eq!(name.parse(), Ok(priority));
    }
    let err = "bogus"
        .parse::<Priority>()
        .expect_err("bogus is no priority");
    assert_eq!(err.text(), "bogus");
    assert_eq!(
        err.to_string(),
        "unknown priority \"bogus\", expected one of required, important, standard, optional, \
         extra"
    );
    // The ordering is most-essential-first, so a lower band compares
    // greater and a floor admits everything at least as essential.
    assert!(Priority::Required < Priority::Important);
    assert!(Priority::Important < Priority::Standard);
}

#[test]
fn providers_are_indexed() {
    let text = "\
Package: mawk
Version: 1.0
Architecture: amd64
Filename: pool/m/mawk/mawk.deb
Size: 1
SHA256: 6100000000000000000000000000000000000000000000000000000000000000
Provides: awk

Package: gawk
Version: 1.0
Architecture: amd64
Filename: pool/g/gawk/gawk.deb
Size: 1
SHA256: 6200000000000000000000000000000000000000000000000000000000000000
Provides: awk
";
    let index = Index::parse(text, "amd64");
    let mut providers = index.providers("awk").to_vec();
    providers.sort();
    assert_eq!(providers, ["gawk", "mawk"]);
}

#[test]
fn merge_tags_origin_and_breaks_ties_to_the_first_repository() {
    // The same name at the same version in two repositories: the first
    // repository (origin 0) wins the tie and its origin is retained. A
    // higher version in the second repository wins outright.
    let primary = "\
Package: shared
Version: 1.0
Architecture: amd64
Filename: pool/shared_1.0.deb
SHA256: 702d736861726564000000000000000000000000000000000000000000000000

Package: only-primary
Version: 1.0
Architecture: amd64
Filename: pool/only-primary.deb
SHA256: 702d6f6e6c790000000000000000000000000000000000000000000000000000
";
    let extra = "\
Package: shared
Version: 1.0
Architecture: amd64
Filename: pool/shared_1.0.deb
SHA256: 652d736861726564000000000000000000000000000000000000000000000000

Package: newer
Version: 2.0
Architecture: amd64
Filename: pool/newer_2.0.deb
SHA256: 652d6e6577657200000000000000000000000000000000000000000000000000
";
    let index = Index::merge(sources([(0, primary), (1, extra)]), "amd64", &Pins::none());
    // The tie retains origin 0's package (the primary), by its digest.
    let shared = index.get("shared").unwrap();
    assert_eq!(shared.origin, 0);
    assert_eq!(
        shared.digests.sha256(),
        Some("702d736861726564000000000000000000000000000000000000000000000000")
    );
    // A package only the second repository ships is tagged with its origin.
    assert_eq!(index.get("newer").unwrap().origin, 1);
    assert_eq!(index.get("only-primary").unwrap().origin, 0);
}

#[test]
fn merge_keeps_the_highest_version_across_repositories() {
    // A higher version in the second repository supersedes the first,
    // carrying its origin.
    let primary = "\
Package: pkg
Version: 1.0
Architecture: amd64
Filename: pool/pkg_1.0.deb
SHA256: 6f6c640000000000000000000000000000000000000000000000000000000000
";
    let extra = "\
Package: pkg
Version: 2.0
Architecture: amd64
Filename: pool/pkg_2.0.deb
SHA256: 6e65770000000000000000000000000000000000000000000000000000000000
";
    let index = Index::merge(sources([(0, primary), (1, extra)]), "amd64", &Pins::none());
    let pkg = index.get("pkg").unwrap();
    assert_eq!(pkg.version, "2.0");
    assert_eq!(pkg.origin, 1);
}

#[test]
fn a_repository_s_indexes_are_read_apart_however_each_ends() {
    // An index ends with the last field of its last stanza, not with a blank
    // line. Read as one text, two would fold the second's first stanza into the
    // first's last one, and the package it names would stop existing with every
    // digest verified.
    let stanza = |name: &str, version: &str| offer(name, version, "").trim_end().to_string();
    let texts = [
        // The last field without so much as a line ending, then with one, then
        // with several blank lines.
        stanza("aa", "1.0"),
        format!("{}\n", stanza("bb", "1.0")),
        // An empty component, as a pool declared before the build that fills it
        // publishes one.
        String::new(),
        "   \n".to_string(),
        format!("{}\n\n\n", stanza("cc", "1.0")),
        // One repository, so the higher version is kept whichever of its indexes
        // states it.
        stanza("aa", "2.0"),
    ];
    let index = Index::merge(
        sources(texts.iter().map(|text| (0, text.as_str()))),
        "amd64",
        &Pins::none(),
    );
    let version = |name: &str| index.get(name).map(|package| package.version.as_str());
    assert_eq!(version("aa"), Some("2.0"));
    assert_eq!(index.offers("aa").len(), 1);
    assert_eq!(version("bb"), Some("1.0"));
    assert_eq!(version("cc"), Some("1.0"));
    assert_eq!((index.package_count(), index.skipped()), (3, 0));
}

/// A one-stanza index offering `name` at `version`, with `extra` fields,
/// its digest distinct for each name and version.
fn offer(name: &str, version: &str, extra: &str) -> String {
    let digest = fixture::digest_of(&format!("{name}{version}"));
    fixture::stanza(name, version, &digest, extra)
}

/// An index over the primary trixie (origin 0) and, at origins 1 and 2, a
/// backports suite and experimental, ranked as their releases mark them.
fn ranked(primary: &str, backports: &str, experimental: &str) -> Index<'static> {
    ranked_under(primary, backports, experimental, &Pins::none())
}

/// [`ranked`], merged under `pins`.
fn ranked_under(primary: &str, backports: &str, experimental: &str, pins: &Pins) -> Index<'static> {
    Index::merge(
        [
            Source {
                origin: 0,
                suite: "trixie",
                priority: ReleasePriority::Default,
                text: fixture::kept(primary),
            },
            Source {
                origin: 1,
                suite: "trixie-backports",
                priority: ReleasePriority::AutomaticUpgrades,
                text: fixture::kept(backports),
            },
            Source {
                origin: 2,
                suite: "experimental",
                priority: ReleasePriority::NotAutomatic,
                text: fixture::kept(experimental),
            },
        ],
        "amd64",
        pins,
    )
}

/// The pin holding `name` at the entry `index` offers it at from `origin`.
fn pin_of(index: &Index<'_>, name: &str, origin: usize) -> Pins {
    let held = index
        .offers(name)
        .iter()
        .find(|offer| offer.origin == origin)
        .expect("the index offers the name from that origin");
    Pins::holding(std::slice::from_ref(index.package(held)))
}

#[test]
fn a_lower_ranked_release_does_not_supersede_a_higher_one() {
    // apt's default priorities: experimental's 1 and backports' 100 lose
    // to a default release's 500 whatever the versions, so adding either to
    // reach one package does not upgrade everything it carries.
    let index = ranked(
        &format!(
            "{}{}",
            offer("libc6", "2.41-1", ""),
            offer("gcc", "14.2-1", "")
        ),
        &offer("gcc", "15.1-1~bpo13+1", ""),
        &format!(
            "{}{}{}",
            offer("libc6", "2.43-1", ""),
            offer("gcc", "16.0-1", ""),
            offer("only-experimental", "1.0", ""),
        ),
    );
    assert_eq!(index.get("libc6").unwrap().version, "2.41-1");
    assert_eq!(index.get("libc6").unwrap().origin, 0);
    assert_eq!(index.get("gcc").unwrap().version, "14.2-1");
    // A name nothing else offers is the lower release's to supply.
    assert_eq!(index.get("only-experimental").unwrap().origin, 2);
    // The other versions are kept, the candidate first, for a request that
    // names a release.
    let gcc: Vec<_> = index.offers("gcc").iter().map(|p| p.origin).collect();
    assert_eq!(gcc, [0, 1, 2]);
    assert_eq!(
        index
            .in_release("gcc", "experimental")
            .unwrap()
            .unwrap()
            .version,
        "16.0-1"
    );
    assert!(
        index
            .in_release("libc6", "trixie-backports")
            .unwrap()
            .is_none()
    );
}

#[test]
fn backports_outranks_experimental_where_neither_is_outranked() {
    let index = ranked("", &offer("tool", "1.0~bpo", ""), &offer("tool", "2.0", ""));
    assert_eq!(index.get("tool").unwrap().version, "1.0~bpo");
}

#[test]
fn the_base_is_seeded_from_the_primary_alone() {
    // debootstrap seeds from one archive. A pool or a vendor repository
    // marking a package required does not draw it into every bootstrap
    // that names the repository; a seeded name still resolves to the
    // version that wins it.
    let primary = format!(
        "{}{}",
        offer("base-files", "13.8", "Priority: required"),
        offer("dpkg", "1.22", "Essential: yes"),
    );
    let vendor = format!(
        "{}{}",
        offer("vendor-agent", "1.0", "Priority: required"),
        offer("base-files", "13.9", "Priority: optional"),
    );
    let index = Index::merge(
        sources([(0, primary.as_str()), (1, vendor.as_str())]),
        "amd64",
        &Pins::none(),
    );
    assert_eq!(index.base_seed(Priority::Required), ["base-files", "dpkg"]);
    assert_eq!(index.get("base-files").unwrap().origin, 1);
}

#[test]
fn an_installed_version_is_upgraded_only_as_apt_would() {
    // An installed version stands at 100, or higher where a release still
    // offers it, and nothing below it is ever taken.
    let index = ranked(
        &format!(
            "{}{}{}",
            offer("from-main", "1.0", ""),
            offer("from-bpo", "0.9", ""),
            offer("newer-in-main", "3.0", ""),
        ),
        &format!(
            "{}{}{}",
            offer("from-main", "1.1~bpo", ""),
            offer("from-bpo", "1.1~bpo", ""),
            offer("newer-in-main", "2.5~bpo", ""),
        ),
        &format!(
            "{}{}",
            offer("from-bpo", "2.0", ""),
            offer("from-experimental", "2.0", ""),
        ),
    );
    // Installed from main, which still offers it at 500: backports' newer
    // version at 100 does not replace it.
    assert!(index.upgrade_over("from-main", "1.0").is_none());
    // Installed from backports, which no default release offers: it stands
    // at 100, and backports' newer version, at 100 too, is the upgrade.
    // experimental's higher one at 1 is not.
    assert_eq!(
        index.upgrade_over("from-bpo", "1.0~bpo").unwrap().version,
        "1.1~bpo"
    );
    // experimental never replaces what is installed.
    assert!(index.upgrade_over("from-experimental", "1.0").is_none());
    // A default release's newer version always does, over backports'.
    assert_eq!(
        index.upgrade_over("newer-in-main", "2.0").unwrap().version,
        "3.0"
    );
    // Nothing below the installed version is a candidate: no downgrade.
    assert!(index.upgrade_over("newer-in-main", "4.0").is_none());
}

#[test]
fn a_release_answers_a_pinned_name_with_its_pinned_version_alone() {
    // `name/release` takes the release's highest version, unless the pin
    // holds the name: then the release answers with the pinned version, or
    // the pin refuses, naming what the release offers instead.
    let (primary, backports) = (offer("kernel", "6.12", ""), offer("kernel", "6.16~bpo", ""));
    let unpinned = ranked(&primary, &backports, "");
    let at_trixie = pin_of(&unpinned, "kernel", 0);
    let at_backports = pin_of(&unpinned, "kernel", 1);

    let index = ranked_under(&primary, &backports, "", &at_backports);
    let taken = index.in_release("kernel", "trixie-backports").unwrap();
    assert_eq!(
        taken.map(|p| (p.version.as_str(), p.origin)),
        Some(("6.16~bpo", 1))
    );

    let index = ranked_under(&primary, &backports, "", &at_trixie);
    match index.in_release("kernel", "trixie-backports") {
        Err(unheld) => {
            assert_eq!(unheld.package, "kernel");
            assert_eq!(unheld.version, "6.12");
            assert_eq!(
                unheld.reason,
                UnheldReason::Release {
                    release: "trixie-backports".to_string(),
                    archive: "6.16~bpo".to_string(),
                },
            );
        }
        other => panic!("expected the pin refused, got {other:?}"),
    }
    // A release that does not carry the name at all is not the pin's to
    // refuse: there is nothing there to resolve around it.
    assert!(matches!(
        index.in_release("kernel", "experimental"),
        Ok(None)
    ));
}

#[test]
fn a_release_offering_the_pinned_version_over_other_bytes_refuses_the_pin() {
    // One version in two releases, rebuilt in the second. The release named
    // offers the pinned version, but not the pinned bytes.
    let primary = offer("tool", "1.0", "");
    let rebuilt = primary.replace(
        &format!(
            "SHA256: {}",
            &primary[primary.find("SHA256: ").unwrap() + 8..][..64]
        ),
        &format!("SHA256: {}", "f".repeat(64)),
    );
    assert_ne!(primary, rebuilt, "the rebuild records other bytes");
    let pins = pin_of(&ranked(&primary, "", ""), "tool", 0);
    let index = ranked_under(&primary, &rebuilt, "", &pins);
    match index.in_release("tool", "trixie-backports") {
        Err(unheld) => assert!(
            matches!(&unheld.reason, UnheldReason::Digest { archive, .. } if archive.hex() == "f".repeat(64)),
            "{unheld:?}",
        ),
        other => panic!("expected the pin refused, got {other:?}"),
    }
    assert!(index.in_release("tool", "trixie").unwrap().is_some());
}

#[test]
fn an_installed_pinned_name_is_upgraded_to_its_pinned_version_alone() {
    // A base holds 1.0-1, the pin holds trixie's 1.0-2, and a release of
    // the same rank offers a newer 1.0-2+deb13u1. Unpinned, the upgrade is
    // the newer one; pinned, it is the pinned one, and nothing where the
    // pin holds the installed version or one below it.
    let primary = offer("libfoo1", "1.0-2", "");
    let security = offer("libfoo1", "1.0-2+deb13u1", "");
    let merged = |pins: &Pins| {
        Index::merge(
            [
                Source {
                    origin: 0,
                    suite: "trixie",
                    priority: ReleasePriority::Default,
                    text: primary.as_str(),
                },
                Source {
                    origin: 1,
                    suite: "trixie-security",
                    priority: ReleasePriority::Default,
                    text: security.as_str(),
                },
            ],
            "amd64",
            pins,
        )
    };
    let unpinned = merged(&Pins::none());
    assert_eq!(
        unpinned.upgrade_over("libfoo1", "1.0-1").unwrap().version,
        "1.0-2+deb13u1",
    );

    let index = merged(&pin_of(&unpinned, "libfoo1", 0));
    let upgrade = index.upgrade_over("libfoo1", "1.0-1").unwrap();
    assert_eq!((upgrade.version.as_str(), upgrade.origin), ("1.0-2", 0));
    assert!(index.upgrade_over("libfoo1", "1.0-2").is_none());
    assert!(index.upgrade_over("libfoo1", "1.0-3").is_none());

    // The pin decides over the rank, as it does for the candidate: a
    // pinned backports version replaces what a default release supplied.
    let primary = offer("tool", "1.0", "");
    let backports = offer("tool", "1.1~bpo", "");
    let unpinned = ranked(&primary, &backports, "");
    assert!(unpinned.upgrade_over("tool", "1.0").is_none());
    let index = ranked_under(&primary, &backports, "", &pin_of(&unpinned, "tool", 1));
    assert_eq!(
        index.upgrade_over("tool", "1.0").unwrap().version,
        "1.1~bpo"
    );
}

#[test]
fn build_depend_names_reads_source_stanza_fields() {
    // A source stanza with folded, alternative, and qualified build-deps
    // across all three fields, then a binary stanza whose runtime Depends
    // must not leak into the result.
    let control = "\
Source: hello
Build-Depends: debhelper-compat (= 13),
 libfoo-dev [amd64] <!nocheck>,
 mawk | gawk
Build-Depends-Arch: libbar-dev
Build-Depends-Indep: texinfo,
 debhelper-compat (= 13)

Package: hello
Architecture: any
Depends: libc6, should-not-appear
";
    // First alternative of each group, qualifiers stripped, deduplicated
    // across the three fields (debhelper-compat appears twice), and the
    // binary stanza's Depends ignored.
    assert_eq!(
        build_depend_names(control, "amd64"),
        [
            "debhelper-compat",
            "libfoo-dev",
            "mawk",
            "libbar-dev",
            "texinfo"
        ]
    );
    // The same control text built for another architecture drops what is
    // restricted to amd64.
    assert_eq!(
        build_depend_names(control, "arm64"),
        ["debhelper-compat", "mawk", "libbar-dev", "texinfo"]
    );
}

#[test]
fn an_alternative_another_architecture_needs_is_ignored() {
    // Policy 7.1: an alternative whose list excludes the architecture is
    // ignored, so the next one is chosen, and a relationship left with no
    // alternative contributes nothing. The shape real control files use for
    // a port's own toolchain.
    let control = "\
Source: p
Build-Depends: libhurd-dev [hurd-any] | libbsd-dev,
 libselinux1-dev [linux-any],
 libkvm-dev [kfreebsd-any],
 valgrind [!armel !hurd-i386],
 gcc-multilib [any-amd64],
 libarm-dev [any-arm],
 libnot-x32 [!x32],
 libfuture [gnu-any-any-loong64]
";
    assert_eq!(
        build_depend_names(control, "amd64"),
        [
            "libbsd-dev",
            "libselinux1-dev",
            "valgrind",
            "gcc-multilib",
            "libnot-x32",
            // A four-part wildcard is not one this decides, and the
            // alternative is kept rather than dropped.
            "libfuture",
        ],
    );
    assert_eq!(
        build_depend_names(control, "armel"),
        [
            "libbsd-dev",
            "libselinux1-dev",
            "libarm-dev",
            "libnot-x32",
            "libfuture",
        ],
    );
    assert_eq!(
        build_depend_names(control, "hurd-i386"),
        ["libhurd-dev", "libnot-x32", "libfuture"],
    );
    assert_eq!(
        build_depend_names(control, "x32"),
        [
            "libbsd-dev",
            "libselinux1-dev",
            "valgrind",
            "gcc-multilib",
            "libfuture",
        ],
    );
}

#[test]
fn a_comment_line_neither_becomes_a_field_nor_ends_a_continuation() {
    // Policy 5.1: a line starting `#` in debian/control is a comment, and
    // is ignored even between two continuation lines. Read as a field, it
    // would take the continuation after it and lose that dependency. Only
    // a comment holding a colon reads as a field, which prose often does.
    let control = "\
# The toolchain the build needs.
Source: hello
Build-Depends: debhelper-compat (= 13),
# Note: needed for the test suite only.
 libcheck-dev,
 texinfo
#Build-Depends-Indep: not-a-field
";
    assert_eq!(
        build_depend_names(control, "amd64"),
        ["debhelper-compat", "libcheck-dev", "texinfo"],
    );
}

#[test]
fn an_alternative_a_profile_may_exclude_brings_the_next_one_too() {
    // Profiles are not evaluated, so the result is a superset: a build
    // without `stage1` skips `foo` and takes `bar`, and a build with it
    // takes `foo`. Every alternative up to the first unrestricted one may
    // be the one taken. A version clause's own `<<` is not a profile.
    let control = "\
Source: p
Build-Depends: foo <stage1> | bar | baz,
 one <!nocheck> | two <nocheck> | three,
 old (<< 2.0) | newer,
 gcc-hurd [hurd-any] <stage1> | gcc
";
    assert_eq!(
        build_depend_names(control, "amd64"),
        ["foo", "bar", "one", "two", "three", "old", "gcc"],
    );
}

#[test]
fn build_depend_names_tolerates_absent_fields_and_empty_input() {
    assert!(build_depend_names("", "amd64").is_empty());
    assert!(build_depend_names("Source: x\nMaintainer: y\n", "amd64").is_empty());
}

/// A package that provides one name twice, at two versions, is that name's
/// provider once.
#[test]
fn a_name_provided_twice_by_one_package_lists_it_once() {
    let text = format!(
        "Package: mawk\nVersion: 1.3\nArchitecture: amd64\nProvides: awk, awk (= 1.3)\n\
             Filename: pool/m.deb\nSHA256: {}\n\n",
        "a".repeat(64),
    );
    let index = Index::parse(&text, "amd64");
    let available = index.into_available();
    assert_eq!(available.providers("awk").collect::<Vec<_>>(), ["mawk"]);
}
