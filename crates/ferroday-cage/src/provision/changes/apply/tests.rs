use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::Duration;

use ferroday_cage_testkit::overlay;
use ferroday_cage_testkit::scratch::Scratch;
use ferroday_cage_testkit::scratch::mode_of;
use ferroday_cage_testkit::test_name;

use super::fixture::{after_a_tick, layers, write};
use super::*;
use crate::Overlay;

/// The names a directory holds, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Every kind of change written into the lower, and a change set read
/// again afterwards shows nothing left.
#[test]
fn each_kind_of_change_is_written_into_the_target() {
    let (_scratch, overlay, lower, upper) = layers("apply-each-kind");
    for path in [
        "modify",
        "remove",
        "replace",
        "dir/remove",
        "opaque/old",
        "keep",
    ] {
        write(lower.join(path), "lower\n");
    }
    std::fs::create_dir(lower.join("removed-dir")).unwrap();
    write(lower.join("removed-dir/deep/f"), "lower\n");
    std::fs::set_permissions(lower.join("modify"), PermissionsExt::from_mode(0o644)).unwrap();
    let since = after_a_tick();

    write(upper.join("modify"), "upper\n");
    std::fs::set_permissions(upper.join("modify"), PermissionsExt::from_mode(0o4750)).unwrap();
    write(upper.join("added/new"), "upper\n");
    std::os::unix::fs::symlink("modify", upper.join("link")).unwrap();
    std::fs::create_dir(upper.join("replace")).unwrap();
    write(upper.join("replace/inside"), "upper\n");
    if !overlay::whiteout(&upper.join("remove")) {
        return;
    }
    assert!(overlay::whiteout(&upper.join("removed-dir")));
    std::fs::create_dir(upper.join("dir")).unwrap();
    assert!(overlay::whiteout(&upper.join("dir/remove")));
    write(upper.join("dir/added"), "upper\n");
    std::fs::create_dir(upper.join("opaque")).unwrap();
    assert!(overlay::opaque(&upper.join("opaque")));
    write(upper.join("opaque/new"), "upper\n");
    std::fs::hard_link(upper.join("added/new"), upper.join("added/second")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        upper.join("fifo"),
        FileType::Fifo,
        Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();

    let changes = ChangeSet::read(&overlay).unwrap();
    let report = changes.apply(&lower).since(since).run().unwrap();
    assert_eq!(report.skipped(), [Path::new("fifo")]);
    assert_eq!(
        report.applied().first().map(PathBuf::as_path),
        Some(Path::new("removed-dir")),
        "removals first, deepest first: {:?}",
        report.applied()
    );

    assert_eq!(
        std::fs::read_to_string(lower.join("modify")).unwrap(),
        "upper\n"
    );
    assert_eq!(
        mode_of(lower.join("modify")),
        0o750,
        "the set-id bits are dropped"
    );
    assert_eq!(
        std::fs::read_link(lower.join("link")).unwrap(),
        Path::new("modify")
    );
    assert_eq!(names(&lower.join("replace")), ["inside"]);
    assert!(!lower.join("remove").exists() && !lower.join("removed-dir").exists());
    assert_eq!(names(&lower.join("dir")), ["added"]);
    assert_eq!(names(&lower.join("opaque")), ["new"]);
    assert_eq!(
        std::fs::metadata(lower.join("added/new")).unwrap().ino(),
        std::fs::metadata(lower.join("added/second")).unwrap().ino(),
        "two names of one file stay one file"
    );
    assert!(!lower.join("fifo").exists());
    assert_eq!(
        std::fs::read_to_string(lower.join("keep")).unwrap(),
        "lower\n"
    );
    assert!(
        names(&lower).iter().all(|name| !name.ends_with(".partial")),
        "the staging directory goes: {:?}",
        names(&lower)
    );

    let again = ChangeSet::read(&overlay).unwrap();
    let left: Vec<(&Path, bool)> = again
        .changes()
        .iter()
        .map(|change| (change.path(), change.content_differs()))
        .collect();
    assert_eq!(
        left,
        [(Path::new("fifo"), false), (Path::new("modify"), false)],
        "what was applied now matches, but for the set-id bits it dropped"
    );
    assert!(again.changes()[1].mode_differs());
}

/// A path the target changed after the reference time is refused, and so
/// is everything else with it: nothing is written.
#[test]
fn a_change_the_target_also_made_refuses_the_apply() {
    let (_scratch, overlay, lower, upper) = layers("apply-conflict");
    write(lower.join("edited"), "lower\n");
    write(lower.join("removed-dir/f"), "lower\n");
    write(lower.join("occupied-later"), "x\n");
    std::fs::remove_file(lower.join("occupied-later")).unwrap();
    let since = after_a_tick();
    write(upper.join("edited"), "run\n");
    write(upper.join("added"), "run\n");
    write(upper.join("occupied-later"), "run\n");
    if !overlay::whiteout(&upper.join("removed-dir")) {
        return;
    }
    let changes = ChangeSet::read(&overlay).unwrap();
    // The user, meanwhile.
    write(lower.join("edited"), "user\n");
    write(lower.join("removed-dir/user-file"), "user\n");
    write(lower.join("occupied-later"), "user\n");

    let refusals = changes.apply(&lower).since(since).check().unwrap();
    let reasons: Vec<_> = refusals
        .iter()
        .map(|refusal| {
            (
                refusal.path().display().to_string(),
                refusal.reason().clone(),
            )
        })
        .collect();
    assert_eq!(
        reasons,
        [
            ("edited".to_string(), ApplyRefusalReason::Changed),
            ("occupied-later".to_string(), ApplyRefusalReason::Occupied),
            ("removed-dir".to_string(), ApplyRefusalReason::Changed),
        ]
    );
    match changes.apply(&lower).since(since).run() {
        Err(ProvisionError::ApplyRefused {
            refusals: refused, ..
        }) => {
            assert_eq!(refused, refusals);
        }
        other => panic!("{other:?}"),
    }
    assert!(!lower.join("added").exists(), "nothing is written");

    // Leaving the refused paths out applies the rest.
    let refused: Vec<PathBuf> = refusals.iter().map(|r| r.path().to_path_buf()).collect();
    changes
        .apply(&lower)
        .since(since)
        .filter(move |change| !refused.iter().any(|path| path == change.path()))
        .run()
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(lower.join("added")).unwrap(),
        "run\n"
    );
    assert_eq!(
        std::fs::read_to_string(lower.join("edited")).unwrap(),
        "user\n"
    );
}

#[test]
fn a_target_entry_changed_after_the_plan_is_refused_at_the_commit() {
    // The plan holds each entry the changes touch to the time the run
    // began, and the commit holds it again just before changing it. An entry
    // the user changes in between, one a change removes or one it rewrites,
    // is refused there and left as the user made it.
    for name in ["removed", "edited"] {
        let (_scratch, overlay, lower, upper) = layers(&format!("apply-changed-{name}"));
        write(lower.join(name), "lower\n");
        let since = after_a_tick();
        if name == "removed" {
            if !overlay::whiteout(&upper.join(name)) {
                return;
            }
        } else {
            write(upper.join(name), "run\n");
        }
        let changes = ChangeSet::read(&overlay).unwrap();
        let apply = changes.apply(&lower).since(since);
        let plan = apply.plan().unwrap();
        assert!(plan.refusals.is_empty(), "{name}: {:?}", plan.refusals);
        let staged = plan.stage(&upper).unwrap();
        // The user, between the plan and the commit.
        write(lower.join(name), "user\n");
        match plan.commit(staged, &upper) {
            Err(ProvisionError::ApplyIncomplete {
                applied,
                path,
                source,
                ..
            }) => {
                assert!(applied.is_empty(), "{name}: {applied:?}");
                assert_eq!(path, Path::new(name));
                let refusal = source
                    .get_ref()
                    .and_then(|err| err.downcast_ref::<ApplyRefusal>())
                    .unwrap_or_else(|| panic!("{name}: {source:?}"));
                assert_eq!(refusal.reason(), &ApplyRefusalReason::Changed, "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
        assert_eq!(
            std::fs::read_to_string(lower.join(name)).unwrap(),
            "user\n",
            "{name}"
        );
    }
}

/// What lies beneath a directory a change removes is held to the run's
/// beginning again just before the directory goes, at any depth: an edit in
/// place, and an entry added in a subdirectory, neither of which moves the
/// directory's own change time, each keep the directory.
#[test]
fn an_edit_beneath_a_removed_directory_after_the_plan_keeps_it() {
    for edited in ["d/sub/f", "d/sub/added"] {
        let (_scratch, overlay, lower, upper) = layers("apply-changed-beneath");
        write(lower.join("d/sub/f"), "lower\n");
        write(lower.join("d/other"), "lower\n");
        let since = after_a_tick();
        if !overlay::whiteout(&upper.join("d")) {
            return;
        }
        let changes = ChangeSet::read(&overlay).unwrap();
        let apply = changes.apply(&lower).since(since);
        let plan = apply.plan().unwrap();
        assert!(plan.refusals.is_empty(), "{edited}: {:?}", plan.refusals);
        let staged = plan.stage(&upper).unwrap();
        // The user, between the plan and the commit.
        std::fs::write(lower.join(edited), "user\n").unwrap();
        match plan.commit(staged, &upper) {
            Err(ProvisionError::ApplyIncomplete {
                applied,
                path,
                source,
                ..
            }) => {
                assert!(applied.is_empty(), "{edited}: {applied:?}");
                assert_eq!(path, Path::new("d"));
                let refusal = source
                    .get_ref()
                    .and_then(|err| err.downcast_ref::<ApplyRefusal>())
                    .unwrap_or_else(|| panic!("{edited}: {source:?}"));
                assert_eq!(refusal.reason(), &ApplyRefusalReason::Changed, "{edited}");
            }
            other => panic!("{edited}: {other:?}"),
        }
        assert_eq!(
            std::fs::read_to_string(lower.join(edited)).unwrap(),
            "user\n"
        );
        assert!(lower.join("d/other").exists(), "nothing of it is removed");
    }
}

/// A file with a name in each of two directories the changes remove goes with
/// both: removing the first moves its change time, which is the apply's own
/// doing when the second is looked at again.
#[test]
fn a_file_named_in_two_removed_directories_goes_with_both() {
    let (_scratch, overlay, lower, upper) = layers("apply-linked-beneath");
    write(lower.join("a/f"), "lower\n");
    std::fs::create_dir(lower.join("b")).unwrap();
    std::fs::hard_link(lower.join("a/f"), lower.join("b/f")).unwrap();
    std::fs::hard_link(lower.join("a/f"), lower.join("c")).unwrap();
    let since = after_a_tick();
    if !overlay::whiteout(&upper.join("a")) {
        return;
    }
    assert!(overlay::whiteout(&upper.join("b")));
    assert!(overlay::whiteout(&upper.join("c")));
    let changes = ChangeSet::read(&overlay).unwrap();
    let report = changes.apply(&lower).since(since).run().unwrap();
    assert_eq!(report.applied().len(), 3);
    assert!(names(&lower).is_empty(), "{:?}", names(&lower));
}

/// An entry the changes add goes in at a name the target did not hold when the
/// plan was made. One the user takes in between is refused at the commit, and
/// what the user put there stays, whatever kind of entry was to be added.
#[test]
fn a_name_taken_after_the_plan_is_refused_at_the_commit() {
    for taken in ["added", "made", "pointing", "second"] {
        let (_scratch, overlay, lower, upper) = layers("apply-taken");
        let since = after_a_tick();
        // One change of each kind that takes a name, the second name of a file
        // among them, and only the first or the one taken chosen.
        write(upper.join("added"), "run\n");
        std::fs::create_dir(upper.join("made")).unwrap();
        std::os::unix::fs::symlink("added", upper.join("pointing")).unwrap();
        write(upper.join("first"), "run\n");
        std::fs::hard_link(upper.join("first"), upper.join("second")).unwrap();
        let changes = ChangeSet::read(&overlay).unwrap();
        let apply = changes.apply(&lower).since(since).filter(move |change| {
            change.path() == Path::new(taken)
                || (taken == "second" && change.path() == Path::new("first"))
        });
        let plan = apply.plan().unwrap();
        assert!(plan.refusals.is_empty(), "{:?}", plan.refusals);
        let staged = plan.stage(&upper).unwrap();
        // The user, between the plan and the commit.
        write(lower.join(taken), "user\n");
        match plan.commit(staged, &upper) {
            Err(ProvisionError::ApplyIncomplete {
                applied,
                path,
                source,
                ..
            }) => {
                assert_eq!(applied.len(), usize::from(taken == "second"), "{applied:?}");
                assert_eq!(path, Path::new(taken));
                let refusal = source
                    .get_ref()
                    .and_then(|err| err.downcast_ref::<ApplyRefusal>())
                    .unwrap_or_else(|| panic!("{source:?}"));
                assert_eq!(refusal.reason(), &ApplyRefusalReason::Occupied);
            }
            other => panic!("{taken}: {other:?}"),
        }
        assert_eq!(
            std::fs::read_to_string(lower.join(taken)).unwrap(),
            "user\n"
        );
    }
}

/// An apply of a fork holds the target to when the run it was forked from
/// began, not to when the fork was made: an edit the target made between the
/// two is refused, as an apply of the run's own upper refuses it.
#[test]
fn an_apply_of_a_fork_holds_the_target_to_when_the_run_began() {
    let (scratch, overlay, lower, upper) = layers("apply-fork-reference");
    write(lower.join("src/edited"), "lower\n");
    write(lower.join("src/kept"), "lower\n");
    // The run begins after the lower was laid out: its upper is made now.
    std::fs::remove_dir(&upper).unwrap();
    after_a_tick();
    std::fs::create_dir(&upper).unwrap();
    write(upper.join("src/edited"), "run\n");
    write(upper.join("src/kept"), "run\n");
    after_a_tick();
    // The user edits the target while the run has it as its lower, and the
    // session is forked after.
    write(lower.join("src/edited"), "user\n");
    after_a_tick();
    let changes = ChangeSet::read(&overlay).unwrap();
    let forked = changes.fork(scratch.join("fork")).unwrap();
    let forked = ChangeSet::read(&forked).unwrap();

    for (which, changes) in [("the run's", &changes), ("the fork's", &forked)] {
        let refusals = changes.apply(&lower).check().unwrap();
        let refused: Vec<(&Path, &ApplyRefusalReason)> = refusals
            .iter()
            .map(|refusal| (refusal.path(), refusal.reason()))
            .collect();
        assert_eq!(
            refused,
            [(Path::new("src/edited"), &ApplyRefusalReason::Changed)],
            "{which}"
        );
    }
    forked
        .apply(&lower)
        .filter(|change| change.path() != Path::new("src/edited"))
        .run()
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(lower.join("src/edited")).unwrap(),
        "user\n"
    );
    assert_eq!(
        std::fs::read_to_string(lower.join("src/kept")).unwrap(),
        "run\n"
    );
}

/// Names of one file in the target that the changes each take away or
/// rewrite apply whole: a removal of one name moves the file's change time,
/// which is the apply's own doing and no change of the target's.
#[test]
fn names_of_one_file_the_changes_each_touch_apply_whole() {
    // Both names removed; one rewritten beside a removed other; one rewritten
    // beside a removed directory holding the other.
    for case in ["both-removed", "rewritten", "beneath-removed"] {
        let (_scratch, overlay, lower, upper) = layers(&format!("apply-links-{case}"));
        let (first, second) = match case {
            "beneath-removed" => ("dir/f", "g"),
            _ => ("hl/a", "hl/b"),
        };
        write(lower.join(first), "lower\n");
        std::fs::hard_link(lower.join(first), lower.join(second)).unwrap();
        let since = after_a_tick();
        match case {
            "both-removed" => {
                std::fs::create_dir(upper.join("hl")).unwrap();
                if !overlay::whiteout(&upper.join(first)) {
                    return;
                }
                assert!(overlay::whiteout(&upper.join(second)));
            }
            "rewritten" => {
                write(upper.join(first), "run\n");
                if !overlay::whiteout(&upper.join(second)) {
                    return;
                }
            }
            _ => {
                if !overlay::whiteout(&upper.join("dir")) {
                    return;
                }
                write(upper.join(second), "run\n");
            }
        }
        let changes = ChangeSet::read(&overlay).unwrap();
        let report = changes
            .apply(&lower)
            .since(since)
            .run()
            .unwrap_or_else(|err| panic!("{case}: {}", crate::failure::ErrorChain::new(&err)));
        assert_eq!(report.applied().len(), 2, "{case}: {:?}", report.applied());
        match case {
            "both-removed" => assert!(names(&lower.join("hl")).is_empty(), "{case}"),
            "rewritten" => {
                assert_eq!(std::fs::read_to_string(lower.join(first)).unwrap(), "run\n");
                assert!(!lower.join(second).exists(), "{case}");
            }
            _ => {
                assert!(!lower.join("dir").exists(), "{case}");
                assert_eq!(
                    std::fs::read_to_string(lower.join(second)).unwrap(),
                    "run\n"
                );
            }
        }
    }
}

/// The default protected paths refuse a change at, beneath or above them,
/// a link standing in for a protected directory included, and an empty
/// set protects nothing.
#[test]
fn a_protected_path_refuses_the_apply() {
    let (_scratch, overlay, lower, upper) = layers("apply-protected");
    std::fs::create_dir_all(lower.join(".git/hooks")).unwrap();
    write(lower.join("sub/project/.git/config"), "lower\n");
    let since = after_a_tick();
    write(upper.join(".git/hooks/pre-commit"), "run\n");
    write(upper.join("deep/.envrc"), "run\n");
    write(upper.join("ci/workflows/x.yml"), "run\n");
    std::os::unix::fs::symlink("ci", upper.join(".github")).unwrap();
    if !overlay::whiteout(&upper.join("sub")) {
        return;
    }
    write(upper.join("plain"), "run\n");

    let changes = ChangeSet::read(&overlay).unwrap();
    let reasons: Vec<_> = changes
        .apply(&lower)
        .since(since)
        .check()
        .unwrap()
        .into_iter()
        .map(|refusal| {
            (
                refusal.path().display().to_string(),
                refusal.reason().clone(),
            )
        })
        .collect();
    assert_eq!(
        reasons,
        [
            (
                ".git/hooks/pre-commit".to_string(),
                ApplyRefusalReason::Protected(Protected::name(".git"))
            ),
            (
                ".github".to_string(),
                ApplyRefusalReason::Protected(Protected::path(".github/workflows"))
            ),
            (
                "deep/.envrc".to_string(),
                ApplyRefusalReason::Protected(Protected::name(".envrc"))
            ),
            (
                "sub".to_string(),
                ApplyRefusalReason::Protected(Protected::name(".git"))
            ),
        ]
    );
    assert!(
        changes
            .apply(&lower)
            .since(since)
            .protected([])
            .check()
            .unwrap()
            .is_empty()
    );
    let refusals = changes
        .apply(&lower)
        .since(since)
        .protected([])
        .protect(Protected::path("plain"))
        .check()
        .unwrap();
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].path(), Path::new("plain"));
}

/// The hooks and configuration git's hook managers, mise and agent runtimes
/// act on are protected by default, and a protected name in another case is
/// the protected name, as a case-insensitive directory looks it up.
#[test]
fn hook_managers_and_other_cases_of_a_protected_name_are_protected() {
    let (_scratch, overlay, lower, upper) = layers("apply-protected-tools");
    let since = after_a_tick();
    for path in [
        ".GIT/config",
        "app/.husky/pre-commit",
        "backend/mise.toml",
        ".config/mise/config.toml",
        ".config/lefthook-local.jsonc",
        ".Lefthook.YML",
        ".lefthook/pre-commit/lint",
        ".pre-commit-config.yaml",
        ".claude/settings.json",
        ".mcp.json",
        ".gemini/settings.json",
        ".cursor/hooks.json",
        ".codex/config.toml",
        ".agents/skills/lint/SKILL.md",
        "src/lib.rs",
        "docs/.claude/notes.md",
    ] {
        write(upper.join(path), "run\n");
    }
    let changes = ChangeSet::read(&overlay).unwrap();
    let refused: Vec<_> = changes
        .apply(&lower)
        .since(since)
        .check()
        .unwrap()
        .into_iter()
        .map(|refusal| {
            (
                refusal.path().display().to_string(),
                refusal.reason().clone(),
            )
        })
        .collect();
    let protected =
        |path: &str, by: Protected| (path.to_string(), ApplyRefusalReason::Protected(by));
    let mise = || Protected::path(".config/mise");
    let lefthook = || Protected::path(".lefthook");
    let agents = || Protected::path(".agents");
    assert_eq!(
        refused,
        [
            protected(".GIT", Protected::name(".git")),
            protected(".GIT/config", Protected::name(".git")),
            protected(".Lefthook.YML", Protected::path(".lefthook.yml")),
            protected(".agents", agents()),
            protected(".agents/skills", agents()),
            protected(".agents/skills/lint", agents()),
            protected(".agents/skills/lint/SKILL.md", agents()),
            protected(".claude", Protected::path(".claude")),
            protected(".claude/settings.json", Protected::path(".claude")),
            protected(".codex", Protected::path(".codex")),
            protected(".codex/config.toml", Protected::path(".codex")),
            protected(
                ".config/lefthook-local.jsonc",
                Protected::path(".config/lefthook-local.jsonc"),
            ),
            protected(".config/mise", mise()),
            protected(".config/mise/config.toml", mise()),
            protected(".cursor", Protected::path(".cursor")),
            protected(".cursor/hooks.json", Protected::path(".cursor")),
            protected(".gemini", Protected::path(".gemini")),
            protected(".gemini/settings.json", Protected::path(".gemini")),
            protected(".lefthook", lefthook()),
            protected(".lefthook/pre-commit", lefthook()),
            protected(".lefthook/pre-commit/lint", lefthook()),
            protected(".mcp.json", Protected::path(".mcp.json")),
            protected(
                ".pre-commit-config.yaml",
                Protected::path(".pre-commit-config.yaml"),
            ),
            protected("app/.husky", Protected::name(".husky")),
            protected("app/.husky/pre-commit", Protected::name(".husky")),
            protected("backend/mise.toml", Protected::name("mise.toml")),
        ]
    );
}

/// In a tree that is a home directory, what a login, a session or the desktop
/// acts on is protected by default, and the rest of what its directories hold
/// is not.
#[test]
fn what_a_login_or_a_session_acts_on_is_protected() {
    let (_scratch, overlay, lower, upper) = layers("apply-protected-home");
    std::fs::create_dir_all(lower.join(".config/systemd")).unwrap();
    std::fs::create_dir_all(lower.join(".local/share/systemd")).unwrap();
    let since = after_a_tick();
    let acted_on = [
        ".bash_aliases",
        ".bashrc",
        ".cargo/config.toml",
        ".config/autostart/run.desktop",
        ".config/environment.d/run.conf",
        ".config/systemd/user/run.service",
        ".exrc",
        ".local/share/dbus-1/services/run.service",
        ".local/share/systemd/user/run.service",
        ".nvim.lua",
        ".pam_environment",
        ".ssh/authorized_keys",
        ".xinitrc",
        ".xprofile",
        ".xsession",
        ".xsessionrc",
    ];
    for path in acted_on.into_iter().chain([
        ".cargo/registry/index",
        ".config/tool/settings",
        ".local/share/tool/data",
        "notes",
    ]) {
        write(upper.join(path), "run\n");
    }
    let refusals = ChangeSet::read(&overlay)
        .unwrap()
        .apply(&lower)
        .since(since)
        .check()
        .unwrap();
    let refused: Vec<&Path> = refusals
        .iter()
        .map(|refusal| refusal.path())
        .filter(|path| !upper.join(path).is_dir())
        .collect();
    assert_eq!(refused, acted_on.map(Path::new));
}

/// Where `.git` is protected, so is what git reads of a repository under
/// other names: the git directory a `.git` link or gitfile leads to, one git
/// takes for a git directory whatever its name, the files its configuration
/// includes and the directory its `core.hooksPath` names, each in the target;
/// and git's user configuration at the top. A run writes a hook through a
/// `.git` link into the directory it leads to, and its changes name that.
#[test]
fn what_git_reads_of_a_repository_under_other_names_is_protected() {
    let (_scratch, overlay, lower, upper) = layers("apply-protected-git");
    let repository = |dir: PathBuf, config: &str| {
        write(dir.join("HEAD"), "ref: refs/heads/main\n");
        std::fs::create_dir_all(dir.join("objects")).unwrap();
        std::fs::create_dir_all(dir.join("refs")).unwrap();
        write(dir.join("config"), config);
    };
    repository(lower.join(".git"), "[core]\n\thooksPath = scripts/hooks\n");
    repository(
        lower.join("linked/gitdata"),
        "[core]\n\thooksPath = .githooks\n[include]\n\tpath = ../shared.inc\n",
    );
    std::os::unix::fs::symlink("gitdata", lower.join("linked/.git")).unwrap();
    write(lower.join("linked/shared.inc"), "[user]\n");
    repository(
        lower.join("store/filed.git"),
        "[core]\nhooksPath = hooks-dir\n",
    );
    write(lower.join("filed/.git"), "gitdir: ../store/filed.git\n");
    repository(lower.join("bare/x.git"), "[core]\n\tbare = true\n");
    repository(lower.join("vendor/old/repo.git"), "");
    write(
        lower.join("outside/.git"),
        "gitdir: /nonexistent/elsewhere.git\n",
    );
    std::fs::create_dir(lower.join("src")).unwrap();
    let since = after_a_tick();

    for path in [
        "linked/gitdata/hooks/pre-commit",
        "linked/.githooks/pre-commit",
        "store/filed.git/hooks/post-checkout",
        "filed/hooks-dir/x",
        "bare/x.git/config",
        "scripts/hooks/pre-push",
        ".gitconfig",
        "src/lib.rs",
        "outside/file",
    ] {
        write(upper.join(path), "run\n");
    }
    write(
        upper.join("linked/shared.inc"),
        "[core]\n\tfsmonitor = run\n",
    );
    if !overlay::whiteout(&upper.join("vendor")) {
        return;
    }
    let changes = ChangeSet::read(&overlay).unwrap();
    let refused: Vec<_> = changes
        .apply(&lower)
        .since(since)
        .check()
        .unwrap()
        .into_iter()
        .map(|refusal| {
            (
                refusal.path().display().to_string(),
                refusal.reason().clone(),
            )
        })
        .collect();
    let protected = |path: &str, by: &str| {
        (
            path.to_string(),
            ApplyRefusalReason::Protected(Protected::path(by)),
        )
    };
    assert_eq!(
        refused,
        [
            protected(".gitconfig", ".gitconfig"),
            protected("bare/x.git/config", "bare/x.git"),
            protected("filed/hooks-dir", "filed/hooks-dir"),
            protected("filed/hooks-dir/x", "filed/hooks-dir"),
            protected("linked/.githooks", "linked/.githooks"),
            protected("linked/.githooks/pre-commit", "linked/.githooks"),
            protected("linked/gitdata/hooks", "linked/gitdata"),
            protected("linked/gitdata/hooks/pre-commit", "linked/gitdata"),
            protected("linked/shared.inc", "linked/shared.inc"),
            protected("scripts/hooks", "scripts/hooks"),
            protected("scripts/hooks/pre-push", "scripts/hooks"),
            protected("store/filed.git/hooks", "store/filed.git"),
            protected("store/filed.git/hooks/post-checkout", "store/filed.git"),
            protected("vendor", "vendor/old/repo.git"),
        ]
    );

    // An empty set protects nothing, what `.git` leads to included.
    assert!(
        changes
            .apply(&lower)
            .since(since)
            .protected([])
            .check()
            .unwrap()
            .is_empty()
    );
}

/// A link the run wrote is refused where it leads out of the target, and
/// written as it is where the caller allows that.
#[test]
fn a_link_that_leads_out_of_the_target_is_refused_unless_allowed() {
    let (_scratch, overlay, lower, upper) = layers("apply-links-out");
    write(lower.join("a/b/f"), "lower\n");
    std::fs::create_dir_all(upper.join("a/b")).unwrap();
    let since = after_a_tick();
    for (at, target) in [
        ("bashrc", "/home/user/.bashrc"),
        ("a/b/up", "../../../outside"),
        ("a/b/top", "../../inside"),
        ("a/b/after-name", "f/../../.."),
        ("a/b/sibling", "f"),
        ("a/b/dots", "./..//b/f"),
    ] {
        std::os::unix::fs::symlink(target, upper.join(at)).unwrap();
    }
    let changes = ChangeSet::read(&overlay).unwrap();
    let refused: Vec<_> = changes
        .apply(&lower)
        .since(since)
        .check()
        .unwrap()
        .into_iter()
        .map(|refusal| (refusal.path().to_path_buf(), refusal.reason().clone()))
        .collect();
    let out = |at: &str, target: &str| {
        (
            PathBuf::from(at),
            ApplyRefusalReason::LinkLeadsOut(PathBuf::from(target)),
        )
    };
    assert_eq!(
        refused,
        [
            out("a/b/after-name", "f/../../.."),
            out("a/b/up", "../../../outside"),
            out("bashrc", "/home/user/.bashrc"),
        ]
    );

    let report = changes
        .apply(&lower)
        .since(since)
        .links_leading_out(true)
        .run()
        .unwrap();
    assert_eq!(report.applied().len(), 6);
    assert_eq!(
        std::fs::read_link(lower.join("bashrc")).unwrap(),
        Path::new("/home/user/.bashrc")
    );
    assert_eq!(
        std::fs::read_link(lower.join("a/b/dots")).unwrap(),
        Path::new("./..//b/f")
    );
}

/// The target is resolved without following a link, and a change whose
/// directory the target lacks is refused rather than given one.
#[test]
fn a_link_or_a_missing_directory_in_the_target_is_refused() {
    let (scratch, overlay, lower, upper) = layers("apply-target-shape");
    write(lower.join("via/f"), "lower\n");
    write(lower.join("gone/f"), "lower\n");
    let since = after_a_tick();
    write(upper.join("via/f"), "run\n");
    write(upper.join("gone/f"), "run\n");
    let changes = ChangeSet::read(&overlay).unwrap();

    // Another target, where `via` is a link and `gone` is missing.
    let target = scratch.join("target");
    std::fs::create_dir_all(scratch.join("elsewhere")).unwrap();
    std::fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(scratch.join("elsewhere"), target.join("via")).unwrap();
    let reasons: Vec<_> = changes
        .apply(&target)
        .since(since)
        .check()
        .unwrap()
        .into_iter()
        .map(|refusal| refusal.reason().clone())
        .collect();
    assert_eq!(
        reasons,
        [ApplyRefusalReason::ParentMissing, ApplyRefusalReason::Link]
    );
    assert!(names(&scratch.join("elsewhere")).is_empty());
}

/// A regular file where a change's path needs a directory is refused as a
/// link is: the walk opens no component but a directory.
#[test]
fn a_file_where_a_change_needs_a_directory_is_refused_as_a_link() {
    let (scratch, overlay, lower, upper) = layers("apply-file-mid-path");
    write(lower.join("via/f"), "lower\n");
    let since = after_a_tick();
    write(upper.join("via/f"), "run\n");
    let changes = ChangeSet::read(&overlay).unwrap();

    // Another target, where `via` is a regular file.
    let target = scratch.join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("via"), "a file\n").unwrap();
    let reasons: Vec<_> = changes
        .apply(&target)
        .since(since)
        .check()
        .unwrap()
        .into_iter()
        .map(|refusal| refusal.reason().clone())
        .collect();
    assert_eq!(reasons, [ApplyRefusalReason::Link]);
}

/// A change lies beneath a directory a change creates where one of the
/// directories above it is one, however the changes between them are chosen.
#[test]
fn what_lies_beneath_a_created_directory_is_told_in_one_pass() {
    let (_scratch, overlay, lower, upper) = layers("apply-beneath-created");
    std::fs::create_dir_all(lower.join("held/old")).unwrap();
    for path in [
        "held/new/f",
        "held/old/g",
        "made/sub/f",
        "made/sub/deeper/h",
        "other",
    ] {
        write(upper.join(path), "run\n");
    }
    let changes = ChangeSet::read(&overlay).unwrap();
    let chosen: Vec<&Change> = changes.changes().iter().collect();
    let told: Vec<(String, bool)> = chosen
        .iter()
        .zip(beneath_created(&chosen))
        .map(|(change, beneath)| (change.path().display().to_string(), beneath))
        .collect();
    let expected = [
        ("held/new", false),
        ("held/new/f", true),
        ("held/old/g", false),
        ("made", false),
        ("made/sub", true),
        ("made/sub/deeper", true),
        ("made/sub/deeper/h", true),
        ("made/sub/f", true),
        ("other", false),
    ]
    .map(|(path, beneath)| (path.to_string(), beneath));
    assert_eq!(told, expected);
}

/// A change whose path is longer than `PATH_MAX` applies: the reader lists
/// paths twice as long, and the apply opens a change's path a component
/// at a time rather than as one path.
#[test]
fn a_change_deeper_than_path_max_applies() {
    // `level/` 700 times is 4,200 bytes, past Linux's `PATH_MAX` of 4,096.
    const DEPTH: usize = 700;
    let file = |dir: &OwnedFd, content: &str| {
        let file = fs::openat(
            dir,
            c"f",
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .unwrap();
        rustix::io::write(&file, content.as_bytes()).unwrap();
    };
    let (_scratch, overlay, lower, upper) = layers("apply-deep");
    file(
        &crate::provision::removal::fixture::deep_chain(&lower, DEPTH),
        "lower\n",
    );
    let since = after_a_tick();
    file(
        &crate::provision::removal::fixture::deep_chain(&upper, DEPTH),
        "run\n",
    );
    let changes = ChangeSet::read(&overlay).unwrap();
    let report = changes.apply(&lower).since(since).run().unwrap();
    assert_eq!(report.applied().len(), 1, "{:?}", report.applied());
    assert!(report.applied()[0].as_os_str().len() > 4096);

    let mut dir = fs::open(
        &lower,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    for _ in 0..DEPTH {
        dir = containment::open_child_dir(&dir, OsStr::new("level"), OFlags::PATH).unwrap();
    }
    let read = fs::openat(&dir, c"f", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
    let mut content = [0u8; 16];
    let n = rustix::io::read(&read, &mut content).unwrap();
    assert_eq!(&content[..n], b"run\n");
}

/// An upper changed since it was read is not written unread, and the
/// target is left as it was.
#[test]
fn an_upper_changed_since_it_was_read_is_refused() {
    let (_scratch, overlay, lower, upper) = layers("apply-upper-changed");
    let since = after_a_tick();
    write(upper.join("a"), "reviewed\n");
    write(upper.join("b"), "reviewed\n");
    let changes = ChangeSet::read(&overlay).unwrap();
    std::thread::sleep(CLOCK_MARGIN);
    write(upper.join("b"), "written after the review\n");
    assert!(matches!(
        changes.apply(&lower).since(since).run(),
        Err(ProvisionError::SourceChanged { path, .. }) if path == upper.join("b")
    ));
    assert!(names(&lower).is_empty(), "{:?}", names(&lower));
}

/// A directory of the upper changed since it was read, by an entry added in it
/// or by its mode, is refused as a file is: before anything is written.
#[test]
fn an_upper_s_directory_changed_since_it_was_read_is_refused() {
    for added in [true, false] {
        let (_scratch, overlay, lower, upper) = layers("apply-upper-directory-changed");
        write(lower.join("kept/f"), "lower\n");
        let since = after_a_tick();
        write(upper.join("added"), "run\n");
        std::fs::create_dir(upper.join("made")).unwrap();
        std::fs::create_dir(upper.join("kept")).unwrap();
        std::fs::set_permissions(upper.join("kept"), PermissionsExt::from_mode(0o700)).unwrap();
        let changes = ChangeSet::read(&overlay).unwrap();
        std::thread::sleep(CLOCK_MARGIN);
        let changed = match added {
            true => {
                write(upper.join("made/unread"), "written after the review\n");
                upper.join("made")
            }
            false => {
                let kept = upper.join("kept");
                std::fs::set_permissions(&kept, PermissionsExt::from_mode(0o777)).unwrap();
                kept
            }
        };
        match changes.apply(&lower).since(since).run() {
            Err(ProvisionError::SourceChanged { path, .. }) => assert_eq!(path, changed),
            other => panic!("{other:?}"),
        }
        assert_eq!(names(&lower), ["kept"]);
    }
}

/// What an apply writes carries the access control lists the run left it and
/// no other: not those a default list at the target's top, where everything
/// is staged, or on a directory it is written in would give a new entry.
#[test]
fn an_entry_carries_its_own_lists_and_none_of_the_target_s() {
    use ferroday_cage_testkit::xattr::{ACCESS_ACL, DEFAULT_ACL, NO_ID, acl};

    let (scratch, overlay, lower, upper) = layers("apply-lists");
    if !ferroday_cage_testkit::xattr::holds_acls(&scratch) {
        ferroday_cage_testkit::require::FILESYSTEM
            .skip("the scratch directory's filesystem holds no access control lists");
        return;
    }
    let shared = |user: u16| {
        acl(&[
            (0x01, 7, NO_ID),
            (0x02, user, 4242),
            (0x04, 5, NO_ID),
            (0x10, 7, NO_ID),
            (0x20, 5, NO_ID),
        ])
    };
    let set = ferroday_cage_testkit::xattr::set;
    let get = ferroday_cage_testkit::xattr::get;
    assert!(set(&lower, DEFAULT_ACL, &shared(7)));
    write(upper.join("plain"), "run\n");
    write(upper.join("dir/plain"), "run\n");
    write(upper.join("dir/listed"), "run\n");
    std::fs::set_permissions(upper.join("plain"), PermissionsExt::from_mode(0o640)).unwrap();
    assert!(set(&upper.join("dir/listed"), ACCESS_ACL, &shared(4)));
    assert!(set(&upper.join("dir"), DEFAULT_ACL, &shared(1)));

    let changes = ChangeSet::read(&overlay).unwrap();
    changes.apply(&lower).since(later()).run().unwrap();
    for path in ["plain", "dir", "dir/plain", "dir/listed"] {
        for list in [ACCESS_ACL, DEFAULT_ACL] {
            assert_eq!(
                get(&lower.join(path), list),
                get(&upper.join(path), list),
                "{list} of {path:?}",
            );
        }
        assert_eq!(
            mode_of(lower.join(path)),
            mode_of(upper.join(path)),
            "{path:?}"
        );
    }
    assert_eq!(get(&lower, DEFAULT_ACL), Some(shared(7)));
}

/// An attribute the target's filesystem holds none of fails the apply naming
/// the target's entry, which refused it, and not the upper's, which was read.
/// The rerun's target is a `ramfs`, which holds no attribute.
#[test]
fn an_attribute_the_target_cannot_hold_is_the_target_s_failure() {
    with_mounts(
        &test_name!(an_attribute_the_target_cannot_hold_is_the_target_s_failure),
        |dir| {
            let (overlay, lower, upper) = layers_in(dir);
            rustix::mount::mount(
                "ramfs",
                &lower,
                "ramfs",
                rustix::mount::MountFlags::empty(),
                None,
            )
            .unwrap();
            write(upper.join("noted"), "run\n");
            if !ferroday_cage_testkit::xattr::set(&upper.join("noted"), "user.note", b"run") {
                return;
            }
            let changes = ChangeSet::read(&overlay).unwrap();
            match changes.apply(&lower).since(later()).run() {
                Err(ProvisionError::Io { op, path, source }) => {
                    assert_eq!(op, "setting the extended attributes of");
                    assert_eq!(path, lower.join("noted"));
                    assert_eq!(source.raw_os_error(), Some(Errno::NOTSUP.raw_os_error()));
                }
                other => panic!("{other:?}"),
            }
            assert!(names(&lower).is_empty(), "nothing staged is left");
        },
    );
}

/// What the caller's umask withholds from the group and from others is given
/// to no entry an apply writes, but where the target's entry gives it already,
/// or an access control list the run set says it for the group; nor does a
/// directory's default list give it to what is made there later, but where
/// the target's directory holds such a list already.
#[test]
fn a_mode_is_held_to_the_caller_s_umask() {
    use std::os::unix::fs::OpenOptionsExt;

    use ferroday_cage_testkit::xattr::{ACCESS_ACL, DEFAULT_ACL, NO_ID, acl};

    with_mounts(&test_name!(a_mode_is_held_to_the_caller_s_umask), |dir| {
        let (overlay, lower, upper) = layers_in(dir);
        let set_mode = |path: PathBuf, mode: u32| {
            std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
        };
        for (path, before, now) in [
            ("new", None, 0o666),
            ("shared", Some(0o664), 0o666),
            ("listed", None, 0o600),
            ("new-dir/in", None, 0o777),
            ("open-dir/in", Some(0o644), 0o644),
        ] {
            if let Some(mode) = before {
                write(lower.join(path), "lower\n");
                set_mode(lower.join(path), mode);
            }
            write(upper.join(path), "run\n");
            set_mode(upper.join(path), now);
        }
        set_mode(upper.join("new-dir"), 0o1777);
        set_mode(lower.join("open-dir"), 0o755);
        set_mode(upper.join("open-dir"), 0o777);
        let lists = ferroday_cage_testkit::xattr::set(
            &upper.join("listed"),
            ACCESS_ACL,
            &acl(&[
                (0x01, 6, NO_ID),
                (0x02, 6, 0),
                (0x04, 4, NO_ID),
                (0x10, 6, NO_ID),
                (0x20, 6, NO_ID),
            ]),
        );
        // Default lists that would give what is made in the directory more
        // than the umask does: one naming no one, one with a mask, and one the
        // target's directory already holds.
        let default = |entries: &[(u16, u16)]| {
            acl(&entries
                .iter()
                .map(|&(tag, perm)| (tag, perm, NO_ID))
                .collect::<Vec<_>>())
        };
        let wide = default(&[(0x01, 7), (0x04, 7), (0x20, 7)]);
        let masked = default(&[(0x01, 7), (0x04, 5), (0x10, 7), (0x20, 7)]);
        std::fs::create_dir(lower.join("held-default")).unwrap();
        let mut defaults = lists;
        for (dir, list) in [
            ("wide-default", &wide),
            ("masked-default", &masked),
            ("held-default", &wide),
        ] {
            std::fs::create_dir_all(upper.join(dir)).unwrap();
            write(upper.join(dir).join("in"), "run\n");
            defaults &= ferroday_cage_testkit::xattr::set(&upper.join(dir), DEFAULT_ACL, list);
        }
        defaults &=
            ferroday_cage_testkit::xattr::set(&lower.join("held-default"), DEFAULT_ACL, &wide);
        let changes = ChangeSet::read(&overlay).unwrap();
        rustix::process::umask(Mode::from_raw_mode(0o027));
        changes.apply(&lower).since(later()).run().unwrap();
        for (path, mode) in [
            ("new", 0o640),
            ("shared", 0o664),
            ("listed", if lists { 0o660 } else { 0o600 }),
            ("new-dir", 0o1750),
            ("new-dir/in", 0o750),
            ("open-dir", 0o755),
            ("open-dir/in", 0o644),
        ] {
            assert_eq!(
                mode_of(lower.join(path)) & 0o7777,
                mode,
                "{path} at {:o}",
                mode_of(lower.join(path))
            );
        }
        if defaults {
            let get = |dir: &str| ferroday_cage_testkit::xattr::get(&lower.join(dir), DEFAULT_ACL);
            assert_eq!(
                get("wide-default"),
                Some(default(&[(0x01, 7), (0x04, 5), (0x20, 0)]))
            );
            assert_eq!(
                get("masked-default"),
                Some(default(&[(0x01, 7), (0x04, 5), (0x10, 7), (0x20, 0)]))
            );
            assert_eq!(get("held-default"), Some(wide.clone()));
            // A file made there with a mode anyone may write is not.
            let made = lower.join("wide-default/made");
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o666)
                .open(&made)
                .unwrap();
            assert_eq!(mode_of(&made) & 0o777, 0o640);
        }
    });
}

/// What an apply writes takes the group the kernel gives what is made in its
/// directory, the directory's own where it has the set-group-ID bit and the
/// caller's where it does not, whatever the target's top has; and a directory
/// keeps the bit the target gave it.
#[test]
fn what_is_written_takes_the_group_of_where_it_is_made() {
    let egid = rustix::process::getegid().as_raw();
    let Some(group) = rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .map(|gid| gid.as_raw())
        .find(|&gid| gid != egid)
    else {
        ferroday_cage_testkit::require::premise_unmet(
            "the caller is a member of no group besides its own",
        );
        return;
    };
    let (_scratch, overlay, lower, upper) = layers("apply-set-group-id");
    let chown = |path: &Path| {
        std::os::unix::fs::chown(path, None, Some(group)).unwrap();
    };
    // The top and `shared` give what is made in them their group; `plain`,
    // made in the top, inherited the bit, and was then cleared of it.
    chown(&lower);
    std::fs::set_permissions(&lower, PermissionsExt::from_mode(0o2775)).unwrap();
    for dir in ["shared", "plain"] {
        std::fs::create_dir(lower.join(dir)).unwrap();
    }
    std::fs::set_permissions(lower.join("plain"), PermissionsExt::from_mode(0o755)).unwrap();
    std::fs::set_permissions(lower.join("shared"), PermissionsExt::from_mode(0o2775)).unwrap();
    let since = after_a_tick();
    for path in ["shared/file", "shared/new/inner", "plain/file"] {
        write(upper.join(path), "run\n");
    }
    std::os::unix::fs::symlink("file", upper.join("shared/link")).unwrap();
    std::fs::set_permissions(upper.join("shared"), PermissionsExt::from_mode(0o775)).unwrap();
    let changes = ChangeSet::read(&overlay).unwrap();
    changes.apply(&lower).since(since).run().unwrap();
    let gid = |path: &str| std::fs::symlink_metadata(lower.join(path)).unwrap().gid();
    for path in [
        "shared/file",
        "shared/link",
        "shared/new",
        "shared/new/inner",
    ] {
        assert_eq!(gid(path), group, "{path}");
    }
    assert_eq!(gid("plain/file"), egid);
    assert_eq!(mode_of(lower.join("shared")) & 0o7777, 0o2775);
    assert_eq!(mode_of(lower.join("shared/new")) & 0o2000, 0o2000);
}

/// A sparse file stays sparse.
#[test]
fn a_sparse_file_keeps_its_holes() {
    let (_scratch, overlay, lower, upper) = layers("apply-sparse");
    let since = after_a_tick();
    let file = std::fs::File::create(upper.join("sparse")).unwrap();
    file.set_len(1 << 30).unwrap();
    rustix::io::pwrite(&file, b"data", 1 << 20).unwrap();
    drop(file);
    let changes = ChangeSet::read(&overlay).unwrap();
    changes.apply(&lower).since(since).run().unwrap();
    let applied = std::fs::metadata(lower.join("sparse")).unwrap();
    assert_eq!(applied.len(), 1 << 30);
    assert!(
        applied.blocks() * 512 < 1 << 20,
        "{} bytes allocated",
        applied.blocks() * 512
    );
    let read = std::fs::read(lower.join("sparse")).unwrap();
    assert_eq!(&read[1 << 20..(1 << 20) + 4], b"data");
}

/// A failure while giving names stops there and says what was applied;
/// the staging directory goes either way.
#[test]
fn a_failure_while_naming_reports_what_was_applied() {
    if rustix::process::geteuid().is_root() {
        ferroday_cage_testkit::require::premise_unmet("root writes into a directory of mode 555");
        return;
    }
    let (_scratch, overlay, lower, upper) = layers("apply-incomplete");
    std::fs::create_dir(lower.join("locked")).unwrap();
    let since = after_a_tick();
    write(upper.join("a-first"), "run\n");
    write(upper.join("locked/new"), "run\n");
    let changes = ChangeSet::read(&overlay).unwrap();
    std::fs::set_permissions(lower.join("locked"), PermissionsExt::from_mode(0o555)).unwrap();
    let outcome = changes.apply(&lower).since(since).run();
    std::fs::set_permissions(lower.join("locked"), PermissionsExt::from_mode(0o755)).unwrap();
    match outcome {
        Err(ProvisionError::ApplyIncomplete { applied, path, .. }) => {
            assert_eq!(applied, [Path::new("a-first")]);
            assert_eq!(path, Path::new("locked/new"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(names(&lower), ["a-first", "locked"]);
}

/// A removed or replaced directory is removed whole where it, or one beneath
/// it, denies its owner write, as a module cache's do: the run removed it as
/// its namespace's root, whom no mode bound.
#[test]
fn a_removed_directory_that_denies_its_owner_goes_whole() {
    let (_scratch, overlay, lower, upper) = layers("apply-removed-read-only");
    let set_mode = |path: PathBuf, mode: u32| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    for top in ["pkg", "swapped"] {
        for file in ["a", "b", "ro/c", "ro/deeper/d", "z"] {
            write(lower.join(top).join(file), "lower\n");
        }
        for (dir, mode) in [("ro/deeper", 0o500), ("ro", 0o555)] {
            set_mode(lower.join(top).join(dir), mode);
        }
    }
    set_mode(lower.join("pkg"), 0o555);
    if !overlay::whiteout(&upper.join("pkg")) {
        return;
    }
    write(upper.join("swapped"), "run\n");
    let changes = ChangeSet::read(&overlay).unwrap();
    let outcome = changes.apply(&lower).since(later()).run();
    for path in [
        "pkg",
        "pkg/ro",
        "pkg/ro/deeper",
        "swapped/ro",
        "swapped/ro/deeper",
    ] {
        if lower.join(path).is_dir() {
            set_mode(lower.join(path), 0o755);
        }
    }
    assert_eq!(
        outcome.unwrap().applied(),
        ["pkg", "swapped"].map(Path::new)
    );
    assert_eq!(names(&lower), ["swapped"]);
    assert_eq!(std::fs::read(lower.join("swapped")).unwrap(), b"run\n");
}

/// A directory whose own name the caller cannot take away, or that holds one
/// the caller cannot look into, is refused before anything in it is removed, and
/// one whose directory a chosen change opens is not.
#[test]
fn a_directory_that_could_not_be_removed_whole_is_refused() {
    if rustix::process::geteuid().is_root() {
        ferroday_cage_testkit::require::premise_unmet("root writes into a directory of mode 555");
        return;
    }
    let (_scratch, overlay, lower, upper) = layers("apply-removed-denied");
    let set_mode = |path: PathBuf, mode: u32| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    for dir in ["kept", "widened"] {
        write(lower.join(dir).join("sub/file"), "lower\n");
        std::fs::create_dir(upper.join(dir)).unwrap();
        if !overlay::whiteout(&upper.join(dir).join("sub")) {
            return;
        }
        set_mode(lower.join(dir), 0o555);
        set_mode(upper.join(dir), 0o555);
    }
    set_mode(upper.join("widened"), 0o755);
    for (top, mode) in [("shut", 0), ("unsearched", 0o600)] {
        write(lower.join(top).join("inner/file"), "lower\n");
        set_mode(lower.join(top).join("inner"), mode);
        assert!(overlay::whiteout(&upper.join(top)));
    }
    let changes = ChangeSet::read(&overlay).unwrap();
    let refusals = changes.apply(&lower).since(later()).check();
    let outcome = changes
        .apply(&lower)
        .since(later())
        .filter(|change| change.path().starts_with("widened"))
        .run();
    set_mode(lower.join("kept"), 0o755);
    set_mode(upper.join("kept"), 0o755);
    for top in ["shut", "unsearched"] {
        set_mode(lower.join(top).join("inner"), 0o755);
    }
    let refusals = refusals.unwrap();
    let refused: Vec<_> = refusals
        .iter()
        .map(|refusal| (refusal.path(), refusal.reason()))
        .collect();
    let denied = |path| (Path::new(path), &ApplyRefusalReason::Denied);
    assert_eq!(
        refused,
        [denied("kept/sub"), denied("shut"), denied("unsearched")]
    );
    assert_eq!(names(&lower.join("kept/sub")), ["file"]);
    outcome.unwrap();
    assert!(names(&lower.join("widened")).is_empty());
}

/// What a run replaced by an entry an apply does not write stays in the
/// target, and the report lists it as skipped.
#[test]
fn what_is_replaced_by_an_entry_not_written_stays() {
    let (_scratch, overlay, lower, upper) = layers("apply-replaced-by-special");
    write(lower.join("file"), "lower\n");
    write(lower.join("dir/f"), "lower\n");
    let special = |path: PathBuf, kind: FileType| {
        fs::mknodat(fs::CWD, path, kind, Mode::from_raw_mode(0o600), 0).unwrap();
    };
    special(lower.join("pipe"), FileType::Fifo);
    special(upper.join("file"), FileType::Fifo);
    special(upper.join("dir"), FileType::Socket);
    special(upper.join("pipe"), FileType::Socket);

    let changes = ChangeSet::read(&overlay).unwrap();
    let report = changes.apply(&lower).since(later()).run().unwrap();
    assert_eq!(report.skipped(), ["dir", "file", "pipe"].map(Path::new));
    assert!(report.applied().is_empty(), "{:?}", report.applied());
    assert_eq!(
        std::fs::read_to_string(lower.join("file")).unwrap(),
        "lower\n"
    );
    assert_eq!(names(&lower.join("dir")), ["f"]);
    let held = fs::lstat(lower.join("pipe")).unwrap();
    assert_eq!(file_type(&held), FileType::Fifo);

    // A target holding another special file there than the lowers did is
    // not what the change replaces.
    std::fs::remove_file(lower.join("pipe")).unwrap();
    special(lower.join("pipe"), FileType::Socket);
    let refusals = changes
        .apply(&lower)
        .since(later())
        .filter(|change| change.path() == Path::new("pipe"))
        .check()
        .unwrap();
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].reason(), &ApplyRefusalReason::Missing);
}

/// A device of another number is another device: its content differs. The
/// rerun binds two of the host's over files of the layers, since making one
/// takes a privilege no namespace gives.
#[test]
fn a_device_of_another_number_is_a_change() {
    with_mounts(&test_name!(a_device_of_another_number_is_a_change), |dir| {
        let (overlay, lower, upper) = layers_in(dir);
        for (name, theirs, ours) in [
            ("same", "/dev/null", "/dev/null"),
            ("other", "/dev/zero", "/dev/null"),
        ] {
            for (layer, device) in [(&lower, theirs), (&upper, ours)] {
                write(layer.join(name), "");
                rustix::mount::mount_bind(device, layer.join(name)).unwrap();
            }
        }
        let changes = ChangeSet::read(&overlay).unwrap();
        let listed: Vec<_> = changes
            .changes()
            .iter()
            .map(|change| {
                (
                    change.path(),
                    change.kind(),
                    change.content_differs(),
                    change.mode_differs(),
                    change.owner_differs(),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [(Path::new("other"), ChangeKind::Modified, true, false, false)]
        );
    });
}

/// Set, in a rerun under a lowered descriptor limit, to the scratch
/// directory whose trees the rerun applies.
const WIDE: &str = "FERRODAY_CAGE_TEST_APPLY_WIDE";

/// A removed directory wider than the caller's descriptor limit is checked
/// and removed. The apply runs in a process of its own, so the limit it
/// lowers is its own.
#[test]
fn a_removed_directory_wider_than_the_descriptor_limit_applies() {
    if let Some(dir) = std::env::var_os(WIDE) {
        let dir = Path::new(&dir);
        let limit = rustix::process::Rlimit {
            current: Some(32),
            maximum: Some(32),
        };
        rustix::process::setrlimit(rustix::process::Resource::Nofile, limit)
            .expect("the descriptor limit lowers");
        let (lower, upper) = (dir.join("lower"), dir.join("upper"));
        let overlay = Overlay::new().lower(&lower).upper(&upper);
        let changes = ChangeSet::read(&overlay).unwrap();
        let report = changes.apply(&lower).since(later()).run().unwrap();
        assert_eq!(report.applied(), [Path::new("wide")]);
        return;
    }

    let (scratch, _overlay, lower, upper) = layers("apply-wide");
    for name in 0..64 {
        write(lower.join(format!("wide/{name}/nested/f")), "lower\n");
    }
    if !overlay::whiteout(&upper.join("wide")) {
        return;
    }
    let child = ferroday_cage_testkit::process::run_bounded(
        ferroday_cage_testkit::process::rerun(&test_name!(
            a_removed_directory_wider_than_the_descriptor_limit_applies
        ))
        .env(WIDE, scratch.path()),
        Duration::from_secs(60),
    );
    assert!(
        child.status.success(),
        "the apply failed in the child: {}\n{}{}",
        child.status,
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr),
    );
    assert!(names(&lower).is_empty(), "{:?}", names(&lower));
}

/// Set, in a rerun under a lowered descriptor limit, to the scratch
/// directory whose trees the rerun reads, forks and applies.
const DEEP: &str = "FERRODAY_CAGE_TEST_APPLY_DEEP";

/// How deep [`a_tree_deeper_than_the_descriptor_limit_is_read_forked_and_applied`]
/// nests each tree, well past the descriptor limit its rerun runs under.
const DEPTH: usize = 300;

/// The path `DEPTH` directories named `d` deep beneath `top`.
fn deep(top: PathBuf) -> PathBuf {
    let mut path = top;
    for _ in 0..DEPTH {
        path.push("d");
    }
    path
}

/// Trees nested deeper than the caller's descriptor limit are read, forked
/// and applied whole: an upper the run nested, one whose directories the
/// lowers hold too, and a directory of the target the changes remove. Each
/// walk holds the directories of the level it is in, not one a level. The
/// work runs in a process of its own, so the limit it lowers is its own.
#[test]
fn a_tree_deeper_than_the_descriptor_limit_is_read_forked_and_applied() {
    if let Some(dir) = std::env::var_os(DEEP) {
        let dir = Path::new(&dir);
        let limit = rustix::process::Rlimit {
            current: Some(32),
            maximum: Some(32),
        };
        rustix::process::setrlimit(rustix::process::Resource::Nofile, limit)
            .expect("the descriptor limit lowers");
        let (lower, upper) = (dir.join("lower"), dir.join("upper"));
        let overlay = Overlay::new().lower(&lower).upper(&upper);
        let changes = ChangeSet::read(&overlay).unwrap();
        let listed = |changes: &ChangeSet| -> Vec<(PathBuf, ChangeKind)> {
            changes
                .changes()
                .iter()
                .map(|change| (change.path().to_path_buf(), change.kind()))
                .collect()
        };
        let mut expected = vec![(deep(PathBuf::from("both")).join("g"), ChangeKind::Added)];
        let mut new = PathBuf::from("new");
        expected.push((new.clone(), ChangeKind::Added));
        for _ in 0..DEPTH {
            new.push("d");
            expected.push((new.clone(), ChangeKind::Added));
        }
        expected.push((new.join("f"), ChangeKind::Added));
        expected.push((PathBuf::from("removed"), ChangeKind::Removed));
        assert_eq!(listed(&changes), expected);
        let forked = changes.fork(dir.join("fork")).unwrap();
        assert_eq!(listed(&ChangeSet::read(&forked).unwrap()), expected);
        changes.apply(&lower).since(later()).run().unwrap();
        return;
    }

    let (scratch, _overlay, lower, upper) = layers("apply-deep");
    write(deep(lower.join("both")).join("f"), "lower\n");
    write(deep(lower.join("removed")).join("f"), "lower\n");
    write(deep(upper.join("both")).join("g"), "run\n");
    write(deep(upper.join("new")).join("f"), "run\n");
    if !overlay::whiteout(&upper.join("removed")) {
        return;
    }
    let child = ferroday_cage_testkit::process::run_bounded(
        ferroday_cage_testkit::process::rerun(&test_name!(
            a_tree_deeper_than_the_descriptor_limit_is_read_forked_and_applied
        ))
        .env(DEEP, scratch.path()),
        Duration::from_secs(60),
    );
    assert!(
        child.status.success(),
        "the work failed in the child: {}\n{}{}",
        child.status,
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr),
    );
    assert!(!lower.join("removed").exists());
    assert_eq!(
        std::fs::read_to_string(deep(lower.join("new")).join("f")).unwrap(),
        "run\n"
    );
    assert_eq!(
        std::fs::read_to_string(deep(lower.join("both")).join("g")).unwrap(),
        "run\n"
    );
}

/// Set, in a rerun under `unshare`, to the scratch directory the rerun
/// lays its trees and its mounts out in.
const MOUNTS: &str = "FERRODAY_CAGE_TEST_APPLY_MOUNTS";

/// Runs `within` in a user and a mount namespace of its own, as the host's
/// `unshare` makes them, in a rerun of the test `name` (as [`test_name!`]
/// gives it), so it can mount.
fn with_mounts(name: &str, within: impl FnOnce(&Path)) {
    use std::process::{Command, Stdio};

    if let Some(dir) = std::env::var_os(MOUNTS) {
        let dir = PathBuf::from(dir);
        within(&dir);
        std::fs::write(dir.join("done"), b"").expect("the marker is written");
        return;
    }
    if !ferroday_cage_testkit::require::userns() {
        return;
    }
    let scratch = Scratch::new("apply-mounts");
    let mut command = Command::new("unshare");
    command
        .args(["--user", "--map-root-user", "--mount", "--"])
        .arg(std::env::current_exe().expect("the test binary has a path"))
        .args(ferroday_cage_testkit::process::rerun_args(name))
        .env(MOUNTS, scratch.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = ferroday_cage_testkit::process::run_bounded(&mut command, Duration::from_secs(60));
    assert!(
        output.status.success() && scratch.join("done").exists(),
        "the rerun failed: {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// The overlay of a lower and an upper made in `dir`, and the two.
fn layers_in(dir: &Path) -> (Overlay, PathBuf, PathBuf) {
    let (lower, upper) = (dir.join("lower"), dir.join("upper"));
    std::fs::create_dir(&lower).unwrap();
    std::fs::create_dir(&upper).unwrap();
    let overlay = Overlay::new().lower(&lower).upper(&upper);
    (overlay, lower, upper)
}

/// A reference time every change time in the tree lies before.
fn later() -> SystemTime {
    SystemTime::now() + Duration::from_secs(3600)
}

/// What lies on another filesystem, or across a mount of the same one, is
/// refused wherever a change would reach it: the entry itself, a directory
/// or a file, what lies beneath it, and what lies beneath a directory the
/// change removes.
#[test]
fn a_change_never_reaches_across_a_mount() {
    with_mounts(&test_name!(a_change_never_reaches_across_a_mount), |dir| {
        let (overlay, lower, upper) = layers_in(dir);
        let outside = dir.join("outside");
        // What each name of the lower is bound to: directories of the
        // filesystem the lower is on itself, and a file of it.
        for bound in ["removed", "deep/a/mnt", "modified", "within/sub"] {
            std::fs::create_dir_all(lower.join(bound)).unwrap();
            write(outside.join(bound).join("kept"), "outside\n");
            rustix::mount::mount_bind(outside.join(bound), lower.join(bound)).unwrap();
        }
        for bound in ["file", "removed-file"] {
            write(lower.join(bound), "lower\n");
            write(outside.join(bound), "outside\n");
            rustix::mount::mount_bind(outside.join(bound), lower.join(bound)).unwrap();
        }
        // Another filesystem, a tmpfs.
        std::fs::create_dir(lower.join("tmpfs")).unwrap();
        rustix::mount::mount(
            "tmpfs",
            lower.join("tmpfs"),
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None,
        )
        .unwrap();
        write(lower.join("tmpfs/kept"), "tmpfs\n");
        write(lower.join("plain/removed"), "lower\n");

        for gone in ["removed", "deep", "removed-file", "tmpfs"] {
            assert!(overlay::whiteout(&upper.join(gone)));
        }
        std::fs::create_dir(upper.join("modified")).unwrap();
        std::fs::set_permissions(upper.join("modified"), PermissionsExt::from_mode(0o700)).unwrap();
        write(upper.join("file"), "run\n");
        write(upper.join("within/sub/kept"), "run\n");
        std::fs::create_dir(upper.join("plain")).unwrap();
        assert!(overlay::whiteout(&upper.join("plain/removed")));

        let changes = ChangeSet::read(&overlay).unwrap();
        let refused: Vec<_> = changes
            .apply(&lower)
            .since(later())
            .check()
            .unwrap()
            .into_iter()
            .map(|refusal| {
                (
                    refusal.path().display().to_string(),
                    refusal.reason().clone(),
                )
            })
            .collect();
        assert_eq!(
            refused,
            [
                "deep",
                "file",
                "modified",
                "removed",
                "removed-file",
                "tmpfs",
                "within/sub/kept",
            ]
            .map(|path| (path.to_string(), ApplyRefusalReason::OtherFilesystem))
        );
        assert!(changes.apply(&lower).since(later()).run().is_err());
        for kept in [
            "removed/kept",
            "deep/a/mnt/kept",
            "modified/kept",
            "file",
            "removed-file",
        ] {
            assert!(outside.join(kept).exists(), "{kept} is kept");
        }
        assert!(lower.join("tmpfs/kept").exists());

        // What stays on the target's own mount applies.
        let report = changes
            .apply(&lower)
            .since(later())
            .filter(|change| change.path().starts_with("plain"))
            .run()
            .unwrap();
        assert_eq!(report.applied(), [Path::new("plain/removed")]);
    });
}

/// A mount made after the changes were checked is refused where the change
/// is made, before anything across it is touched.
#[test]
fn a_mount_made_while_an_apply_runs_is_not_reached_across() {
    with_mounts(
        &test_name!(a_mount_made_while_an_apply_runs_is_not_reached_across),
        |dir| {
            let (overlay, lower, upper) = layers_in(dir);
            let outside = dir.join("outside");
            for bound in ["removed", "modified", "above"] {
                std::fs::create_dir(lower.join(bound)).unwrap();
                write(outside.join(bound).join("kept"), "outside\n");
            }
            for modified in [&lower, &outside] {
                std::fs::set_permissions(
                    modified.join("modified"),
                    PermissionsExt::from_mode(0o755),
                )
                .unwrap();
            }
            assert!(overlay::whiteout(&upper.join("removed")));
            std::fs::create_dir(upper.join("modified")).unwrap();
            std::fs::set_permissions(upper.join("modified"), PermissionsExt::from_mode(0o700))
                .unwrap();
            write(upper.join("above/new"), "run\n");
            let changes = ChangeSet::read(&overlay).unwrap();

            for (bound, at) in [
                ("removed", "removed"),
                ("modified", "modified"),
                ("above", "above/new"),
            ] {
                let apply = changes
                    .apply(&lower)
                    .since(later())
                    .filter(move |change| change.path().starts_with(bound));
                let plan = apply.plan().unwrap();
                assert!(plan.refusals.is_empty(), "{:?}", plan.refusals);
                let staged = plan.stage(&upper).unwrap();
                rustix::mount::mount_bind(outside.join(bound), lower.join(bound)).unwrap();
                match plan.commit(staged, &upper) {
                    Err(ProvisionError::ApplyIncomplete {
                        applied,
                        path,
                        source,
                        ..
                    }) => {
                        assert!(applied.is_empty(), "{applied:?}");
                        assert_eq!(path, Path::new(at));
                        let refusal = source
                            .get_ref()
                            .and_then(|err| err.downcast_ref::<ApplyRefusal>())
                            .unwrap_or_else(|| panic!("{bound}: {source:?}"));
                        assert_eq!(refusal.reason(), &ApplyRefusalReason::OtherFilesystem);
                    }
                    other => panic!("{bound}: {other:?}"),
                }
                assert_eq!(names(&outside.join(bound)), ["kept"]);
                assert_eq!(mode_of(outside.join("modified")), 0o755);
            }
        },
    );
}

/// A directory that denies its owner write, and that the run opened or gave
/// attributes, takes the changes the run made beneath it and ends with the
/// mode the run left.
#[test]
fn a_directory_the_run_opened_takes_what_the_run_wrote_in_it() {
    let (scratch, overlay, lower, upper) = layers("apply-widened");
    let attributes = ferroday_cage_testkit::xattr::holds_user_attributes(&scratch);
    let set_mode = |path: PathBuf, mode: u32| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    for path in [
        "wide/old",
        "wide/gone",
        "wide/inner/old",
        "kept/old",
        "narrow/old",
        "blind/old",
    ] {
        write(lower.join(path), "lower\n");
        write(upper.join(path), "run\n");
    }
    std::fs::remove_file(upper.join("wide/gone")).unwrap();
    if !overlay::whiteout(&upper.join("wide/gone")) {
        return;
    }
    write(upper.join("wide/inner/new"), "run\n");
    for (path, before, now) in [
        ("wide/inner", 0o511, 0o750),
        ("wide", 0o555, 0o755),
        ("kept", 0o555, 0o555),
        ("narrow", 0o755, 0o500),
        ("blind", 0o755, 0o750),
    ] {
        if attributes {
            let upper = upper.join(path);
            assert!(ferroday_cage_testkit::xattr::set(
                &upper,
                "user.note",
                b"run"
            ));
        }
        set_mode(lower.join(path), before);
        set_mode(upper.join(path), now);
    }

    let changes = ChangeSet::read(&overlay).unwrap();
    // A mode that denies its owner read as well, which the target was given
    // once the changes were read: such a directory opens for nothing.
    set_mode(lower.join("blind"), 0o300);
    // Without an attribute, `kept` is no change of its own, and refuses
    // what the run wrote beneath it.
    let applied = changes
        .apply(&lower)
        .since(later())
        .filter(|change| attributes || !change.path().starts_with("kept"))
        .run();
    let modes: Vec<u32> = ["wide", "wide/inner", "kept", "narrow", "blind"]
        .map(|path| mode_of(lower.join(path)))
        .to_vec();
    for path in ["wide", "wide/inner", "kept", "narrow", "blind"] {
        set_mode(lower.join(path), 0o755);
        set_mode(upper.join(path), 0o755);
    }
    applied.unwrap();
    assert_eq!(modes, [0o755, 0o750, 0o555, 0o500, 0o750]);
    assert_eq!(names(&lower.join("wide")), ["inner", "old"]);
    assert_eq!(names(&lower.join("wide/inner")), ["new", "old"]);
    for path in ["wide/old", "wide/inner/old", "narrow/old", "blind/old"] {
        assert_eq!(std::fs::read(lower.join(path)).unwrap(), b"run\n", "{path}");
    }
    if attributes {
        assert_eq!(std::fs::read(lower.join("kept/old")).unwrap(), b"run\n");
        for path in ["wide", "wide/inner", "kept", "narrow"] {
            assert_eq!(
                ferroday_cage_testkit::xattr::get(&lower.join(path), "user.note").as_deref(),
                Some(&b"run"[..]),
                "{path}",
            );
        }
    }
}

/// A failure part way leaves no directory open that was not: those written
/// by then have the mode the run left, those not reached the mode they had,
/// and the report names the first alone.
#[test]
fn a_failure_part_way_leaves_each_directory_its_mode() {
    if rustix::process::geteuid().is_root() {
        ferroday_cage_testkit::require::premise_unmet("root writes into a directory of mode 555");
        return;
    }
    let (_scratch, overlay, lower, upper) = layers("apply-part-way");
    let set_mode = |path: PathBuf, mode: u32| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    for dir in ["a-reached", "locked", "z-not-reached"] {
        std::fs::create_dir(lower.join(dir)).unwrap();
        write(upper.join(dir).join("new"), "run\n");
        set_mode(upper.join(dir), 0o755);
    }
    std::fs::create_dir(upper.join("b-added")).unwrap();
    set_mode(upper.join("b-added"), 0o750);
    set_mode(lower.join("a-reached"), 0o555);
    set_mode(lower.join("z-not-reached"), 0o511);
    set_mode(lower.join("locked"), 0o755);
    let changes = ChangeSet::read(&overlay).unwrap();
    set_mode(lower.join("locked"), 0o555);

    // Opened, each to its owner alone, and nothing else.
    let apply = changes.apply(&lower).since(later());
    let plan = apply.plan().unwrap();
    let mut directories = Directories::default();
    plan.open_to_owner(&mut directories).unwrap();
    let modes = || ["a-reached", "locked", "z-not-reached"].map(|path| mode_of(lower.join(path)));
    assert_eq!(modes(), [0o755, 0o555, 0o711]);
    set_mode(lower.join("a-reached"), 0o555);
    set_mode(lower.join("z-not-reached"), 0o511);

    let outcome = changes.apply(&lower).since(later()).run();
    let modes = modes();
    assert_eq!(mode_of(lower.join("b-added")), 0o750);
    for dir in ["a-reached", "locked", "z-not-reached"] {
        set_mode(lower.join(dir), 0o755);
    }
    match outcome {
        Err(ProvisionError::ApplyIncomplete { applied, path, .. }) => {
            assert_eq!(
                applied,
                ["a-reached", "a-reached/new", "b-added"].map(Path::new)
            );
            assert_eq!(path, Path::new("locked/new"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(modes, [0o755, 0o555, 0o511]);
    assert!(names(&lower.join("z-not-reached")).is_empty());
}

/// A directory that cannot be given its mode and attributes is not reported
/// applied, and has the mode it had.
#[test]
fn a_directory_that_cannot_be_settled_is_not_applied() {
    let (_scratch, overlay, lower, upper) = layers("apply-unsettled");
    let set_mode = |path: PathBuf, mode: u32| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    for (dir, before) in [("changed", 0o555), ("settled", 0o555)] {
        std::fs::create_dir(lower.join(dir)).unwrap();
        write(upper.join(dir).join("new"), "run\n");
        set_mode(lower.join(dir), before);
        set_mode(upper.join(dir), 0o755);
    }
    let changes = ChangeSet::read(&overlay).unwrap();
    let apply = changes.apply(&lower).since(later());
    let plan = apply.plan().unwrap();
    let staged = plan.stage(&upper).unwrap();
    // The run goes on once everything is staged, and moves the directory's
    // change time.
    std::thread::sleep(CLOCK_MARGIN);
    write(upper.join("changed/later"), "run\n");
    let outcome = plan.commit(staged, &upper);
    let modes = ["changed", "settled"].map(|dir| mode_of(lower.join(dir)));
    set_mode(lower.join("changed"), 0o755);
    match outcome {
        Err(ProvisionError::ApplyIncomplete { applied, path, .. }) => {
            assert_eq!(
                applied,
                ["changed/new", "settled", "settled/new"].map(Path::new)
            );
            assert_eq!(path, Path::new("changed"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(modes, [0o555, 0o755]);
}

/// No directory is open to others, at any moment, in a way neither its old
/// mode nor its new one is. Taking a list off leaves the mask behind as the
/// owning group's permissions; another thread reads each directory's group
/// bits while the apply takes a list off it.
#[test]
fn a_directory_losing_a_list_is_never_open_to_its_group() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use ferroday_cage_testkit::xattr::{ACCESS_ACL, NO_ID, acl};

    const DIRECTORIES: usize = 200;

    let (scratch, overlay, lower, upper) = layers("apply-group");
    if !ferroday_cage_testkit::xattr::holds_acls(&scratch) {
        ferroday_cage_testkit::require::FILESYSTEM
            .skip("the scratch directory's filesystem holds no access control lists");
        return;
    }
    // The list gives its group nothing, and the mask a named user's all.
    let listed = acl(&[
        (0x01, 7, NO_ID),
        (0x02, 7, 4242),
        (0x04, 0, NO_ID),
        (0x10, 7, NO_ID),
        (0x20, 0, NO_ID),
    ]);
    let path = |layer: &Path, at: usize| layer.join(format!("{at:04}"));
    for at in 0..DIRECTORIES {
        for layer in [&lower, &upper] {
            std::fs::create_dir(path(layer, at)).unwrap();
        }
        let held = path(&lower, at);
        assert!(ferroday_cage_testkit::xattr::set(
            &held, ACCESS_ACL, &listed
        ));
        std::fs::set_permissions(path(&upper, at), PermissionsExt::from_mode(0o710)).unwrap();
    }
    let changes = ChangeSet::read(&overlay).unwrap();
    let done = AtomicBool::new(false);
    let opened: Vec<usize> = std::thread::scope(|scope| {
        let watched = scope.spawn(|| {
            // Deepest first, so the last is given its mode first.
            let mut opened = Vec::new();
            for at in (0..DIRECTORIES).rev() {
                loop {
                    let last = done.load(Ordering::Acquire);
                    let held = path(&lower, at);
                    // A list goes once, so a mode read after it has gone is
                    // the owning group's own.
                    if ferroday_cage_testkit::xattr::get(&held, ACCESS_ACL).is_none() {
                        match mode_of(held) & 0o070 {
                            0o010 => break,
                            0 => {}
                            _ => {
                                opened.push(at);
                                break;
                            }
                        }
                    }
                    if last {
                        break;
                    }
                }
            }
            opened
        });
        let applied = changes.apply(&lower).since(later()).run();
        done.store(true, Ordering::Release);
        applied.unwrap();
        watched.join().unwrap()
    });
    assert!(opened.is_empty(), "{opened:?}");
    assert!((0..DIRECTORIES).all(|at| mode_of(path(&lower, at)) == 0o710));
}

#[test]
fn no_reference_time_is_refused_where_the_upper_records_none() {
    let (_scratch, overlay, lower, _upper) = layers("apply-no-reference");
    let mut changes = ChangeSet::read(&overlay).unwrap();
    changes.born = None;
    assert!(matches!(
        changes.apply(&lower).check(),
        Err(ProvisionError::Io { .. })
    ));
    assert!(
        changes
            .apply(&lower)
            .since(SystemTime::now())
            .check()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_fence_is_the_reference_less_the_margin() {
    let reference = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
    assert_eq!(fence(reference), 100 * 1_000_000_000 - 10_000_000);
}
