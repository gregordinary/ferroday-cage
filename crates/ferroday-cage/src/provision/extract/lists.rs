//! The POSIX access control lists an archive records: which list an entry's
//! records give it, in the ids and by the accounts of the root being written
//! ([`ListIds::stated`]), and the giving of it ([`apply_lists`]).

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::rc::Rc;

use ferrotape::AclRecords;
use file_acl::Acl;
use file_acl::text::{self, Prefer};
use file_acl::xattr::MAX_ENTRIES;
use rustix::fs::{Mode, XattrFlags};
use rustix::io::Errno;

use super::super::error::ProvisionError;
use super::super::identity::{Ownership, Translation};
use super::super::rooted::Rooted;
use super::super::{accounts, xattr};

/// One access control list's records in an archive's two forms, the
/// attribute's value and the list's text, held apart from the entry that
/// carried them.
///
/// ferrotape's [`AclRecords`] borrows the two from the entry. A directory's
/// lists are applied once every entry beneath it is written, long after the
/// entry is gone, and keeping only these, rather than every record the entry
/// carried, holds what a deferred directory costs to the lists it states.
#[derive(Clone, Default)]
pub(super) struct ListRecords {
    /// `SCHILY.xattr.system.posix_acl_access` or `_default`: the attribute's
    /// value.
    value: Option<Vec<u8>>,
    /// `SCHILY.acl.access` or `SCHILY.acl.default`: the list's text.
    text: Option<Vec<u8>>,
}

impl ListRecords {
    /// The records `records` borrows from an entry, held.
    pub(super) fn of(records: AclRecords<'_>) -> ListRecords {
        ListRecords {
            value: records.binary().map(<[u8]>::to_vec),
            text: records.text().map(<[u8]>::to_vec),
        }
    }
}

/// What an extraction does with a member whose mode and access control list
/// disagree: whose permission bits differ from the bits the list stands for,
/// its owner's, its mask's or else its owning group's, and everyone else's.
///
/// Linux keeps the two in step on every file, so an archive written from a
/// Linux tree, by an [`Export`](crate::provision::Export) or by GNU tar,
/// holds no such member, and one that does was written by a tool that set
/// them apart. Readers answer it differently: GNU tar `--acls` gives the
/// member its list and the mode the list stands for, and a bsdtar built
/// without list support keeps the list's owner, group and other entries and
/// drops the rest. Set on a [`Tarball`](crate::provision::Tarball); the
/// userland layers keep the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ListDisagreement {
    /// Refuse the member, as [`ProvisionError::EntryRefused`] naming the two
    /// modes. The default: the archive states two answers, and neither is the
    /// one to guess.
    #[default]
    Refuse,
    /// Lay the member down without its access list, its permission bits those
    /// its mode and its list's narrowing both allow, so no one is given more
    /// than either says. A directory's default list, which governs what is
    /// made in it rather than the directory itself, is still given.
    LeaveListOut,
    /// Give the member its access list, and the mode the list stands for, as
    /// GNU tar `--acls` does.
    ListWins,
}

/// The ids the access control lists an archive records name, read across the
/// map the root is owned through, resolved the first time a list names one.
///
/// A list's named entries hold ids as its writer read them. An
/// [`Export`](crate::provision::Export) reads inside the map, so they are the
/// ids the root means, and the extraction writes as the calling user outside
/// it, where the kernel reads them as the host's. Each is read through the map
/// first. The map is the one [`Extraction::owned_through`] names, the
/// single-identity map unless one is named, under which only root inside has a
/// host id.
///
/// A list's text may name its users and groups by name. A name means what the
/// root's own `/etc/passwd` and `/etc/group` say it means, not what the host's
/// do, so it is looked up there ([`accounts::ids`]), as the root stands when
/// the list is applied: the merged view over the base, in a layered build. An
/// archive that carries the accounts files after an entry whose list names an
/// account they define leaves that name nothing to answer it, and its entry is
/// left out.
///
/// [`Extraction::owned_through`]: crate::provision::extract::Extraction::owned_through
pub(super) struct ListIds<'a> {
    ownership: &'a Ownership,
    resolved: OnceCell<Option<Translation>>,
    /// The extraction root, which a list's names are looked up in.
    root: Held<'a>,
    /// The base the root is an overlay upper over, where it is one.
    lower: Option<Held<'a>>,
    /// The two opened as trees, the first time a list names an account.
    trees: OnceCell<(Rooted, Option<Rooted>)>,
    /// The accounts last read, and the versions of the two files they were
    /// read from: an archive can carry many entries whose lists name
    /// accounts, and each file can be sixteen mebibytes.
    accounts: RefCell<Option<(Versions, Rc<Accounts>)>>,
    /// What a member whose mode and access list disagree is given.
    disagreement: ListDisagreement,
}

/// A directory the extraction holds open, and the path that names it in a
/// failure. Everything asked of the directory is asked through the descriptor,
/// so it is asked of the tree being written, whatever its path names by then.
#[derive(Clone, Copy)]
pub(super) struct Held<'a> {
    pub(super) dir: BorrowedFd<'a>,
    pub(super) path: &'a Path,
}

impl Held<'_> {
    /// The directory as a contained tree.
    fn tree(&self) -> Result<Rooted, ProvisionError> {
        let dir = rustix::io::fcntl_dupfd_cloexec(self.dir, 0)
            .map_err(ProvisionError::at("opening", self.path))?;
        Ok(Rooted::held(dir, self.path))
    }
}

/// The id each user name, and each group name, is given in a root.
type Accounts = (AccountIds, AccountIds);

/// The versions of a root's `/etc/passwd` and `/etc/group` that a reading of
/// [`Accounts`] stands for.
type Versions = [Option<accounts::Version>; 2];

/// What an entry's records give one of its lists, read and resolved.
enum Stated {
    /// Neither form states a list.
    Nothing,
    /// A list, its named entries in the root's ids, without any naming someone
    /// the root has no account for (`Parsed::resolve_partial`).
    List(Acl),
}

impl ListIds<'_> {
    pub(super) fn new<'a>(
        ownership: &'a Ownership,
        root: Held<'a>,
        lower: Option<Held<'a>>,
        disagreement: ListDisagreement,
    ) -> ListIds<'a> {
        ListIds {
            ownership,
            resolved: OnceCell::new(),
            root,
            lower,
            trees: OnceCell::new(),
            accounts: RefCell::new(None),
            disagreement,
        }
    }

    /// The list `acl` with its named ids read across the map, without the
    /// entries naming an id the map has no host id for
    /// (`Acl::map_ids_partial`), or `None` where the map cannot be resolved at
    /// all.
    fn on_host(&self, acl: &Acl) -> Option<Acl> {
        let ids = self
            .resolved
            .get_or_init(|| Translation::of_ownership(self.ownership).ok())
            .as_ref()?;
        acl.map_ids_partial(|id| ids.host_uid(id), |id| ids.host_gid(id))
            .ok()
            .map(|partial| partial.list)
    }

    /// The list `records` state for the entry at `path`.
    ///
    /// The text is the form GNU tar and bsdtar apply, its names the root's own
    /// accounts. An entry that carries both forms is given the list only where
    /// they state the same one: where they differ, or where the text does not
    /// read or names someone the root has no account for, one reader of the
    /// archive gives the entry one list and another a different one, or none,
    /// so the entry is refused. The attribute's value alone, which neither tar
    /// applies, is given as it stands, so an archive written with only the
    /// attributes keeps its lists. A text alone is given without the entries
    /// naming someone the root has no account for, where GNU tar gives no list
    /// at all.
    ///
    /// A list the kernel would not store, in either form, refuses the entry,
    /// since nothing about the entry's access could then be relied on. A list
    /// a text gives with more entries than an attribute's value holds is one
    /// ([`file_acl::xattr::MAX_ENTRIES`]); a value cannot be longer.
    fn stated(&self, records: &ListRecords, path: &Path) -> Result<Stated, ProvisionError> {
        let refused = |reason: String| ProvisionError::EntryRefused {
            path: path.to_path_buf(),
            reason,
        };
        let value = records
            .value
            .as_deref()
            .map(file_acl::xattr::decode)
            .transpose()
            .map_err(|flaw| {
                refused(format!(
                    "the access control list it records is not one the kernel stores: {flaw}"
                ))
            })?;
        let Some(text) = &records.text else {
            return Ok(value.flatten().map_or(Stated::Nothing, Stated::List));
        };
        let unreadable = |reason: &dyn std::fmt::Display| {
            refused(format!(
                "the text of the access control list it records states no list the kernel \
                 stores: {reason}"
            ))
        };
        let parsed = text::parse(text).map_err(|flaw| unreadable(&flaw))?;
        let accounts = match &parsed {
            Some(parsed) if parsed.holds_names() => self.accounts()?,
            _ => Rc::new((AccountIds::new(), AccountIds::new())),
        };
        let (users, groups) = &*accounts;
        let user = |name: &[u8]| users.get(name).copied();
        let group = |name: &[u8]| groups.get(name).copied();
        let Some(value) = value else {
            let Some(parsed) = parsed else {
                return Ok(Stated::Nothing);
            };
            let list = parsed
                .resolve_partial(user, group, Prefer::Name)
                .map_err(|flaw| unreadable(&flaw))?
                .list;
            if list.entries().len() > MAX_ENTRIES {
                return Err(refused(format!(
                    "the access control list its text gives has {} entries, more than the \
                     {MAX_ENTRIES} an attribute's value holds",
                    list.entries().len()
                )));
            }
            return Ok(Stated::List(list));
        };
        let from_text = parsed
            .map(|parsed| parsed.resolve(user, group, Prefer::Name))
            .transpose()
            .map_err(|flaw| match flaw {
                text::ResolveError::Unresolved { .. } => refused(format!(
                    "the text of the access control list it records beside the list's \
                     attribute value names someone the root has no account for: {flaw}"
                )),
                _ => unreadable(&flaw),
            })?;
        if from_text != value {
            return Err(refused(
                "the access control list it records states one list as an attribute value and \
                 another as text"
                    .to_owned(),
            ));
        }
        Ok(value.map_or(Stated::Nothing, Stated::List))
    }

    /// The id each name in the root's `/etc/passwd`, and each in its
    /// `/etc/group`, is given there, as the root stands now.
    ///
    /// Read again only where either file is not the version last read, which
    /// an archive that carries the files changes when it writes them.
    fn accounts(&self) -> Result<Rc<Accounts>, ProvisionError> {
        if self.trees.get().is_none() {
            let beneath = self.lower.map(|lower| lower.tree()).transpose()?;
            let _ = self.trees.set((self.root.tree()?, beneath));
        }
        let (tree, beneath) = self.trees.get().expect("the trees were just set");
        let failed = |failure: accounts::Failure| {
            ProvisionError::io(failure.op, &failure.path, failure.source)
        };
        let [passwd, group] = accounts::ACCOUNTS;
        let version = |file: &str| accounts::version(tree, beneath.as_ref(), file).map_err(failed);
        let versions = [version(passwd)?, version(group)?];
        if let Some((read, accounts)) = &*self.accounts.borrow()
            && *read == versions
        {
            return Ok(Rc::clone(accounts));
        }
        let ids = |file: &str| accounts::ids(tree, beneath.as_ref(), file).map_err(failed);
        let accounts = Rc::new((ids(passwd)?, ids(group)?));
        *self.accounts.borrow_mut() = Some((versions, Rc::clone(&accounts)));
        Ok(accounts)
    }
}

/// The id each name an accounts file names is given there.
type AccountIds = HashMap<Vec<u8>, u32>;

/// Gives the entry `fd` holds the access control lists its archive entry
/// records, its `mode` already applied: `access`, the entry's own list, and
/// `default`, a directory's default list.
///
/// Each list is read from the form [`ListIds::stated`] chooses, and its named
/// ids are read across the map ([`ListIds`]). An entry naming a user or group
/// the root has no account for, or an id the map has no host id for, is left
/// out, and everyone else keeps what the list gave them.
///
/// A list the filesystem holds no lists for cannot be given at all, nor can
/// one whose map cannot be resolved. The access list is then given as its
/// narrowing ([`xattr::narrowed`]), which is a mode: where a list has a mask,
/// the mode's group bits are the mask, and the mode alone would give the
/// owning group what the mask allows rather than what the list gave it. A
/// default list is given as its narrowing where the map cannot be resolved, so
/// what the directory's new entries inherit is no more open than the archive
/// recorded; a filesystem without lists holds no default at all.
///
/// An access list whose bits disagree with `mode`'s is answered as
/// [`ListDisagreement`] says, before anything is given.
pub(super) fn apply_lists(
    fd: BorrowedFd<'_>,
    mode: u32,
    access: &ListRecords,
    default: Option<&ListRecords>,
    lists: &ListIds<'_>,
    path: &Path,
) -> Result<(), ProvisionError> {
    let setting =
        |errno: Errno| ProvisionError::io("setting the access control list of", path, errno.into());
    match lists.stated(access, path)? {
        Stated::Nothing => {}
        Stated::List(acl) if acl.mode_bits() != mode & 0o777 => match lists.disagreement {
            ListDisagreement::Refuse => {
                return Err(ProvisionError::EntryRefused {
                    path: path.to_path_buf(),
                    reason: format!(
                        "its mode's permission bits are {:03o} and its access control list's \
                         are {:03o}; the archive states two answers",
                        mode & 0o777,
                        acl.mode_bits(),
                    ),
                });
            }
            ListDisagreement::LeaveListOut => {
                let bits = mode & xattr::narrowed(&acl, mode) & 0o777;
                rustix::fs::fchmod(fd, Mode::from_raw_mode((mode & !0o777) | bits))
                    .map_err(setting)?;
            }
            ListDisagreement::ListWins => give_access_list(fd, &acl, mode, lists, path)?,
        },
        Stated::List(acl) => give_access_list(fd, &acl, mode, lists, path)?,
    }
    let Some(default) = default else {
        return Ok(());
    };
    let list = match lists.stated(default, path)? {
        Stated::Nothing => return Ok(()),
        Stated::List(acl) => lists.on_host(&acl).unwrap_or_else(|| acl.narrowed()),
    };
    let list = file_acl::xattr::encode(&list);
    match rustix::fs::fsetxattr(fd, xattr::DEFAULT_ACL, &list, XattrFlags::empty()) {
        Ok(()) | Err(Errno::NOTSUP) => Ok(()),
        Err(errno) => Err(setting(errno)),
    }
}

/// Gives the entry `fd` holds the access list `acl`, its named ids read across
/// the map, `mode` already applied; or, where the list cannot be given, on a
/// filesystem without lists or where the map cannot be resolved, its narrowing
/// as the entry's mode.
fn give_access_list(
    fd: BorrowedFd<'_>,
    acl: &Acl,
    mode: u32,
    lists: &ListIds<'_>,
    path: &Path,
) -> Result<(), ProvisionError> {
    let setting =
        |errno: Errno| ProvisionError::io("setting the access control list of", path, errno.into());
    let given = match lists.on_host(acl) {
        Some(on_host) => {
            match rustix::fs::fsetxattr(
                fd,
                xattr::ACCESS_ACL,
                &file_acl::xattr::encode(&on_host),
                XattrFlags::empty(),
            ) {
                Ok(()) => true,
                Err(Errno::NOTSUP) => false,
                Err(errno) => return Err(setting(errno)),
            }
        }
        None => false,
    };
    if !given {
        rustix::fs::fchmod(fd, Mode::from_raw_mode(xattr::narrowed(acl, mode))).map_err(setting)?;
    }
    Ok(())
}
