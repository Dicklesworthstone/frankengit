//! The files a packaged single-node installation is made of, and the proof that a backup holds them
//! (`frankengit-installation-backup-complete-utb5q`).
//!
//! `ops/packaging/single-node/frankengit-backup.sh` archives the configuration folder. An
//! installation may keep its catalog, its credential tables and other files elsewhere, or reach them
//! through symbolic links, which `tar` stores as links without their content. A backup without these
//! files restores to a server that nobody can sign in to. Three helpers of the script close that gap:
//!
//! - `installation-catalog` prints the rows of the catalog, read by the parser that the server uses.
//! - `installation-files list` names every file that the installation needs outside the folders that
//!   are archived whole, together with the links that lead to it.
//! - `installation-files prove` looks up every one of these paths in an unpacked copy of the archives
//!   and compares the bytes. Only what it finds there is called covered.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_node::HttpTrustedProxyProfile;

use crate::bounded_file::{open_readonly, read_regular_bytes};
use crate::http_catalog::{HttpCatalogRecord, MAX_HTTP_CATALOG_BYTES, parse_http_catalog};
use crate::installation_doctor::parse_installation_conf;

#[cfg(test)]
mod tests;

const CATALOG_USAGE: &str = "usage: fg backup installation-catalog <catalog-file>";
const FILES_USAGE: &str = "usage: fg backup installation-files list|prove --config-dir <dir> --catalog <file>
  [--allow-flags <the value of FG_ALLOW_FLAGS>] [--account-state-dir <dir>] [--ssh-host-key-dir <dir>]
  [--data-location <dir>]... [--copy <folder with the unpacked archives>, only for prove]";

const MAX_INSTALLATION_CONF_BYTES: usize = 64 * 1024;
/// Linux gives up after as many links in one path.
const MAX_LINKS_IN_A_PATH: usize = 40;
const MAX_ENTRIES_IN_A_FOLDER: usize = 1_000_000;

const CONFIG: &str = "installation_config";
const CATALOG: &str = "http_catalog";
const CREDENTIALS: &str = "credential_tables";
const PROXY: &str = "trusted_proxy";
const RELEASE: &str = "release_manifest";
const ENTITLEMENT: &str = "entitlement_file";
const HOST_KEYS: &str = "ssh_host_keys";
const ACCOUNTS: &str = "setup_account_state";
const CAPACITY: &str = "capacity_state";
const IDENTITY: &str = "identity_repository";
const SETUP_TOKEN: &str = "setup_token";
const ENVIRONMENT: &str = "service_environment";

/// Whether `word` is a subcommand of `fg backup` that this module answers.
#[must_use]
pub fn answers(word: &str) -> bool {
    matches!(word, "installation-catalog" | "installation-files")
}

/// Runs one of the helpers; `arguments` starts with its name.
///
/// # Errors
///
/// Returns the reason when the arguments are wrong or when the installation cannot be read at all.
/// Something that is missing from a backup is not an error here: `prove` prints it.
pub fn run(arguments: &[String], output: &mut impl Write) -> Result<(), String> {
    match arguments {
        [name, file] if name == "installation-catalog" && !file.starts_with("--") => {
            let bytes = read_regular_bytes(Path::new(file), MAX_HTTP_CATALOG_BYTES, "the catalog")?;
            print_catalog(&parse_http_catalog(&bytes)?, output)
        }
        [name, ..] if name == "installation-catalog" => Err(CATALOG_USAGE.into()),
        [_, action, options @ ..] if matches!(action.as_str(), "list" | "prove") => {
            let settings = Settings::parse(options)?;
            let installation = Installation::read(&settings)?;
            match (action.as_str(), &settings.copy) {
                ("list", None) => write_names(&installation.files_elsewhere(), output),
                ("prove", Some(copy)) => {
                    let copy = fs::canonicalize(copy)
                        .map_err(|e| format!("the unpacked copy {}: {e}", copy.display()))?;
                    installation.prove(&copy).print(output)
                }
                _ => Err(FILES_USAGE.into()),
            }
        }
        _ => Err(FILES_USAGE.into()),
    }
}

fn print_catalog(rows: &[HttpCatalogRecord], output: &mut impl Write) -> Result<(), String> {
    for row in rows {
        let root = row.root.display().to_string();
        let credentials = row.credentials.display().to_string();
        let lfs = row
            .lfs
            .as_ref()
            .map_or_else(|| "-".to_owned(), |path| path.display().to_string());
        let fields = [
            row.route.clone(),
            root,
            row.tenant.to_string(),
            row.repository.to_string(),
            row.incarnation.to_string(),
            credentials,
            lfs,
        ];
        if fields.iter().any(|field| field.contains(char::is_control)) {
            return Err(format!(
                "the catalog row of {} contains a control character",
                plain(&row.route)
            ));
        }
        writeln!(output, "{}", fields.join("\t")).map_err(|e| e.to_string())?;
    }
    output.flush().map_err(|e| e.to_string())
}

/// Names for `tar -C / --null --verbatim-files-from --no-recursion`.
fn write_names(names: &BTreeSet<PathBuf>, output: &mut impl Write) -> Result<(), String> {
    for name in names {
        let relative = name.strip_prefix("/").unwrap_or(name);
        output
            .write_all(relative.as_os_str().as_encoded_bytes())
            .and_then(|()| output.write_all(b"\0"))
            .map_err(|e| e.to_string())?;
    }
    output.flush().map_err(|e| e.to_string())
}

/// One line of text whatever a file name contains.
fn plain(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[derive(Debug, Default)]
struct Settings {
    config_dir: PathBuf,
    catalog: PathBuf,
    allow_flags: String,
    account_state_dir: Option<PathBuf>,
    ssh_host_key_dir: Option<PathBuf>,
    data_locations: Vec<PathBuf>,
    copy: Option<PathBuf>,
}

impl Settings {
    /// An empty value counts as not given: the script passes on every variable that it knows.
    fn parse(options: &[String]) -> Result<Self, String> {
        let mut settings = Self::default();
        let (pairs, []) = options.as_chunks::<2>() else {
            return Err(FILES_USAGE.into());
        };
        let mut seen = BTreeSet::new();
        for [name, value] in pairs {
            if name != "--data-location" && !seen.insert(name) {
                return Err(format!("duplicate option {name}\n{FILES_USAGE}"));
            }
            if value.is_empty() {
                continue;
            }
            match name.as_str() {
                "--config-dir" => settings.config_dir = absolute(value)?,
                "--catalog" => settings.catalog = absolute(value)?,
                "--allow-flags" => settings.allow_flags = value.clone(),
                "--account-state-dir" => settings.account_state_dir = Some(absolute(value)?),
                "--ssh-host-key-dir" => settings.ssh_host_key_dir = Some(absolute(value)?),
                "--data-location" => settings.data_locations.push(absolute(value)?),
                "--copy" => settings.copy = Some(absolute(value)?),
                _ => return Err(format!("unknown option {name}\n{FILES_USAGE}")),
            }
        }
        if settings.config_dir.as_os_str().is_empty() || settings.catalog.as_os_str().is_empty() {
            return Err(FILES_USAGE.into());
        }
        Ok(settings)
    }
}

fn absolute(value: &str) -> Result<PathBuf, String> {
    std::path::absolute(value).map_err(|e| format!("{value}: {e}"))
}

/// A folder that the backup archives whole.
#[derive(Clone, Debug)]
struct Folder {
    role: &'static str,
    /// Where a restore puts it. `tar -C <parent>` follows links in the parent, so they are resolved.
    restored: PathBuf,
    /// Where it is now: another place when the configured folder is itself a symbolic link, because
    /// the archive then holds the content of the folder under the configured name.
    now: PathBuf,
}

impl Folder {
    fn read(role: &'static str, path: &Path) -> Result<Self, String> {
        let told = |e: io::Error| format!("the folder {}: {e}", path.display());
        let now = fs::canonicalize(path).map_err(told)?;
        if !now.is_dir() {
            return Err(format!("{} is not a folder", path.display()));
        }
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(format!("{} cannot be archived", path.display()));
        };
        let restored = fs::canonicalize(parent).map_err(told)?.join(name);
        Ok(Self {
            role,
            restored,
            now,
        })
    }
}

/// A tree of files in which absolute paths are looked up: this machine, or an unpacked backup.
struct Tree {
    root: PathBuf,
    folders: Vec<Folder>,
}

#[derive(Debug, Eq, PartialEq)]
struct Found {
    /// The symbolic links that were followed, in this order.
    links: Vec<PathBuf>,
    /// The path without any link.
    real: PathBuf,
}

impl Tree {
    /// Where the entry with this path lies on this machine.
    fn place(&self, path: &Path) -> PathBuf {
        for folder in &self.folders {
            if let Ok(rest) = path.strip_prefix(&folder.restored) {
                return folder.now.join(rest);
            }
        }
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }

    /// Follows `path` one name at a time, as the kernel does, but never out of this tree.
    fn resolve(&self, path: &Path) -> io::Result<Found> {
        let mut links = Vec::new();
        let mut real = PathBuf::from("/");
        let mut rest: VecDeque<OsString> = names_of(path);
        while let Some(name) = rest.pop_front() {
            if name == ".." {
                real.pop();
                continue;
            }
            let next = real.join(&name);
            let place = self.place(&next);
            if !fs::symlink_metadata(&place)?.is_symlink() {
                real = next;
                continue;
            }
            links.push(next);
            if links.len() > MAX_LINKS_IN_A_PATH {
                return Err(io::Error::other("too many symbolic links"));
            }
            let target = fs::read_link(&place)?;
            if target.is_absolute() {
                real = PathBuf::from("/");
            }
            for name in names_of(&target).into_iter().rev() {
                rest.push_front(name);
            }
        }
        Ok(Found { links, real })
    }

    fn open(&self, path: &Path) -> io::Result<File> {
        let file = open_readonly(&self.place(path))?;
        if file.metadata()?.is_file() {
            Ok(file)
        } else {
            Err(io::Error::other("is not a regular file"))
        }
    }

    fn digest(&self, path: &Path) -> io::Result<[u8; 32]> {
        let mut file = self.open(path)?;
        let mut hasher = Sha256Hasher::new();
        let mut chunk = vec![0_u8; 64 * 1024];
        loop {
            match file.read(&mut chunk) {
                Ok(0) => return Ok(hasher.finish()),
                Ok(count) => hasher.update(&chunk[..count]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Every entry below `folder`, links not followed, in the order of their names.
    fn entries(&self, folder: &Path) -> io::Result<Vec<(PathBuf, fs::FileType)>> {
        let mut found = Vec::new();
        let mut open = vec![folder.to_path_buf()];
        while let Some(folder) = open.pop() {
            for entry in fs::read_dir(self.place(&folder))? {
                let entry = entry?;
                let kind = entry.file_type()?;
                let path = folder.join(entry.file_name());
                if kind.is_dir() {
                    open.push(path.clone());
                }
                found.push((path, kind));
                if found.len() > MAX_ENTRIES_IN_A_FOLDER {
                    return Err(io::Error::other(format!(
                        "has more than {MAX_ENTRIES_IN_A_FOLDER} entries"
                    )));
                }
            }
        }
        found.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(found)
    }
}

fn names_of(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some(OsString::from("..")),
            Component::Prefix(_) | Component::RootDir | Component::CurDir => None,
        })
        .collect()
}

/// A file that the installation names.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Named {
    role: &'static str,
    path: PathBuf,
    /// The installation works without it, so nothing is lost when it does not exist.
    may_be_absent: bool,
}

/// What the configuration says about this installation.
struct Installation {
    live: Tree,
    files: BTreeSet<Named>,
    /// Losses that no list of files can repair, as (role, reason).
    problems: Vec<(&'static str, String)>,
}

impl Installation {
    fn read(settings: &Settings) -> Result<Self, String> {
        let mut folders = vec![Folder::read(CONFIG, &settings.config_dir)?];
        let mut problems = Vec::new();
        for (role, path) in [
            (ACCOUNTS, &settings.account_state_dir),
            (HOST_KEYS, &settings.ssh_host_key_dir),
        ] {
            if let Some(path) = path {
                match Folder::read(role, path) {
                    Ok(folder) => folders.push(folder),
                    Err(reason) => problems.push((role, reason)),
                }
            }
        }
        let mut found = Self {
            live: Tree {
                root: PathBuf::from("/"),
                folders,
            },
            files: BTreeSet::new(),
            problems,
        };
        let mut data: Vec<PathBuf> = settings.data_locations.clone();
        let roots = found.read_catalog(&settings.catalog, &mut data);
        found.read_installation_conf(&settings.config_dir, &mut data);
        found.read_flags(&settings.allow_flags, &roots, &mut data);
        found.read_proxy_profiles();
        found.read_folders(&data);
        Ok(found)
    }

    fn needs(&mut self, role: &'static str, path: &Path) {
        self.files.insert(Named {
            role,
            path: path.to_path_buf(),
            may_be_absent: false,
        });
    }

    fn uses(&mut self, role: &'static str, path: Option<&PathBuf>) {
        if let Some(path) = path {
            self.files.insert(Named {
                role,
                path: path.clone(),
                may_be_absent: true,
            });
        }
    }

    fn read_catalog(&mut self, catalog: &Path, data: &mut Vec<PathBuf>) -> Vec<PathBuf> {
        self.needs(CATALOG, catalog);
        let rows = self
            .live
            .resolve(catalog)
            .map_err(|e| e.to_string())
            .and_then(|found| {
                let place = self.live.place(&found.real);
                read_regular_bytes(&place, MAX_HTTP_CATALOG_BYTES, "the catalog")
            })
            .and_then(|bytes| parse_http_catalog(&bytes));
        let rows = match rows {
            Ok(rows) => rows,
            Err(reason) => {
                let reason = format!("{} cannot be read: {reason}", catalog.display());
                self.problems.push((CREDENTIALS, reason));
                return Vec::new();
            }
        };
        for row in &rows {
            self.needs(CREDENTIALS, &row.credentials);
            data.push(row.root.clone());
            data.extend(row.lfs.clone());
        }
        rows.into_iter().map(|row| row.root).collect()
    }

    fn read_installation_conf(&mut self, config_dir: &Path, data: &mut Vec<PathBuf>) {
        let path = config_dir.join("installation.conf");
        let found = match self.live.resolve(&path) {
            Ok(found) => found,
            // The checks of `fg doctor --installation` need this file; the server and its backup do not.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                self.problems
                    .push((CONFIG, format!("{}: {e}", path.display())));
                return;
            }
        };
        let place = self.live.place(&found.real);
        let conf = read_regular_bytes(&place, MAX_INSTALLATION_CONF_BYTES, "installation.conf")
            .and_then(|bytes| parse_installation_conf(&bytes, config_dir));
        let conf = match conf {
            Ok(conf) => conf,
            Err(reason) => {
                let reason = format!("the files that it names are not known: {reason}");
                self.problems.push((CONFIG, reason));
                return;
            }
        };
        self.uses(CATALOG, conf.catalog_file.as_ref());
        self.uses(ENVIRONMENT, conf.env_file.as_ref());
        self.uses(SETUP_TOKEN, conf.setup_token_file.as_ref());
        self.uses(RELEASE, conf.artifact_manifest_file.as_ref());
        self.uses(RELEASE, conf.artifact_manifest_pubkey.as_ref());
        self.uses(ENTITLEMENT, conf.entitlement_file.as_ref());
        for (role, path) in [
            (PROXY, &conf.trusted_proxy_profile),
            (HOST_KEYS, &conf.ssh_host_key_file),
        ] {
            if let Some(path) = path {
                self.needs(role, path);
            }
        }
        data.extend(conf.data_dir);
    }

    /// Reads the options that `frankengit-http.service` adds to the command line of the server.
    /// The service manager splits them at blanks and knows no quotes.
    fn read_flags(&mut self, flags: &str, roots: &[PathBuf], data: &mut Vec<PathBuf>) {
        let mut words = flags.split_whitespace();
        while let Some(word) = words.next() {
            let role = match word {
                "--trusted-proxy-profile" => PROXY,
                "--entitlement-file" => ENTITLEMENT,
                "--identity-storage-root" => IDENTITY,
                "--capacity-state-dir" => CAPACITY,
                "--import-receipts-dir" => {
                    data.extend(words.next().map(PathBuf::from));
                    continue;
                }
                _ => continue,
            };
            let Some(path) = words.next().and_then(|value| absolute(value).ok()) else {
                continue; // the server does not start with such options
            };
            match role {
                IDENTITY if !holds_one_of(&path, roots) => self.problems.push((
                    IDENTITY,
                    format!(
                        "the repository with the accounts in {} is not in the catalog; \
                         give it a row there (with an empty credential table nobody can reach it)",
                        path.display()
                    ),
                )),
                CAPACITY if !self.is_archived_whole(&path) => self.problems.push((
                    CAPACITY,
                    format!(
                        "the limits and usage counters in {} are not part of the backup; \
                         put the folder into the one that FG_ACCOUNT_STATE_DIR names",
                        path.display()
                    ),
                )),
                IDENTITY | CAPACITY => {}
                _ => self.needs(role, &path),
            }
        }
    }

    /// A profile may name the file that holds the secret of the proxy.
    fn read_proxy_profiles(&mut self) {
        let profiles: Vec<Named> = self
            .files
            .iter()
            .filter(|file| file.role == PROXY)
            .cloned()
            .collect();
        for profile in profiles {
            let Ok(found) = self.live.resolve(&profile.path) else {
                continue; // reported as a missing file
            };
            match HttpTrustedProxyProfile::load(&self.live.place(&found.real)) {
                Ok(loaded) => {
                    if let Some(secret) = loaded.secret_file() {
                        self.needs(PROXY, secret);
                    }
                }
                Err(e) => self.problems.push((
                    PROXY,
                    format!("{} cannot be loaded: {e}", profile.path.display()),
                )),
            }
        }
    }

    /// Looks for links that lead out of the archived folders, and for a database in them.
    fn read_folders(&mut self, data: &[PathBuf]) {
        let data: Vec<PathBuf> = data
            .iter()
            .map(|path| fs::canonicalize(path).unwrap_or_else(|_| path.clone()))
            .collect();
        let mut links_to_folders = Vec::new();
        for folder in self.live.folders.clone() {
            let entries = match self.live.entries(&folder.restored) {
                Ok(entries) => entries,
                Err(e) => {
                    let reason = format!("{} cannot be read: {e}", folder.restored.display());
                    self.problems.push((folder.role, reason));
                    continue;
                }
            };
            for (path, kind) in entries {
                if kind.is_file() && path.file_name().is_some_and(|n| n == "authority.fsqlite") {
                    self.problems.push((
                        folder.role,
                        format!(
                            "{} belongs to a repository, and a copy of a database in use is no backup; \
                             give the repository a row in the catalog",
                            path.display()
                        ),
                    ));
                }
                if !kind.is_symlink() {
                    continue;
                }
                let found = match self.live.resolve(&path) {
                    Ok(found) => found,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue, // leads nowhere today either
                    Err(e) => {
                        let reason = format!("the link {}: {e}", path.display());
                        self.problems.push((folder.role, reason));
                        continue;
                    }
                };
                if self.is_archived_whole(&found.real) {
                    continue;
                }
                if self.live.place(&found.real).is_dir() {
                    links_to_folders.push((folder.role, path, found.real));
                } else {
                    self.needs(folder.role, &path);
                }
            }
        }
        let used: BTreeSet<PathBuf> = self
            .files
            .iter()
            .filter_map(|file| self.live.resolve(&file.path).ok())
            .flat_map(|found| found.links)
            .collect();
        for (role, link, target) in links_to_folders {
            if !used.contains(&link) && !data.iter().any(|place| target.starts_with(place)) {
                self.problems.push((
                    role,
                    format!(
                        "the link {} leads to the folder {}, which is not part of the backup",
                        link.display(),
                        target.display()
                    ),
                ));
            }
        }
    }

    fn is_archived_whole(&self, path: &Path) -> bool {
        self.live
            .folders
            .iter()
            .any(|folder| path.starts_with(&folder.restored))
    }

    /// Every readable file, and every link on the way to it, that lies outside the archived folders.
    fn files_elsewhere(&self) -> BTreeSet<PathBuf> {
        let mut names = BTreeSet::new();
        for file in &self.files {
            let Ok(found) = self.live.resolve(&file.path) else {
                continue;
            };
            if self.live.open(&found.real).is_ok() {
                names.extend(found.links);
                names.insert(found.real);
            }
        }
        names.retain(|name| !self.is_archived_whole(name));
        names
    }

    fn prove(&self, copy: &Path) -> Proof {
        let copy = Tree {
            root: copy.to_path_buf(),
            folders: Vec::new(),
        };
        let mut proof = Proof::default();
        for (role, reason) in &self.problems {
            proof.add(role, Verdict::Omitted(reason.clone()));
        }
        for folder in &self.live.folders {
            proof.add(folder.role, self.compare_folder(folder, &copy));
        }
        for file in &self.files {
            proof.add(file.role, self.compare_file(file, &copy));
        }
        proof
    }

    fn compare_file(&self, file: &Named, copy: &Tree) -> Verdict {
        let path = file.path.display();
        let live = match self.live.resolve(&file.path) {
            Ok(found) => self.live.digest(&found.real),
            Err(e) => Err(e),
        };
        let live = match live {
            Ok(digest) => digest,
            Err(e) if e.kind() == io::ErrorKind::NotFound && file.may_be_absent => {
                return Verdict::Absent(format!("{path} does not exist"));
            }
            Err(e) => return Verdict::Omitted(format!("{path} cannot be read: {e}")),
        };
        match copy
            .resolve(&file.path)
            .and_then(|found| copy.digest(&found.real))
        {
            Ok(digest) if digest == live => Verdict::Covered,
            Ok(_) => Verdict::Unmatched(format!("{path} has other content in the archives")),
            Err(e) => Verdict::Unmatched(format!("{path} is not in the archives: {e}")),
        }
    }

    /// Compares every file and link below an archived folder; sockets and pipes hold nothing to save.
    fn compare_folder(&self, folder: &Folder, copy: &Tree) -> Verdict {
        let shown = folder.restored.display();
        let entries = match self.live.entries(&folder.restored) {
            Ok(entries) => entries,
            Err(e) => return Verdict::Omitted(format!("{shown} cannot be read: {e}")),
        };
        let mut unreadable = Vec::new();
        let mut unmatched = Vec::new();
        if !copy.place(&folder.restored).is_dir() {
            unmatched.push(folder.restored.clone());
        }
        for (path, kind) in entries {
            if kind.is_file() {
                match self.live.digest(&path) {
                    Ok(live) if copy.digest(&path).is_ok_and(|there| there == live) => {}
                    Ok(_) => unmatched.push(path),
                    // Removed since the folder was read: the next attempt sees the new state.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => unmatched.push(path),
                    Err(_) => unreadable.push(path),
                }
            } else if kind.is_dir() {
                if !copy.place(&path).is_dir() {
                    unmatched.push(path);
                }
            } else if kind.is_symlink() {
                let link = |tree: &Tree| fs::read_link(tree.place(&path)).ok();
                if link(&self.live) != link(copy) {
                    unmatched.push(path);
                }
            }
        }
        if let Some(first) = unreadable.first() {
            Verdict::Omitted(format!(
                "{} of its files cannot be read, the first is {}",
                unreadable.len(),
                first.display()
            ))
        } else if let Some(first) = unmatched.first() {
            Verdict::Unmatched(format!(
                "{} of its entries are not in the archives as they are now, the first is {}",
                unmatched.len(),
                first.display()
            ))
        } else {
            Verdict::Covered
        }
    }
}

/// Whether `path` is one of `roots`, whatever links lead there.
fn holds_one_of(path: &Path, roots: &[PathBuf]) -> bool {
    let real = |path: &Path| fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let path = real(path);
    roots.iter().any(|root| real(root) == path)
}

#[derive(Debug, Eq, PartialEq)]
enum Verdict {
    Covered,
    /// A file that is not needed and does not exist.
    Absent(String),
    /// The backup cannot hold it, however often it is repeated.
    Omitted(String),
    /// The archives do not hold what the machine holds now. A file that changed while the backup ran
    /// ends here too, so the script archives once more.
    Unmatched(String),
}

/// What a backup covers, and what it misses.
#[derive(Debug, Default)]
struct Proof {
    /// For each role whether everything that belongs to it was found.
    roles: BTreeMap<&'static str, bool>,
    lines: Vec<(&'static str, &'static str, String)>,
}

impl Proof {
    fn add(&mut self, role: &'static str, verdict: Verdict) {
        let (kind, reason) = match verdict {
            Verdict::Covered => {
                self.roles.entry(role).or_insert(true);
                return;
            }
            Verdict::Absent(reason) => ("absent", reason),
            Verdict::Omitted(reason) => ("omitted", reason),
            Verdict::Unmatched(reason) => ("unmatched", reason),
        };
        if kind != "absent" {
            self.roles.insert(role, false);
        }
        let line = (kind, role, plain(&reason));
        if !self.lines.contains(&line) {
            self.lines.push(line);
        }
    }

    fn covered(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.roles
            .iter()
            .filter_map(|(role, whole)| whole.then_some(*role))
    }

    /// One line each: `covered <role>`, or `absent|omitted|unmatched <role> <reason>`, with tabs.
    fn print(&self, output: &mut impl Write) -> Result<(), String> {
        for role in self.covered() {
            writeln!(output, "covered\t{role}").map_err(|e| e.to_string())?;
        }
        for (kind, role, reason) in &self.lines {
            writeln!(output, "{kind}\t{role}\t{reason}").map_err(|e| e.to_string())?;
        }
        output.flush().map_err(|e| e.to_string())
    }
}
