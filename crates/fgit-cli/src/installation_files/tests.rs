#![cfg(unix)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

const TENANT: &str = "11111111111111111111111111111111";
const REPOSITORY: &str = "22222222222222222222222222222222";
const INCARNATION: &str = "33333333333333333333333333333333";

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A folder in which the paths of one installation lie, and copies of its backups.
struct Machine {
    base: PathBuf,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

impl Machine {
    /// The catalog and one credential table lie in the configuration folder.
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "fg-installation-files-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&base).expect("test folder");
        let machine = Self {
            base: fs::canonicalize(base).expect("test folder"),
        };
        fs::create_dir_all(machine.path("srv/store")).expect("store");
        machine.write("etc/frankengit/credentials/a", "table a");
        machine.catalog(&machine.path("etc/frankengit/credentials/a"));
        machine
    }

    fn path(&self, name: &str) -> PathBuf {
        self.base.join(name)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(path.parent().expect("a parent")).expect("folder");
        fs::write(&path, text).expect("file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode");
        path
    }

    fn catalog(&self, credentials: &Path) {
        self.write("etc/frankengit/repositories.table", &self.rows(credentials));
    }

    fn rows(&self, credentials: &Path) -> String {
        format!(
            "frankengit-http-repositories-v1\n/acme/a.git {} {TENANT} {REPOSITORY} {INCARNATION} {} source -\n",
            self.path("srv/store").display(),
            credentials.display()
        )
    }

    fn options(&self, more: &[(&str, &str)]) -> Vec<String> {
        let mut options: BTreeMap<String, String> = BTreeMap::from([
            ("--config-dir", self.path("etc/frankengit")),
            ("--catalog", self.path("etc/frankengit/repositories.table")),
        ])
        .into_iter()
        .map(|(name, path)| (name.to_owned(), path.display().to_string()))
        .collect();
        options.extend(more.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())));
        options.into_iter().flat_map(|(n, v)| [n, v]).collect()
    }

    fn read(&self, more: &[(&str, &str)]) -> Installation {
        let settings = Settings::parse(&self.options(more)).expect("valid options");
        Installation::read(&settings).expect("a readable installation")
    }

    /// Does what the script does with `tar`: the named files, then the folders under their
    /// configured names, in a fresh place.
    fn back_up(&self, installation: &Installation) -> PathBuf {
        let copy = self.path(&format!("copy-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&copy).expect("copy");
        let within = |path: &Path| copy.join(path.strip_prefix("/").expect("absolute"));
        for name in installation.files_elsewhere() {
            fs::create_dir_all(within(&name).parent().expect("parent")).expect("folder");
            copy_entry(&name, &within(&name));
        }
        for folder in &installation.live.folders {
            fs::create_dir_all(within(&folder.restored)).expect("folder");
            for (path, kind) in installation
                .live
                .entries(&folder.restored)
                .expect("entries")
            {
                if kind.is_dir() {
                    fs::create_dir_all(within(&path)).expect("folder");
                } else {
                    copy_entry(&installation.live.place(&path), &within(&path));
                }
            }
        }
        copy
    }

    /// The names below the test folder that go into the second archive.
    fn elsewhere(&self, installation: &Installation) -> Vec<String> {
        installation
            .files_elsewhere()
            .iter()
            .map(|path| path.strip_prefix(&self.base).expect("in the test folder"))
            .map(|path| path.display().to_string())
            .collect()
    }
}

fn copy_entry(from: &Path, to: &Path) {
    if fs::symlink_metadata(from).expect("entry").is_symlink() {
        symlink(fs::read_link(from).expect("link"), to).expect("link");
    } else {
        // An unreadable file: `tar` complains and goes on.
        let _ = fs::copy(from, to);
    }
}

fn covered(proof: &Proof) -> Vec<&'static str> {
    proof.covered().collect()
}

/// The lines as `kind role`, and all their reasons as one text.
fn told(proof: &Proof) -> (Vec<String>, String) {
    let lines = proof.lines.iter();
    let kinds = lines.clone().map(|(k, r, _)| format!("{k} {r}")).collect();
    let reasons: Vec<&str> = lines.map(|(_, _, reason)| reason.as_str()).collect();
    (kinds, reasons.join("\n"))
}

#[test]
fn an_installation_within_its_folder_needs_no_second_archive() {
    let machine = Machine::new("inside");
    let installation = machine.read(&[]);
    assert!(machine.elsewhere(&installation).is_empty());

    let copy = machine.back_up(&installation);
    let proof = installation.prove(&copy);
    assert_eq!(covered(&proof), [CREDENTIALS, CATALOG, CONFIG]);
    assert!(proof.lines.is_empty(), "{:?}", proof.lines);
}

#[test]
fn credentials_elsewhere_are_archived_and_missed_when_they_are_not() {
    let machine = Machine::new("outside");
    let table = machine.write("srv/secrets/a", "table a, elsewhere");
    machine.catalog(&table);
    let installation = machine.read(&[]);
    assert_eq!(machine.elsewhere(&installation), ["srv/secrets/a"]);

    let copy = machine.back_up(&installation);
    assert_eq!(
        covered(&installation.prove(&copy)),
        [CREDENTIALS, CATALOG, CONFIG]
    );

    let there = copy.join(table.strip_prefix("/").expect("absolute"));
    fs::write(&there, "another table").expect("change the copy");
    let proof = installation.prove(&copy);
    assert_eq!(covered(&proof), [CATALOG, CONFIG]);
    let (kinds, reasons) = told(&proof);
    assert_eq!(kinds, ["unmatched credential_tables"]);
    assert!(reasons.contains("srv/secrets/a has other content"));

    fs::rename(&there, there.with_extension("away")).expect("take it out of the copy");
    let (kinds, reasons) = told(&installation.prove(&copy));
    assert_eq!(kinds, ["unmatched credential_tables"]);
    assert!(reasons.contains("srv/secrets/a is not in the archives"));
}

#[test]
fn links_on_the_way_to_a_file_are_archived_with_it() {
    let machine = Machine::new("links");
    machine.write("vault/2026/a", "table a, behind three links");
    // credentials -> ../../srv/secrets -> /…/vault/current -> 2026, and the file itself is a link too
    fs::create_dir_all(machine.path("srv")).expect("srv");
    symlink("2026", machine.path("vault/current")).expect("link");
    symlink(machine.path("vault/current"), machine.path("srv/secrets")).expect("link");
    symlink("a", machine.path("vault/2026/alias")).expect("link");
    let config = machine.path("etc/frankengit");
    fs::rename(
        config.join("credentials"),
        machine.path("etc/old-credentials"),
    )
    .expect("move the old folder");
    symlink("../../srv/secrets", config.join("credentials")).expect("link");
    machine.catalog(&config.join("credentials/alias"));

    let installation = machine.read(&[]);
    // The link in the configuration folder is in the first archive.
    assert_eq!(
        machine.elsewhere(&installation),
        [
            "srv/secrets",
            "vault/2026/a",
            "vault/2026/alias",
            "vault/current"
        ]
    );
    let copy = machine.back_up(&installation);
    let proof = installation.prove(&copy);
    assert_eq!(covered(&proof), [CREDENTIALS, CATALOG, CONFIG]);
    assert!(proof.lines.is_empty(), "{:?}", proof.lines);

    // Without the second archive the restored link leads nowhere.
    let folder_only = machine.path("folder-only");
    fs::create_dir(&folder_only).expect("folder");
    let kept = config.strip_prefix("/").expect("absolute");
    fs::create_dir_all(folder_only.join(kept).parent().expect("parent")).expect("folder");
    fs::rename(copy.join(kept), folder_only.join(kept)).expect("keep the folder only");
    let proof = installation.prove(&folder_only);
    assert_eq!(covered(&proof), [CATALOG, CONFIG]);
    assert_eq!(told(&proof).0, ["unmatched credential_tables"]);
}

#[test]
fn a_catalog_elsewhere_is_read_and_archived() {
    let machine = Machine::new("catalog");
    let table = machine.write("srv/secrets/b", "table b");
    let catalog = machine.write("srv/tables/repositories", &machine.rows(&table));
    let catalog = catalog.display().to_string();
    let installation = machine.read(&[("--catalog", &catalog)]);
    assert_eq!(
        machine.elsewhere(&installation),
        ["srv/secrets/b", "srv/tables/repositories"]
    );
    let copy = machine.back_up(&installation);
    assert_eq!(
        covered(&installation.prove(&copy)),
        [CREDENTIALS, CATALOG, CONFIG]
    );

    // A catalog that cannot be read hides which credential tables there are.
    fs::write(&catalog, "not a catalog").expect("damage");
    let (kinds, reasons) = told(&machine.read(&[("--catalog", &catalog)]).prove(&copy));
    assert!(kinds.contains(&"omitted credential_tables".to_owned()));
    assert!(reasons.contains("requires its v1 header"), "{reasons}");
}

#[test]
fn a_configuration_folder_behind_a_link_is_archived_under_its_name() {
    let machine = Machine::new("folder-link");
    fs::rename(machine.path("etc/frankengit"), machine.path("srv/conf")).expect("move");
    symlink(machine.path("srv/conf"), machine.path("etc/frankengit")).expect("link");
    let installation = machine.read(&[]);
    assert!(machine.elsewhere(&installation).is_empty());
    let copy = machine.back_up(&installation);
    let proof = installation.prove(&copy);
    assert_eq!(covered(&proof), [CREDENTIALS, CATALOG, CONFIG]);
    assert!(proof.lines.is_empty(), "{:?}", proof.lines);
    let restored = machine.path("etc/frankengit");
    let restored = copy.join(restored.strip_prefix("/").expect("absolute"));
    assert!(fs::symlink_metadata(restored).expect("restored").is_dir());

    // A restore does not bring back `srv/conf`, so a file named by that path is needed there.
    machine.catalog(&machine.path("srv/conf/credentials/a"));
    let installation = machine.read(&[]);
    assert_eq!(machine.elsewhere(&installation), ["srv/conf/credentials/a"]);
    let copy = machine.back_up(&installation);
    assert_eq!(
        covered(&installation.prove(&copy)),
        [CREDENTIALS, CATALOG, CONFIG]
    );
}

#[test]
fn files_named_in_the_configuration_and_the_flags_are_found() {
    let machine = Machine::new("named");
    let secret = machine.write("srv/proxy/secret", &format!("sha256:{}\n", "ab".repeat(32)));
    let profile = machine.write(
        "srv/proxy/profile",
        &format!(
            "frankengit-trusted-proxy-profile-v1\nmode=authenticated_proxy\nbind=10.0.0.10:8443\n\
             allow_cidr=10.0.0.0/24\nproxy_header=X-FrankenGit-Proxy-Auth\n\
             proxy_secret_file={}\nforwarded_headers=proto_and_host\n",
            secret.display()
        ),
    );
    let entitlement = machine.write("srv/entitlement", "{}");
    machine.write("srv/release/manifest", "manifest");
    machine.write("srv/release/key", "key");
    machine.write(
        "etc/frankengit/installation.conf",
        &format!(
            "data_dir = {0}/srv/store\nartifact_manifest_file = {0}/srv/release/manifest\n\
             artifact_manifest_pubkey = {0}/srv/release/key\nsetup_token_file = {0}/srv/token\n\
             ssh_host_key_file = {0}/srv/host-key\nbinary_path = {0}/usr/bin/fg\n",
            machine.base.display()
        ),
    );
    let flags = format!(
        "--allow-receive  --trusted-proxy-profile {} --entitlement-file {}",
        profile.display(),
        entitlement.display()
    );
    let installation = machine.read(&[("--allow-flags", &flags)]);
    let names = machine.elsewhere(&installation);
    assert_eq!(
        names,
        [
            "srv/entitlement",
            "srv/proxy/profile",
            "srv/proxy/secret",
            "srv/release/key",
            "srv/release/manifest"
        ]
    );
    let proof = installation.prove(&machine.back_up(&installation));
    assert_eq!(
        covered(&proof),
        [CREDENTIALS, ENTITLEMENT, CATALOG, CONFIG, RELEASE, PROXY]
    );
    let (kinds, reasons) = told(&proof);
    // A used-up setup token may be gone. A host key that is gone makes every SSH client complain.
    assert_eq!(kinds, ["absent setup_token", "omitted ssh_host_keys"]);
    assert!(reasons.contains("srv/host-key cannot be read"), "{reasons}");
    assert!(!reasons.contains("usr/bin/fg"), "{reasons}");

    machine.write("srv/host-key", "key");
    let installation = machine.read(&[("--allow-flags", &flags)]);
    let proof = installation.prove(&machine.back_up(&installation));
    assert_eq!(told(&proof).0, ["absent setup_token"]);
    assert!(covered(&proof).contains(&HOST_KEYS));

    // The secret is needed even when the server could not start with the profile any more.
    fs::rename(&secret, machine.path("srv/proxy/moved")).expect("move the secret");
    let proof = machine
        .read(&[("--allow-flags", &flags)])
        .prove(&machine.base);
    let (kinds, _) = told(&proof);
    assert!(kinds.contains(&"omitted trusted_proxy".to_owned()));

    machine.write("etc/frankengit/installation.conf", "colour = blue\n");
    let (kinds, reasons) = told(&machine.read(&[]).prove(&machine.base));
    assert!(kinds.contains(&"omitted installation_config".to_owned()));
    assert!(reasons.contains("unknown configuration key"), "{reasons}");
}

#[test]
fn a_link_to_a_folder_elsewhere_is_reported_unless_it_is_known() {
    let machine = Machine::new("folder");
    machine.write("srv/notes/run-book", "how to");
    let link = machine.path("etc/frankengit/notes");
    symlink(machine.path("srv/notes"), &link).expect("link");
    let installation = machine.read(&[]);
    let proof = installation.prove(&machine.back_up(&installation));
    let (kinds, reasons) = told(&proof);
    assert_eq!(kinds, ["omitted installation_config"]);
    assert!(reasons.contains("leads to the folder"), "{reasons}");
    assert_eq!(covered(&proof), [CREDENTIALS, CATALOG]);

    // The same link to a place that is saved in another way, or not at all on purpose.
    let place = machine.path("srv/notes").display().to_string();
    let installation = machine.read(&[("--data-location", &place)]);
    let proof = installation.prove(&machine.back_up(&installation));
    assert!(proof.lines.is_empty(), "{:?}", proof.lines);

    // A link to a single file brings the file along; one that leads nowhere has nothing to lose.
    let machine = Machine::new("file-link");
    let banner = machine.write("srv/banner", "welcome");
    symlink(banner, machine.path("etc/frankengit/banner")).expect("link");
    symlink("gone", machine.path("etc/frankengit/dangling")).expect("link");
    let installation = machine.read(&[]);
    assert_eq!(machine.elsewhere(&installation), ["srv/banner"]);
    let proof = installation.prove(&machine.back_up(&installation));
    assert!(proof.lines.is_empty(), "{:?}", proof.lines);

    symlink("ring", machine.path("etc/frankengit/ring")).expect("link");
    let (kinds, reasons) = told(&machine.read(&[]).prove(&machine.base));
    assert!(kinds.contains(&"omitted installation_config".to_owned()));
    assert!(reasons.contains("too many symbolic links"), "{reasons}");
}

#[test]
fn accounts_and_limits_outside_the_backup_are_reported() {
    let machine = Machine::new("accounts");
    let store = machine.path("srv/store");
    let accounts = machine.path("srv/accounts");
    let limits = machine.path("srv/limits");
    fs::create_dir_all(&accounts).expect("folder");
    fs::create_dir_all(&limits).expect("folder");

    let flags = |identity: &Path, capacity: &Path| {
        format!(
            "--identity-storage-root {} --capacity-state-dir {} --import-receipts-dir /nowhere",
            identity.display(),
            capacity.display()
        )
    };
    let wrong = flags(&accounts, &limits);
    let proof = machine
        .read(&[("--allow-flags", &wrong)])
        .prove(&machine.base);
    let (kinds, reasons) = told(&proof);
    assert!(kinds.contains(&"omitted identity_repository".to_owned()));
    assert!(kinds.contains(&"omitted capacity_state".to_owned()));
    assert!(reasons.contains("is not in the catalog"), "{reasons}");

    let state = machine.path("srv/state");
    machine.write("srv/state/capacity/capacity-ledger.v1", "limits");
    let right = flags(&store, &state.join("capacity"));
    let state = state.display().to_string();
    let options = [
        ("--allow-flags", right.as_str()),
        ("--account-state-dir", state.as_str()),
    ];
    let installation = machine.read(&options);
    let copy = machine.back_up(&installation);
    let proof = installation.prove(&copy);
    assert!(proof.lines.is_empty(), "{:?}", proof.lines);
    assert_eq!(covered(&proof), [CREDENTIALS, CATALOG, CONFIG, ACCOUNTS]);

    // A copy of a database in use is not a backup of it.
    machine.write("srv/state/accounts/authority.fsqlite", "pages");
    let installation = machine.read(&options);
    let proof = installation.prove(&machine.back_up(&installation));
    let (kinds, reasons) = told(&proof);
    assert_eq!(kinds, ["omitted setup_account_state"]);
    assert!(reasons.contains("a database in use"), "{reasons}");
    assert!(!covered(&proof).contains(&ACCOUNTS));

    // A configured folder that does not exist.
    let gone = machine.path("srv/gone").display().to_string();
    let (kinds, _) = told(&machine.read(&[("--ssh-host-key-dir", &gone)]).prove(&copy));
    assert!(kinds.contains(&"omitted ssh_host_keys".to_owned()));
}

#[test]
fn a_file_that_cannot_be_read_is_not_covered() {
    let machine = Machine::new("unreadable");
    let table = machine.write("srv/secrets/a", "table a");
    machine.catalog(&table);
    let host = machine.write("etc/frankengit/host.key", "key");
    for path in [&table, &host] {
        fs::set_permissions(path, fs::Permissions::from_mode(0)).expect("mode");
    }
    if File::open(&table).is_ok() {
        return; // the superuser reads everything
    }
    let installation = machine.read(&[]);
    assert!(machine.elsewhere(&installation).is_empty());
    let proof = installation.prove(&machine.back_up(&installation));
    assert_eq!(covered(&proof), [CATALOG]);
    let (kinds, reasons) = told(&proof);
    assert_eq!(
        kinds,
        ["omitted installation_config", "omitted credential_tables"]
    );
    assert!(reasons.contains("1 of its files cannot be read"));
    assert!(reasons.contains("srv/secrets/a cannot be read"));
}

#[test]
fn a_change_after_the_archives_were_written_is_noticed() {
    let machine = Machine::new("change");
    machine.write("etc/frankengit/release/key", "key");
    symlink("release/key", machine.path("etc/frankengit/key")).expect("link");
    let installation = machine.read(&[]);
    let copy = machine.back_up(&installation);
    assert!(installation.prove(&copy).lines.is_empty());

    let changes: [(&str, fn(&Machine)); 4] = [
        ("release/key", |machine| {
            machine.write("etc/frankengit/release/key", "new");
        }),
        ("release/second", |machine| {
            machine.write("etc/frankengit/release/second", "new");
        }),
        ("empty", |machine| {
            fs::create_dir(machine.path("etc/frankengit/empty")).expect("folder");
        }),
        ("key", |machine| {
            let link = machine.path("etc/frankengit/key");
            fs::rename(&link, machine.path("old-link")).expect("move");
            symlink("release/second", link).expect("link");
        }),
    ];
    for (count, (name, change)) in changes.into_iter().enumerate() {
        change(&machine);
        let proof = installation.prove(&copy);
        let (kinds, reasons) = told(&proof);
        assert_eq!(kinds, ["unmatched installation_config"], "{name}");
        let number = format!("{} of its entries", count + 1);
        assert!(reasons.contains(&number), "{name}: {reasons}");
        assert!(!covered(&proof).contains(&CONFIG), "{name}");
    }
}

#[test]
fn the_commands_print_what_the_script_reads() {
    let machine = Machine::new("commands");
    let table = machine.write("srv/the secrets/a", "table a");
    let catalog = machine.path("etc/frankengit/repositories.table");
    let quoted = machine
        .rows(Path::new("CREDENTIALS"))
        .replace("CREDENTIALS", &format!("\"{}\"", table.display()));
    fs::write(&catalog, quoted).expect("catalog");
    let printed = |arguments: Vec<String>| {
        let mut output = Vec::new();
        run(&arguments, &mut output)?;
        String::from_utf8(output).map_err(|e| e.to_string())
    };

    let words = ["installation-catalog", &catalog.display().to_string()].map(str::to_owned);
    let row = printed(words.to_vec()).expect("a catalog");
    let fields: Vec<&str> = row.trim_end_matches('\n').split('\t').collect();
    let store = machine.path("srv/store").display().to_string();
    let table = table.display().to_string();
    assert_eq!(
        fields,
        [
            "/acme/a.git",
            &store,
            TENANT,
            REPOSITORY,
            INCARNATION,
            &table,
            "-"
        ]
    );

    let with = |action: &str, more: &[(&str, &str)]| {
        let mut arguments = vec!["installation-files".to_owned(), action.to_owned()];
        arguments.extend(machine.options(more));
        arguments
    };
    let names = printed(with("list", &[("--allow-flags", "")])).expect("names");
    assert_eq!(names, format!("{}\0", table.trim_start_matches('/')));

    let copy = machine.back_up(&machine.read(&[])).display().to_string();
    let proof = printed(with("prove", &[("--copy", &copy)])).expect("a proof");
    assert_eq!(
        proof,
        "covered\tcredential_tables\ncovered\thttp_catalog\ncovered\tinstallation_config\n"
    );

    assert!(answers("installation-files") && answers("installation-catalog"));
    assert!(!answers("installation-emit-receipt") && !answers("export"));
    for wrong in [
        with("prove", &[]),
        with("list", &[("--copy", &copy)]),
        with("list", &[("--colour", "blue")]),
        with("list", &[("--config-dir", "")]),
        with("list", &[("--config-dir", "/nowhere/at/all")]),
        with("show", &[]),
        vec!["installation-catalog".to_owned()],
        vec!["installation-catalog".to_owned(), "--help".to_owned()],
    ] {
        assert!(printed(wrong.clone()).is_err(), "{wrong:?}");
    }
    let mut twice = with("list", &[]);
    twice.extend(["--catalog".to_owned(), copy]);
    assert!(printed(twice).is_err_and(|e| e.starts_with("duplicate option --catalog")));
}
