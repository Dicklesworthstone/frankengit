//! Single dispatch table and help generator for top-level `fg` commands.
//!
//! Every top-level command dispatched by `fg` is declared once in `COMMANDS`.
//! `fg --help` is generated directly from that same table, so a dispatched
//! command cannot be omitted from help and an unlisted command cannot be
//! dispatched.

#[cfg(test)]
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::process::ExitCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CommandGroup {
    Start,
    Git,
    ReviewAndMerge,
    Operate,
    Agents,
    Verify,
}

impl CommandGroup {
    pub(crate) const ALL: [Self; 6] = [
        Self::Start,
        Self::Git,
        Self::ReviewAndMerge,
        Self::Operate,
        Self::Agents,
        Self::Verify,
    ];

    pub(crate) const fn heading(self) -> &'static str {
        match self {
            Self::Start => "Start",
            Self::Git => "Work with Git",
            Self::ReviewAndMerge => "Review and merge",
            Self::Operate => "Operate",
            Self::Agents => "Agents",
            Self::Verify => "Verify",
        }
    }
}

pub(crate) struct CommandSpec {
    pub(crate) name: &'static str,
    pub(crate) group: CommandGroup,
    pub(crate) summary: &'static str,
    pub(crate) handler: fn(&[String]) -> ExitCode,
}

pub(crate) fn render_short_help_for(prog: &str) -> String {
    format!(
        "FrankenGit ({prog}) — pure-Rust, Git-compatible forge\n\
         \n\
         Start here:\n\
         \x20 {prog} setup        Interactive first-time repository and service setup\n\
         \x20 {prog} import       Import refs and objects from a local Git directory\n\
         \x20 {prog} serve-http   Serve Smart HTTP Git and native forge REST APIs\n\
         \n\
         Run '{prog} --help' to list all commands, or '{prog} <command> --help' for command options.\n"
    )
}

pub(crate) fn render_full_help(commands: &[CommandSpec]) -> String {
    render_full_help_for(commands, fgit_cli::program_name::program_name())
}

pub(crate) fn render_full_help_for(commands: &[CommandSpec], prog: &str) -> String {
    let mut out = format!(
        "FrankenGit ({prog}) — pure-Rust, Git-compatible forge\n\
         \n\
         Usage: {prog} [--timeout-secs <seconds>] <command> [args...]\n\
         Run '{prog} <command> --help' for full options on any command.\n"
    );
    for group in CommandGroup::ALL {
        let mut has_any = false;
        for spec in commands {
            if spec.group == group {
                if !has_any {
                    let _ = write!(out, "\n{}:\n", group.heading());
                    has_any = true;
                }
                let _ = writeln!(out, "  {prog} {:<24} {}", spec.name, spec.summary);
            }
        }
    }
    out
}

pub(crate) fn safe_command_label(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars().take(48) {
        if ch.is_ascii_graphic() && ch != '\'' {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    if raw.chars().count() > 48 {
        out.push_str("...");
    }
    out
}

pub(crate) fn render_version_line(prog: &str) -> String {
    let channel_label = match option_env!("FG_RELEASE_CHANNEL") {
        Some("release") => "release",
        Some("rehearsal") => "rehearsal - NOT A RELEASE",
        _ => "dev - NOT A RELEASE",
    };
    format!(
        "{prog} {} ({channel_label}; LicenseRef-MIT-OpenAI-Anthropic-Rider)\n",
        env!("CARGO_PKG_VERSION")
    )
}

pub(crate) fn dispatch(commands: &[CommandSpec], arguments: &[String]) -> ExitCode {
    let prog = fgit_cli::program_name::program_name();
    let Some(first) = arguments.first().map(String::as_str) else {
        print!("{}", render_short_help_for(prog));
        return ExitCode::SUCCESS;
    };
    if matches!(first, "--version" | "-V") && arguments.len() == 1 {
        print!("{}", render_version_line(prog));
        return ExitCode::SUCCESS;
    }
    if matches!(first, "--help" | "-h") && arguments.len() == 1 {
        print!("{}", render_full_help_for(commands, prog));
        return ExitCode::SUCCESS;
    }
    if first == "help" {
        if arguments.len() == 1 {
            print!("{}", render_full_help_for(commands, prog));
            return ExitCode::SUCCESS;
        }
        if arguments.len() == 2 {
            let target = arguments[1].as_str();
            if let Some(spec) = commands.iter().find(|spec| spec.name == target) {
                let forwarded = vec![target.to_owned(), "--help".to_owned()];
                return (spec.handler)(&forwarded);
            }
            eprintln!(
                "{prog}: unknown command '{}'; run '{prog} --help' to list all commands",
                safe_command_label(target)
            );
            return ExitCode::from(2);
        }
        eprintln!(
            "{prog}: too many arguments for '{prog} help'; use '{prog} --help' or '{prog} <command> --help'"
        );
        return ExitCode::from(2);
    }
    if let Some(spec) = commands.iter().find(|spec| spec.name == first) {
        return (spec.handler)(arguments);
    }
    eprintln!(
        "{prog}: unknown command '{}'; run '{prog} --help' to list all commands",
        safe_command_label(first)
    );
    ExitCode::from(2)
}

#[cfg(test)]
pub(crate) fn verify_dispatch_table(commands: &[CommandSpec]) -> Result<(), String> {
    if commands.is_empty() {
        return Err("dispatch table must not be empty".to_owned());
    }
    let full_help = render_full_help(commands);
    let mut seen = BTreeSet::new();
    let mut groups_seen = [false; 6];
    for spec in commands {
        if spec.name.is_empty()
            || !spec
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("invalid command name '{}'", spec.name));
        }
        if !seen.insert(spec.name) {
            return Err(format!(
                "duplicate command '{}' in dispatch table",
                spec.name
            ));
        }
        if spec.summary.trim().is_empty() || spec.summary.contains('\n') {
            return Err(format!(
                "command '{}' must have a non-empty single-line summary",
                spec.name
            ));
        }
        let expected_line = format!("  fg {:<24} {}", spec.name, spec.summary);
        if !full_help.lines().any(|line| line == expected_line) {
            return Err(format!(
                "command '{}' is missing from generated fg --help",
                spec.name
            ));
        }
        let group_idx = CommandGroup::ALL
            .iter()
            .position(|g| *g == spec.group)
            .expect("all CommandGroup variants listed");
        groups_seen[group_idx] = true;
        let help_args = vec![spec.name.to_owned(), "--help".to_owned()];
        let code = (spec.handler)(&help_args);
        if code != ExitCode::SUCCESS {
            return Err(format!(
                "command '{}' failed '--help' (expected exit 0, got {:?})",
                spec.name, code
            ));
        }
    }
    for (idx, group) in CommandGroup::ALL.iter().enumerate() {
        if !groups_seen[idx] {
            return Err(format!(
                "command group '{}' has no commands",
                group.heading()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_help(_args: &[String]) -> ExitCode {
        ExitCode::SUCCESS
    }

    fn broken_help(_args: &[String]) -> ExitCode {
        ExitCode::from(2)
    }

    #[test]
    fn adding_a_command_without_help_fails_dispatch_table_validation() {
        let valid_table = [
            CommandSpec {
                name: "setup",
                group: CommandGroup::Start,
                summary: "Set up repository",
                handler: ok_help,
            },
            CommandSpec {
                name: "branch",
                group: CommandGroup::Git,
                summary: "Manage branches",
                handler: ok_help,
            },
            CommandSpec {
                name: "issue",
                group: CommandGroup::ReviewAndMerge,
                summary: "Manage issues",
                handler: ok_help,
            },
            CommandSpec {
                name: "serve-http",
                group: CommandGroup::Operate,
                summary: "Serve HTTP",
                handler: ok_help,
            },
            CommandSpec {
                name: "agent",
                group: CommandGroup::Agents,
                summary: "Manage agents",
                handler: ok_help,
            },
            CommandSpec {
                name: "verify-read",
                group: CommandGroup::Verify,
                summary: "Verify blob",
                handler: ok_help,
            },
        ];
        verify_dispatch_table(&valid_table).expect("valid table should pass");

        let broken_table = [
            valid_table[0].clone_for_test(),
            valid_table[1].clone_for_test(),
            valid_table[2].clone_for_test(),
            valid_table[3].clone_for_test(),
            valid_table[4].clone_for_test(),
            valid_table[5].clone_for_test(),
            CommandSpec {
                name: "undocumented-cmd",
                group: CommandGroup::Operate,
                summary: "Command missing --help support",
                handler: broken_help,
            },
        ];
        let err = verify_dispatch_table(&broken_table).unwrap_err();
        assert!(err.contains("undocumented-cmd"), "{err}");
        assert!(err.contains("--help"), "{err}");
    }

    #[test]
    fn help_renders_with_invoked_program_name() {
        let table = [
            CommandSpec {
                name: "setup",
                group: CommandGroup::Start,
                summary: "Set up repository",
                handler: ok_help,
            },
            CommandSpec {
                name: "issue",
                group: CommandGroup::ReviewAndMerge,
                summary: "Manage issues",
                handler: ok_help,
            },
        ];
        for prog in ["fg", "frankengit", "my-forge"] {
            let short = render_short_help_for(prog);
            assert!(short.contains(&format!("FrankenGit ({prog})")), "{short}");
            assert!(short.contains(&format!("  {prog} setup")), "{short}");
            assert!(short.contains(&format!("Run '{prog} --help'")), "{short}");

            let full = render_full_help_for(&table, prog);
            assert!(
                full.contains(&format!("Usage: {prog} [--timeout-secs")),
                "{full}"
            );
            assert!(full.contains(&format!("  {prog} setup")), "{full}");
            assert!(full.contains(&format!("  {prog} issue")), "{full}");
        }
    }

    impl CommandSpec {
        fn clone_for_test(&self) -> Self {
            Self {
                name: self.name,
                group: self.group,
                summary: self.summary,
                handler: self.handler,
            }
        }
    }
}
