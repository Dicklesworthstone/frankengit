//! Invoked program-name (`argv[0]`) resolution and usage formatting
//! (`frankengit-fg-shell-builtin-second-name-wu1kh`).
//!
//! Because `fg` is a job-control builtin in POSIX/interactive shells (`bash`,
//! `zsh`, `dash`, `fish`), FrankenGit also ships under the second name
//! `frankengit` (a symlink to the same binary). Usage text, help output, and
//! CLI error prefixes reflect the exact basename the program was invoked with
//! (`frankengit`, `fg`, or another symlink name), falling back to `fg` when
//! `argv[0]` is empty or unsafe.

use std::sync::OnceLock;

/// Canonical fallback binary name when `argv[0]` is absent, empty, or unsafe.
pub const DEFAULT_PROGRAM_NAME: &str = "fg";

/// Maximum accepted basename length from `argv[0]`.
const MAX_PROGRAM_NAME_LEN: usize = 64;

static PROGRAM_NAME: OnceLock<String> = OnceLock::new();

/// Resolves a safe display basename from an `argv[0]` string.
///
/// - Strips any Unix (`/`) or Windows (`\`) directory prefix.
/// - Accepts basenames of `1..=64` ASCII bytes in `[A-Za-z0-9._+-]` (excluding
///   `.` and `..`).
/// - Falls back to `"fg"` when `argv0` is `None`, empty, ends in a separator,
///   or contains control/whitespace/shell-metacharacter bytes.
#[must_use]
pub fn resolve_program_name(argv0: Option<&str>) -> String {
    let Some(raw) = argv0 else {
        return DEFAULT_PROGRAM_NAME.to_owned();
    };
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or("");
    if basename.is_empty()
        || basename == "."
        || basename == ".."
        || basename.len() > MAX_PROGRAM_NAME_LEN
        || !basename
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
    {
        return DEFAULT_PROGRAM_NAME.to_owned();
    }
    basename.to_owned()
}

/// Initializes the process-wide invoked program name from `argv[0]`.
///
/// Calling this more than once leaves the first recorded name unchanged and
/// returns it.
pub fn init_program_name(argv0: Option<&str>) -> &'static str {
    PROGRAM_NAME
        .get_or_init(|| resolve_program_name(argv0))
        .as_str()
}

/// Returns the process's resolved program name (`"fg"` if uninitialized).
#[must_use]
pub fn program_name() -> &'static str {
    PROGRAM_NAME
        .get()
        .map_or(DEFAULT_PROGRAM_NAME, String::as_str)
}

/// Rewrites command-position `fg` invocations inside usage/help/error text for
/// the current process's invoked program name.
#[must_use]
pub fn format_usage(text: &str) -> String {
    format_usage_for(text, program_name())
}

/// Rewrites command-position `fg` invocations inside `text` to use `prog`.
///
/// Leaves `text` unchanged when `prog == "fg"`. Preserves tokens like
/// `fg_pat_...`, `fg_setup_...`, `fg-mcp`, `fgit-...`, and JSON string values
/// like `"fg"`.
#[must_use]
pub fn format_usage_for(text: &str, prog: &str) -> String {
    if prog == DEFAULT_PROGRAM_NAME || prog.is_empty() || !text.contains("fg") {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(text.len() + 32);
    let mut cursor = 0usize;
    let mut segment_start = 0usize;

    while cursor + 2 <= len {
        if bytes[cursor] == b'f' && bytes[cursor + 1] == b'g' {
            let prev_ok = if cursor == 0 {
                true
            } else {
                matches!(
                    bytes[cursor - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b'\'' | b'`' | b':'
                )
            };
            let next_ok = if cursor + 2 == len {
                true
            } else {
                matches!(
                    bytes[cursor + 2],
                    b' ' | b'\t' | b'\n' | b'\r' | b':' | b'\'' | b'`'
                )
            };
            if prev_ok && next_ok {
                out.push_str(&text[segment_start..cursor]);
                out.push_str(prog);
                cursor += 2;
                segment_start = cursor;
                continue;
            }
        }
        cursor += 1;
    }
    out.push_str(&text[segment_start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_program_name_for_fg_frankengit_paths_symlinks_and_empty_argv0() {
        assert_eq!(resolve_program_name(Some("fg")), "fg");
        assert_eq!(resolve_program_name(Some("frankengit")), "frankengit");
        assert_eq!(
            resolve_program_name(Some("/usr/local/bin/frankengit")),
            "frankengit"
        );
        assert_eq!(resolve_program_name(Some("/usr/local/bin/fg")), "fg");
        assert_eq!(resolve_program_name(Some("./fg")), "fg");
        assert_eq!(
            resolve_program_name(Some("/opt/forge/bin/my-forge-link")),
            "my-forge-link"
        );
        assert_eq!(resolve_program_name(Some("custom_alias")), "custom_alias");
        assert_eq!(resolve_program_name(Some("")), "fg");
        assert_eq!(resolve_program_name(None), "fg");
        assert_eq!(resolve_program_name(Some("/")), "fg");
        assert_eq!(resolve_program_name(Some(".")), "fg");
        assert_eq!(resolve_program_name(Some("..")), "fg");
        assert_eq!(resolve_program_name(Some("bad name with spaces")), "fg");
        assert_eq!(resolve_program_name(Some("fg;rm -rf /")), "fg");
    }

    #[test]
    fn format_usage_for_rewrites_command_positions_and_preserves_tokens() {
        let sample = "\
usage: fg issue open <storage-root> <tenant-id> <repository-id> <number>
  fg setup claim <config-dir> --token <fg_setup_...>
Run 'fg --help' or `fg doctor --help`.
fg: unknown command; tokens fg_pat_123 and fg-mcp and \"fg\" stay intact.";

        assert_eq!(format_usage_for(sample, "fg"), sample);

        let rendered = format_usage_for(sample, "frankengit");
        assert!(rendered.contains("usage: frankengit issue open <storage-root>"));
        assert!(rendered.contains("  frankengit setup claim <config-dir> --token <fg_setup_...>"));
        assert!(rendered.contains("Run 'frankengit --help' or `frankengit doctor --help`."));
        assert!(rendered.contains("frankengit: unknown command;"));
        assert!(rendered.contains("fg_pat_123"));
        assert!(rendered.contains("fg_setup_..."));
        assert!(rendered.contains("fg-mcp"));
        assert!(rendered.contains("\"fg\""));

        let custom = format_usage_for("usage: fg issue list", "my-forge");
        assert_eq!(custom, "usage: my-forge issue list");
    }
}
