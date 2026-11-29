//! Extended command help and notices for removed commands.

use std::ffi::OsString;
use std::io::Write;

use clap::CommandFactory;

use crate::{Cli, CliError, invalid_reference_error};

const SECTIONS: &[(&str, &[&str])] = &[
    (
        "Everyday",
        &[
            "setup", "run", "compose", "import", "set", "get", "list", "unlock", "lock", "status",
            "doctor",
        ],
    ),
    ("Shared", &["shared", "promote", "link", "unlink"]),
    ("Team", &["team", "device", "ci"]),
    ("Checks", &["check", "scan", "hook", "duplicates", "parity", "diff", "discover"]),
    ("AI", &["ai", "mcp", "context", "ai-safe", "redact"]),
    (
        "Backup and recovery",
        &["backup", "restore", "export", "import-bundle", "bundle", "recover", "recovery"],
    ),
    ("Migration", &["migrate", "fleet", "archive", "keychain"]),
    (
        "Advanced",
        &[
            "exec",
            "new",
            "init",
            "bootstrap",
            "use",
            "profile",
            "generate",
            "secret",
            "reveal",
            "cp",
            "rm",
            "purge",
            "rotate",
            "meta",
            "history",
            "copy",
            "audit",
            "agent",
            "config",
            "passkey",
            "debug",
            "emit-example",
            "install-hooks",
            "policy",
            "project",
            "env",
            "completion",
            "help",
        ],
    ),
];

pub fn early_command(args: &[OsString], output: &mut impl Write) -> Option<Result<(), CliError>> {
    let mut args = args.iter();
    let first = args.next()?.to_str()?;
    let replacement = match first {
        "--help-all" if args.len() == 0 => return Some(write_all(output)),
        "help" if args.len() == 1 && args.next().is_some_and(|arg| arg == "--all") => {
            return Some(write_all(output));
        }
        // `hook install|status|scan-push` are Git scanner hooks and stay; only
        // the removed shell form (`locket hook`, `locket hook --shell zsh`) is gone.
        "hook"
            if !args.next().is_some_and(|arg| {
                matches!(
                    arg.to_str(),
                    Some("install" | "status" | "scan-push" | "help" | "-h" | "--help")
                )
            }) =>
        {
            "'locket run' to start commands with secrets ('locket hook install' still installs Git scanner hooks)"
        }
        "shellenv" | "allow" | "deny" => "'locket run' to start commands with secrets",
        "client" => "'locket ci' for standalone CI access",
        _ => return None,
    };
    Some(Err(invalid_reference_error(format!("'{first}' was removed in 0.4; use {replacement}"))))
}

fn write_all(output: &mut impl Write) -> Result<(), CliError> {
    let mut cli = Cli::command();
    cli.build();
    writeln!(output, "Usage: locket [COMMAND]")?;
    for (heading, names) in SECTIONS {
        writeln!(output, "\n{heading}")?;
        for name in *names {
            let command = cli
                .find_subcommand(name)
                .ok_or_else(|| invalid_reference_error(format!("unknown help entry: {name}")))?;
            let spelling = std::iter::once(command.get_name())
                .chain(command.get_all_aliases())
                .collect::<Vec<_>>()
                .join(", ");
            let about = command.get_about().map_or_else(String::new, ToString::to_string);
            writeln!(output, "  {spelling:<15} {about}")?;
        }
    }
    writeln!(output, "\nRun locket help <command> for options and subcommands.")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_help_covers_every_user_command_once() {
        let mut cli = Cli::command();
        cli.build();
        let mut expected: Vec<_> = cli
            .get_subcommands()
            .map(clap::Command::get_name)
            .filter(|name| !name.starts_with("internal-"))
            .map(str::to_owned)
            .collect();
        expected.sort_unstable();
        let mut listed: Vec<_> =
            SECTIONS.iter().flat_map(|(_, names)| names.iter().copied()).collect();
        listed.sort_unstable();
        assert_eq!(listed, expected);
    }
}
