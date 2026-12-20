use std::ffi::OsString;

use clap::{Arg, ArgAction, Command, value_parser};

/// The command `units::dispatch` gets when argv names no subcommand.
pub const ROOT: &str = "evidex";

fn rest() -> Arg {
    Arg::new("args")
        .num_args(0..)
        .trailing_var_arg(true)
        .allow_hyphen_values(true)
        .value_parser(value_parser!(OsString))
}

/// Routes argv to a command. Anything this parser rejects runs the original, so it never
/// has to match every way the original accepts its arguments.
pub fn command() -> Command {
    Command::new(ROOT)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .args_conflicts_with_subcommands(true)
        .arg(rest())
        .subcommand(Command::new("demo").disable_help_flag(true).arg(rest()))
        .subcommand(
            Command::new("discover")
                .disable_help_flag(true)
                .arg(
                    Arg::new("live-record")
                        .long("live-record")
                        .action(ArgAction::Count),
                )
                .arg(Arg::new("name").long("name").action(ArgAction::Count))
                .arg(Arg::new("site").long("site").action(ArgAction::Count))
                .arg(rest()),
        )
        .subcommand(Command::new("doctor").disable_help_flag(true).arg(rest()))
        .subcommand(Command::new("get-opa").disable_help_flag(true).arg(rest()))
        .subcommand(
            Command::new("history")
                .disable_help_flag(true)
                .arg(Arg::new("fact").long("fact").action(ArgAction::Count))
                .arg(rest()),
        )
        .subcommand(
            Command::new("signoff")
                .disable_help_flag(true)
                .arg(Arg::new("by").long("by").action(ArgAction::Count))
                .arg(Arg::new("kind").long("kind").action(ArgAction::Count))
                .arg(Arg::new("roles").long("roles").action(ArgAction::Count))
                .arg(Arg::new("short-o").short('o').action(ArgAction::Count))
                .arg(Arg::new("subject").long("subject").action(ArgAction::Count))
                .arg(Arg::new("title").long("title").action(ArgAction::Count))
                .arg(rest()),
        )
}
