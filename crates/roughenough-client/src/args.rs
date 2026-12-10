use clap::builder::RangedU64ValueParser;
use clap::{ArgGroup, Parser};

/// Arguments for the client CLI
#[derive(Parser, Debug)]
#[command(version, about = "Roughenough roughtime client")]
// Setting the clock needs authenticated responses: keys come from -k or from the server list
#[command(group(ArgGroup::new("authenticated").args(["pub_key", "server_list"])))]
pub struct Args {
    #[clap(
        required_unless_present = "server_list",
        conflicts_with = "server_list",
        requires = "port",
        help = "Server hostname (e.g. roughtime.int08h.com)"
    )]
    pub hostname: Option<String>,

    #[clap(requires = "hostname", help = "Server port (e.g. 5319)")]
    pub port: Option<u16>,

    #[clap(long, help = "Display the time as seconds since the epoch (UTC)")]
    pub epoch: bool,

    #[clap(
        short = 'f',
        long,
        value_name = "FORMAT",
        help = "The strftime() format string to display the date and time",
        default_value = "%Y-%m-%d %H:%M:%S %Z"
    )]
    pub time_format: String,

    #[clap(
        short = 'k',
        long,
        value_name = "KEY",
        conflicts_with = "server_list",
        help = "Public key of server (base64 or hex)"
    )]
    pub pub_key: Option<String>,

    #[clap(
        short = 'n',
        long,
        value_name = "N",
        help = "Number of requests to send",
        conflicts_with = "server_list",
        default_value_t = 1,
        value_parser = RangedU64ValueParser::<usize>::new().range(1..)
    )]
    pub num_requests: usize,

    #[clap(
        short = 'l',
        long,
        value_name = "FILE",
        help = "File containing servers to query, JSON format"
    )]
    pub server_list: Option<String>,

    // The list-only flags (-u, -r, and --report) conflict with hostname as well as requiring
    // server_list: clap waives a missing `requires` target when an argument that conflicts with
    // it (here hostname) is present.
    #[clap(
        short = 'u',
        long,
        value_name = "N",
        help = "Number of different servers to query",
        requires = "server_list",
        conflicts_with = "hostname",
        default_value_t = 3,
        value_parser = RangedU64ValueParser::<usize>::new().range(1..)
    )]
    pub num_unique_servers: usize,

    #[clap(
        short = 'r',
        long,
        value_name = "N",
        help = "Number of times to repeat the chained measurement sequence",
        requires = "server_list",
        conflicts_with = "hostname",
        default_value_t = 2,
        value_parser = RangedU64ValueParser::<usize>::new().range(1..)
    )]
    pub num_measurement_rounds: usize,

    #[clap(
        short = 'q',
        long,
        conflicts_with = "verbose",
        help = "Don't print any messages except for errors"
    )]
    pub quiet: bool,

    #[cfg(feature = "reporting")]
    #[clap(
        long = "report",
        requires = "server_list",
        conflicts_with = "hostname",
        help = "Send malfeasance reports when causality violations are detected"
    )]
    pub send_report: bool,

    #[clap(
        short = 's',
        long = "set-clock",
        requires = "authenticated",
        help = "Set the system's clock to the received time (requires -k or -l)"
    )]
    pub set_clock: bool,

    #[clap(
        short = 't',
        long,
        value_name = "TIMEOUT",
        help = "Seconds to wait for the server's response",
        default_value_t = 2,
        value_parser = RangedU64ValueParser::<u16>::new().range(1..)
    )]
    pub timeout: u16,

    #[clap(
        short = 'v',
        long,
        conflicts_with = "quiet",
        action = clap::ArgAction::Count,
        help = "Output details about requests and responses; specify multiple times for more detail"
    )]
    pub verbose: u8,

    #[clap(long, help = "Display time in UTC [default: local time]")]
    pub zulu: bool,
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use clap::error::ErrorKind;

    use super::Args;

    #[test]
    fn set_clock_without_pub_key_is_rejected() {
        let err = Args::try_parse_from(["prog", "host", "5319", "-s"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn hostname_and_server_list_conflict() {
        let err = Args::try_parse_from(["prog", "host", "5319", "-l", "servers.json"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn neither_hostname_nor_server_list_is_rejected() {
        let err = Args::try_parse_from(["prog"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn set_clock_with_server_list_parses() {
        let args = Args::try_parse_from(["prog", "-l", "servers.json", "-s"]).unwrap();
        assert!(args.set_clock);
        assert_eq!(args.server_list.as_deref(), Some("servers.json"));
    }

    #[test]
    fn pub_key_with_server_list_is_rejected() {
        let err = Args::try_parse_from(["prog", "-l", "servers.json", "-k", "abc123"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn num_requests_with_server_list_is_rejected() {
        let err = Args::try_parse_from(["prog", "-l", "servers.json", "-n", "2"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn list_only_counts_with_hostname_are_rejected() {
        for flag in ["-u", "-r"] {
            let err = Args::try_parse_from(["prog", "host", "5319", flag, "2"]).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict, "{flag}");
        }
    }

    #[cfg(feature = "reporting")]
    #[test]
    fn report_requires_server_list() {
        let err = Args::try_parse_from(["prog", "--report"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);

        let err = Args::try_parse_from(["prog", "host", "5319", "--report"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);

        let args = Args::try_parse_from(["prog", "-l", "servers.json", "--report"]).unwrap();
        assert!(args.send_report);
    }

    #[test]
    fn set_clock_with_pub_key_parses() {
        let args = Args::try_parse_from(["prog", "host", "5319", "-s", "-k", "abc123"]).unwrap();
        assert!(args.set_clock);
        assert_eq!(args.pub_key.as_deref(), Some("abc123"));
    }

    #[test]
    fn zero_num_requests_is_rejected() {
        let err = Args::try_parse_from(["prog", "host", "5319", "-n", "0"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn zero_timeout_is_rejected() {
        let err = Args::try_parse_from(["prog", "host", "5319", "-t", "0"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn zero_num_unique_servers_is_rejected() {
        let err = Args::try_parse_from(["prog", "-l", "servers.json", "-u", "0"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn zero_num_measurement_rounds_is_rejected() {
        let err = Args::try_parse_from(["prog", "-l", "servers.json", "-r", "0"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn there_is_no_protocol_version_option() {
        // The client speaks one version, so the option RFC builds use to choose is gone
        let err = Args::try_parse_from(["prog", "host", "5319", "-P", "1"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
    }

    #[test]
    fn version_output_matches_crate_version() {
        let err = Args::try_parse_from(["prog", "--version"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DisplayVersion);
        assert!(err.to_string().contains(env!("CARGO_PKG_VERSION")));
    }

    #[cfg(not(feature = "reporting"))]
    #[test]
    fn report_flag_requires_reporting_feature() {
        let err = Args::try_parse_from(["prog", "-l", "servers.json", "--report"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
    }

    #[test]
    fn nonzero_counts_parse() {
        let args = Args::try_parse_from(["prog", "host", "5319", "-n", "1"]).unwrap();
        assert_eq!(args.num_requests, 1);

        let args =
            Args::try_parse_from(["prog", "-l", "servers.json", "-u", "2", "-r", "3"]).unwrap();
        assert_eq!(args.num_unique_servers, 2);
        assert_eq!(args.num_measurement_rounds, 3);
    }
}
