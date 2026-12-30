use std::io::Write as _;

use anyhow::Context as _;
use windows::Win32::System::Console::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};

/// Tells the re-executed agent which event to signal once it is listening.
const READY_EVENT_ENV: &str = "BWU_AGENT_READY_EVENT";
/// Exit code meaning "an agent is already running" (the CLI treats it as success).
const ALREADY_RUNNING: i32 = 23;

pub struct StartupAck {
    event: String,
}

impl StartupAck {
    pub fn ack(self) -> anyhow::Result<()> {
        rbw::win::StartupEvent::signal(&self.event)
            .context("failed to report that the agent has started")
    }
}

/// Start the agent in the background: run this program again with
/// `--no-daemonize`, detached from the console and from everything the caller
/// had open, and wait for its startup ack.
pub fn daemonize(no_daemonize: bool) -> anyhow::Result<Option<StartupAck>> {
    if no_daemonize {
        return foreground();
    }

    let exe = std::env::current_exe()
        .context("failed to locate the agent binary")?;
    let event = rbw::win::StartupEvent::new()
        .context("failed to create the startup event")?;
    std::env::set_var(READY_EVENT_ENV, event.name());
    // The agent sets up logging while it still has its hidden console, takes
    // that for a terminal and would write colours to the log file.
    if std::env::var_os("RUST_LOG_STYLE").is_none() {
        std::env::set_var("RUST_LOG_STYLE", "never");
    }
    match rbw::win::spawn_background(&exe, "--no-daemonize", &event)
        .context("failed to start the agent")?
    {
        rbw::win::Started::Ready => std::process::exit(0),
        rbw::win::Started::Exited(code) => std::process::exit(code),
    }
}

/// Run in the foreground: take the pid-file lock, and when started by
/// `daemonize` above, write to the log files, as there is no console.
fn foreground() -> anyhow::Result<Option<StartupAck>> {
    let event = std::env::var(READY_EVENT_ENV).ok();
    std::env::remove_var(READY_EVENT_ENV);

    if event.is_some() {
        for (which, path) in [
            (STD_OUTPUT_HANDLE, rbw::dirs::agent_stdout_file()),
            (STD_ERROR_HANDLE, rbw::dirs::agent_stderr_file()),
        ] {
            let file = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&path)
                .with_context(|| {
                    format!("failed to open {}", path.display())
                })?;
            rbw::win::redirect_std(which, file)?;
        }
    }

    let mut pidfile = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(rbw::dirs::pid_file())
        .context("failed to open pid file")?;
    if !rbw::win::try_lock_exclusive(&pidfile) {
        if event.is_some() {
            // Another agent holds the lock: tell the waiting CLI it's fine,
            // but not before that agent, which may only just have started,
            // can be reached.
            rbw::win::wait_for_pipe(
                &rbw::dirs::socket_file(),
                std::time::Duration::from_secs(10),
            );
            std::process::exit(ALREADY_RUNNING);
        }
        anyhow::bail!("failed to lock pid file: an agent is already running");
    }
    pidfile.set_len(0).context("failed to truncate pid file")?;
    writeln!(pidfile, "{}", std::process::id())
        .context("failed to write pid file")?;
    // don't close the pidfile until the process exits, to ensure it stays locked
    std::mem::forget(pidfile);

    Ok(event.map(|event| StartupAck { event }))
}
