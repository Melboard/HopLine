//! A fail-closed macOS firewall lock: outside the tunnel, only the chosen
//! node, DHCP and the local network stay reachable. Only an explicit release
//! (or a reboot) lifts it, so a crashed or closed app cannot leak the real IP.
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs,
    io::Write,
    net::IpAddr,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

const ANCHOR: &str = "com.apple/250.HopLine";
/// Lives in /var/run so that it disappears on reboot together with the rules.
const MARKER: &str = "/var/run/hopline-guard";

/// Names the worker that keeps the VPN up behind the lock.
const OWNER: &str = "/var/run/hopline-guard.owner";

pub fn locked() -> bool {
    cfg!(target_os = "macos") && Path::new(MARKER).exists()
}

pub fn engage(server: IpAddr) -> Result<()> {
    ensure!(cfg!(target_os = "macos"), "防火墙锁只支持 macOS");
    let renewing = locked();
    if !renewing {
        fs::write(MARKER, "").context("无法记录防火墙锁状态")?;
    }
    let result = load(server, renewing).and_then(|()| take_over());
    if result.is_err() && !renewing {
        let _ = release();
    }
    if result.is_ok() {
        seal("schg");
    }
    result
}

/// Whether this process keeps the locked VPN up. Both files belong to root, so
/// only the password prompt that lifts the lock, or a newer worker, ends this.
pub fn held() -> bool {
    locked() && owner() == Some(std::process::id())
}

/// Whether the locked VPN is up, even if the app that started it is gone.
pub fn running() -> bool {
    locked() && owner().is_some_and(alive)
}

fn owner() -> Option<u32> {
    fs::read_to_string(OWNER).ok()?.trim().parse().ok()
}

/// Claims the lock and lets the previous worker wind down its tunnel.
fn take_over() -> Result<()> {
    let this = std::process::id();
    let previous = owner().filter(|pid| *pid != this);
    fs::write(OWNER, this.to_string()).context("无法记录防火墙锁状态")?;
    if let Some(pid) = previous {
        for _ in 0..100 {
            if !alive(pid) {
                break;
            }
            thread::sleep(Duration::from_millis(60));
        }
    }
    Ok(())
}

fn alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // Signal 0 only probes; root's processes answer with EPERM.
        let reachable = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0;
        reachable || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Freezes the app while locked: its files run as root after the next prompt.
fn seal(flag: &str) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    if let Some(app) = exe
        .ancestors()
        .find(|path| path.extension().is_some_and(|extension| extension == "app"))
    {
        let _ = Command::new("/usr/bin/chflags")
            .args(["-R", flag])
            .arg(app)
            .status();
    }
}

fn load(server: IpAddr, renewing: bool) -> Result<()> {
    pfctl(&["-q", "-a", ANCHOR, "-f", "-"], &rules(server))?;
    if !renewing {
        let output = pfctl(&["-E"], "")?;
        fs::write(MARKER, token(&output).unwrap_or_default())?;
    }
    ensure!(
        pfctl(&["-s", "info"], "")?.contains("Status: Enabled")
            && pfctl(&["-s", "rules"], "")?.contains("anchor \"com.apple/*\""),
        "防火墙没有生效"
    );
    Ok(())
}

pub fn release() -> Result<()> {
    if !locked() {
        return Ok(());
    }
    pfctl(&["-q", "-a", ANCHOR, "-F", "rules"], "")?;
    let token = fs::read_to_string(MARKER)?;
    if !token.is_empty() {
        // Drops only this lock's claim; pf stays on for anyone else using it.
        let _ = pfctl(&["-X", &token], "");
    }
    fs::remove_file(MARKER)?;
    let _ = fs::remove_file(OWNER);
    seal("noschg");
    Ok(())
}

/// Refuses while Claude runs, which would otherwise reconnect directly.
pub fn release_when_claude_quits() -> Result<()> {
    ensure!(!claude_running(), "Claude 还开着");
    release()
}

/// Whether the Claude app or its command line is running.
pub fn claude_running() -> bool {
    Command::new("/bin/ps")
        .args(["-axo", "comm="])
        .output()
        .map_or(true, |output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(is_claude)
        })
}

fn is_claude(executable: &str) -> bool {
    Path::new(executable.trim())
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("claude"))
}

fn token(output: &str) -> Option<&str> {
    let value = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("Token"))?
        .trim_start_matches([' ', ':'])
        .trim();
    (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())).then_some(value)
}

fn rules(server: IpAddr) -> String {
    let family = if server.is_ipv4() { "inet" } else { "inet6" };
    let tunnels: Vec<_> = (0..64).map(|index| format!("utun{index}")).collect();
    format!(
        "pass out quick on lo0 all flags any no state\n\
         pass out quick on {{ {} }} all flags any no state\n\
         pass out quick {family} proto {{ tcp, udp }} from any to {server} flags any no state\n\
         pass out quick inet proto udp from any port 68 to any port 67 no state\n\
         block return out quick proto {{ tcp, udp }} from any to any port {{ 53, 853 }}\n\
         pass out quick inet from any to {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, \
         169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }} flags any no state\n\
         pass out quick inet6 from any to {{ fe80::/10, ff00::/8 }} flags any no state\n\
         block return out quick all\n",
        tunnels.join(", ")
    )
}

fn pfctl(args: &[&str], input: &str) -> Result<String> {
    let mut child = Command::new("/sbin/pfctl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("无法运行系统防火墙")?;
    child
        .stdin
        .take()
        .context("无法写入防火墙规则")?
        .write_all(input.as_bytes())?;
    let output = child.wait_with_output()?;
    // pfctl reports the enable token on stderr.
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        bail!("防火墙设置失败。{}", text.trim());
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_end_closed_and_admit_only_the_chosen_server() {
        let text = rules("203.0.113.7".parse().unwrap());
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(*lines.last().unwrap(), "block return out quick all");
        assert!(text.contains("pass out quick inet proto { tcp, udp } from any to 203.0.113.7 "));
        let dns = lines.iter().position(|line| line.contains("{ 53, 853 }"));
        let lan = lines
            .iter()
            .position(|line| line.contains("192.168.0.0/16"));
        assert!(dns < lan, "router DNS must be blocked before the LAN opens");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn pf_accepts_the_rules() {
        for server in ["203.0.113.7", "2001:db8::7"] {
            pfctl(&["-n", "-f", "-"], &rules(server.parse().unwrap())).unwrap();
        }
    }

    #[test]
    fn recognizes_the_claude_app_and_command_line() {
        assert!(is_claude("/Applications/Claude.app/Contents/MacOS/Claude"));
        assert!(is_claude("/Users/a b/claude.app/Contents/MacOS/claude"));
        assert!(is_claude("claude"));
        assert!(!is_claude(
            "/Applications/Claude.app/Contents/Helpers/chrome-native-host"
        ));
        assert!(!is_claude(
            "/Applications/HopLine.app/Contents/MacOS/HopLine"
        ));
    }

    #[test]
    #[cfg(unix)]
    fn tells_live_processes_from_dead_ones() {
        assert!(alive(std::process::id()));
        assert!(alive(1), "root's processes are alive too");
        let mut child = Command::new("/usr/bin/true").spawn().unwrap();
        child.wait().unwrap();
        assert!(!alive(child.id()));
    }

    #[test]
    fn reads_the_enable_token() {
        assert_eq!(token("pf enabled\nToken : 1234567\n"), Some("1234567"));
        assert_eq!(token("pfctl: pf already enabled\n"), None);
        assert_eq!(token("Token : -d\n"), None);
    }
}
