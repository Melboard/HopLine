//! The Windows side of the firewall lock.
//!
//! The rules are WFP filters in a sublayer of their own. They are neither
//! dynamic nor persistent: they outlive the process that added them, so a
//! killed HopLine leaves them in place, and only a release or a reboot removes
//! them. The marker is a volatile key under HKLM, which a reboot clears too.
use crate::config::TUN_DEVICE;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use std::{
    ffi::{OsStr, OsString, c_void},
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    ptr,
    sync::Mutex,
};
use windows_sys::{
    Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation},
    Win32::{
        Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS,
            FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, GetLastError,
            HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING,
        },
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, CreateIpForwardEntry2,
                DeleteIpForwardEntry2, FreeMibTable, GetIfEntry2, GetIpForwardEntry2,
                GetUnicastIpAddressTable, InitializeIpForwardEntry, MIB_IF_ROW2,
                MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_TABLE,
            },
            Ndis::NET_LUID_LH,
            WindowsFilteringPlatform::*,
        },
        Networking::WinSock::{AF_INET, AF_INET6, MIB_IPPROTO_NETMGMT, SOCKADDR_INET},
        System::{
            Com::CoTaskMemFree,
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            Rpc::RPC_C_AUTHN_WINNT,
            SystemInformation::GetSystemDirectoryW,
            Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        },
        UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath},
    },
    core::GUID,
};
use winreg::{
    RegKey,
    enums::{HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_OPTION_VOLATILE},
};

/// Volatile, so the record of the lock goes away with the rules on reboot.
/// HKLM is writable by administrators only.
const KEY: &str = r"SOFTWARE\HopLine";
const OWNER: &str = "Owner";

const SUBLAYER: GUID = GUID::from_u128(0x6c1f_0a3e_5b52_4a43_9d2a_4f1e_7c3b_9a00);
/// Filter keys are this base with the layer, slot and variant in the low bits,
/// so a release can find every filter without enumerating the engine.
const FILTER_BASE: u128 = 0x6c1f_0a3e_5b52_4a43_9d2a_4f1e_7c3b_0000;
const NAME: &str = "HopLine Claude 模式";

// Rule slots, highest priority first.
const LOOPBACK: u8 = 0;
const TUNNEL: u8 = 1;
const SERVER: u8 = 2;
const DHCP: u8 = 3;
const DNS: u8 = 4;
const LAN: u8 = 5;
const REST: u8 = 6;
const SLOTS: u8 = 7;
const VARIANTS: u8 = 2;

const STILL_ACTIVE: u32 = 259;
const TCP: u8 = 6;
const UDP: u8 = 17;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    /// Connections this computer opens.
    Connect,
    /// Connections this computer accepts, which would answer from the real IP.
    Accept,
    /// Packets this computer routes for others, as with connection sharing.
    /// WSL2 and Hyper-V NAT bypass this layer, and every other WFP layer:
    /// routes and the Hyper-V firewall keep those in, see `fence`.
    Forward,
}

const LAYERS: [(GUID, Stage, bool); 6] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, Stage::Connect, false),
    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, Stage::Connect, true),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, Stage::Accept, false),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, Stage::Accept, true),
    (FWPM_LAYER_IPFORWARD_V4, Stage::Forward, false),
    (FWPM_LAYER_IPFORWARD_V6, Stage::Forward, true),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Match {
    Loopback,
    /// The interface a connection uses, or for routed packets the one they
    /// leave through.
    Interface(u64),
    /// The interface routed packets arrive from.
    Arrival(u64),
    Remote(IpAddr, u8),
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
}

#[derive(Debug)]
struct Rule {
    slot: u8,
    variant: u8,
    permit: bool,
    /// Conditions on the same field are alternatives; different fields all apply.
    matches: Vec<Match>,
}

impl Rule {
    fn new(slot: u8, permit: bool, matches: Vec<Match>) -> Self {
        Self {
            slot,
            variant: 0,
            permit,
            matches,
        }
    }
}

/// Loopback, the node and DHCP stay open; DNS is closed before the local
/// network opens, so queries cannot slip out through the router.
fn rules(server: IpAddr, stage: Stage, v6: bool) -> Vec<Rule> {
    let mut rules = Vec::new();
    if stage != Stage::Forward {
        rules.push(Rule::new(LOOPBACK, true, vec![Match::Loopback]));
    }
    if server.is_ipv6() == v6 {
        let bits = if v6 { 128 } else { 32 };
        rules.push(Rule::new(SERVER, true, vec![Match::Remote(server, bits)]));
    }
    if stage != Stage::Forward {
        if !v6 {
            rules.push(Rule::new(
                DHCP,
                true,
                vec![
                    Match::Protocol(UDP),
                    Match::LocalPort(68),
                    Match::RemotePort(67),
                ],
            ));
        }
        rules.push(Rule::new(
            DNS,
            false,
            vec![
                Match::Protocol(TCP),
                Match::Protocol(UDP),
                Match::RemotePort(53),
                Match::RemotePort(853),
            ],
        ));
    }
    if stage == Stage::Forward {
        // Routed packets carry no ports, so DNS cannot be told apart here:
        // routed traffic reaches only the tunnel and the node, not the router.
        rules.push(Rule::new(REST, false, Vec::new()));
        return rules;
    }
    let local: &[(&str, u8)] = if v6 {
        &[("fe80::", 10), ("ff00::", 8)]
    } else {
        &[
            ("10.0.0.0", 8),
            ("172.16.0.0", 12),
            ("192.168.0.0", 16),
            ("169.254.0.0", 16),
            ("224.0.0.0", 4),
            ("255.255.255.255", 32),
        ]
    };
    rules.push(Rule::new(
        LAN,
        true,
        local
            .iter()
            .map(|(network, bits)| Match::Remote(network.parse().unwrap(), *bits))
            .collect(),
    ));
    rules.push(Rule::new(REST, false, Vec::new()));
    rules
}

fn tunnel_rules(stage: Stage, luid: u64) -> Vec<Rule> {
    let mut rules = vec![Rule::new(TUNNEL, true, vec![Match::Interface(luid)])];
    if stage == Stage::Forward {
        let mut back = Rule::new(TUNNEL, true, vec![Match::Arrival(luid)]);
        back.variant = 1;
        rules.push(back);
    }
    rules
}

fn filter_key(layer: usize, slot: u8, variant: u8) -> GUID {
    GUID::from_u128(
        FILTER_BASE | (layer as u128) << 8 | u128::from(slot) << 4 | u128::from(variant),
    )
}

/// The tunnel's interface changes whenever Mihomo recreates it. `None` until
/// this process has set the tunnel rules; then whether there was a tunnel.
static TUNNEL_LUID: Mutex<Option<Option<u64>>> = Mutex::new(None);

pub fn load(server: IpAddr, _renewing: bool) -> Result<()> {
    ensure!(
        installed()?,
        "Claude 模式要从 Program Files 里的 HopLine 运行，普通权限才改不了它"
    );
    apply(server)
}

fn apply(server: IpAddr) -> Result<()> {
    let engine = Engine::open()?;
    engine.transaction(|engine| {
        engine.add_sublayer()?;
        // Renewing swaps the old rules for new ones in the same transaction.
        engine.remove(0..SLOTS)?;
        for (index, (layer, stage, v6)) in LAYERS.iter().enumerate() {
            for rule in rules(server, *stage, *v6) {
                engine.add(index, layer, *stage, &rule)?;
            }
        }
        Ok(())
    })?;
    *TUNNEL_LUID.lock().unwrap() = Some(None);
    fence()
}

/// Lets traffic into the current tunnel. Until it exists, or after it goes
/// away, everything that would have used it stays blocked.
pub fn follow_tunnel() -> Result<()> {
    let luid = tunnel_luid();
    if let Some(luid) = luid {
        route_through_tunnel(luid)?;
    }
    let mut known = TUNNEL_LUID.lock().unwrap();
    if *known == Some(luid) {
        return Ok(());
    }
    let engine = Engine::open()?;
    engine.transaction(|engine| {
        engine.remove(TUNNEL..TUNNEL + 1)?;
        if let Some(luid) = luid {
            for (index, (layer, stage, _)) in LAYERS.iter().enumerate() {
                for rule in tunnel_rules(*stage, luid) {
                    engine.add(index, layer, *stage, &rule)?;
                }
            }
        }
        Ok(())
    })?;
    *known = Some(luid);
    Ok(())
}

fn tunnel_luid() -> Option<u64> {
    let name = wide(OsStr::new(TUN_DEVICE));
    let mut luid = NET_LUID_LH { Value: 0 };
    let error = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
    (error == 0).then(|| unsafe { luid.Value })
}

pub fn unload() -> Result<()> {
    // Taken down even if the WFP rules then fail to go, so a retry finds
    // only those; and the rules go even if this fails.
    let fences = unfence();
    let engine = Engine::open()?;
    engine.transaction(|engine| {
        engine.remove(0..SLOTS)?;
        engine.remove_sublayer()
    })?;
    match hklm().delete_subkey(KEY) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(error).context("无法清除防火墙锁状态")
        }
        _ => fences,
    }
}

// Virtual machines.
//
// WSL2 and Hyper-V guests on a NAT switch reach the network through WinNAT,
// which no WFP layer sees, but which does follow this computer's routes. So:
// - Routes for both halves of the address space point at the loopback
//   interface, where they go nowhere. Halves beat the router's default route,
//   so with the tunnel gone the guests have no way out. While the tunnel is
//   up, the same halves on the tunnel win over these by metric.
// - Local addresses stay reachable through their own routes, as they do for
//   this computer, but DNS to them would leave through the router, so the
//   Hyper-V firewall blocks it for WSL. Other Hyper-V guests are not
//   covered there.
// The Claude app's Cowork VM is not among these: its traffic leaves through
// cowork-svc.exe on this computer, which the WFP rules already hold.
//
// The routes are not persistent; a reboot removes them with the WFP rules.
// The Hyper-V firewall keeps its rules across reboots, so a lock that was
// never released leaves them behind; locking or unlocking again removes
// them, or, as administrator:
//   Remove-NetFirewallHyperVRule -Name 'HopLine-*'

/// Each half is one bit longer than a default route.
const HALVES: [(IpAddr, u8); 4] = [
    (IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1),
    (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
    (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
    (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
];
/// Loses to the tunnel's halves, which use metric 0.
const DEAD_END_METRIC: u32 = 9999;
const IF_TYPE_SOFTWARE_LOOPBACK: u64 = 24;

/// Addresses that stay on the local network: DNS to these could bypass the
/// tunnel. CGNAT is here because a phone's hotspot can hand those out.
const PRIVATE_V4: [(Ipv4Addr, u8); 5] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
];
const PRIVATE_V6: [&str; 2] = ["fc00::/7", "fe80::/10"];
const WSL_CREATOR: &str = "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}";
const HYPERV_RULE: &str = "HopLine-ClaudeMode-WSL-DNS";

fn fence() -> Result<()> {
    let loopback = loopback_luid()?;
    for half in HALVES {
        add_route(loopback, half, DEAD_END_METRIC)?;
    }
    fence_wsl()
}

fn unfence() -> Result<()> {
    let mut result = Ok(());
    let mut keep = |step: Result<()>| {
        if result.is_ok() {
            result = step;
        }
    };
    match loopback_luid() {
        Ok(loopback) => {
            for half in HALVES {
                keep(delete_route(loopback, half));
            }
        }
        Err(error) => keep(Err(error)),
    }
    if let Some(tunnel) = tunnel_luid() {
        for half in HALVES.into_iter().filter(|(address, _)| address.is_ipv4()) {
            keep(delete_route(tunnel, half));
        }
    }
    keep(powershell(&format!(
        "if (Get-Command Remove-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {{ \
         Remove-NetFirewallHyperVRule -Name '{HYPERV_RULE}-*' -ErrorAction SilentlyContinue }}"
    )));
    result
}

/// Mihomo routes everything into the tunnel with a default route, which the
/// dead-end halves outrank, so the tunnel gets halves of its own. It only
/// carries IPv4.
fn route_through_tunnel(tunnel: u64) -> Result<()> {
    for half in HALVES.into_iter().filter(|(address, _)| address.is_ipv4()) {
        let mut row = route_row(tunnel, half, 0);
        if unsafe { GetIpForwardEntry2(&mut row) } != 0 {
            add_route(tunnel, half, 0)?;
        }
    }
    Ok(())
}

/// The loopback interface is always index 1; the type check makes sure.
fn loopback_luid() -> Result<u64> {
    let mut luid = NET_LUID_LH { Value: 0 };
    let error = unsafe { ConvertInterfaceIndexToLuid(1, &mut luid) };
    let value = unsafe { luid.Value };
    ensure!(
        error == 0 && value >> 48 == IF_TYPE_SOFTWARE_LOOPBACK,
        "找不到回环网卡"
    );
    Ok(value)
}

fn socket_address(address: IpAddr) -> SOCKADDR_INET {
    let mut socket: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match address {
        IpAddr::V4(address) => {
            socket.Ipv4.sin_family = AF_INET;
            // Network byte order, which the octets already are.
            socket.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
        }
        IpAddr::V6(address) => {
            socket.Ipv6.sin6_family = AF_INET6;
            socket.Ipv6.sin6_addr.u.Byte = address.octets();
        }
    }
    socket
}

/// An on-link route, which needs no gateway.
fn route_row(luid: u64, (address, bits): (IpAddr, u8), metric: u32) -> MIB_IPFORWARD_ROW2 {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.DestinationPrefix.Prefix = socket_address(address);
    row.DestinationPrefix.PrefixLength = bits;
    row.NextHop = socket_address(match address {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    });
    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

fn add_route(luid: u64, half: (IpAddr, u8), metric: u32) -> Result<()> {
    let code = unsafe { CreateIpForwardEntry2(&route_row(luid, half, metric)) };
    if code == ERROR_OBJECT_ALREADY_EXISTS {
        return Ok(());
    }
    check(code, "无法添加路由")
}

fn delete_route(luid: u64, half: (IpAddr, u8)) -> Result<()> {
    let code = unsafe { DeleteIpForwardEntry2(&route_row(luid, half, 0)) };
    if code == ERROR_NOT_FOUND {
        return Ok(());
    }
    check(code, "无法移除路由")
}

/// Blocks DNS from WSL to the local network, except to this computer's own
/// side of the WSL switch, which answers through this computer's resolver.
fn fence_wsl() -> Result<()> {
    let own = hyperv_subnets()?;
    let mut remote: Vec<String> = without(&PRIVATE_V4.map(range), &own)
        .into_iter()
        .map(|(first, last)| format!("'{}-{}'", Ipv4Addr::from(first), Ipv4Addr::from(last)))
        .collect();
    remote.extend(PRIVATE_V6.iter().map(|network| format!("'{network}'")));
    let remote = remote.join(",");
    let name = "HopLine Claude 模式：不让 WSL 直接查局域网 DNS。关闭 Claude 模式时自动删除；\
                如有残留，用管理员 PowerShell 运行 Remove-NetFirewallHyperVRule -Name 'HopLine-*'";
    powershell(&format!(
        "if (-not (Get-Command New-NetFirewallHyperVRule -ErrorAction SilentlyContinue)) {{ exit 0 }}
         if (-not (Get-NetFirewallHyperVVMCreator | Where-Object VMCreatorId -eq '{WSL_CREATOR}')) {{ exit 0 }}
         Remove-NetFirewallHyperVRule -Name '{HYPERV_RULE}-*' -ErrorAction SilentlyContinue
         foreach ($protocol in 'TCP', 'UDP') {{
             New-NetFirewallHyperVRule -Name \"{HYPERV_RULE}-$protocol\" -DisplayName \"{name}\" `
                 -VMCreatorId '{WSL_CREATOR}' -Direction Outbound -Action Block -Protocol $protocol `
                 -RemotePorts 53, 853 -RemoteAddresses {remote} | Out-Null
         }}"
    ))
}

fn range((network, bits): (Ipv4Addr, u8)) -> (u32, u32) {
    let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
    let first = u32::from(network) & mask;
    (first, first | !mask)
}

/// `ranges` with every one of `holes` cut out.
fn without(ranges: &[(u32, u32)], holes: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut ranges = ranges.to_vec();
    for &(start, end) in holes {
        ranges = ranges
            .into_iter()
            .flat_map(|(first, last)| {
                if end < first || start > last {
                    return vec![(first, last)];
                }
                let mut parts = Vec::new();
                if first < start {
                    parts.push((first, start - 1));
                }
                if end < last {
                    parts.push((end + 1, last));
                }
                parts
            })
            .collect();
    }
    ranges
}

/// The IPv4 networks this computer has on Hyper-V switches, WSL's among them.
fn hyperv_subnets() -> Result<Vec<(u32, u32)>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = ptr::null_mut();
    check(
        unsafe { GetUnicastIpAddressTable(AF_INET, &mut table) },
        "无法读取网卡地址",
    )?;
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let mut subnets = Vec::new();
    for row in rows {
        let mut interface: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        interface.InterfaceLuid = row.InterfaceLuid;
        if unsafe { GetIfEntry2(&mut interface) } != 0 {
            continue;
        }
        let length = interface
            .Description
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(interface.Description.len());
        if String::from_utf16_lossy(&interface.Description[..length])
            .starts_with("Hyper-V Virtual Ethernet Adapter")
        {
            let address =
                Ipv4Addr::from(unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
            subnets.push(range((address, row.OnLinkPrefixLength)));
        }
    }
    unsafe { FreeMibTable(table.cast()) };
    Ok(subnets)
}

/// Runs a script with the system's own PowerShell and modules, whatever the
/// environment this elevated process inherited says.
fn powershell(script: &str) -> Result<()> {
    let mut buffer = [0u16; 260];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    ensure!(length > 0 && length < buffer.len(), "找不到系统文件夹");
    let home =
        PathBuf::from(OsString::from_wide(&buffer[..length])).join(r"WindowsPowerShell\v1.0");
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'\n{script}"
    );
    let encoded: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new(home.join("powershell.exe"))
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
        ])
        .arg("-EncodedCommand")
        .arg(BASE64.encode(encoded))
        .env("PSModulePath", home.join("Modules"))
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("无法运行 PowerShell")?;
    ensure!(
        output.status.success(),
        "无法设置 Hyper-V 防火墙：{}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn hklm() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}

pub fn marked() -> bool {
    hklm().open_subkey(KEY).is_ok()
}

pub fn mark() -> Result<()> {
    hklm().create_subkey_with_options_flags(KEY, REG_OPTION_VOLATILE, KEY_SET_VALUE)?;
    Ok(())
}

pub fn owner() -> Option<u32> {
    hklm().open_subkey(KEY).ok()?.get_value(OWNER).ok()
}

pub fn set_owner(pid: u32) -> Result<()> {
    hklm()
        .open_subkey_with_flags(KEY, KEY_SET_VALUE)?
        .set_value(OWNER, &pid)?;
    Ok(())
}

/// A process this one may not open still exists; elevated ones answer so.
pub fn alive(pid: u32) -> bool {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code = 0;
        let read = GetExitCodeProcess(process, &mut code);
        CloseHandle(process);
        read == 0 || code == STILL_ACTIVE
    }
}

/// Whether the Claude app or Claude Code is running. The desktop app and the
/// native Claude Code are `claude.exe`; an npm install runs inside Node.
pub fn claude_running() -> bool {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return true;
    }
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = false;
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more && !found {
        let length = entry
            .szExeFile
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..length]);
        found = is_claude(&name)
            || name.eq_ignore_ascii_case("node.exe")
                && command_line(entry.th32ProcessID).is_some_and(|line| runs_claude(&line));
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe { CloseHandle(snapshot) };
    found
}

fn is_claude(executable: &str) -> bool {
    executable.eq_ignore_ascii_case("claude.exe")
}

fn runs_claude(command_line: &str) -> bool {
    command_line
        .to_ascii_lowercase()
        .replace('/', "\\")
        .contains("\\@anthropic-ai\\claude-code\\")
}

fn command_line(pid: u32) -> Option<String> {
    struct Process(HANDLE);
    impl Drop for Process {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let process = Process(process);
    let mut size = 0;
    unsafe {
        NtQueryInformationProcess(
            process.0,
            ProcessCommandLineInformation,
            ptr::null_mut(),
            0,
            &mut size,
        )
    };
    if (size as usize) < size_of::<UNICODE_STRING>() {
        return None;
    }
    // u64 keeps the UNICODE_STRING header aligned.
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    let status = unsafe {
        NtQueryInformationProcess(
            process.0,
            ProcessCommandLineInformation,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    };
    if status < 0 {
        return None;
    }
    let text = unsafe { &*buffer.as_ptr().cast::<UNICODE_STRING>() };
    if text.Buffer.is_null() {
        return None;
    }
    let units = unsafe { std::slice::from_raw_parts(text.Buffer, usize::from(text.Length) / 2) };
    Some(String::from_utf16_lossy(units))
}

/// The installed copy, which only administrators can change.
pub fn program() -> Result<PathBuf> {
    Ok(program_dir()?.join("HopLine.exe"))
}

fn program_dir() -> Result<PathBuf> {
    let mut path = ptr::null_mut();
    let result =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut path) };
    let folder = (result >= 0 && !path.is_null()).then(|| {
        let length = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
        OsString::from_wide(unsafe { std::slice::from_raw_parts(path, length) })
    });
    unsafe { CoTaskMemFree(path.cast::<c_void>()) };
    Ok(PathBuf::from(folder.context("找不到 Program Files 文件夹")?).join("HopLine"))
}

fn installed() -> Result<bool> {
    let exe = std::env::current_exe()?;
    let here = exe.parent().context("找不到程序目录")?;
    Ok(same_path(here, &program_dir()?))
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// The program and arguments that start an elevated Claude-mode worker: the
/// installed copy, or this one installing itself first when they differ.
pub fn launcher(args: &[&OsStr]) -> Result<(PathBuf, Vec<OsString>)> {
    let mut list: Vec<OsString> = args.iter().map(|arg| arg.to_os_string()).collect();
    let target = program_dir()?;
    if installed()?
        || package()?
            .iter()
            .all(|(source, name)| same_file(source, &target.join(name)))
    {
        return Ok((target.join("HopLine.exe"), list));
    }
    list.insert(0, "--install".into());
    Ok((std::env::current_exe()?, list))
}

/// The files that make up HopLine, and where each goes in the installed copy.
fn package() -> Result<Vec<(PathBuf, PathBuf)>> {
    let exe = std::env::current_exe()?;
    let here = exe.parent().context("找不到程序目录")?;
    let mut files = vec![(exe.clone(), PathBuf::from("HopLine.exe"))];
    for kernel in [crate::config::Kernel::Mihomo, crate::config::Kernel::Xray] {
        let name = kernel.executable();
        let source = here.join(name);
        ensure!(source.is_file(), "安装包中缺少 {} 内核", kernel.label());
        files.push((source, PathBuf::from(name)));
    }
    for entry in fs::read_dir(here)? {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "txt") {
            files.push((path.clone(), PathBuf::from(path.file_name().unwrap())));
        }
    }
    if let Ok(rules) = fs::read_dir(here.join("rules")) {
        for entry in rules {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "mrs" || extension == "list")
            {
                let name = Path::new("rules").join(path.file_name().unwrap());
                files.push((path, name));
            }
        }
    }
    Ok(files)
}

fn same_file(a: &Path, b: &Path) -> bool {
    let (Ok(first), Ok(second)) = (fs::metadata(a), fs::metadata(b)) else {
        return false;
    };
    first.len() == second.len() && fs::read(a).ok() == fs::read(b).ok()
}

/// Runs elevated from wherever HopLine was unpacked: copies it into Program
/// Files, then starts the worker from there.
pub fn install_and_run(args: impl Iterator<Item = OsString>) -> Result<()> {
    let target = program_dir()?;
    for (source, name) in package()? {
        let destination = target.join(&name);
        if same_file(&source, &destination) {
            continue;
        }
        fs::create_dir_all(destination.parent().unwrap())?;
        fs::copy(&source, &destination).with_context(|| {
            format!(
                "无法把 HopLine 装进 {}。如果 Claude 模式还开着，请先关闭再更新",
                target.display()
            )
        })?;
    }
    let status = Command::new(target.join("HopLine.exe"))
        .args(args)
        .status()
        .context("无法运行装好的 HopLine")?;
    if !status.success() {
        bail!("代理进程异常退出");
    }
    Ok(())
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

struct Engine(HANDLE);

impl Engine {
    fn open() -> Result<Self> {
        let mut handle = ptr::null_mut();
        // A session that is not dynamic leaves its filters behind when it ends.
        let code = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                ptr::null(),
                &mut handle,
            )
        };
        check(code, "无法打开 Windows 筛选平台")?;
        Ok(Self(handle))
    }

    fn transaction(&self, body: impl FnOnce(&Self) -> Result<()>) -> Result<()> {
        check(
            unsafe { FwpmTransactionBegin0(self.0, 0) },
            "无法修改防火墙",
        )?;
        let result = body(self)
            .and_then(|()| check(unsafe { FwpmTransactionCommit0(self.0) }, "防火墙没有生效"));
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        result
    }

    fn add_sublayer(&self) -> Result<()> {
        let mut name = wide(OsStr::new(NAME));
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            flags: 0,
            providerKey: ptr::null_mut(),
            providerData: FWP_BYTE_BLOB {
                size: 0,
                data: ptr::null_mut(),
            },
            // Ahead of every other sublayer, so no one else's permit decides first.
            weight: u16::MAX,
        };
        let code = unsafe { FwpmSubLayerAdd0(self.0, &sublayer, ptr::null_mut()) };
        if code == FWP_E_ALREADY_EXISTS as u32 {
            return Ok(());
        }
        check(code, "无法添加防火墙规则")
    }

    fn remove_sublayer(&self) -> Result<()> {
        let code = unsafe { FwpmSubLayerDeleteByKey0(self.0, &SUBLAYER) };
        if code == FWP_E_SUBLAYER_NOT_FOUND as u32 {
            return Ok(());
        }
        check(code, "无法移除防火墙规则")
    }

    fn remove(&self, slots: std::ops::Range<u8>) -> Result<()> {
        for layer in 0..LAYERS.len() {
            for slot in slots.clone() {
                for variant in 0..VARIANTS {
                    let key = filter_key(layer, slot, variant);
                    let code = unsafe { FwpmFilterDeleteByKey0(self.0, &key) };
                    if code != FWP_E_FILTER_NOT_FOUND as u32 {
                        check(code, "无法移除防火墙规则")?;
                    }
                }
            }
        }
        Ok(())
    }

    fn add(&self, index: usize, layer: &GUID, stage: Stage, rule: &Rule) -> Result<()> {
        // Condition values point into these, which outlive the call.
        let mut numbers: Vec<Box<u64>> = Vec::new();
        let mut v4: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
        let mut v6: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
        let mut conditions = Vec::new();
        for item in &rule.matches {
            let (field, kind, value) = match *item {
                Match::Loopback => (
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_ANY_SET,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                        },
                    },
                ),
                Match::Interface(luid) | Match::Arrival(luid) => {
                    numbers.push(Box::new(luid));
                    let field = match (stage, item) {
                        (Stage::Forward, Match::Interface(_)) => {
                            FWPM_CONDITION_IP_FORWARD_INTERFACE
                        }
                        _ => FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    };
                    (
                        field,
                        FWP_MATCH_EQUAL,
                        FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT64,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint64: &mut **numbers.last_mut().unwrap(),
                            },
                        },
                    )
                }
                Match::Remote(address, bits) => {
                    let field = if stage == Stage::Forward {
                        FWPM_CONDITION_IP_DESTINATION_ADDRESS
                    } else {
                        FWPM_CONDITION_IP_REMOTE_ADDRESS
                    };
                    let value = match address {
                        IpAddr::V4(address) => {
                            // WFP keeps IPv4 addresses in host byte order.
                            v4.push(Box::new(FWP_V4_ADDR_AND_MASK {
                                addr: u32::from(address),
                                mask: u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0),
                            }));
                            FWP_CONDITION_VALUE0 {
                                r#type: FWP_V4_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v4AddrMask: &mut **v4.last_mut().unwrap(),
                                },
                            }
                        }
                        IpAddr::V6(address) => {
                            v6.push(Box::new(FWP_V6_ADDR_AND_MASK {
                                addr: address.octets(),
                                prefixLength: bits,
                            }));
                            FWP_CONDITION_VALUE0 {
                                r#type: FWP_V6_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v6AddrMask: &mut **v6.last_mut().unwrap(),
                                },
                            }
                        }
                    };
                    (field, FWP_MATCH_EQUAL, value)
                }
                Match::Protocol(protocol) => (
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
                    },
                ),
                Match::LocalPort(port) | Match::RemotePort(port) => (
                    if matches!(item, Match::LocalPort(_)) {
                        FWPM_CONDITION_IP_LOCAL_PORT
                    } else {
                        FWPM_CONDITION_IP_REMOTE_PORT
                    },
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                    },
                ),
            };
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: kind,
                conditionValue: value,
            });
        }
        let mut name = wide(OsStr::new(NAME));
        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.filterKey = filter_key(index, rule.slot, rule.variant);
        filter.displayData.name = name.as_mut_ptr();
        // A block nobody else can overrule.
        filter.flags = if rule.permit {
            0
        } else {
            FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
        };
        filter.layerKey = *layer;
        filter.subLayerKey = SUBLAYER;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 {
                uint8: 2 * (REST - rule.slot),
            },
        };
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = if conditions.is_empty() {
            ptr::null_mut()
        } else {
            conditions.as_mut_ptr()
        };
        filter.action.r#type = if rule.permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        let code = unsafe { FwpmFilterAdd0(self.0, &filter, ptr::null_mut(), ptr::null_mut()) };
        check(code, "无法添加防火墙规则")
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn check(code: u32, message: &str) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        bail!("{message}（错误 0x{code:08X}）")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits(key: GUID) -> (u32, u16, u16, [u8; 8]) {
        (key.data1, key.data2, key.data3, key.data4)
    }

    fn slots(rules: &[Rule]) -> Vec<u8> {
        rules.iter().map(|rule| rule.slot).collect()
    }

    #[test]
    fn rules_end_closed_and_admit_only_the_chosen_server() {
        let server: IpAddr = "203.0.113.7".parse().unwrap();
        let connect = rules(server, Stage::Connect, false);
        assert_eq!(slots(&connect), [LOOPBACK, SERVER, DHCP, DNS, LAN, REST]);
        let last = connect.last().unwrap();
        assert!(!last.permit && last.matches.is_empty());
        assert_eq!(connect[1].matches, [Match::Remote(server, 32)]);
        let dns = connect.iter().position(|rule| rule.slot == DNS);
        let lan = connect.iter().position(|rule| rule.slot == LAN);
        assert!(dns < lan, "router DNS must be blocked before the LAN opens");
        // An IPv4 node opens nothing on IPv6; routed traffic reaches no LAN.
        assert_eq!(
            slots(&rules(server, Stage::Accept, true)),
            [LOOPBACK, DNS, LAN, REST]
        );
        assert_eq!(slots(&rules(server, Stage::Forward, false)), [SERVER, REST]);
        assert_eq!(slots(&rules(server, Stage::Forward, true)), [REST]);
    }

    #[test]
    fn earlier_slots_weigh_more_and_keys_stay_distinct() {
        let mut keys = std::collections::HashSet::new();
        for layer in 0..LAYERS.len() {
            for slot in 0..SLOTS {
                for variant in 0..VARIANTS {
                    assert!(keys.insert(bits(filter_key(layer, slot, variant))));
                }
            }
        }
        assert!(!keys.contains(&bits(SUBLAYER)));
        let weights: Vec<u8> = (0..SLOTS).map(|slot| 2 * (REST - slot)).collect();
        assert!(weights.windows(2).all(|pair| pair[0] > pair[1]));
        assert_eq!(*weights.last().unwrap(), 0);
    }

    #[test]
    fn recognizes_the_claude_app_and_command_line() {
        assert!(is_claude("claude.exe"));
        assert!(is_claude("Claude.exe"));
        assert!(!is_claude("chrome-native-host.exe"));
        assert!(!is_claude("HopLine.exe"));
        assert!(runs_claude(
            r#""C:\Program Files\nodejs\node.exe" C:\Users\a b\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js"#
        ));
        assert!(runs_claude(
            "node C:/Users/a/AppData/Roaming/npm/node_modules/@Anthropic-AI/claude-code/cli.js"
        ));
        assert!(!runs_claude(r"node C:\work\server.js"));
    }

    #[test]
    fn tells_live_processes_from_dead_ones() {
        assert!(alive(std::process::id()));
        assert!(alive(4), "the system process is alive too");
        let mut child = Command::new("cmd").args(["/c", "exit"]).spawn().unwrap();
        child.wait().unwrap();
        assert!(!alive(child.id()));
    }

    #[test]
    fn finds_this_process_command_line_and_program_files() {
        let line = command_line(std::process::id()).unwrap();
        assert!(line.to_ascii_lowercase().contains("hopline"), "{line}");
        assert!(program().unwrap().ends_with(r"HopLine\HopLine.exe"));
    }

    #[test]
    fn cuts_this_computers_switches_out_of_the_private_ranges() {
        let ip = |text: &str| u32::from(text.parse::<Ipv4Addr>().unwrap());
        let wsl = range(("172.26.100.9".parse().unwrap(), 20));
        assert_eq!(wsl, (ip("172.26.96.0"), ip("172.26.111.255")));
        let left = without(&PRIVATE_V4.map(range), &[wsl]);
        assert!(left.contains(&(ip("172.16.0.0"), ip("172.26.95.255"))));
        assert!(left.contains(&(ip("172.26.112.0"), ip("172.31.255.255"))));
        assert!(left.contains(&(ip("10.0.0.0"), ip("10.255.255.255"))));
        assert!(
            !left
                .iter()
                .any(|&(first, last)| first <= ip("172.26.96.1") && ip("172.26.96.1") <= last)
        );
        // A hole at the edge, or covering a whole range, leaves no empty pieces.
        assert_eq!(without(&[(5, 9)], &[(5, 6)]), [(7, 9)]);
        assert_eq!(without(&[(5, 9)], &[(0, 20)]), []);
        assert_eq!(without(&[(5, 9)], &[(10, 20)]), [(5, 9)]);
    }

    #[test]
    fn halves_outrank_a_default_route_and_find_their_interfaces() {
        assert!(HALVES.iter().all(|(_, bits)| *bits == 1));
        assert_eq!(
            HALVES
                .iter()
                .filter(|(address, _)| address.is_ipv4())
                .count(),
            2
        );
        assert!(loopback_luid().is_ok());
        let row = route_row(loopback_luid().unwrap(), HALVES[1], DEAD_END_METRIC);
        assert_eq!(
            unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes(),
            [128, 0, 0, 0]
        );
        assert!(hyperv_subnets().is_ok());
    }

    #[test]
    fn runs_the_system_powershell() {
        assert!(
            powershell("if ($PSVersionTable.PSVersion.Major -ge 5) { exit 0 } else { exit 1 }")
                .is_ok()
        );
        assert!(powershell("exit 3").is_err());
    }

    /// Needs an elevated prompt: `cargo test -- --ignored`. Cuts the network
    /// for a moment, then lifts the lock through the release path.
    #[test]
    #[ignore]
    fn locks_and_releases_as_administrator() {
        use std::{net::TcpStream, time::Duration};
        struct Unlock;
        impl Drop for Unlock {
            fn drop(&mut self) {
                let _ = unload();
            }
        }
        let reach = || {
            TcpStream::connect_timeout(&"1.1.1.1:443".parse().unwrap(), Duration::from_secs(3))
                .is_ok()
        };
        assert!(!marked(), "the lock is already on");
        assert!(reach(), "needs a working network to begin with");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        let unlock = Unlock;
        mark().unwrap();
        apply("203.0.113.7".parse().unwrap()).unwrap();
        assert!(marked());
        let dead_end = route_row(loopback_luid().unwrap(), HALVES[0], DEAD_END_METRIC);
        let routed = unsafe { GetIpForwardEntry2(&mut dead_end.clone()) } == 0;
        let blocked = !reach();
        let loopback = TcpStream::connect_timeout(&local, Duration::from_secs(3)).is_ok();
        drop(unlock);
        assert!(routed, "the lock added no dead-end route");
        assert!(
            unsafe { GetIpForwardEntry2(&mut dead_end.clone()) } != 0,
            "releasing left a dead-end route"
        );
        assert!(blocked, "the lock let a connection out");
        assert!(loopback, "the lock closed loopback");
        assert!(!marked());
        assert!(reach(), "releasing left the network closed");
    }
}
