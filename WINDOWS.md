# 给 Windows 接手的 agent

> **自清理：Windows 版完成并推到 `main` 时，在同一次提交里删掉本文件。**

macOS 版的 Claude 模式已经做好。你的任务是在 Windows 上做出同样的效果。除锁和权限外，代码基本能复用，不要重写，也不要动 Mihomo 内核。

下面的 Windows 方案还没有在 Windows 上试过，以实测为准。

## 要达到的效果

1. 一键开启：TUN、全局、固定节点、防火墙锁同时打开，只弹一次 UAC。
2. 锁开着时，物理网卡只能连固定节点、DHCP 和局域网。**VPN 断了就断网，不能漏出真实 IP。**
3. 杀掉 HopLine 窗口，VPN 和锁照常运行。
4. 关闭前要求 Claude 已退出，并通过系统的管理员验证。不自己做密码。
5. 锁开着时，普通权限改不了 HopLine 的程序文件。
6. 没有自动更新，内核随安装包走，版本和 SHA-256 固定在 `scripts/upstream.json`。不要把更新功能加回来。

## 先看这些代码

| 位置 | 内容 |
| --- | --- |
| `src/guard.rs` | 锁的全部实现，目前只有 macOS。**主要改这里** |
| `src/engine.rs` 的 `run_worker` | 管理员进程。锁着时不理会窗口退出，直到解锁或被新进程接手 |
| `src/engine.rs` 的 `release_guard` | 走系统授权运行 `--release-guard` 来解锁 |
| `src/engine.rs` 的 `elevated`（Windows） | 用 `ShellExecuteW` 提权，返回 `None`。`release_guard` 会把 `None` 当成不支持，**必须改** |
| `src/ui.rs` | 界面。搜 `target_os = "macos"`，把 Claude 模式的几处放开给 Windows |

## 对照表

| macOS 的做法 | Windows 建议 |
| --- | --- |
| pf 规则 | WFP（`FwpmEngineOpen0` 等）。不要用 `netsh` 或 `New-NetFirewallRule`，它们的拦截规则优先于放行规则，写不出“只放行这几个” |
| `/var/run` 里的标记，重启即清 | `HKLM\SOFTWARE\HopLine` 下的易失键（`REG_OPTION_VOLATILE`），只有管理员能写 |
| `kill(pid, 0)` 查进程是否活着 | `OpenProcess`，返回“拒绝访问”也算活着 |
| root 进程，普通用户杀不掉 | UAC 提权后的高完整性进程。若实测仍能被普通权限杀掉，改用 LocalSystem 服务 |
| `osascript` 弹密码框 | `ShellExecuteExW` 加 `runas` 和 `SEE_MASK_NOCLOSEPROCESS`，拿到句柄才能等它结束 |
| `chflags schg` 锁住程序文件 | 装进 `Program Files`。现在是解压即用，普通权限能替换 exe，下次提权就会以管理员身份运行被换掉的程序 |
| `ps` 找 Claude | `CreateToolhelp32Snapshot` 找 `claude.exe`。命令行版可能跑在 `node.exe` 里，要看命令行参数 |

## 容易踩的坑

- **WFP 不要用 `FWPM_SESSION_FLAG_DYNAMIC`。** 那样进程一死规则就消失，锁等于没有。用非动态、非持久的规则：进程死了还在，重启才清。
- **IPv4 和 IPv6 都要锁**：`FWPM_LAYER_ALE_AUTH_CONNECT_V4` 和 `_V6`。目前的 TUN 只接管 IPv4，所以 IPv6 要在物理网卡上拦住。
- **规则顺序**：放行回环、TUN 网卡和节点 IP → 放行 DHCP → 拦 53 和 853 → 放行局域网 → 拦其余全部。先拦 DNS 再放行局域网，否则 DNS 会经路由器漏出去。
- **先上锁再启动 Mihomo**，中间不能有空档。TUN 网卡建好后才有 LUID，届时再补放行规则；重载配置后 LUID 可能变，要重新取。
- **WSL2 和虚拟机可能绕过 ALE 层。** Claude 的部分功能跑在虚拟机里，必须从里面实测，需要时加 `FWPM_LAYER_IPFORWARD_V4` 和 `_V6` 或 Hyper-V 防火墙规则。
- **UAC 默认只点“是”，不要密码。** 想要密码得改系统策略 `ConsentPromptBehaviorAdmin`，这会影响整台电脑，先问用户。
- **不要同时开两个 HopLine。** 做 macOS 版时开过一份预览，把用户的网弄断了。

## 验收

先不开锁测一遍作为对照，确认这些办法真的能查到真实 IP，再开锁重测。**所在网络的出口 IP 不能和节点出口相同**，否则测了也看不出差别。真实 IP 不要写进对话、日志或提交，只写“查到”或“没查到”。

- [x] 绑定物理网卡访问网页、发 STUN、查 DNS、ping，全部失败
- [ ] 在 WSL2 和虚拟机里重复上一条：**没过**。默认出口是节点，但 WSL2 仍能连路由器 DNS；TUN 断开后 WSL2 直接用真实 IP 连出去
- [x] 正常上网的出口是固定节点（IPv6 没法测：测试网络没有原生 IPv6）
- [x] `taskkill /F` 杀掉 HopLine 窗口，VPN 不断
- [x] 普通权限杀不掉提权进程和 `mihomo.exe`，也改不了程序文件
- [x] 让 TUN 断开，立刻断网且不漏（Windows 本机；WSL2 见上）
- [x] Claude 开着时不能关闭（提权后拒绝解锁，锁还在）；取消 UAC 没测到：测试机 UAC 设成管理员不提示
- [ ] macOS 和 Linux 的测试仍然通过：看 `hopline-windows` 分支的 CI

### 还没解决：WSL2 和虚拟机

WSL2（NAT 模式）和 Hyper-V 虚拟机（包括 Claude 桌面版 Cowork 的虚拟机）经 HNS/VFP 和 WinNAT 联网，Windows 筛选平台的各层都看不到这些包：ALE、IPFORWARD、OUTBOUND/INBOUND_IPPACKET、OUTBOUND_TRANSPORT、vSwitch 的 INGRESS/EGRESS 层都试过，挡不住。Hyper-V 防火墙只登记了 WSL，没有 Cowork 的虚拟机。

可以接着试的方向：用 Hyper-V 防火墙（`New-NetFirewallHyperVRule`）给 WSL 加规则；把 WinNAT 的出口或路由改到 TUN；或者开锁时直接停掉 WSL 和这些虚拟机，并在它们运行时拒绝开锁。这项过了之前，Windows 版不合进 `main`。

## 提交

- 先推到 `hopline-*` 分支，六个平台的构建都通过后再合进 `main`。
- 提交信息里不要署 agent 的名字，也不要加 Co-Authored-By。
- 仓库是公开的。节点链接、UUID、IP 和用户信息都不要提交。
- 发布新版本（打 `v*` 标签）前先问用户。
