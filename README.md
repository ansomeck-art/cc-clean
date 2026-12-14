# Region Guard

本地地区、网络和浏览器环境检查工具。以下说明适用于当前源码。当前构建版本为 3.7.5 build 26。文中的旧版本实测数据仅供追溯，本次验收范围见 [验收记录](docs/ACCEPTANCE.md)。

全面体检先核验出口，再启动其余联网任务。勾选「主动连测 Anthropic 域名」后，只有 claude.ai 出口核验超时且没有收到 HTTP 响应时，才会再试最多两次。连续超时或没有有效的出口信息会显示「未核实」，报告保留暂定状态。主动体检完成后可在「本次环境体检」中单独复测该出口。其他检查沿用原始采样时间，出口变化时需要重新全面扫描。菜单栏同步显示本轮出口状态，复测不会执行进程操作。

体检分别显示网络类型、代理检测和综合名单状态。单独命中 [Blackbox v1](https://blackbox.ipinfo.app/) 会提示复核，无法据此认定代理或家宽。多个数据库对同一出口的时区标注不同时，页面列出各个参考值。默认关键组件首次超时且未收到 HTTP 响应时，最多再发一次相同的只读 HEAD 请求，两次结果均计入本轮报告。

## 如何理解本次报告

- **本次环境体检**显示门禁、分数与必检覆盖率。后端先返回暂定结果，网页随后提交本地浏览器的分类观测，由后端统一计算分数和门禁。缺少对照、采样超时或无法读取必检开关时，显示未核实项。已观察到的阻断、提醒仍会展示。没有有效结果时不显示分数或等级。
- **目标应用隐私核验**分别显示目标定位权限、位置读取、位置传输、原始公网 IP 对照。当前没有可归属到 Claude Desktop 的实时证据时会显示“当前无法核实”。只读检查桌面端默认配置的定位授权记录，既有允许或拒绝记录单独展示。未发现记录、读取失败、记录冲突都不能确认当前授权。本地检查页不请求坐标。网站授权只代表当前来源，测试服务所见地址也不能证明目标应用收到了该地址。
- **根据当前位置自动设置时区**与系统定位服务独立读取。确认自动时区开启按隐私规则扣 30 分，单列红色预检阻断。其余必检项均通过时为 70 分、D 级。该规则不推断应用获得坐标，也不修改开关。关闭需有明确读数。读取失败、空值和冲突不记作关闭。macOS 使用 Python 标准库 `ctypes` 调用 CoreLocation 的系统开关接口，Windows 读取服务与授权配置。当前时区和自动校时不能替代这项检查。
- **分享摘要**仅从有效的最终报告生成。包含受控的分类、规则 ID、汇总计数、严重度、覆盖率和两栏结论，排除地址、坐标、路径、窗口及扫描编号、原始说明、逐条历史。报告保存在进程内，上限 16 份。创建满 30 分钟、配置切换、已检测的唤醒或服务重启后需重新检查。提交结果不明时可重试原提交，不会再次采样。

## 联网范围

确认网络模式后，网页会启动体检。记住选择时打开页面即开始。默认后端会向 Cloudflare、GeoIP、DNS、Mullvad、IPLeak、STUN、NTP 和 Stripe、hCaptcha、Google、Apple、Datadog、Intercom 等组件发起检查。取得出口地址后可能追加归属、信誉、WHOIS、RDAP、反向 DNS 与 DNSBL 查询。网页会使用 GeoJS、ipify 和可用时的 Google / Cloudflare STUN。外部服务可以观察请求来源。

默认全面体检和后台心跳不主动请求 Claude 或 Anthropic 域名。勾选主动连测会增加目标服务、其他第三方组件及国内 IP 回显站请求。请求范围和已调度组件数见页面，调度成功不代表对端可达。后台心跳独立请求 Cloudflare，失败时可切换到 1.1.1.1 或重试。

网页列出本次各探测任务的完成、部分完成、失败、超时或跳过状态。部分任务有多次尝试，列表不包含请求正文。这里统计应用自身的探测，不代表其他应用的全部流量。

## 旧版发布与观测记录


3.5.4 将四类明确历史视图与当前扫描分开：后台服务日志、main.log 拒绝分类、旧七类日志计数及历史启动代理决策保留 WARN/FAIL 与计数、读取限制，但不扣当前扫描分；明确历史地区拒绝或封禁不会改成 PASS。普通权限拒绝、原因未明的 403 和登出不能单独确定账号根因，也不能排除 IP 策略或网络因素。Safari 正常站点、ITP、历史域名元数据为 INFO，保留计数；存在或零计数均不证明账号关联、地区风险或网络安全，不删除日志、Cookie、ITP 或历史数据。

GeoIP 一致性只比较属于同一出口地址、国家字段有效的固定来源；同址 US/CA/AU 分歧仍保留，不据此推断租赁段、支付拒绝或账号封禁。只有 DNS 与有效 HTTP trace 已证实同址且 HTTP 国家符合目标时，非受限 DNS 标签分歧才列 INFO，并提示核查 GeoIP 来源差异；这不是 DNS 安全 PASS。明确 CN/HK/MO 仍优先 FAIL。现有 HTTP 探测增加 curl 的 DNS、连接就绪、TLS 就绪、首字节和总耗时累计读数，不增加探测请求；性能提示继续依据完整请求墙钟耗时及原 1200/2500ms 阈值，不用较快的子阶段替代总耗时，也不把累计读数相加或当作 RTT。

本轮已只读核对 Claude 安装版本 7.37095.0 的签名完整性与三个既有字段来源的可解析性，并确认版本提醒；只更新 RegionGuard 自身版本基线，不代表整个客户端或账号安全。用户另行授权系统时区从 America/New_York 调整至 America/Chicago，以及仅交流电源的 `womp` / `tcpkeepalive` 从 1 改为 0；这些系统变更已在用户明确授权后完成并只读核验：系统及真实 Safari 均为 America/Chicago，浏览器 offset=360；交流电源的 `powernap`、`womp`、`tcpkeepalive` 均为 0。对应时区对齐与网络唤醒检查均为 PASS；“时区缓存刷新”仍保留本次启动后修改的 WARN，未重启 Mac。关闭相关网络唤醒可能影响睡眠期间远程连接；它们不是自动守护动作，也不改变代理或路由。

3.5.4 build 16 已部署至 `dist/RegionGuard.app`：Python 3.12 的 746 项全过，Python 3.9 运行 746 项、744 项通过、2 项可选历史加密夹具按预期跳过；8 个 CJS 脚本、原生守护冒烟、应用验签与只读 DMG 的 19 项布尔门禁全部通过，新包结果绑定实际/期望版本、构建号与镜像 SHA-256。原偏好及 `kill_policy` 逐字节未变，真实终止指令 0，没有为验收启动或终止真实 Claude。

2026-11-30 系统维护前的真实 Safari 验收为 **61 分、37 PASS、6 WARN、1 FAIL、34 INFO**；另列历史 4 项（原 WARN 2、INFO 2），当前扣分为 0。第三方 IP 信誉冲突仍为 FAIL；GeoIP 分歧、域名请求未完整核验、实际约 4 秒 HTTP 耗时、断隧道阻断未验证，以及当时尚未执行的时区/交流电源维护仍为 WARN；后两项已在后续维护中通过复验。Safari 正常元数据和已证实同址的 EDNS 标签分歧为 INFO，版本无待复核提醒。这是单次观测，不证明全部警告已解决或网络长期稳定；详细阶段计时、包摘要与操作边界见 [验收记录](docs/ACCEPTANCE.md)。

3.5.3 修复 EDNS 输入核验：缺失、空值或畸形字段保留 WARN，避免空值崩溃及空地址互相相等被误判 PASS；只按固定明确国家标记判断，mobile、telecom、unicom 等泛词不作为中国 DNS 证据。有效响应中明确 CN/HK/MO 标记优先于同址或目标国家词，仍判 FAIL；无明确国家时同址也不算国家核验通过。不回显响应地址、地理原文或原始错误。通过仅代表本次 DNS 测试，不保证全部 DNS 或 Claude 流量无泄漏。

3.5.3 当轮保持配置不变复测后，原来的两域出口未知与 EDNS 超时恢复，真实 Safari 显示 **6 WARN、0 FAIL**：约 4 秒 HTTP 耗时、信誉来源分歧、断隧道阻断未验证、两项历史日志提示和网络唤醒开启仍如实保留。当轮没有修改 Hako、DNS、路由或电源；两项支付规则变更提案仍未执行。该历史结果不能替代新版本验收，也不能证明故障永久消失。

3.5.2 明确区分主动网络探测与 Claude 当前连接。打开检查页会自动进行一次全面体检，由 RegionGuard 请求公开检测端点，不需要启动 Claude，也不使用 Claude 账号凭据；后台 Pulse 在监控开启时继续独立复核。单次连接失败、超时或无效 trace 只表示出口尚未核验，保留 WARN；只有有效 trace 已证实国家或公网出口差异才判 FAIL。HTTP 可达但未提供 trace 为 INFO。该修正只涉及全面体检诊断，不改变独立网络与进程保护策略。

3.5.1 修正警告的证据归属：代理与机房分别列明各库结果，Business 类型、同国时区差异与未获得 PTR 不单独推断机房或滥用。日志分类保留历史窗口含义，未读到、陈旧与范围受限均明确说明；保留实际错误提示。HTTP 耗时不作 RTT 或中转层数推断；物理备用路由、网络唤醒和未验证的系统级断隧道阻断继续如实报告。DNS 断流提示仅输出计数。

3.5.0 新增后台持续连接观察：独立线程随后台监控启动和停止，不依赖网页或全面扫描。原生读取默认约 500ms，限定 PID 的 lsof 回退有效周期至少 2000ms，界面约每 1 秒显示缓存。两组分别报告当前 socket/匹配/未知、最近样本增量和本次监控历史累计；入站证据、控制器 DIRECT 选择与真实目的 IP 的内核路由分别显示。只有已确认的公网目的路由绕过 TUN 正向事件可交由既有身份保护处理；普通未知与 DIRECT 本身不触发。短连接、已结束连接和采样间隙仍可能读不到，不检查上传正文。

3.4.0（2026-11-27）退役软件内 HTTPS 正文解密。页面移除准备服务、证书信任和经筛选启动入口，产品接口拒绝重新启用；不检查上传正文，不安装或移除已有证书，不修改系统代理或 Claude 启动参数。Claude 可按正常方式打开。历史计数仅供历史参考，不代表当前接入、PID 归属或全流量覆盖。已有证书信任不会因退役自动消失，完整说明见 [HTTPS 退役与只读观察说明](docs/TELEMETRY_FILTER.md)。

八组文件来源继续列出：Sentry 文化与地区、Sentry 离线队列、应用配置、Electron 偏好、桌面/MCP 配置、Cookie 存储、安装与设备标识、Claude 日志码。其中可检查地区字段的来源为 Sentry scope、应用配置和 Electron 偏好；队列、桌面/MCP、Cookie、标识仅观察元数据，日志只显示固定分类计数。缺字段为黄色待观察，不能解释为所有地区信号已安全。完整清单见 [进程保护说明](docs/PROTECTION.md)。

已观察到的明确中国大陆字段风险连同固定来源保留至守护线程处理。已确认的文件 CN 风险或连接绕行事件处理/解除后需要新的公网复核；普通未知、核验中或陈旧恢复不因此触发强退。日志中的服务地区拒绝、权限拒绝、IP 限制、验证挑战、封禁、超时及原因未明的 403 分开显示，仅作排查提示。客户端版本变化轻提醒，不因更新强退。仅有中文语言、英文设备名、Cookie 写入或零错误计数都不证明实际所在地或服务资格。

后台公网 Pulse 周期或全面扫描取得合法版本缓存后，版本变化提醒可由用户点击“已复核版本变化”确认，仅更新 RegionGuard 自身基线；后台确认成功才撤下对应提醒，旧版本确认不能清除新版本提醒，也不影响保护判定。

3.1.1 修正诊断误报，并增加「支付接口 VPN / 代理实时分流」：在本次扫描期间通过当前用户的 Hako 本地 Unix socket，只读核对 Stripe JS、API 与 Radar 新连接使用的传输类型。HTTP 可达与代理接管分别报告；未捕获路由不算通过。报告不会输出节点名、服务器地址、连接标识或其他应用的访问记录。

Hako 的原生 Packet Tunnel 不以 Mihomo YAML 的 `auto-route` / `strict-route` 字段判断。正常安装标识、无组织绑定的 CLF 缓存、普通 Sentry 状态、输入法/语言资源、Safari 正常站点/ITP/历史元数据和定位权限 `prompt` 作为 INFO；实际错误、敏感权限已授权和其他浏览器检查分别报告，读取受限明确未获验证。没有提供 Cloudflare trace 的 HTTP 响应不能证明出口一致。

旧版 `statsig.anthropic.com` 不再作为支付必达项；失败时额外查公共 DNS，只有 NXDOMAIN 才标注为旧域名不可解析，DNS 未确认仍保留警告。当前核心与桌面网络域名参见 [Anthropic 官方网络要求](https://code.claude.com/docs/en/network-config#network-access-requirements)。IP 信誉、真实高延迟、网络唤醒和未验证的系统级断隧道阻断继续如实报告；历史日志单列保留，不重复当作当前故障扣分，也不通过清理数据消除证据。

## macOS 启动

打开 RegionGuard.app 默认进入独立窗口的「权限中心」。系统定位服务与自动时区单独显示，程序不会请求坐标或修改设置。「检查读取状态」仅尝试打开 Safari、Safari 网站数据与 Orion 目录，不枚举目录内容。未发现目录、部分可读、读取被拒和未核实分别显示。目录可打开并不保证每个文件都可读，具体结果以预览为准。

「全面体检」与「本机清理」在同一窗口内通过 WebKit 显示。内置视图使用临时网站存储，浏览器采样只代表该视图。直接进入清理页不会启动全面体检或自动预览。部分数据被拒读时，请先在权限中心核对，再返回刷新清单。桌面版仍受 macOS 的隐私权限限制，程序不会自动获得额外权限。

```bash
./start.sh                    # CLI，默认端口 8765
./start.sh 8899               # 指定端口
python3 server.py --open      # CLI 并打开真实浏览器
./start.sh --tray             # 桌面窗口与菜单栏，需 PyObjC 和 Xcode 命令行工具
./start.sh --tray --silent    # 仅后台菜单栏，不主动打开窗口
```

关闭窗口后，菜单栏与后台监控保持原状态。再次启动会唤回已有窗口。端口占用时尝试 8766–8799，再请求内核分配；实际 URL 以终端或运行状态为准。使用「退出 Region Guard」正常关闭；CLI 使用 Ctrl+C。

菜单栏显示后台守护状态。网页的单次环境体检有独立的时间和结论。两端的“本次运行后台监控”只控制本次启停。“下次启动菜单栏时自动监控”单独保存。清空心跳记录需写盘成功，随后重新读取当前记录，保留偏好和独立的守护事件。

macOS 未指定策略时默认仅告警，不强退。开启本地守护与选择策略是两个独立操作。需要核对实际生效策略时，以运行中的后台状态为准。既有强退选项可能造成未保存内容丢失，应用不会自动重开。调整通知开关只影响通知。

升级应用时先正常退出旧 RegionGuard，再打开新应用；运行中的旧实例不会因替换磁盘文件自动热升级。

## 构建独立应用

独立应用构建需要 macOS、Python 3.12+、Node.js 及提供 clang/macOS SDK 的 Xcode 或 Command Line Tools。脚本在项目内编译只读连接库和创建构建虚拟环境，打包后无需另装 Python 或编译器。当前应用不打包 mitmproxy、旧 worker、证书操作模块或筛选策略资源；现有标准库扫描 CLI 保持 Python 3.9+ 兼容。

```bash
./build-macos-app.sh
# 如构建 Python 和所有依赖同时包含两种架构，可生成 Universal 2：
REGIONGUARD_BUILD_ARCH=universal2 ./build-macos-app.sh
```

产物：

- `dist/RegionGuard.app`：无终端窗口、无 Dock 图标的 AppKit Agent。
- `dist/RegionGuard-macOS.dmg`：包含应用与 Applications 拖拽链接。
- `dist/RegionGuard-macOS.dmg.sha256`：镜像摘要。

构建依次运行全部 Python/Node 单测、语法检查、隔离的真实 AppKit 冒烟测试，以及仅终止自有测试子进程的快速保护冒烟测试，再打包、Ad-hoc 签名、严格验签和生成镜像。无图形会话的 CI 可显式设置 `REGIONGUARD_SKIP_UI_SMOKE=1`，此时不能声称已完成 UI/实际信号验收。默认构建当前架构；Ad-hoc 签名不等同于 Apple Developer 公证。

两个平台在构建时嵌入 build-info.json。成功生成的 DMG 和 EXE 旁有 .build.json 和 .sha256 文件。构建记录包含版本、构建号、提交、工作区状态、平台、架构和时间。使用 python3 build_info.py verify macos dist 检查干净源码和本地镜像是否匹配，Windows 的目标名为 windows。此步骤不验证签名，工作区有未提交改动时不能当作干净发布。

## 一键清理环境

网页版顶部「一键清理环境」会打开预览。首次网络模式弹窗和菜单栏也提供入口，可直接打开面板并点击「预览可清理项」，无需先进行联网体检。日常体检与后台监控不启动清理。展开「检查范围」可以选择是否查看浏览器、CLI 和钥匙串。默认只选可处理的缓存，有缓存可直接点「核对清单」，不必勾选下方的其他类别或退出应用。无默认缓存时，如有其他可选类别会自动展开，是否选择由用户决定。涉及个人资料、登录状态、偏好和启动项的操作需要逐类授权。核对页列出选中项目、影响和退出授权，点击「确认清理所选项」才会执行。个人技能、项目记忆、未知文件和无法安全分离的目录会保留。

确认有效期为 5 分钟。调整范围、刷新、取消后需要重新核对清单。只有另行勾选时才会请求关联应用正常退出，请先保存工作。清理功能不会强制结束应用或系统服务。进程占用或无法核实时跳过相应写入。已执行的变更可能无法恢复，停止后续操作不会撤销之前的操作。

Safari ITP 防追踪库在预览及执行前分别检查 Safari 进程、数据库及配套文件。其他应用正在使用 WebKit 时，未被占用的 Safari ITP 库仍可按确认清单处理。若 Safari 退出时改写了清单中的文件，请在退出后重新预览。数据库仍被占用或状态无法核实时会跳过该项，无需手动终止系统服务。

清理后按复检结果显示完成、保留、失败、跳过和未核实的范围。服务重启或无法确认执行结果时请先预览复核，不要直接重试。以下日常检测的只读说明不包含用户主动确认的本机数据管理操作。

## 检测、进程保护与隐私边界

- 常规体检和网络读取保持只读；不删除用户文件/缓存，不写系统 plist、注册表、hosts 或防火墙规则，不解包或修改 Claude 客户端。HTTPS 解密已退役，不提供启用或证书操作入口，也不自动卸载历史证书信任。
- macOS 进程保护是用户明确授权的例外：只对路径、Bundle ID、UID、PID 和启动时间确认的 Claude Desktop 主程序/Helper 发送单 PID `SIGKILL`，不使用宽泛的进程名批量终止，不提权、不改权限。Helper 包含两处标准 Claude.app 根目录内精确的 `Contents/Frameworks/Electron Framework.framework/Versions/A/Helpers/chrome_crashpad_handler`；其他浏览器同名进程、其他应用、外部 Claude Code CLI、全局 node/ssh 不属于范围。
- 只读配置解析仅保留白名单状态，不输出密码、Token、Cookie、节点或账号标识原文；数据库审计仅查询域名元数据。多源文件守护只输出固定来源/字段类型、状态、分类码计数和数值证据；Cookie、安装标识、MCP 与队列来源仅观察文件元数据。当前版本不解密 HTTPS，不检查上传正文；只读连接来源与服务响应分类不能证明全部流量已覆盖。
- 日常只读体检将 SQLite 数据库及 WAL/SHM 复制到自己的临时目录，再以只读模式查询；源数据库不写入。权限拒绝、数据库变化或扫描受限不算通过。
- Safari 只扫描固定沙箱子路径和 Default/Custom Profiles；不会盲目枚举 Containers、Group Containers 或废纸篓。TCC 拒绝明确显示未读取，用户可自行授予完全磁盘访问权限或在 Safari 内核对。
- 常规系统优化仅以报告/可审阅说明呈现；本轮另行授权的时区与交流电源维护已完成并核验，不由守护自动修改。方案中的自动写入 LaunchAgent 与核心只读约束冲突，因此菜单栏只显示自启状态，并提供系统「登录项与扩展」的手动配置说明。
- 日常监测持久写入仅包含 RegionGuard 自己的运行状态、偏好、最近 500 条 Pulse 和最近 100 条保护事件；`protection-events.jsonl` 记录状态和强退指令统计，不保存敏感原文。打包构建与临时快照只清理自身生成的文件。退出只移除自己的运行标记，不移除实例锁 inode。

macOS 运行数据位于 `~/Library/Application Support/RegionGuard/`（目录 0700，文件 0600），始终位于 `.app`/镜像外。Windows 使用 `%LOCALAPPDATA%\RegionGuard`；其他平台使用 `~/.local/share/region-guard`。无法创建时回退私有临时目录。

## 检测范围

- 多库 GeoIP、WHOIS/RDAP/BGP、信誉与出口一致性；Cloudflare 域名矩阵含 assets/downloads，DNS 核验覆盖 bridge/config/pivot/Datadog。
- macOS：AppleLanguages 完整栈、时区、启动项、主机名语言状态、输入法、无线国家码、电源唤醒、DNS、证书信任参考和硬件标识隐私边界。
- 全面体检交叉核对内核 `scutil --nwi` 首选接口与默认/分裂路由，提示物理国内 IPv6、系统代理 ExceptionsList 风险。快速保护通过进程内 `sysctl`/`getifaddrs` 读取相关路由和接口，并只接收 PF_ROUTE 事件；不以每 100ms 启动 curl/ifconfig/netstat 的方式检测。公网探测 curl 禁用 curlrc 并移除代理环境变量。
- 后台连接观察：仅对已验证 Claude 主程序/Helper 的当前已建立 TCP、有对端 UDP 与 Hako 记录做只读关联，独立线程不制造测试流量。逐真实公网目的 IP 读取内核路由，区分 TUN、物理绕行、阻断、本地与未知；DIRECT 只是控制器选择，不等于物理直连或中国出口。未知、停止、API 断联/超时、陈旧撤销当前证明，历史仅供历史参考。
- 本地多源文件守护：独立线程在八组固定来源中分别检查白名单地区字段、仅元数据或固定日志码，使用文件事件加周期检查；未知、过期、缺失分别报告。有界的文件数/字节/截断范围会明确标记。队列正文、内存 EventLogging、上传正文和其他未列来源不在地区字段核验范围内。
- Stash/Hako、Clash Verge Rev、Mihomo/Clash Party、FlClash、Nyanpasu、ClashX/Mihomo、Surge、Sing-box 配置发现；只检查 DNS、TUN、严格路由和风险规则。修改时间不代表配置正在生效。
- Claude v6：版本/Rosetta、ant-device-registry/key-generation/key-read、ant-did、bridge-state、Sentry、CLF 绑定状态与日志分类计数；每文件最多尾部 4MB，每行至多计入一个类别。
- Safari/Orion 的 WebKit/ITP；Chromium 家族的 WAL、Cookie 主机列、DIPS、IndexedDB、国内 DoH、代理扩展；Firefox/Zen 的站点目录、Cookie 主机列和 TRR/语言设置。
- 真实浏览器检查出口、WebRTC、语言/Intl、默认语音、字体与图形 API。Canvas/Audio 两次样本只作为信息证据，浏览器内置隐私加噪不会因此被判高危。

检查结果是环境观测和排查线索；本地评分不能预测第三方服务的账号或准入决定。后端观测不等同于真实浏览器结果。100ms 是本地接口与受检文件的检查配置周期，受系统调度、文件变化、采样和终止调用耗时影响，不是响应硬上限或公网国家/IP 的 100ms 判定承诺，也不能保证首次异常请求或已排队的数据包一定被阻止。

## 本地 API

仅监听 loopback；Host 必须为本地地址且端口匹配。Origin 如存在须与请求同源，跨站 Fetch 被拒绝；所有 POST 必须携带 `X-Region-Guard: 1`。同一目标的并发扫描合并为一次执行。

- `GET /api/privacy/status` 只读返回系统开关及桌面端静态授权记录的分类，不发起扫描或定位请求。
- GET /api/scan 使用与偏好一致的目标，需提供 X-Scan-Schema 和 X-Scan-Rules。网页附带 X-Scan-Window 和 X-Scan-Revision。仅返回待合成的本机结果。
- POST /api/scan/evaluate 合并网页观测。POST /api/scan/export 只接受当前报告的身份和版本字段。两者沿用本地请求校验。冲突、过期和版本不兼容均需重新扫描。GET /api/pulse 仍为独立心跳。
- `GET /api/monitor/status`、`POST /api/monitor/start`、`POST /api/monitor/stop`
- 数据管理使用 `POST /api/cleanup/preview`、`execute`、`status` 和 `cancel` 四个同前缀接口。旧页面需要刷新。确认与结果仅在本次服务进程内短时保留。
- `GET /api/history`、`POST /api/history/clear`（提交读取时返回的 `history_cursor`，仅清空确认范围内的心跳记录，保留后续新增记录）
- GET/POST /api/prefs 包含目标、网络模式、监控周期、下次自动监控、通知、守护开关和策略。运行入口、扫描修订号、请求计划为只读字段，不写入偏好文件。
- `GET /api/monitor/status` 的 `traffic` 返回后台连接观察状态、实际周期、新鲜阈值、两组当前证据及本次监控历史累计；`all_traffic_covered` 固定为 false。`action_reason_codes` 的绕行码只表示已观察待处理事件，独立于当前样本，不能冒充当下新鲜证明。暂停保留历史，下次启动重置。
- `GET /api/monitor/status` 的 `protection` 返回本地保护状态、采样耗时、失败原因和强退指令累计。统计中的成功次数表示已成功发出强退信号，不保证该进程在信号返回瞬间已完全消失。
- `protection.telemetry` 返回文件观察汇总、固定八组 `sources`、锁存的 `risk_source_ids`、`field_types`、原因码、观察年龄/耗时、检查次数和事件序号；`telemetry_backend_available` 表示观察后端是否可用。每组分列 `mode`、变化次数、文件数/总大小、`limited` 和可选固定 `diagnostics`，不包含路径或原值。旧后台缺少来源状态时显示尚未验证。
- `GET /api/telemetry/status` 只读返回退役状态；历史或兼容计数不作为当前流量证据。原 `start`、`trust`、`launch` 产品接口拒绝启用；保留 `stop` 仅供清理，页面没有操作按钮。
- 扫描项 `service_response_diagnostics`、`claude_traffic_coverage`、`client_version_review` 分别显示服务响应分类、只读连接来源与版本复核提示。TUN / Global 和已观察连接不能证明所有组件必无直连。

首次启动默认目标 US，公网复核 30 秒，本地检测 100ms。菜单栏默认自动监控并启用通知。macOS 默认开启本地守护，策略为仅告警。已有偏好文件缺失或无效的自动监控、通知、守护字段均按关闭处理。只有监控运行时才执行保护，其他平台不启用自动终止。通知采用边缘触发与 300 秒同异常抑制，静音和通知失败不阻塞保护动作。正文使用独立 argv 传递给 osascript，失败时尝试原生通知；实际展示受系统通知权限/专注模式控制。

偏好或心跳历史损坏时，页面提示加载情况。第一次重新写入前会在原目录保留 `.recovery-*.bak` 原始副本。清空心跳记录不会删除恢复副本，副本可能含历史地址等个人信息，请勿分享。读取失败时阻止覆盖。未知偏好字段只保留在磁盘。

## 测试与验收

Python 使用 tests/run_unit_tests.py 自动发现 test_*.py。Node 按 test_*.cjs 遍历，涉及 Python 的页面夹具可通过 REGIONGUARD_TEST_PYTHON 指定解释器。macOS 构建使用 Python 3.12 或更新版本创建 .venv-filter。下方原生冒烟命令要求已有对应构建环境和产物，独立于离线测试。

```bash
python3 tests/run_unit_tests.py
for test_file in tests/test_*.cjs; do node "$test_file" || exit 1; done
python3 -m py_compile server.py privacy_evidence.py probe_results.py scan_report.py cleanup_policy.py claude_cleaner.py build_info.py mac_platform.py win_platform.py tray_app.py audit_common.py protection.py mac_guard.py
node --check static/app.js
# 需要已安装 Chrome 或 Chromium，网络响应使用样本
python3 tests/smoke_browser.py
.venv-filter/bin/python tests/smoke_macos_ui.py
.venv-filter/bin/python tests/smoke_desktop_window.py
.venv-filter/bin/python tests/smoke_fast_protection.py
.venv-filter/bin/python tests/smoke_entrypoint.py
.venv-filter/bin/python tests/smoke_packaged_macos.py --expected-version 3.7.5 --expected-build 26
```

单测使用临时目录、模拟系统命令/信号与 loopback HTTP，不请求外网、不改系统。快速保护冒烟测试读取真实内核并对故障状态做逻辑注入，只向其自己创建的可丢弃子进程发送实际终止信号，不终止真实 Claude、不改变网络。结果写入 `build/fast-protection-smoke.json`。Shell/真实包冒烟使用自身隔离状态目录，不改动用户正在运行的旧实例或偏好；会运行所构建的应用和真实浏览器，不切断系统网络。历史和本轮验收范围见 [验收记录](docs/ACCEPTANCE.md)。

## Windows 保持兼容

```powershell
.\start.bat
.\start.ps1 -Port 8899
py -3 server.py --host 127.0.0.1 --port 8765 --open
.\build-windows-exe.ps1
python -B tests/smoke_packaged_windows.py
```

Windows 验收需使用干净提交和与构建一致的 Python 环境。`tests/smoke_packaged_windows.py` 比对 EXE 内嵌信息、源码页面资源和开关读数，使用临时目录及随机本地端口，结束后检查监听已关闭。`.github/workflows/windows-verify.yml` 在 Windows 运行器执行定向测试及以上构建和验收。仅有脚本不能证明 Windows 已通过。

`win_platform.py`、`RegionGuard.spec` 和 Windows 启动/打包脚本保留；本轮自动强退仅在 macOS 提供，Windows 保持只读监测。共享解析器、Sentry 状态和日志计数同步修复；Windows 托盘为可选后续能力（需要 pystray/Pillow），现有 CLI/EXE 不依赖 AppKit。

原生 API 参考：[Apple 唤醒通知](https://developer.apple.com/documentation/AppKit/NSWorkspace/didWakeNotification)、[Accessory 模式](https://developer.apple.com/documentation/appkit/nsapplication/activationpolicy-swift.enum/accessory)、[PyObjC 安装](https://pyobjc.readthedocs.io/en/latest/install.html)。
