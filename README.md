# iptv-provision

从本户已授权机顶盒的一次鉴权流量中读取用户资料，并在本地恢复 8 位业务密钥，最终生成包含十一项资料的 `user.conf`。它同时提取这台设备的机顶盒型号和完整 User-Agent，避免程序套用别的机型。当前按“8 个十进制数字组成的业务密钥”实现。适用于 macOS、Linux 和 Windows；实时抓包前会自动列出本机网卡并让操作者选择。

本工具只生成配置文件，不启动、修改或重启网关服务。

用本工具只有一条路：先按“环境准备”接好端口镜像，再按“快速开始”启动程序，工具会直接监听镜像网卡上的 `auth.jsp` 请求并生成 `user.conf`，不用打开 Wireshark，也不用保存抓包文件。文末的“传统抓包”只用于在 Wireshark 里手动检索关键词，不接入本工具。

**Windows 用户**可以直接双击 `setup-windows-capture.cmd`：脚本会准备 Python/pycryptodome、检查 Wireshark/Npcap、自动识别接镜像口的以太网卡并启动抓包。详见下面“环境准备 → 3. Windows 一键准备”。

## 环境准备

### 1. 硬件接线：先让本机网卡看到机顶盒的流量

机顶盒直接连光猫，它的流量默认只有光猫和它自己看得到。要让抓包电脑看到，必须做**端口镜像**（把机顶盒那个口的数据复制一份到你电脑）。三种可行方案，任选其一：

**方案 A：光猫端口镜像（如果是运营商送的光猫，基本无法用这种方式）**

很多华为光猫支持在 Web 后台或 CLI 里设置端口镜像。以华为光猫为例，CLI（telnet/SSH 进光猫，`WAP>` 下先 `su`）：

```text
set ethportmirror sourceport 2 destport 1 mirrordata 2 enable 1
```

含义：把 **源口=LAN2（机顶盒）** 的所有流量镜像到 **目标口=LAN1（抓包电脑）**。机顶盒仍按原来的方式插在 LAN2，抓包电脑插 LAN1。抓完记得关：

```text
set ethportmirror sourceport 2 destport 1 mirrordata 2 enable 0
```

> 注意：部分光猫固件这些命令返回 `rc=0` 但实际不出流量，**必须以 LAN1 上确实抓得到流量为准**。不同型号命令名可能是 `set portmirror` 或 `set ethportmirror`。

**方案 B：交换机端口镜像（SPAN）**

买一台支持“端口镜像 / 端口监控”的千兆交换机：

- 机顶盒接交换机 1 口（镜像源），电脑接交换机 2 口（监控口），光猫接交换机其余的口；
- 进交换机管理页，把 1 口设为“镜像源”、2 口设为“监控口”；
- 电脑在 2 口上抓包即可。

**方案 C：网络抓包器 / 硬件 TAP**

最土但最稳：用一台老式“网络抓包器”（不是交换机），把它的两个通信口分别接机顶盒和光猫，镜像口接抓包电脑的网卡，直接抓即可。并夕夕就有卖，十几块一个，关键词“iptv抓包”。

> **拓扑示意（抓包器方案）**：
>
> ```text
> 机顶盒 ── 通信口1 ── [抓包器] ── 通信口2 ── 光猫 LAN2
>                          │
>                        镜像口
>                          │
>                       抓包电脑
> ```

**TAP 的镜像口是分方向的。** 常见带两个镜像口的 TAP，一个镜像口只导出“机顶盒 → 平台”的上行，另一个只导出“平台 → 机顶盒”的下行（以实际抓到的帧为准）：

- **机顶盒一侧的镜像口**：能抓到 `GET .../getencrypttoken.jsp`、`POST .../auth.jsp` 等机顶盒发出的请求。**`iptv-provision.py` 只需要这一侧**，抓到这一侧就够了。
- **服务器 / 光猫一侧的镜像口**：只看到平台返回给机顶盒的响应（`200`、`Set-Cookie: JSESSIONID` 等）。这里没有 `auth.jsp` 请求，也没有 `Authenticator`，`iptv-provision.py` 用不了；如果抓了半天发现只有 `ip.dst == 机顶盒 IP` 的帧、没有 `ip.src == 机顶盒 IP` 的帧，就是接在了这一侧。
- 把 TAP 的两个**通信口**对调、而镜像线仍插在原来那个镜像口上，镜像方向也会跟着反过来：本来能抓到 `auth.jsp` 请求的口会变成只能抓到响应，于是又抓不到了。这不是脚本、网卡或驱动的问题，保持接在能看到“机顶盒发出请求”的那个镜像口即可。
- 想要 Wireshark **同时看请求和响应**，需要把两个镜像口都接出来（通常要两张网卡，例如用 `mergecap` 合并），或换用支持双向镜像的 SPAN/TAP。只跑 `iptv-provision.py` 不需要双向，**一个上行镜像口就够**，不要为了“双向”把镜像线换到只有响应的服务器侧口。

接好后记住两点：

- 抓包电脑接的是**镜像口 / 监控口**，下一步选择网卡时选它，不是 Wi-Fi，也不是平时上网的网卡。
- 镜像方向要包含机顶盒发往 EPG 的出向流量。接完最好确认镜像口上确实有流量，再开始下面的步骤；抓完立刻把镜像关掉。

### 2. 软件：Python 和抓包工具

- Python 3.10 或更高版本。
- Python 依赖：`pycryptodome`。

```sh
# macOS / Linux
python3 -m pip install -r requirements.txt

# Windows
py -3 -m pip install -r requirements.txt
```

抓包依赖：

| 系统      | 抓包方式                              | 说明                                       |
| ------- | --------------------------------- | ---------------------------------------- |
| macOS   | `tcpdump`                         | 系统自带。抓包需要管理员权限，本工具会调用 `sudo` 并在终端提示输入密码。 |
| Linux   | `tcpdump`，或 Wireshark 的 `dumpcap` | 抓包需要 root 权限；本工具会调用 `sudo`。              |
| Windows | Wireshark 的 `dumpcap` + Npcap     | 需要安装 Wireshark（安装时启用 Npcap）。实时抓包需要管理员权限。 |

不需要安装 Wireshark 的图形界面也可以，只要 `dumpcap.exe` 和 Npcap 驱动存在。`--pcap` 读取已有抓包文件时不需要实时抓包权限。

### 3. Windows 一键准备（推荐）

Windows 10/11 可以直接双击仓库根目录的 `setup-windows-capture.cmd`（它调用同目录的 `setup-windows-capture.ps1`），不用手工执行 pip。脚本会：

1. 查找 Python 3.10+；没有就安装 Python 3.12.10（仅当前用户，下载后校验 SHA-256 和数字签名），再确认 `pycryptodome` 可用；
2. 检查 Wireshark 的 `dumpcap.exe` 和 Npcap 驱动服务；未找到 Wireshark 时会下载官方安装包并打开安装向导，请保留向导里的 **Npcap** 勾选（免费版 Npcap 不支持静默安装，这一步必须手动确认）；
3. 枚举已启用的物理以太网网卡（包括暂时断开的），自动选择**没有默认网关**的那张作为镜像网卡；
4. 打开管理员窗口，以该网卡启动实时抓包；结束后管理员窗口会停住，方便看结果或报错。

在 cmd 或 PowerShell 中也可以带参数运行：

```bat
rem 只构建/检查环境并显示将使用的镜像网卡，不启动抓包
setup-windows-capture.cmd -PrepareOnly

rem 明确指定镜像网卡（网卡名称，或 dumpcap -D 的设备路径）
setup-windows-capture.cmd -Interface "以太网"

rem 其余参数交给 iptv-provision.py
setup-windows-capture.cmd -UserId 100000000001 -Timeout 0 -OutDir D:\iptv-config
```

- 镜像口在 Windows 里常常是 `169.254.x.x`（APIPA 自动私有地址）或没有 IPv4，也没有默认网关，这是正常的，不是网络故障。**不要选能上网、有默认网关的那张网卡**。
- 机顶盒关机时，不少镜像器/交换机会让镜像口链路断开（`Get-NetAdapter` 显示 `Disconnected`、0 Mbps）。这是正常的：脚本仍会选定这个没有默认网关的口并先开始监听，等机顶盒开机后链路和流量会自动回来，**不要改选能上网的 `onelink`**。
- 可用 `setup-windows-capture.cmd -PrepareOnly` 看脚本识别到了哪张网卡。自动选择不对时，用 `-Interface` 填 `Get-NetAdapter` 里的网卡名（例如“以太网”），或填 `dumpcap -D` 的 `\Device\NPF_...` 设备路径；也支持 `-Interface "\Device\NPF_Loopback"` 做回环验证。
- 实时抓包需要管理员权限：脚本会打开新的管理员窗口，弹出 UAC 时选“是”。`-PrepareOnly` 本身不需要管理员，只有在安装 Wireshark 时才会弹 UAC。
- 其它参数：`-Epg IP:端口`、`-Timeout 秒`、`-OutDir 目录`、`-Replace`，含义与 `iptv-provision.py` 的对应参数一致（PowerShell 参数用单横线）；`-NoPause` 让管理员窗口在抓包结束后自动关闭。
- 环境装好后仍可双击 `iptv-provision.cmd` 走原来的交互流程；如果 Python 尚未安装，它会提示先运行一键脚本。

## 快速开始

整个过程是：**接好镜像 → 启动程序 → 选镜像网卡 → 确认输出目录 → 让机顶盒断电重启 → 得到 `user.conf`**。

### 第 1 步：接好镜像（硬件）

按上面“环境准备 → 1. 硬件接线”里的任一方案，把机顶盒的流量镜像到抓包电脑的网卡。接完先确认镜像口上有流量，并记住这张网卡的名字。这一步没接好，后面选哪张网卡都抓不到。

### 第 2 步：启动程序

在 `iptv-provision` 目录下打开终端。

**macOS**：双击 `iptv-provision.command`，或在终端执行：

```sh
python3 iptv-provision.py
```

**Linux**：

```sh
python3 iptv-provision.py
```

**Windows（推荐）**：双击 `setup-windows-capture.cmd`。它会先准备 Python/pycryptodome、检查 Wireshark/Npcap，再自动识别镜像网卡并打开管理员抓包窗口（详见“环境准备 → 3. Windows 一键准备”）。环境已就绪后，也可以双击 `iptv-provision.cmd`；无参数启动时它会请求 UAC 提升，并在抓包结束后保留窗口。也可以在管理员 cmd 中执行：

```cmd
py -3 iptv-provision.py
```

macOS / Linux 上程序可能会提示输入 `sudo` 密码（抓包需要管理员权限），输入当前用户密码即可。

### 第 3 步：选择镜像网卡

启动后程序会列出网卡。按编号或名称选择**接镜像线的那张网卡**：

```text
抓包方式：tcpdump
  [1] en0 (Ethernet) IPv4 192.0.2.10 [Up, Running, Connected]
  [2] en1 (Wi-Fi) IPv4 192.0.2.11 [Up, Running, Connected]
  [3] lo0 IPv4 127.0.0.1 [Up, Running, Loopback]
请选择抓包网卡编号或名称：
```

不是 Wi-Fi，也不是平时上网的网卡。不确定有哪些接口时，可以先执行 `python3 iptv-provision.py --list` 看一眼（Windows 用 `py -3`）。Windows 的网卡编号可能每次枚举都变化，不能把上一次 `--list` 的编号用于下一次启动；请用 `setup-windows-capture.cmd` 自动识别，或用 `--iface "以太网"` / `--iface "\Device\NPF_..."` 按名称指定。

### 第 4 步：确认输出目录

随后按提示输入输出目录。程序默认：

- macOS / Linux：`~/.config/iptv-gateway`
- Windows：`%USERPROFILE%\iptv-gateway`

直接回车用默认目录，或者填别的路径。目录中已有非空 `user.conf` 时不会覆盖；确认需要覆盖时加 `--replace`，或改用另一个 `--out-dir`。macOS / Linux 上目录权限要求 `0700`（程序新建时会设好），Windows 上把目录放在受控账户目录里。

### 第 5 步：让机顶盒重新鉴权

选好网卡、确认输出目录后，程序开始监听，并提示：

```text
正在监视 en1（仅本机发往 10.2.36.20:33200 的 TCP）...
请在 120 秒内触发目标机顶盒重新鉴权；按 Ctrl-C 取消。
```

这时让目标机顶盒**彻底断电并开机一次**，或者退出 EPG 再重新进入「节目单/回看首页」，把鉴权请求发出来。默认等 120 秒（`--timeout`），`--timeout 0` 表示一直等。

镜像口里同时有多台机顶盒时，建议在启动时加 `--user-id <本户 UserID>`，只等目标账号；未指定时处理捕获到的第一条 `auth.jsp` 请求。抓到的 `auth.jsp` 如果不是发往默认地址 `10.2.36.20:33200`，还要用 `--epg IP:端口` 指定。

### 第 6 步：拿到 user.conf

程序捕获到目标 `auth.jsp` 请求后会本地枚举 8 位业务密钥并提取资料，成功时打印类似：

```text
已捕获鉴权请求：账号 1000****01，正在本地匹配 8 位业务密钥并提取型号/UA...
已生成 /Users/you/.config/iptv-gateway/user.conf（权限 0600）
des_key 是可完成同一鉴权的 DES 等价 8 位密钥；请用网关 check 验证。
```

`user.conf` 就在第 4 步选的目录里，默认是 `~/.config/iptv-gateway/user.conf`（Windows 是 `%USERPROFILE%\iptv-gateway\user.conf`）。生成后按网关文档运行 `check` 验证即可。不要把这个文件传给别人或贴到聊天里。

### 抓不到请求时先查这几项

- 网卡选错：应选镜像口，不是 Wi-Fi，也不是平时上网的网卡；可用 `--list` 重看列表。
- Windows 镜像口常显示 `169.254.x.x` 或没有 IPv4，且没有默认网关，这是正常的；机顶盒关机时它还可能显示 `Disconnected`。脚本仍会选它并先监听。可用 `setup-windows-capture.cmd -PrepareOnly` 看脚本自动选了哪张网卡，再用 `-Interface` 纠正。
- 镜像没生效：用 Wireshark 或 `tcpdump -i <网卡> -n` 确认镜像口上真能看到机顶盒流量；光猫命令返回成功不代表真的有流量。
- 只有响应方向：如果 Wireshark / tshark 里只看到 `ip.dst == <机顶盒 IP>` 的响应，看不到 `ip.src == <机顶盒 IP>` 的请求，多半是 TAP 接在了服务器侧的镜像口。换到机顶盒侧镜像口；`iptv-provision.py` 只需要机顶盒发出的这一侧，不需要双向。
- 机顶盒没重新鉴权：彻底断电再开机，或退出 EPG 重新进入；`--timeout` 默认只有 120 秒，可加长或设为 0。
- 镜像口有多台机顶盒时：加 `--user-id <本户 UserID>`，只等目标账号；否则会取第一条 `auth.jsp`。
- 默认 `--epg` 对不上你的网络：用 `--epg IP:端口` 指定 `auth.jsp` 的目的地址。
- 窗口结束还没等到会报 `失败：超时，未捕获到目标账号的 auth.jsp 请求`，确认上面几项后重新跑一次。

### 常用参数

```text
--iface 编号或名称    指定抓包网卡；省略则交互选择
--list                只列出网卡后退出
--pcap 文件           读取已有的经典 pcap 文件，不实时抓包
--user-id ID          只接受该 UserID 的鉴权请求（生产环境推荐）
--out-dir 目录        user.conf 输出目录，要求私有目录
--replace             允许覆盖非空 user.conf
--epg IP:端口         等待的 EPG 地址，默认 10.2.36.20:33200
--timeout 秒          实时抓包等待时间，默认 120；0 表示一直等
--no-sudo             Unix 上不自动使用 sudo（例如抓包程序已具备独立权限）
```

`--epg` 要填 `auth.jsp` 的**目的 IP:端口**，不是 `getencrypttoken.jsp` 的地址；抓包看到的地址和默认值不一样时，用它改。`--pcap` 是已有的经典 pcap 的离线入口，主流程用不到。

示例：

```sh
# 先查看网卡，再用编号启动实时抓包
python3 iptv-provision.py --list
python3 iptv-provision.py --iface 1 --user-id 100000000001 \
  --out-dir "$HOME/.config/iptv-gateway" --timeout 120
```

Windows cmd 下把 `python3` 换成 `py -3`，路径按 Windows 写法书写。Windows 上不要直接照抄示例里的编号 `1`：dumpcap 每次枚举的编号可能变化，改为 `--iface "以太网"`，或让一键脚本自动识别。

## 它抓什么

工具只接收所选网卡上“发往 EPG 的 `auth.jsp` POST 请求”，通过 BPF 过滤目的 IP 和端口，在内存中重组 TCP 流，不把原始流量写入磁盘。

程序不联系 Portal，也不需要挑战响应。`authenticator` 的明文里包含挑战、随机数、UserID、STBID、LAN IP 和 MAC，这些字段从抓到的鉴权请求解密得到；`StbIP`、`easip`、`networkid`、`serterminalno` 直接取自请求。请求头里的 `User-Agent` 成为 `stb_ua`；Referer 必须是指向取挑战地址的 `getencrypttoken.jsp`，其中的 `stbtype` 成为机顶盒型号。既有探测中只改 Referer 里的 `STBID`、`stbtype`、`TerminalFlag`、`TerminalOsType` 并不影响平台鉴权，因此工具不把这些 Referer 副本当作登录参数，也不会因为其中的 `Action`、`TerminalFlag`、`TerminalOsType` 与某个固定值不同而拒绝生成。因此镜像方向需要包含机顶盒发往 EPG 的出向流量，并保留完整的 auth.jsp 请求头。

一条能被本工具采用的 `auth.jsp` 请求，得同时满足：

- 是明文 HTTP 的 `POST /iptvepg/platform/auth.jsp?...`，目的地址端口由 `--epg` 指定（默认 `10.2.36.20:33200`）；
- URL query 里有 `easip`、`networkid`、`serterminalno`；
- 表单 body 里有 `UserID`、`Authenticator`、`StbIP`，并按 `Content-Length` 完整送到；
- 请求头里有 `User-Agent`，也有指向 `getencrypttoken.jsp` 且 query 里带 `stbtype` 的 `Referer`；
- `Authenticator` 能被 8 位十进制密钥解开，解密后的 `UserID` 与表单一致；Referer 若带 `UserID` / `STBID`，也要和解出来的对得上。

窗口内只处理第一条符合 `--user-id` 的请求；未指定 `--user-id` 时处理捕获到的第一条 `auth.jsp` 请求。别的账号的请求会被跳过，程序继续等目标账号。生产环境建议指定 `--user-id`，避免镜像口同时存在多个机顶盒流量时取错对象。

### 为什么只抓到机顶盒发出的单向包，就能补全 `user.conf`？

因为 `user.conf` 的 11 项全部来自 **机顶盒 → EPG 的那一条 `auth.jsp` POST 请求**和它带的 `Authenticator`，不依赖平台回包。只要把机顶盒发出的这一侧抓全，就已经拿到了全部原料：

- **请求 URL query**：`easip`、`networkid`、`serterminalno`（3 项）。
- **请求 body 表单**：`UserID` → `user_id`，`StbIP` → `stb_ip`，`Authenticator` 用来解出其余身份字段并反推密钥。
- **请求头**：`User-Agent` → `stb_ua`；`Referer` 的 query 里带 `stbtype` → `stbtype`。
- **`Authenticator` 解密后的签名明文**：`Random$EncryToken$UserID$STBID$lan_ip$MAC$$CTC`，里面有 `STBID`、`lan_ip`、`MAC`；`des_key` 则由 `Authenticator` 的密文按 8 位十进制密钥枚举得到（见下文“关于恢复出的 des_key”）。挑战 `EncryToken` 和 8 位随机数也在这段明文里，只需用来校验，不必另外读挑战响应。

按 11 项数：URL query 3 项 + 表单的 `UserID` / `StbIP` 2 项 + `Authenticator` 解出的 `stbid` / `lan_ip` / `mac` / `des_key` 4 项 + 请求头的 `stb_ua` / `stbtype` 2 项 = 11 项。

平台在 `auth.jsp` 响应里返回的 `JSESSIONID`、`UserToken` 等是后续回看和门户激活用的会话，不在 `user.conf` 的 11 项里，生成配置不需要读它们。**服务器 → 机顶盒的响应方向**只有这些会话和页面，没有 `auth.jsp` 的 POST 请求，也就没有 `Authenticator` 和表单字段，单靠响应方向补不出 `user.conf`。所以对 `iptv-provision.py` 来说，抓到**机顶盒发出的上游请求方向**就已经完整，不需要双向镜像。

## 逐字段：这些值在抓包里都是哪来的？

本次抓包只读一条 `auth.jsp` POST 请求，服务器响应不读。写入 `user.conf` 的 11 项，全都来自这条请求和它带的 `Authenticator`。

### 写进 user.conf 的 11 项

| 配置项 | 说明 | 本次抓包里的来源 |
| --- | --- | --- |
| `user_id` | 12 位数字，账号 | 请求 body 的 `UserID`；同时与 Authenticator 解密后的 `user_id` 核对一致 |
| `stbid` | 32 位十六进制，设备唯一号 | Authenticator 解密后的 `stbid`；Referer 里若也带 `STBID`，再与它核对一致 |
| `stbtype` | 机型字符串，如 `B860AV2.1 U` | 请求头 Referer 的 query：`getencrypttoken.jsp?...&stbtype=...`；百分号解码后原样使用 |
| `stb_ua` | 完整 User-Agent | 请求头 `User-Agent` 原样使用 |
| `lan_ip` | 机顶盒的 LAN IP，如 `192.168.18.10` | Authenticator 解密后的签名明文 `lan_ip` |
| `mac` | 12 位十六进制，网卡地址 | Authenticator 解密后的签名明文 `MAC`（带冒号）；写配置时去掉冒号并转大写 |
| `stb_ip` | 机顶盒在 IPTV 内网的 IP | 请求 body 的 `StbIP`；不要拿 `lan_ip` 或电脑地址代替 |
| `serterminalno` | 业务终端编号 | 请求 URL query 的 `serterminalno` |
| `easip` | 业务入口 IPv4 | 请求 URL query 的 `easip` |
| `networkid` | 业务网络编号 | 请求 URL query 的 `networkid` |
| `des_key` | 8 位数字，IPTV 业务密码 | 由请求 body 的 `Authenticator` 反推；不在任何明文里，见“关于恢复出的 `des_key`” |

### 本次抓包里还能看到、但不写进 user.conf 的值

| 值 | 在请求的哪儿 | 本工具怎么处理 |
| --- | --- | --- |
| `Authenticator` | 请求 body | 用来反推 `des_key` 并解密出签名明文 |
| 8 位随机数 `Random` | `Authenticator` 解密后的签名明文 | 校验是否为 8 位数字 |
| 挑战 `EncryToken` | 同上，32 个字符，以 `@@00000002` 开头 | 校验格式 |
| 签名明文里的 `UserID` / `STBID` | 同上 | 和 body 的 `UserID`、Referer 的 `STBID`（若带）核对 |
| 签名明文里的空字段和 `CTC` 后缀 | 同上，明文形如 `Random$EncryToken$UserID$STBID$lan_ip$MAC$$CTC` | 校验 |
| Referer 里的 `UserID` / `STBID` | 请求头 Referer 的 query | 带了就核对一致，不带也可以 |
| Referer 里的 `Action` / `TerminalFlag` / `TerminalOsType` | 请求头 Referer 的 query | 不改也不校验 |
| `ipVersion` | 请求 URL query | 不参与校验，也不写配置 |

> 小技巧：在 Wireshark 里点开 `POST /iptvepg/platform/auth.jsp` → 展开 `HTML Form URL Encoded`，能直接看到 `UserID`、`Authenticator`、`StbIP`；`User-Agent` 和 `Referer` 在 HTTP 请求头里，别只盯着表单。服务器响应里还有什么，本工具都不读。

## 关于恢复出的 `des_key`

这是本工具最重要的限制：

> DES 密钥的每个字节只有高 7 位参与运算，最低位（奇偶校验位）被忽略。因此从 Authenticator 只能恢复“DES 等价类”，不能从密码学上区分同一等价类中的 256 个数字字面量。

为什么能反推：Authenticator 的签名原文是 `Random$EncryToken$UserID$STBID$lan_ip$MAC$$CTC`，经 PKCS#7 填充后用业务密码做 DES-ECB。第 2 个 8 字节块固定是 `$@@00000`（因为挑战固定以 `@@00000002` 开头），工具就拿它当已知明文：哪个候选密钥能把 `$@@00000` 加密成 Authenticator 的第 2 块，哪个就是候选。8 位十进制业务密钥共有 10^8 个，但按 DES 等价类只需要枚举 5^8 = 390625 个代表值。候选命中后，程序会再用它解开整段 Authenticator，核对 PKCS#7 填充、重新加密是否一致以及各个字段，任何一步不对都不生成。

例如，合成测试使用的密文由 `13572468` 生成；程序会写成只含偶数的等价密钥 `02462468`。两者对任意明文算出的 DES 密文完全相同，平台鉴权结果也相同。工具写出的 `des_key` 能用于网关鉴权，但**不保证与机顶盒中保存的原始数字串逐字一致**；如果业务系统其他位置需要原始密码，请从运营系统查询，而不能仅凭这份密文反推。

程序不打印密钥、完整账号、型号和请求头 UA。

## 本机回环验证

可以不用机顶盒，在本机用回环网卡验证抓包、字段提取和密钥枚举。准备两个终端。

终端 A（macOS 使用 `lo0`，Linux 使用 `lo`）：

```sh
python3 iptv-provision.py --iface lo0 --epg 127.0.0.1:33200 \
  --out-dir /tmp/iptv-provision-test
```

程序会提示输入 sudo 密码，然后等待鉴权请求。

终端 B：

```sh
python3 tests/simulate_auth.py
```

`tests/simulate_auth.py` 只发送合成测试数据，不访问真实平台。终端 A 捕获后生成 `/tmp/iptv-provision-test/user.conf`，其中 `user_id=100000000001`、`stbid=0123456789ABCDEF0123456789ABCDEF`、`des_key=02462468`（与合成密文使用的 `13572468` 等价）。

回环验证只用于验证程序本身；使用真实线路时，在镜像口对应的物理网卡上选择接口，并触发该户机顶盒鉴权。

同一主机发往自身地址的合成 TCP 请求通常只经过回环网卡，不会出现在物理网卡上。如果要在物理网卡上验证合成请求，必须从另一台主机发送，或使用需要管理员权限的原始包注入；本仓库附带的模拟器仅用于回环验证。

Windows 上回环抓包用 Npcap 的 `\Device\NPF_Loopback`（`dumpcap -D` 中显示为 `Adapter for loopback traffic capture`）。在仓库目录打开终端 A：

```powershell
.\setup-windows-capture.cmd -Interface "\Device\NPF_Loopback" -Epg 127.0.0.1:33200 -OutDir C:\Temp\iptv-provision-test -Timeout 30
```

在另一个普通终端 B：

```powershell
py -3 tests\simulate_auth.py
```

管理员抓包窗口会显示捕获和生成结果。Windows 的回环实时抓包已实测通过（见“验证记录”）；真实线路仍应选择接镜像口的那张物理以太网网卡，不要用回环设备。

## 测试

```sh
python3 tests/test_provision.py
```

Windows 下用 `py -3 tests\test_provision.py`。

测试会构造一个乱序 TCP 分段的合成 pcap，验证：网卡列表解析、HTTP 与 TCP 重组、UserID 过滤、型号和 UA 提取、缺失或非法资料拒绝、密钥枚举、`user.conf` 的十一项字段和文件权限、已有配置保护。没有安装 `pycryptodome` 时测试会跳过（退出码 77）。

## 验证记录

2026-12-19 Windows 实机验证（Windows 10 企业版 LTSC 1809 x64，Python 3.12.10，pycryptodome 4.8.0，Wireshark 4.6.10，Npcap 1.90）：

- `tests\test_provision.py` 通过。
- 在管理员窗口用 dumpcap 在 Npcap 回环设备 `\Device\NPF_Loopback` 上实时抓包，`tests\simulate_auth.py` 合成的 `auth.jsp` 请求成功生成 `user.conf`。
- `setup-windows-capture.cmd -PrepareOnly` 通过：自动识别出没有默认网关的 `以太网` 镜像口（IPv4 169.254.106.16/16，100 Mbps）；经一键脚本指定回环设备也通过了端到端验证。
- `以太网` 镜像口用 dumpcap 试抓 6 秒收到 5909 帧，确认镜像方向有流量（测试抓包已删除、未提交）。
- 本轮修复了 Windows 下 dumpcap 网卡列表的 UTF-8 解码/控制台输出、缺少 `os.fchmod` 时的写文件，以及管理员创建输出目录后的 ACL；新增了 Windows 一键环境脚本。

2026-12-16 的合成鉴权包验证：

- macOS 使用 `tcpdump` 在回环口 `lo0` 抓包成功：捕获到 UserID、STBID、LAN IP、MAC、StbIP 等字段，枚举出 `des_key=02462468`（合成密文原密钥为 `13572468` 的 DES 等价密钥），并生成 `user.conf`。
- Linux（Debian bookworm arm64 容器，root）使用 `tcpdump` 在 `lo` 上同样通过回环实时抓包验证。
- 生成的 `user.conf` 通过了独立网关二进制的本地格式检查。
- 测试只使用仓库内合成数据，没有访问真实平台账号。

## 安全与使用边界

- 仅用于已获授权、已开通 IPTV 的用户线路和设备。
- 实时抓包只监听指定 EPG 的 `auth.jsp` 请求，不监听其他端口，也不保存原始抓包。
- 执行本机回环验证以外的工作时，应把镜像范围限定在目标机顶盒，抓完就关镜像，不要长期开着。
- 生成的 `user.conf` 含业务密钥、设备型号和 UA。macOS / Linux 上要求输出目录权限 `0700`、文件权限 `0600`；Windows 上应把输出目录放在受控账户目录，生成后限制访问。
- Wireshark 抓到的 `.pcapng` / `.pcap` 里也有 Authenticator、JSESSIONID 和账号，和 `user.conf` 一样是敏感文件：只放本机，用完删除或加密，**不要上传网盘、仓库或聊天**。
- 程序只打印打过码的账号，不打印密钥、完整账号、型号和请求头 UA。
- 工具不提供多账号枚举、账号试探、签名 UserID 与明文 UserID 不一致时的配置生成，也不会向平台发送恢复出的密钥。
- 请勿把真实 `user.conf`、抓包文件或密钥上传到仓库、聊天或公开位置。

## 附录：传统抓包（Wireshark 关键词检索）

这一节教你把**机顶盒登录平台的整个过程**录下来，在 Wireshark 里按关键词检索。**它不接入本工具，也不生成 `user.conf`**；用本工具请照前面的“环境准备 → 快速开始”，让工具直接监听镜像网卡。镜像按“环境准备”接好后，下面只讲手动抓包和检索。

### 工具：Wireshark（图形界面，小白友好）

1. 下载安装 [Wireshark](https://www.wireshark.org/)（Windows / macOS 都行）。
2. 打开后，在网卡列表里**选接镜像线的那张网卡**（不是 Wi-Fi，不是普通上网网卡）。
3. 开始前，先确认能看到流量：选好网卡后，应看到数据包在滚动。

> 本工具不依赖 Wireshark 的图形界面；这一节只是手动查看流量的参考。

### 抓包步骤

1. 在 Wireshark 里对镜像网卡**开始抓包**（先确认包在滚动）。
2. 让机顶盒**彻底断电并开机一次**，或退出 EPG 重新进入「节目单/回看首页」。
3. 停留 **2–3 分钟**（机顶盒开机登录 + 进 EPG 会发一连串请求）。
4. 停止抓包，**立刻关闭镜像**（不要长期开镜像）。
5. 保存成 `.pcapng`，放到本机（**这个文件含凭据，别外传**）。保存下来的文件直接拿下面的过滤器检索即可。

> 抓包时别限制抓包长度（snaplen 用能装下完整包的大小）。请求头 `User-Agent`、`Referer` 和表单 body 缺一段，就看不全字段。

### 检索关键词

Wireshark 里按 `Ctrl+F`（macOS 是 `Cmd+F`）搜字符串，可以先搜下面这些：

| 关键词 | 找什么 |
| --- | --- |
| `getencrypttoken` | 取挑战的请求（`getencrypttoken.jsp`） |
| `auth.jsp` | 鉴权的应答 / 签名请求 |
| `TVOD_URLS` | 回看地址相关请求 |
| `JSESSIONID` | 响应头 `Set-Cookie` 里的会话号 |
| `Authenticator` | `auth.jsp` 请求 body 里的签名 |
| `UserID`、`STBID`、`StbIP` | `auth.jsp` 的身份字段 |
| `stbtype` | Referer query 里的机顶盒型号 |
| `User-Agent` | 请求头里的完整 UA |
| `easip`、`networkid`、`serterminalno` | `auth.jsp` URL query |
| `lan_ip`、`MAC` | Authenticator 解密后的签名原文字段 |

### 显示过滤器与定位

在 Wireshark 顶部过滤栏输入（或用命令行 `tshark`）：

```text
http.request.uri contains "getencrypttoken"     ← 找“挑战”
http.request.uri contains "auth.jsp"            ← 找“应答/签名”
http.request.uri contains "TVOD_URLS"           ← 找“回看地址”
http.cookie                                     ← 看会话 cookie
http.set_cookie                                 ← 看平台下发的 JSESSIONID
```

命令行等价（tshark）：

```sh
# 列出所有 HTTP 请求的 URL
tshark -r stb.pcapng -Y 'http.request' -T fields -e frame.number -e http.host -e http.request.uri

# 看某个 TCP 流的完整内容（含 cookie/Authenticator，别贴到聊天里）
tshark -r stb.pcapng -q -z follow,tcp,ascii,16
```

Wireshark 里也可以：右键某个包 → **Follow → TCP Stream**，就能看到这一整条连接的明文。上面的 `16` 是 `tcp.stream` 的编号，按你文件里的实际编号换。
