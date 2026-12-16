# iptv-provision

从本户已授权机顶盒的一次鉴权流量中读取用户资料，并在本地恢复 8 位业务密钥，最终生成包含十一项资料的 `user.conf`。它同时提取这台设备的机顶盒型号和完整 User-Agent，避免程序套用别的机型。当前按“8 个十进制数字组成的业务密钥”实现。适用于 macOS、Linux 和 Windows；实时抓包前会自动列出本机网卡并让操作者选择。

本工具只生成配置文件，不启动、修改或重启网关服务。

## 环境要求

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

## 快速开始

### macOS

双击 `iptv-provision.command`，或在终端执行：

```sh
python3 iptv-provision.py
```

### Linux

```sh
python3 iptv-provision.py
```

### Windows

双击 `iptv-provision.cmd`；无参数启动时它会请求 UAC 提升，并在抓包结束后保留窗口。也可以在管理员 cmd 中执行：

```cmd
py -3 iptv-provision.py
```

启动后程序会列出网卡。存在多个网卡时，按编号或名称选择用于抓包的那一个：

```text
抓包方式：tcpdump
  [1] en0 (Ethernet) IPv4 192.0.2.10 [Up, Running, Connected]
  [2] en1 (Wi-Fi) IPv4 192.0.2.11 [Up, Running, Connected]
  [3] lo0 IPv4 127.0.0.1 [Up, Running, Loopback]
请选择抓包网卡编号或名称：
```

随后按提示输入输出目录。程序默认：

- macOS / Linux：`~/.config/iptv-gateway`
- Windows：`%USERPROFILE%\iptv-gateway`

目录中已有非空 `user.conf` 时不会覆盖。确认需要覆盖时使用 `--replace`，或改用另一个 `--out-dir`。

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

示例：

```sh
# 先查看网卡，再用编号启动实时抓包
python3 iptv-provision.py --list
python3 iptv-provision.py --iface 1 --user-id 100000000001 \
  --out-dir "$HOME/.config/iptv-gateway" --timeout 120

# 离线分析已有经典 pcap
python3 iptv-provision.py --pcap capture.pcap --user-id 100000000001 \
  --out-dir /tmp/iptv-test
```

Windows cmd 下把 `python3` 换成 `py -3`，路径按 Windows 写法书写。

## 它抓什么

工具只接收所选网卡上“发往 EPG 的 `auth.jsp` POST 请求”，通过 BPF 过滤目的 IP 和端口，在内存中重组 TCP 流，不把原始流量写入磁盘。

程序不联系 Portal，也不需要挑战响应。`authenticator` 的明文里包含挑战、随机数、UserID、STBID、LAN IP 和 MAC，这些字段从抓到的鉴权请求解密得到；`StbIP`、`easip`、`networkid`、`serterminalno` 直接取自请求。请求头里的 `User-Agent` 成为 `stb_ua`；Referer 必须是指向取挑战地址的 `getencrypttoken.jsp`，其中的 `stbtype` 成为机顶盒型号。既有探测中只改 Referer 里的 `STBID`、`stbtype`、`TerminalFlag`、`TerminalOsType` 并不影响平台鉴权，因此工具不把这些 Referer 副本当作登录参数，也不会因为其中的 `Action`、`TerminalFlag`、`TerminalOsType` 与某个固定值不同而拒绝生成。工具仍核对认证请求 URL 中的 `ipVersion` 是否为网关当前支持的 4，不符时拒绝生成。因此镜像方向需要包含机顶盒发往 EPG 的出向流量，并保留完整的 auth.jsp 请求头。

第一步开启端口镜像，将镜像端口连接到本机特定网卡上（或使用iptv抓包器硬件，pdd就有卖，十几块一个，先连好上下行通信口分别接到机顶盒和光猫，之后将镜像口连接本机特定网卡)，第二步启动抓包，第三步再让目标机顶盒彻底断电并开机一次，就会重新发起鉴权。窗口内只处理第一条符合 `--user-id` 的请求；未指定 `--user-id` 时处理捕获到的第一条 `auth.jsp` 请求。生产环境建议指定 `--user-id`，避免镜像口同时存在多个机顶盒流量时取错对象。

## 关于恢复出的 `des_key`

这是本工具最重要的限制：

> DES 密钥的每个字节只有高 7 位参与运算，最低位（奇偶校验位）被忽略。因此从 Authenticator 只能恢复“DES 等价类”，不能从密码学上区分同一等价类中的 256 个数字字面量。

例如，合成测试使用的密文由 `13572468` 生成；程序会写成只含偶数的等价密钥 `02462468`。两者对任意明文算出的 DES 密文完全相同，平台鉴权结果也相同。工具写出的 `des_key` 能用于网关鉴权，但**不保证与机顶盒中保存的原始数字串逐字一致**；如果业务系统其他位置需要原始密码，请从运营系统查询，而不能仅凭这份密文反推。

8 位十进制业务密钥共有 10^8 个，但按 DES 等价类只需要枚举 5^8 = 390625 个代表值。程序不打印密钥、完整账号、型号和请求头 UA。使用 `--pcap` 时，如提供的是 pcapng 文件，请先转换成 pcap。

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

Windows 的 `dumpcap` 路径按 Wireshark/Npcap 的标准参数实现，但当前开发环境没有 Windows 主机，Windows 实机抓包尚未在这里验证。

## 测试

```sh
python3 tests/test_provision.py
```

测试会构造一个乱序 TCP 分段的合成 pcap，验证：网卡列表解析、HTTP 与 TCP 重组、UserID 过滤、型号和 UA 提取、缺失或非法资料拒绝、密钥枚举、`user.conf` 的十一项字段和文件权限、已有配置保护。没有安装 `pycryptodome` 时测试会跳过（退出码 77）。

## 验证记录

2026-12-16 的合成鉴权包验证：

- macOS 使用 `tcpdump` 在回环口 `lo0` 抓包成功：捕获到 UserID、STBID、LAN IP、MAC、StbIP 等字段，枚举出 `des_key=02462468`（合成密文原密钥为 `13572468` 的 DES 等价密钥），并生成 `user.conf`。
- Linux（Debian bookworm arm64 容器，root）使用 `tcpdump` 在 `lo` 上同样通过回环实时抓包验证。
- 生成的 `user.conf` 通过了独立网关二进制的本地格式检查。
- 测试只使用仓库内合成数据，没有访问真实平台账号。

## 安全与使用边界

- 仅用于已获授权、已开通 IPTV 的用户线路和设备。
- 实时抓包只监听指定 EPG 的 `auth.jsp` 请求，不监听其他端口，也不保存原始抓包。
- 执行本机回环验证以外的工作时，应把镜像范围限定在目标机顶盒，并在迁移完成后关闭镜像。
- 生成的 `user.conf` 含业务密钥、设备型号和 UA。macOS / Linux 上要求输出目录权限 `0700`、文件权限 `0600`；Windows 上应把输出目录放在受控账户目录，生成后限制访问。
- 工具不提供多账号枚举、账号试探、签名 UserID 与明文 UserID 不一致时的配置生成，也不会向平台发送恢复出的密钥。
- 请勿把真实 `user.conf`、抓包文件或密钥上传到仓库、聊天或公开位置。
