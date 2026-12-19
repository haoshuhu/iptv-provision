#requires -Version 5.1
<#
.SYNOPSIS
    Build and launch the iptv-provision capture environment on Windows.

.DESCRIPTION
    Double-click setup-windows-capture.cmd (recommended), or run this script
    from an existing PowerShell window.  It:
      * installs Python 3.12 (per-user, SHA-256 verified) if no Python 3.10+ exists;
      * installs the pycryptodome requirement;
      * checks Wireshark's dumpcap.exe and the Npcap driver;
      * finds the connected Ethernet adapter on the mirror port; and
      * starts iptv-provision.py in an elevated window (live capture only).

    The default adapter heuristic prefers the single connected physical
    Ethernet adapter without a default gateway (a mirror port often has an
    APIPA 169.254.x.x address or no IPv4 address at all).  Use -Interface to
    select a specific adapter or a dumpcap device path.

.EXAMPLE
    .\setup-windows-capture.cmd
    .\setup-windows-capture.cmd -PrepareOnly
    .\setup-windows-capture.cmd -UserId 100000000001 -Timeout 0
    .\setup-windows-capture.cmd -Interface "以太网"
    .\setup-windows-capture.cmd -Interface "\Device\NPF_Loopback" -Epg 127.0.0.1:33200 -Timeout 30
#>
[CmdletBinding()]
param(
    [string]$Interface,
    [string]$UserId,
    [string]$Epg,
    [int]$Timeout = 120,
    [string]$OutDir,
    [switch]$Replace,
    [switch]$PrepareOnly,
    [switch]$NoPause,
    [Parameter(DontShow = $true)]
    [string]$ElevatedConfig
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:PythonVersion = '3.12.10'
$script:PythonSha256 = '67b5635e80ea51072b87941312d00ec8927c4db9ba18938f7ad2d27b328b95fb'
$script:PythonUrl = "https://www.python.org/ftp/python/$($script:PythonVersion)/python-$($script:PythonVersion)-amd64.exe"

# dumpcap prints UTF-8 (including Chinese adapter names) even on a CP936
# system.  Tell Windows PowerShell to decode native-command output the same way.
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
} catch {
    # A redirected/non-console host may not expose a console encoding.  The
    # script still works; only non-ASCII native output could look different.
}
$env:PYTHONUTF8 = '1'

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "== $Message ==" -ForegroundColor Cyan
}

function Write-Info {
    param([string]$Message)
    Write-Host "   $Message"
}

function Write-Ok {
    param([string]$Message)
    Write-Host "   [OK] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "   [!] $Message" -ForegroundColor Yellow
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Update-SessionPath {
    # A Python installer (or another installer) can change the persistent
    # PATH after this process started.  Re-read both registry copies so the
    # rest of this process and its children can find the new commands.
    $parts = @()
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($machinePath) { $parts += $machinePath }
    if ($userPath) { $parts += $userPath }
    $env:Path = $parts -join ';'
}

function Invoke-NativeCapture {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @()
    )
    # Windows PowerShell 5.1 turns native stderr into error records.  Keep
    # those records as strings here instead of letting ErrorActionPreference
    # turn a harmless stderr line into a terminating error.
    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $FilePath @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldPreference
    }
    return [pscustomobject]@{ Output = $output; ExitCode = $exitCode }
}

function Get-PythonVersion {
    param([string]$Exe)
    if (-not $Exe -or -not (Test-Path -LiteralPath $Exe -PathType Leaf)) { return $null }
    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        # Keep only single quotes inside the Python snippet: Windows
        # PowerShell 5.1 does not escape embedded double quotes for native
        # commands and would strip them before Python ever sees the code.
        $probe = "import sys; print('.'.join(map(str, sys.version_info[:3]))); print(64 if sys.maxsize > 2**32 else 32)"
        $output = @(& $Exe -c $probe 2>$null)
        $exitCode = $LASTEXITCODE
    } catch {
        return $null
    } finally {
        $ErrorActionPreference = $oldPreference
    }
    if ($exitCode -ne 0 -or $output.Count -lt 2) { return $null }
    try {
        $version = [version]([string]$output[0]).Trim()
        $bits = [int]([string]$output[1]).Trim()
    } catch {
        return $null
    }
    if ($bits -ne 64) { return $null }
    if ($version -lt [version]'3.10') { return $null }
    return [pscustomobject]@{ Path = $Exe; Version = $version }
}

function Find-Python {
    $candidates = New-Object System.Collections.Generic.List[string]

    $patterns = @()
    if ($env:LOCALAPPDATA) {
        $patterns += (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python3*\python.exe')
    }
    if ($env:ProgramFiles) {
        $patterns += (Join-Path $env:ProgramFiles 'Python3*\python.exe')
    }
    if (${env:ProgramFiles(x86)}) {
        $patterns += (Join-Path ${env:ProgramFiles(x86)} 'Python3*\python.exe')
    }
    foreach ($pattern in $patterns) {
        foreach ($file in @(Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue)) {
            if ($file -and $file.FullName) { $candidates.Add($file.FullName) }
        }
    }

    foreach ($name in @('python', 'python3')) {
        $command = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($command -and $command.Source) { $candidates.Add($command.Source) }
    }

    $launcher = Get-Command py -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($launcher -and $launcher.Source) {
        $oldPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $launcherOutput = @(& $launcher.Source -3 -c 'import sys; print(sys.executable)' 2>$null)
            $launcherExit = $LASTEXITCODE
        } catch {
            $launcherExit = 1
            $launcherOutput = @()
        } finally {
            $ErrorActionPreference = $oldPreference
        }
        if ($launcherExit -eq 0 -and $launcherOutput.Count -gt 0) {
            $exe = ([string]$launcherOutput | Select-Object -Last 1).Trim()
            if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) { $candidates.Add($exe) }
        }
    }

    $best = $null
    foreach ($candidate in @($candidates | Select-Object -Unique)) {
        $info = Get-PythonVersion -Exe $candidate
        if ($info -and (-not $best -or $info.Version -gt $best.Version)) { $best = $info }
    }
    return $best
}

function Install-Python {
    Write-Step "未找到 Python 3.10 或更高版本，开始安装 Python $($script:PythonVersion)"
    $installer = Join-Path $env:TEMP "iptv-provision-python-$($script:PythonVersion)-amd64.exe"
    $targetDir = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312'
    $needDownload = $true
    if (Test-Path -LiteralPath $installer -PathType Leaf) {
        $existingHash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($existingHash -eq $script:PythonSha256) {
            $needDownload = $false
            Write-Info "已存在校验通过的安装包：$installer"
        } else {
            Remove-Item -LiteralPath $installer -Force
        }
    }
    if ($needDownload) {
        Write-Info "正在从 python.org 下载（约 26 MB）：$($script:PythonUrl)"
        $oldProgress = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue'
        try {
            Invoke-WebRequest -Uri $script:PythonUrl -OutFile $installer -UseBasicParsing
        } catch {
            throw "下载 Python 安装包失败：$($_.Exception.Message) 请检查网络后重试，或手动安装 Python 3.10+。"
        } finally {
            $ProgressPreference = $oldProgress
        }
    }

    $actualHash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $script:PythonSha256) {
        throw "Python 安装包 SHA-256 不匹配，已拒绝执行。期望 $($script:PythonSha256)，实际 $actualHash"
    }
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $installer
        if ($signature.Status -eq 'Valid') {
            Write-Ok "安装包 SHA-256 和数字签名均有效"
        } else {
            Write-Warn "安装包数字签名状态为 $($signature.Status)（SHA-256 已校验，继续）"
        }
    } catch {
        Write-Warn "无法检查安装包数字签名（SHA-256 已校验，继续）"
    }

    $installArgs = @(
        '/quiet',
        'InstallAllUsers=0',
        'PrependPath=1',
        'Include_pip=1',
        'Include_launcher=1',
        'InstallLauncherAllUsers=0',
        'Include_test=0',
        'Include_doc=0',
        'Include_tcltk=0',
        'Include_idle=0',
        'Shortcuts=0',
        'AssociateFiles=0',
        ('TargetDir="' + $targetDir + '"')
    )
    Write-Info "正在安装到当前用户目录：$targetDir"
    $process = Start-Process -FilePath $installer -ArgumentList $installArgs -Wait -PassThru
    if ($process.ExitCode -ne 0 -and $process.ExitCode -ne 3010) {
        throw "Python 安装程序返回错误码 $($process.ExitCode)。请查看安装日志或手动安装 Python 3.10+。"
    }
    Update-SessionPath
    $info = Get-PythonVersion -Exe (Join-Path $targetDir 'python.exe')
    if (-not $info) { $info = Find-Python }
    if (-not $info) {
        throw "Python 安装完成但未找到可用的 python.exe。请关闭并重新打开终端后再运行本脚本。"
    }
    Write-Ok "Python $($info.Version) 已安装：$($info.Path)"
    return $info
}

function Ensure-CryptoDependency {
    param([string]$Python)
    & $Python -c 'from Crypto.Cipher import DES' 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Ok "pycryptodome 已安装"
        return
    }

    Write-Step "安装 Python 依赖 pycryptodome"
    $requirements = Join-Path $PSScriptRoot 'requirements.txt'
    & $Python -m pip install --disable-pip-version-check --no-input -r $requirements
    if ($LASTEXITCODE -ne 0) {
        Write-Info "普通安装失败，尝试安装到当前用户目录（--user）..."
        & $Python -m pip install --disable-pip-version-check --no-input --user -r $requirements
    }
    & $Python -c 'from Crypto.Cipher import DES' 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "pycryptodome 安装失败。请检查网络或代理后重试，也可手动执行：`"$Python`" -m pip install -r `"$requirements`""
    }
    Write-Ok "pycryptodome 安装完成"
}

function Find-Dumpcap {
    $candidates = @()
    $command = Get-Command dumpcap.exe -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($command -and $command.Source) { $candidates += $command.Source }
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles 'Wireshark\dumpcap.exe')
    }
    if (${env:ProgramFiles(x86)}) {
        $candidates += (Join-Path ${env:ProgramFiles(x86)} 'Wireshark\dumpcap.exe')
    }
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) { return $candidate }
    }
    return $null
}

function Get-DumpcapInterfaces {
    param([string]$Dumpcap)
    $result = Invoke-NativeCapture -FilePath $Dumpcap -Arguments @('-D')
    $devices = @()
    if ($result.ExitCode -eq 0) {
        foreach ($line in $result.Output) {
            if ($line -match '^\s*\d+\.\s+(\\Device\\NPF_\S+)') {
                $devices += $Matches[1]
            }
        }
    }
    return [pscustomobject]@{
        Ok = ($result.ExitCode -eq 0 -and $devices.Count -gt 0)
        Devices = $devices
        Message = (($result.Output | Select-Object -First 3) -join ' ')
    }
}

function Get-WiresharkInstallerUrl {
    try {
        $response = Invoke-WebRequest -Uri 'https://www.wireshark.org/download/win64/' -UseBasicParsing -TimeoutSec 30
        $versions = @([regex]::Matches($response.Content, 'Wireshark-(\d+\.\d+\.\d+)-x64\.exe') |
            ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $chosen = $versions | Sort-Object { [version]$_ } -Descending | Select-Object -First 1
        if ($chosen) {
            return "https://www.wireshark.org/download/win64/Wireshark-$chosen-x64.exe"
        }
    } catch {
        # The caller falls back to opening the official download page.
    }
    return $null
}

function Install-WiresharkInteractively {
    Write-Warn "未找到 Wireshark 的 dumpcap.exe。"
    Write-Host "   抓包需要 Wireshark + Npcap。Wireshark 官方安装包已内置 Npcap，"
    Write-Host "   但免费版 Npcap 不支持静默安装，需要在向导中手动确认一次。"
    $installerUrl = Get-WiresharkInstallerUrl
    if (-not $installerUrl) {
        Write-Warn "未能自动获取安装包地址，正在浏览器打开 Wireshark 官方下载页。"
        try { Start-Process 'https://www.wireshark.org/download.html' } catch { }
        throw "请安装 Wireshark（安装时勾选 Npcap）后，重新双击 setup-windows-capture.cmd。"
    }
    $installer = Join-Path $env:TEMP ([IO.Path]::GetFileName($installerUrl))
    if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
        Write-Info "正在从 wireshark.org 下载（约 90 MB）：$installerUrl"
        $oldProgress = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue'
        try {
            Invoke-WebRequest -Uri $installerUrl -OutFile $installer -UseBasicParsing
        } catch {
            try { Start-Process 'https://www.wireshark.org/download.html' } catch { }
            throw "下载 Wireshark 安装包失败：$($_.Exception.Message) 请从官网手动安装（勾选 Npcap）后重试。"
        } finally {
            $ProgressPreference = $oldProgress
        }
    }
    Write-Host ""
    Write-Host "   即将打开 Wireshark 安装向导。" -ForegroundColor Yellow
    Write-Host "   请一路使用默认选项，务必保留 Npcap 的勾选；Npcap 许可窗口选择 I Agree。"
    Write-Host "   安装完成后回到本窗口，脚本会继续。"
    $process = Start-Process -FilePath $installer -Wait -PassThru
    Write-Info "Wireshark 安装向导已结束（退出码 $($process.ExitCode)）。"
    Start-Sleep -Seconds 2
}

function Ensure-Wireshark {
    $dumpcap = Find-Dumpcap
    if ($dumpcap) {
        $interfaces = Get-DumpcapInterfaces -Dumpcap $dumpcap
        if ($interfaces.Ok) {
            $npcap = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
            if (-not $npcap) {
                throw "找到了 dumpcap，但未检测到 Npcap 驱动服务。请重新运行 Wireshark 安装包并勾选 Npcap，或从 https://npcap.com/ 安装 Npcap 后重试。"
            }
            if ($npcap.Status -ne 'Running') {
                throw "Npcap 驱动服务当前状态为 $($npcap.Status)。请重启电脑，或以管理员身份执行 Start-Service npcap 后重试。"
            }
            Write-Ok "Wireshark dumpcap：$dumpcap"
            Write-Ok "Npcap 驱动服务正在运行；dumpcap 可列出 $($interfaces.Devices.Count) 个抓包设备"
            return [pscustomobject]@{ Dumpcap = $dumpcap; Devices = $interfaces.Devices }
        }
        if (-not (Get-Service -Name 'npcap' -ErrorAction SilentlyContinue)) {
            Write-Warn "dumpcap 存在，但未找到 Npcap 驱动服务。"
        } else {
            Write-Warn "dumpcap 无法列出抓包设备：$($interfaces.Message)"
        }
        throw "Wireshark 的 dumpcap 已安装，但 Npcap 抓包驱动不可用。请重新运行 Wireshark 安装包并勾选 Npcap（或从 https://npcap.com/ 安装）后重试。"
    }

    Install-WiresharkInteractively
    $dumpcap = Find-Dumpcap
    if ($dumpcap) { $interfaces = Get-DumpcapInterfaces -Dumpcap $dumpcap } else { $interfaces = $null }
    if (-not $dumpcap -or -not $interfaces.Ok) {
        throw "Wireshark/Npcap 尚未就绪。请确认安装向导中勾选了 Npcap 并完成安装，然后重新运行本脚本。"
    }
    $npcap = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
    if (-not $npcap -or $npcap.Status -ne 'Running') {
        throw "Wireshark 已安装，但 Npcap 驱动服务未运行。请重新运行安装包并勾选 Npcap，或重启电脑后重试。"
    }
    Write-Ok "Wireshark dumpcap：$dumpcap"
    Write-Ok "Npcap 驱动服务正在运行；dumpcap 可列出 $($interfaces.Devices.Count) 个抓包设备"
    return [pscustomobject]@{ Dumpcap = $dumpcap; Devices = $interfaces.Devices }
}

function Get-PhysicalEthernetAdapters {
    $result = @()
    $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object {
        # Do not require Status -eq 'Up'.  Many mirror taps/switches drop the
        # mirror link when the STB is powered off.  dumpcap can still listen
        # on that device and will receive traffic once the link comes back.
        $_.HardwareInterface -and $_.NdisPhysicalMedium -eq 14 -and
        $_.AdminStatus -eq 'Up' -and $_.Status -ne 'Not Present'
    })
    foreach ($adapter in $adapters) {
        $ipv4 = @()
        $gateways = @()
        try {
            $configs = @(Get-NetIPConfiguration -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue)
            foreach ($config in $configs) {
                foreach ($address in @($config.IPv4Address)) {
                    if ($address) { $ipv4 += ("{0}/{1}" -f $address.IPAddress, $address.PrefixLength) }
                }
                foreach ($gateway in @($config.IPv4DefaultGateway)) {
                    if ($gateway) { $gateways += $gateway.NextHop }
                }
            }
        } catch {
            # No IP configuration is fine on a mirror-only port.
        }
        $result += [pscustomobject]@{
            Name = $adapter.Name
            Description = $adapter.InterfaceDescription
            IfIndex = $adapter.ifIndex
            Guid = ([string]$adapter.InterfaceGuid).Trim()
            Status = $adapter.Status
            LinkSpeed = $adapter.LinkSpeed
            IPv4 = @($ipv4)
            Gateway = @($gateways)
            AutoCandidate = ($gateways.Count -eq 0)
            Device = ('\Device\NPF_' + ([string]$adapter.InterfaceGuid).Trim())
        }
    }
    return @($result)
}

function Format-AdapterLine {
    param($Adapter)
    $ipv4Text = '无 IPv4'
    if (@($Adapter.IPv4).Count -gt 0) { $ipv4Text = (@($Adapter.IPv4) -join ', ') }
    $gatewayText = '无默认网关'
    if (@($Adapter.Gateway).Count -gt 0) { $gatewayText = '网关 ' + (@($Adapter.Gateway) -join ', ') }
    return ("{0} ({1})  IPv4: {2}; {3}; 状态: {4}; 链路: {5}" -f $Adapter.Name, $Adapter.Description, $ipv4Text, $gatewayText, $Adapter.Status, $Adapter.LinkSpeed)
}

function Resolve-CaptureDevice {
    param(
        [object[]]$Adapters,
        [string[]]$Devices,
        [string]$Requested,
        [bool]$AllowPrompt
    )

    if ($Requested) {
        $wanted = $Requested.Trim()
        if ($wanted.StartsWith('\Device\NPF_', [StringComparison]::OrdinalIgnoreCase)) {
            $hit = @($Devices | Where-Object { $_ -ieq $wanted }) | Select-Object -First 1
            if (-not $hit) {
                throw "dumpcap 的设备列表中没有 $wanted。可用设备：$($Devices -join ', ')"
            }
            return [pscustomobject]@{
                Device = $hit
                Adapter = $null
                Description = "手动指定的抓包设备 $hit"
                NeedsConfirmation = $false
            }
        }
        $hits = @($Adapters | Where-Object {
            $_.Name -ieq $wanted -or $_.Description -ieq $wanted
        })
        if ($hits.Count -eq 0) {
            $available = @($Adapters | ForEach-Object { $_.Name }) -join ', '
            throw "找不到名为「$wanted」的物理以太网网卡。可选：$available"
        }
        if ($hits.Count -gt 1) {
            throw "「$wanted」匹配到多张网卡，请改用更精确的网卡名称或 \Device\NPF_ 设备路径。"
        }
        $adapter = $hits[0]
        $hit = @($Devices | Where-Object { $_ -ieq $adapter.Device }) | Select-Object -First 1
        if (-not $hit) {
            throw "Npcap 的 dumpcap 列表中没有网卡 $($adapter.Name)（$($adapter.Device)）。请重新安装 Wireshark 并勾选 Npcap。"
        }
        return [pscustomobject]@{
            Device = $hit
            Adapter = $adapter
            Description = (Format-AdapterLine -Adapter $adapter)
            NeedsConfirmation = $false
        }
    }

    $auto = @($Adapters | Where-Object { $_.AutoCandidate })
    $chosen = $null
    if ($auto.Count -eq 1) {
        $chosen = $auto[0]
        Write-Info "已自动识别镜像网卡（唯一没有默认网关的物理以太网口，当前状态：$($chosen.Status)）：$($chosen.Name)"
    } elseif ($AllowPrompt) {
        Write-Host ""
        Write-Host "   检测到多张可用以太网网卡，请选择接着机顶盒镜像口的那一张：" -ForegroundColor Yellow
        for ($i = 0; $i -lt $Adapters.Count; $i++) {
            $adapter = $Adapters[$i]
            Write-Host ("     [{0}] {1}" -f ($i + 1), (Format-AdapterLine -Adapter $adapter))
        }
        Write-Host "   提示：镜像口通常没有默认网关，或只有 169.254.x.x 的自动地址。"
        for ($attempt = 0; $attempt -lt 3; $attempt++) {
            $answer = Read-Host "请输入镜像网卡编号"
            if ($answer -and $answer.Trim() -match '^\d+$') {
                $index = [int]$answer.Trim()
                if ($index -ge 1 -and $index -le $Adapters.Count) {
                    $chosen = $Adapters[$index - 1]
                    if (-not $chosen.AutoCandidate) {
                        Write-Warn "所选网卡 $($chosen.Name) 有默认网关，通常是普通上网网卡；请确认它确实接着镜像口。"
                    }
                    break
                }
            }
            Write-Warn "请输入列表中的有效编号。"
        }
        if (-not $chosen) { throw "没有选择有效的镜像网卡。也可以用 -Interface <网卡名称> 指定。" }
    } else {
        Write-Info "检测到的物理以太网网卡："
        foreach ($adapter in $Adapters) {
            Write-Info ("  " + (Format-AdapterLine -Adapter $adapter))
        }
        return $null
    }

    $hit = @($Devices | Where-Object { $_ -ieq $chosen.Device }) | Select-Object -First 1
    if (-not $hit) {
        throw "Npcap 的 dumpcap 列表中没有网卡 $($chosen.Name)（$($chosen.Device)）。请重新安装 Wireshark 并勾选 Npcap。"
    }
    return [pscustomobject]@{
        Device = $hit
        Adapter = $chosen
        Description = (Format-AdapterLine -Adapter $chosen)
        NeedsConfirmation = $false
    }
}

function Start-ElevatedCapture {
    param(
        [string]$Python,
        [string[]]$PythonArguments
    )
    $scriptPath = Join-Path $PSScriptRoot 'iptv-provision.py'
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "找不到 iptv-provision.py：$scriptPath"
    }
    $config = [pscustomobject]@{
        Python = $Python
        Script = $scriptPath
        WorkingDirectory = $PSScriptRoot
        Arguments = @($PythonArguments)
        NoPause = [bool]$NoPause
    }
    $configPath = Join-Path $env:TEMP ("iptv-provision-elevated-{0}.json" -f ([guid]::NewGuid().ToString('N')))
    $config | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $configPath -Encoding UTF8

    $powerShellExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argumentLine = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -ElevatedConfig `"$configPath`""
    Write-Host ""
    Write-Host "   正在打开管理员抓包窗口（如系统弹出 UAC，请选「是」）..." -ForegroundColor Cyan
    try {
        $process = Start-Process -FilePath $powerShellExe -Verb RunAs -ArgumentList $argumentLine -Wait -PassThru
    } catch {
        Remove-Item -LiteralPath $configPath -Force -ErrorAction SilentlyContinue
        throw "无法启动管理员抓包窗口：$($_.Exception.Message) 需要同意 UAC 才能实时抓包。"
    }
    $exitCode = $process.ExitCode
    Remove-Item -LiteralPath $configPath -Force -ErrorAction SilentlyContinue
    Write-Host ""
    if ($exitCode -eq 0) {
        Write-Ok "抓包程序已结束（退出码 0）。"
    } else {
        Write-Warn "抓包程序退出码为 $exitCode；请查看管理员窗口中的具体报错。"
    }
    return $exitCode
}

function Invoke-FromElevatedConfig {
    param([string]$ConfigPath)
    $config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $python = [string]$config.Python
    $scriptPath = [string]$config.Script
    $workingDirectory = [string]$config.WorkingDirectory
    $noPause = [bool]$config.NoPause
    $pythonArgs = @($config.Arguments | ForEach-Object { [string]$_ })

    $code = 1
    try {
        Set-Location -LiteralPath $workingDirectory
        $env:PYTHONUTF8 = '1'
        & $python $scriptPath @pythonArgs
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 1 }
    } catch {
        Write-Host "启动抓包程序失败：$($_.Exception.Message)" -ForegroundColor Red
        $code = 1
    }
    if (-not $noPause) {
        try {
            Write-Host ""
            Read-Host "按回车键关闭此窗口" | Out-Null
        } catch {
            # A non-interactive host has nobody to press Enter.
        }
    }
    $script:ElevatedExitCode = $code
}

function Invoke-Setup {
    Write-Host ""
    Write-Host "=== iptv-provision Windows 一键抓包环境 ===" -ForegroundColor Cyan
    Write-Host "仓库目录：$PSScriptRoot"

    Update-SessionPath
    $pythonInfo = Find-Python
    if (-not $pythonInfo) { $pythonInfo = Install-Python }
    Write-Ok "Python $($pythonInfo.Version)：$($pythonInfo.Path)"

    Ensure-CryptoDependency -Python $pythonInfo.Path
    $wireshark = Ensure-Wireshark

    Write-Step "识别机顶盒镜像网卡"
    $adapters = @(Get-PhysicalEthernetAdapters)
    if ($adapters.Count -eq 0) {
        throw "没有找到可用的物理以太网网卡。请确认有线网卡已启用，且没有在设备管理器中被禁用。"
    }
    Write-Info "当前可用的物理以太网网卡："
    for ($i = 0; $i -lt $adapters.Count; $i++) {
        $adapter = $adapters[$i]
        $marker = ''
        if ($adapter.AutoCandidate) { $marker = '  <- 无默认网关' }
        Write-Info ("  [{0}] {1}{2}" -f ($i + 1), (Format-AdapterLine -Adapter $adapter), $marker)
    }

    $resolved = Resolve-CaptureDevice -Adapters $adapters -Devices $wireshark.Devices -Requested $Interface -AllowPrompt (-not $PrepareOnly)
    if ($PrepareOnly) {
        Write-Host ""
        if ($resolved) {
            Write-Ok "抓包环境已就绪，将使用：$($resolved.Description)"
            Write-Host "   下一步：不带 -PrepareOnly 运行本脚本即可启动抓包。"
        } else {
            Write-Ok "依赖已就绪，但没能唯一判断镜像网卡。"
            Write-Host "   请用 -Interface <网卡名称或设备路径> 指定镜像口，例如："
            Write-Host "     setup-windows-capture.cmd -PrepareOnly -Interface `"以太网`""
        }
        $script:SetupExitCode = 0
        return
    }
    if (-not $resolved) { throw "未能确定镜像网卡，请用 -Interface <网卡名称> 指定。" }
    Write-Ok "开始抓包将使用：$($resolved.Description)"
    if ($resolved.Adapter -and $resolved.Adapter.Status -ne 'Up') {
        Write-Info "镜像网卡当前状态为 $($resolved.Adapter.Status)（机顶盒关机时镜像链路断开是正常的）。仍会先开始监听，机顶盒开机后流量会自动出现。"
    }

    $pythonArgs = @('--iface', $resolved.Device)
    if ($UserId) { $pythonArgs += @('--user-id', $UserId) }
    if ($Epg) { $pythonArgs += @('--epg', $Epg) }
    $pythonArgs += @('--timeout', [string]$Timeout)
    if ($OutDir) { $pythonArgs += @('--out-dir', $OutDir) }
    if ($Replace) { $pythonArgs += '--replace' }

    Write-Host ""
    Write-Host "   提示：抓包开始后，请让机顶盒彻底断电再开机，或退出 EPG 后重新进入。"
    if ($Timeout -eq 0) {
        Write-Host "   本次将一直等待，按 Ctrl-C 可取消。"
    } else {
        Write-Host "   本次最多等待 $Timeout 秒。"
    }
    $script:SetupExitCode = Start-ElevatedCapture -Python $pythonInfo.Path -PythonArguments $pythonArgs
}

if ($ElevatedConfig) {
    # Do not assign the function's output: Python's prompts and progress
    # messages must stream to this elevated console, not be swallowed as a
    # return value (which also corrupted the numeric exit code).
    $script:ElevatedExitCode = 1
    Invoke-FromElevatedConfig -ConfigPath $ElevatedConfig
    exit $script:ElevatedExitCode
}

$script:SetupExitCode = 1
try {
    if ($Timeout -lt 0) { throw "-Timeout 不能为负数。" }
    Invoke-Setup
} catch {
    Write-Host ""
    Write-Host "失败：$($_.Exception.Message)" -ForegroundColor Red
    $script:SetupExitCode = 1
}
exit $script:SetupExitCode
