# Sealrun Windows packaging smoke test (phase 3, issue #43).
#
# Runs against the real produced MSIs on a Windows runner:
# silent install, service/ACL/pipe/Firewall/EventLog
# assertions, standard-user access-denied probes, a
# provisioned service start, sentinel-preserving major
# upgrade, downgrade refusal, repair, uninstall preserving
# %ProgramData%\Sealrun, and reinstall reusing the
# preserved identity. Every assertion failure throws and
# fails the job. The script cleans up after itself
# (uninstall, %ProgramData%\Sealrun removal, test user
# removal) in a finally block.
#
# Parameters come from CI (.github/workflows/ci.yml
# windows-smoke job): the primary MSI, the older MSI built
# from the same sources at version 0.0.9, the arm64 MSI
# (built here, install-attempted only to prove the wrong-
# architecture refusal on this amd64 runner) and the
# TEST-ONLY smokeprovision tool (agent/cmd/
# sealrun-smokeprovision) used for test identity
# generation and numeric ACL readback. All artefacts are
# UNSIGNED (amendment G'); the script asserts that.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PrimaryMsi,
    [Parameter(Mandatory = $true)][string]$OldMsi,
    [Parameter(Mandatory = $true)][string]$Arm64Msi,
    [Parameter(Mandatory = $true)][string]$ProvisionTool
)
$ErrorActionPreference = 'Stop'
Set-Variable -Name PSNativeCommandUseErrorActionPreference -Value $false -Scope Global -ErrorAction SilentlyContinue

$AgentSid = 'S-1-5-80-787705517-2111034572-353041054-934407914-43127423'
$SysSid = 'S-1-5-18'
$BaSid = 'S-1-5-32-544'
$BuSid = 'S-1-5-32-545'
$Full = 0x001F01FF
$Rx = 0x001200A9
$Modify = 0x001301BF
$GenRead = 0x00120089
$TraverseOnly = 0x001000A0
$SvcQuery = 0x0002008D
$PipeAgent = 0x00100183

$PdRoot = Join-Path $env:ProgramData 'Sealrun'
$PfRoot = Join-Path ${env:ProgramFiles} 'Sealrun'
$StdUser = 'sealrun-smoke'
$WorkDir = Join-Path $env:TEMP ("sealrun-smoke-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $WorkDir | Out-Null
$script:Sentinels = @{}
$script:InstalledVersion = $null

function Assert-True([bool]$Cond, [string]$Msg) {
    if (-not $Cond) { throw "ASSERT FAILED: $Msg" }
    Write-Host "ok: $Msg"
}
function Assert-Equal([string]$Expected, [string]$Actual, [string]$Msg) {
    Assert-True ($Expected -eq $Actual) "$Msg (expected [$Expected], got [$Actual])"
}
function Rule([string]$Sid, [int]$Mask, [int]$Flags) { return "$Sid|$Mask|$Flags" }

function Invoke-Msi([string]$Msi, [string]$LogName, [string[]]$ExtraArgs = @()) {
    $log = Join-Path $WorkDir $LogName
    $argList = @('/i', "`"$Msi`"") + $ExtraArgs + @('/qn', '/norestart', '/l*v', "`"$log`"")
    $p = Start-Process msiexec.exe -ArgumentList $argList -Wait -PassThru -NoNewWindow
    return $p.ExitCode
}
function Get-SealrunProduct() {
    $roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $found = @(Get-ItemProperty $roots -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'Sealrun' })
    if ($found.Count -gt 0) { return $found[0] }
    return $null
}
function Uninstall-Sealrun([string]$LogName) {
    $product = Get-SealrunProduct
    if ($null -eq $product) { return }
    $log = Join-Path $WorkDir $LogName
    $p = Start-Process msiexec.exe -ArgumentList @('/x', $product.PSChildName, '/qn', '/norestart', '/l*v', "`"$log`"") -Wait -PassThru -NoNewWindow
    if ($p.ExitCode -ne 0) { throw "uninstall failed exit $($p.ExitCode); see $log" }
}
function Invoke-Tool([string[]]$ToolArgs) {
    $lines = & $ProvisionTool @ToolArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw "smokeprovision $($ToolArgs -join ' ') failed exit $LASTEXITCODE : $lines" }
    return @($lines | ForEach-Object { "$_" })
}
function Parse-AclLines([string[]]$Lines) {
    $info = @{ Owner = ''; Group = ''; Protected = ''; Aces = @() }
    foreach ($line in $Lines) {
        if ($line.StartsWith('owner=')) { $info.Owner = $line.Substring(6) }
        elseif ($line.StartsWith('group=')) { $info.Group = $line.Substring(6) }
        elseif ($line.StartsWith('protected=')) { $info.Protected = $line.Substring(10) }
        elseif ($line.StartsWith('ace=')) {
            # Tool lines are type|flags|mask|sid; normalize
            # to sid|mask|flags (Rule order), keeping a
            # non-allow ACE type visible as a mismatch.
            $parts = $line.Substring(4) -split '\|'
            if ($parts.Count -eq 4 -and $parts[0] -eq '0') {
                $info.Aces += "$($parts[3])|$($parts[2])|$($parts[1])"
            } else {
                $info.Aces += "BADACE|$line"
            }
        }
    }
    return $info
}
function Assert-AclInfo([hashtable]$Info, [string]$Label, [string]$Owner, [string]$Group, [string]$Protected, [string[]]$Rules) {
    if ($Owner) { Assert-Equal $Owner $Info.Owner "$Label owner" }
    if ($Group) { Assert-Equal $Group $Info.Group "$Label group" }
    if ($Protected) { Assert-Equal $Protected $Info.Protected "$Label protected DACL" }
    $got = (@($Info.Aces) | Sort-Object) -join ';'
    $want = (@($Rules) | Sort-Object) -join ';'
    Assert-Equal $want $got "$Label ACE set"
}
function Assert-PathAcl([string]$Path, [string]$Label, [string]$Owner, [string]$Group, [string]$Protected, [string[]]$Rules) {
    $info = Parse-AclLines (Invoke-Tool @('acl', $Path))
    Assert-AclInfo $info $Label $Owner $Group $Protected $Rules
}
function Get-MsiVersion([string]$Path) {
    if ($Path -match 'sealrun-([0-9]+\.[0-9]+\.[0-9]+)-windows-') { return $Matches[1] }
    throw "cannot parse version from $Path"
}
function Assert-Unsigned([string]$Path) {
    $sig = Get-AuthenticodeSignature $Path
    Assert-True ($sig.Status -ne 'Valid') "artefact is unsigned ($Path status=$($sig.Status))"
    Write-Host "UNSIGNED artefact: $Path"
}
function Assert-NoFirewall([string]$Stage) {
    $rules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
        $_.DisplayName -match 'Sealrun' -or $_.Description -match 'Sealrun' -or $_.Name -match 'Sealrun'
    })
    Assert-True ($rules.Count -eq 0) "$Stage no firewall rule names Sealrun (found $($rules.Count))"
}
function Assert-EventSource([string]$Name, [bool]$Exists, [string]$Stage) {
    $actual = [System.Diagnostics.EventLog]::SourceExists($Name)
    Assert-True ($actual -eq $Exists) "$Stage event source $Name exists=$Exists (got $actual)"
}
function Assert-Event([string]$Source, [int]$Id, [string]$Stage) {
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $Source; Id = $Id } -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($ev) { Assert-True $true "$Stage event $Source/$Id present"; return }
        Start-Sleep -Milliseconds 500
    }
    throw "ASSERT FAILED: $Stage event $Source/$Id never appeared"
}
function Wait-ServiceState([string]$Name, [string]$State, [int]$TimeoutSec = 30) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service $Name -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq $State) { return }
        Start-Sleep -Milliseconds 250
    }
    throw "ASSERT FAILED: service $Name did not reach $State"
}
function Assert-ServiceSettings([string]$Stage) {
    $agentPath = "`"$PfRoot\sealrun.exe`" serve --config `"$PdRoot\config.yaml`""
    $helperPath = "`"$PfRoot\sealrun-helper.exe`""
    $expect = @{
        'Sealrun'       = @{ Display = 'Sealrun Agent'; StartName = 'NT SERVICE\Sealrun'; Path = $agentPath; Privs = @('SeChangeNotifyPrivilege') }
        'SealrunHelper' = @{ Display = 'Sealrun Helper'; StartName = 'LocalSystem'; Path = $helperPath; Privs = @('SeChangeNotifyPrivilege', 'SeImpersonatePrivilege', 'SeShutdownPrivilege') }
    }
    foreach ($name in $expect.Keys) {
        $e = $expect[$name]
        $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"
        Assert-True ($null -ne $svc) "$Stage service $name exists"
        Assert-Equal $e.Display $svc.DisplayName "$Stage $name display name"
        Assert-Equal 'Auto' $svc.StartMode "$Stage $name start mode"
        Assert-Equal $e.StartName $svc.StartName "$Stage $name account"
        Assert-Equal $e.Path $svc.PathName "$Stage $name binary path"
        $svcKey = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -ErrorAction Stop
        $delayed = $svcKey.DelayedAutostart
        Assert-True ($delayed -eq 1) "$Stage $name delayed autostart (DelayedAutostart=$delayed)"
        # Amendment D registry pins (preferred over parsing
        # sc.exe text, whose wording varies by version): the
        # non-crash flag stays off so a clean stop never
        # triggers rollback, FailureCommand names the
        # retained previous helper binary, and the
        # FailureActions blob is reset 86400, reboot field
        # 0, command field 1 (sentinel: the command string
        # lives in FailureCommand), 3 actions at offset 20
        # -- restart after 5000, restart after 15000, then
        # run-command (type 3) with delay 0.
        Assert-True ($svcKey.FailureActionsOnNonCrashFailures -eq 0) "$Stage $name failure-actions-on-non-crash flag off"
        $expectedFailureCommand = "`"$PfRoot\sealrun-helper.prev.exe`" update-rollback"
        Assert-True ($svcKey.FailureCommand -eq $expectedFailureCommand) "$Stage $name FailureCommand rollback command (expected [$expectedFailureCommand], got [$($svcKey.FailureCommand)])"
        $blobHex = ([System.BitConverter]::ToString($svcKey.FailureActions) -replace '-', '')
        Assert-Equal '8051010000000000010000000300000014000000010000008813000001000000983A00000300000000000000' $blobHex "$Stage $name FailureActions blob"
        $qfail = (& sc.exe qfailure $name 2>&1 | Out-String)
        Assert-True ($qfail -match 'RESET_PERIOD \(in seconds\)\s+: 86400') "$Stage $name failure reset period 86400"
        Assert-True (($qfail -match 'RUN[ _]COMMAND') -or ($qfail -match 'COMMAND_LINE')) "$Stage $name failure action runs a command (sc.exe qfailure)"
        $delays = @([regex]::Matches($qfail, 'Delay = (\d+) milliseconds') | ForEach-Object { $_.Groups[1].Value })
        Assert-True ($delays.Count -ge 2) "$Stage $name failure-action delays present (got $($delays -join ','))"
        Assert-Equal '5000' $delays[0] "$Stage $name first failure-action delay"
        Assert-Equal '15000' $delays[1] "$Stage $name second failure-action delay"
        $qprivs = (& sc.exe qprivs $name 2>&1 | Out-String)
        $privs = @([regex]::Matches($qprivs, 'Se\w+Privilege') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        Assert-Equal (($e.Privs | Sort-Object) -join ',') ($privs -join ',') "$Stage $name required privileges"
        $info = Parse-AclLines (Invoke-Tool @('servicedacl', $name))
        # The SCM strips SYNCHRONIZE from service-object
        # masks, so service Full reads back 0x000F01FF
        # rather than the file Full 0x001F01FF.
        Assert-AclInfo $info "$Stage $name service DACL" $SysSid $SysSid '1' @(
            (Rule $SysSid 0x000F01FF 0), (Rule $BaSid 0x000F01FF 0), (Rule $BuSid $SvcQuery 0))
    }
    $resolved = ([System.Security.Principal.NTAccount]'NT SERVICE\Sealrun').Translate([System.Security.Principal.SecurityIdentifier]).Value
    Assert-Equal $AgentSid $resolved "$Stage NT SERVICE\Sealrun resolves to pinned SID"
}
function Assert-FilesystemTable([string]$Stage) {
    Assert-PathAcl $PfRoot "$Stage ProgramFiles\Sealrun" $BaSid $BaSid '1' @(
        (Rule $SysSid $Full 3), (Rule $BaSid $Full 3), (Rule $BuSid $Rx 3), (Rule $AgentSid $Rx 3))
    Assert-PathAcl (Join-Path $PfRoot 'sealrun-helper.exe') "$Stage sealrun-helper.exe" $BaSid $BaSid '1' @(
        (Rule $SysSid $Full 0), (Rule $BaSid $Full 0))
    Assert-PathAcl $PdRoot "$Stage ProgramData\Sealrun root" $BaSid $BaSid '1' @(
        (Rule $SysSid $Full 3), (Rule $BaSid $Full 3), (Rule $AgentSid $TraverseOnly 0))
    foreach ($example in @('config.yaml.example', 'policy.yaml.example', 'operator-trust.json.example')) {
        Assert-PathAcl (Join-Path $PdRoot $example) "$Stage $example" $BaSid $BaSid '1' @(
            (Rule $SysSid $Full 0), (Rule $BaSid $Full 0), (Rule $AgentSid $GenRead 0))
    }
    Assert-PathAcl (Join-Path $PdRoot 'trust') "$Stage trust dir" $BaSid $BaSid '1' @(
        (Rule $SysSid $Full 3), (Rule $BaSid $Full 3), (Rule $AgentSid $Rx 3))
    Assert-PathAcl (Join-Path $PdRoot 'state') "$Stage state dir" $BaSid $BaSid '1' @(
        (Rule $SysSid $Full 3), (Rule $BaSid $Full 3), (Rule $AgentSid $Modify 3))
    Assert-PathAcl (Join-Path $PdRoot 'update-handoff') "$Stage update-handoff dir" $BaSid $BaSid '1' @(
        (Rule $SysSid $Full 3), (Rule $BaSid $Full 3), (Rule $AgentSid $Modify 3))
    foreach ($dir in @('helper', 'helper\state')) {
        Assert-PathAcl (Join-Path $PdRoot $dir) "$Stage $dir" $BaSid $BaSid '1' @(
            (Rule $SysSid $Full 3), (Rule $BaSid $Full 3))
    }
    foreach ($example in @('helper\allowlist.json.example', 'helper\operator-trust.json.example', 'helper\update-trust.json.example', 'helper\revocations-update.json.example', 'helper\state\state.json')) {
        Assert-PathAcl (Join-Path $PdRoot $example) "$Stage $example" $BaSid $BaSid '1' @(
            (Rule $SysSid $Full 0), (Rule $BaSid $Full 0))
    }
}
function Assert-Examples([string]$Stage) {
    $linuxExamples = Join-Path $PSScriptRoot '..\linux\examples'
    $files = @(
        @{ Installed = (Join-Path $PdRoot 'config.yaml.example'); Linux = 'config.yaml.example' },
        @{ Installed = (Join-Path $PdRoot 'policy.yaml.example'); Linux = 'policy.yaml.example' },
        @{ Installed = (Join-Path $PdRoot 'operator-trust.json.example'); Linux = 'operator-trust.json.example' },
        @{ Installed = (Join-Path $PdRoot 'helper\allowlist.json.example'); Linux = 'helper\allowlist.json.example' },
        @{ Installed = (Join-Path $PdRoot 'helper\operator-trust.json.example'); Linux = 'helper\operator-trust.json.example' },
        @{ Installed = (Join-Path $PdRoot 'helper\update-trust.json.example'); Linux = 'helper\update-trust.json.example' },
        @{ Installed = (Join-Path $PdRoot 'helper\revocations-update.json.example'); Linux = 'helper\revocations-update.json.example' })
    foreach ($f in $files) {
        Assert-True (Test-Path $f.Installed) "$Stage example present $($f.Installed)"
        $linuxPath = Join-Path $linuxExamples $f.Linux
        if (Test-Path $linuxPath) {
            $want = (Get-FileHash $linuxPath -Algorithm SHA256).Hash
            $got = (Get-FileHash $f.Installed -Algorithm SHA256).Hash
            Assert-Equal $want $got "$Stage example refreshed $($f.Linux)"
        }
    }
}
function Assert-SeededState([string]$Stage) {
    $path = Join-Path $PdRoot 'helper\state\state.json'
    $bytes = [System.IO.File]::ReadAllText($path)
    Assert-Equal "{`"version`":1,`"replay_records`":[],`"idempotency_records`":[]}`n" $bytes "$Stage seeded helper state.json exact bytes"
}
function Test-PipeOpen([int]$TimeoutMs) {
    try {
        $c = New-Object System.IO.Pipes.NamedPipeClientStream -ArgumentList '.','sealrun-helper'
        $c.Connect($TimeoutMs)
        $c.Close()
        return $true
    } catch {
        return $false
    }
}
function Assert-NoListeners([string]$Stage) {
    $pids = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq 'sealrun.exe' -or $_.Name -eq 'sealrun-helper.exe' } |
        ForEach-Object { $_.ProcessId })
    if ($pids.Count -eq 0) { Assert-True $false "$Stage sealrun processes running for listener check" }
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $pids -contains $_.OwningProcess })
    Assert-True ($listeners.Count -eq 0) "$Stage no listening socket (found $($listeners.Count))"
}
function Set-ProvisionedAcl([string]$Path, [bool]$AgentRead, [string]$Stage) {
    $grants = @("*$SysSid`:F", "*$BaSid`:F")
    if ($AgentRead) { $grants += "*$AgentSid`:R" }
    $icaclsArgs = @($Path, '/inheritance:r', '/grant:r') + $grants
    & icacls @icaclsArgs | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) "$Stage icacls grant $Path"
    & icacls $Path /setowner "*$BaSid" | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) "$Stage icacls setowner $Path"
}
function Provision-TestMaterial([string]$Stage) {
    # Documented provisioning steps (docs/windows-packaging.md):
    # copy the shipped examples, edit config, apply the exact
    # icacls ACLs. Test identity/anchors/allowlist material is
    # generated by the TEST-ONLY smokeprovision tool; the
    # icacls steps then run exactly as documented.
    Copy-Item (Join-Path $PdRoot 'config.yaml.example') (Join-Path $PdRoot 'config.yaml') -Force
    Copy-Item (Join-Path $PdRoot 'policy.yaml.example') (Join-Path $PdRoot 'policy.yaml') -Force
    Copy-Item (Join-Path $PdRoot 'operator-trust.json.example') (Join-Path $PdRoot 'operator-trust.json') -Force
    Copy-Item (Join-Path $PdRoot 'helper\allowlist.json.example') (Join-Path $PdRoot 'helper\allowlist.json') -Force
    Copy-Item (Join-Path $PdRoot 'helper\operator-trust.json.example') (Join-Path $PdRoot 'helper\operator-trust.json') -Force
    $out = Invoke-Tool @('provision', $PdRoot)
    $machineId = $null; $caFp = $null; $serverUrl = $null
    foreach ($line in $out) {
        if ($line -match '^machine_id=(.+)$') { $machineId = $Matches[1] }
        if ($line -match '^ca_fingerprint=(.+)$') { $caFp = $Matches[1] }
        if ($line -match '^server_url=(.+)$') { $serverUrl = $Matches[1] }
    }
    Assert-True ($machineId -and $caFp -and $serverUrl) "$Stage provision tool outputs"
    $cfgPath = Join-Path $PdRoot 'config.yaml'
    $cfg = [System.IO.File]::ReadAllText($cfgPath)
    $cfg = $cfg.Replace('https://sealrun.example.net', $serverUrl).Replace(('0' * 64), $caFp)
    [System.IO.File]::WriteAllText($cfgPath, $cfg, (New-Object System.Text.UTF8Encoding($false)))
    Set-ProvisionedAcl (Join-Path $PdRoot 'config.yaml') $true $Stage
    Set-ProvisionedAcl (Join-Path $PdRoot 'policy.yaml') $true $Stage
    Set-ProvisionedAcl (Join-Path $PdRoot 'operator-trust.json') $true $Stage
    Set-ProvisionedAcl (Join-Path $PdRoot 'helper\allowlist.json') $false $Stage
    Set-ProvisionedAcl (Join-Path $PdRoot 'helper\operator-trust.json') $false $Stage
    foreach ($f in @('config.yaml', 'policy.yaml', 'operator-trust.json')) {
        $rules = @((Rule $SysSid $Full 0), (Rule $BaSid $Full 0), (Rule $AgentSid $GenRead 0))
        Assert-PathAcl (Join-Path $PdRoot $f) "$Stage provisioned $f" $BaSid $null '1' $rules
    }
    foreach ($f in @('helper\allowlist.json', 'helper\operator-trust.json')) {
        $rules = @((Rule $SysSid $Full 0), (Rule $BaSid $Full 0))
        Assert-PathAcl (Join-Path $PdRoot $f) "$Stage provisioned $f" $BaSid $null '1' $rules
    }
    Write-Host "ok: $Stage provisioned machine_id=$machineId"
}
function Start-SealrunServices([string]$Stage) {
    Start-Service 'SealrunHelper' -ErrorAction Stop
    Wait-ServiceState 'SealrunHelper' 'Running' 30
    Start-Service 'Sealrun' -ErrorAction Stop
    Wait-ServiceState 'Sealrun' 'Running' 30
    Write-Host "ok: $Stage services running (helper first, then agent)"
}
function Stop-SealrunServices([string]$Stage) {
    foreach ($name in @('Sealrun', 'SealrunHelper')) {
        $svc = Get-Service $name -ErrorAction SilentlyContinue
        if ($null -eq $svc) { continue }
        if ($svc.Status -eq 'Running') {
            Stop-Service $name -Force -ErrorAction SilentlyContinue
        }
        Wait-ServiceState $name 'Stopped' 30
    }
    Write-Host "ok: $Stage services stopped cleanly"
}
function Invoke-StandardUserProbes([string]$Stage) {
    $existing = Get-LocalUser -Name $StdUser -ErrorAction SilentlyContinue
    if ($existing) { Remove-LocalUser -Name $StdUser }
    $pwText = ([guid]::NewGuid().ToString('N') + 'Aa1!xx')
    $pw = ConvertTo-SecureString $pwText -AsPlainText -Force
    New-LocalUser -Name $StdUser -Password $pw -AccountNeverExpires -PasswordNeverExpires | Out-Null
    $cred = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$StdUser", $pw)
    # The probe itself is a mode of the smokeprovision Go
    # tool, run below as a scheduled task in the standard
    # user's stored-credential logon (direct cross-user
    # process creation fails DLL initialization in the
    # non-interactive smoke session). Its output goes to a
    # dedicated directory the standard user may write.
    $probeDir = Join-Path $env:SystemDrive 'Temp\sealrun-smoke-probe'
    if (Test-Path $probeDir) { Remove-Item $probeDir -Recurse -Force }
    New-Item -ItemType Directory -Force $probeDir | Out-Null
    & icacls $probeDir /grant "*S-1-5-32-545:M" | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) "$Stage probe dir ACL"
    $outFile = Join-Path $probeDir 'probe.out.txt'
    $toolAbs = (Resolve-Path $ProvisionTool).Path
    # The standard user needs SeBatchLogonRight for the
    # stored-credential task logon (not granted to Users by
    # default on Windows Server). Grant it for the probe
    # duration only and revoke it right after reading the
    # results (targeted LSA change via the smoke tool).
    & $toolAbs grantbatch $StdUser
    Assert-True ($LASTEXITCODE -eq 0) "$Stage grant batch logon right"
    # Run the probe as a scheduled task in the standard
    # user's stored-credential logon: Start-Process
    # -Credential fails process initialization
    # (STATUS_DLL_INIT_FAILED) for any binary in the
    # non-interactive smoke session, while a scheduled
    # task starts cleanly in session 0.
    $action = New-ScheduledTaskAction -Execute $toolAbs -Argument ('probe "' + $outFile + '" "' + $PdRoot + '" "' + $PfRoot + '"')
    $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1))
    Register-ScheduledTask -TaskName 'SealrunSmokeProbe' -Action $action -Trigger $trigger -User "$env:COMPUTERNAME\$StdUser" -Password $pwText -Force | Out-Null
    & schtasks.exe /run /tn SealrunSmokeProbe | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) "$Stage probe task started"
    $probeDeadline = (Get-Date).AddSeconds(90)
    while (-not (Test-Path $outFile) -and (Get-Date) -lt $probeDeadline) { Start-Sleep -Milliseconds 500 }
    Unregister-ScheduledTask -TaskName 'SealrunSmokeProbe' -Confirm:$false -ErrorAction SilentlyContinue
    Assert-True (Test-Path $outFile) "$Stage standard-user probe ran (scheduled task)"
    # The probe creates the output file before its final
    # write completes; retry the read until the handle is
    # free instead of racing the writer.
    $lines = $null
    while ($null -eq $lines -and (Get-Date) -lt $probeDeadline) {
        try { $lines = @([System.IO.File]::ReadAllLines($outFile)) }
        catch { Start-Sleep -Milliseconds 500 }
    }
    Assert-True ($null -ne $lines) "$Stage standard-user probe output readable"
    Remove-Item $probeDir -Recurse -Force -ErrorAction SilentlyContinue
    & $toolAbs revokebatch $StdUser
    Assert-True ($LASTEXITCODE -eq 0) "$Stage revoke batch logon right"
    foreach ($name in @('read-config', 'read-identity', 'read-audit', 'read-helper-state', 'read-helper-allowlist', 'write-root', 'write-state', 'exec-helper', 'open-pipe', 'stop-service', 'config-service')) {
        Assert-True (($lines -contains "$name=DENIED")) "$Stage standard user denied: $name (probe: $($lines -join '; '))"
    }
    $svc = Get-Service 'Sealrun' -ErrorAction Stop
    Assert-True ($svc.Status -eq 'Running') "$Stage agent still running after standard-user stop attempt"
}
function Get-SharedHash([string]$Path) {
    # The running agent holds state\audit.log open;
    # Get-FileHash (share-read only) is refused. Open with
    # share-read-write so sentinel hashing works while the
    # services are running.
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $h = $sha.ComputeHash($fs) } finally { $sha.Dispose() }
        return ([System.BitConverter]::ToString($h) -replace '-', '')
    } finally { $fs.Close() }
}
function Add-Sentinel([string]$Name, [string]$Path) {
    $script:Sentinels[$Name] = @{ Path = $Path; Hash = (Get-SharedHash $Path) }
}
function Assert-Sentinels([string]$Stage) {
    foreach ($name in $script:Sentinels.Keys) {
        $s = $script:Sentinels[$name]
        Assert-True (Test-Path $s.Path) "$Stage sentinel $name still exists"
        $now = Get-SharedHash $s.Path
        Assert-Equal $s.Hash $now "$Stage sentinel preserved $name"
    }
}
function Write-Ascii([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.Encoding]::ASCII)
}

try {
    # msiexec refuses relative package paths (error 1619
    # "could not be opened") because the installer service
    # resolves them outside the caller's directory.
    $PrimaryMsi = (Resolve-Path $PrimaryMsi).Path
    $OldMsi = (Resolve-Path $OldMsi).Path
    $Arm64Msi = (Resolve-Path $Arm64Msi).Path
    $oldVersion = Get-MsiVersion $OldMsi
    $primaryVersion = Get-MsiVersion $PrimaryMsi
    Write-Host "=== sealrun windows smoke: old=$oldVersion primary=$primaryVersion ==="
    Assert-Unsigned $PrimaryMsi
    Assert-Unsigned $OldMsi
    Assert-Unsigned $Arm64Msi

    # Pre-clean (idempotent reruns on a developer machine).
    try { Stop-SealrunServices 'pre-clean' } catch { Write-Host "pre-clean stop skipped: $_" }
    Uninstall-Sealrun 'preclean-uninstall.log'
    if (Test-Path $PdRoot) { Remove-Item $PdRoot -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path $PfRoot) { Remove-Item $PfRoot -Recurse -Force -ErrorAction SilentlyContinue }

    # Wrong architecture is refused and installs nothing.
    $code = Invoke-Msi $Arm64Msi 'wrong-arch.log'
    Assert-True ($code -ne 0) "wrong-arch arm64 MSI refused on amd64 (exit $code)"
    $svc = Get-Service 'Sealrun' -ErrorAction SilentlyContinue
    Assert-True ($null -eq $svc) 'wrong-arch refusal left no service behind'

    # Fresh install of the OLD version (same sources).
    $code = Invoke-Msi $OldMsi 'install-old.log'
    Assert-True ($code -eq 0) "old MSI silent install (exit $code)"
    $product = Get-SealrunProduct
    Assert-True ($null -ne $product) 'old product registered'
    Assert-Equal $oldVersion $product.DisplayVersion 'old DisplayVersion'
    Assert-ServiceSettings 'fresh-install'
    # Directory inheritance flags are (OI)(CI)=3 everywhere
    # except files; Assert-FilesystemTable uses 3 for dirs.
    Assert-FilesystemTable 'fresh-install'
    Assert-Examples 'fresh-install'
    Assert-SeededState 'fresh-install'
    Assert-True ((Get-Service 'Sealrun').Status -eq 'Stopped') 'fresh install agent stopped'
    Assert-True ((Get-Service 'SealrunHelper').Status -eq 'Stopped') 'fresh install helper stopped'
    Assert-NoFirewall 'fresh-install'
    Assert-EventSource 'Sealrun' $true 'fresh-install'
    Assert-EventSource 'SealrunHelper' $true 'fresh-install'

    # Unprovisioned starts fail closed: helper exit 3 with
    # no pipe, agent exit 3, and neither restart-loops
    # (failure-actions flag off): still stopped after >5s.
    try { Start-Service 'SealrunHelper' -ErrorAction Stop } catch { Write-Host "ok: unprovisioned helper start refused by SCM ($($_.Exception.Message))" }
    Wait-ServiceState 'SealrunHelper' 'Stopped' 15
    Start-Sleep -Seconds 7
    Assert-True ((Get-Service 'SealrunHelper').Status -eq 'Stopped') 'unprovisioned helper stays stopped (no restart loop)'
    Assert-True (-not (Test-PipeOpen 2000)) 'unprovisioned helper created no pipe'
    Assert-Event 'SealrunHelper' 2002 'unprovisioned-helper'
    try { Start-Service 'Sealrun' -ErrorAction Stop } catch { Write-Host "ok: unprovisioned agent start refused by SCM ($($_.Exception.Message))" }
    Wait-ServiceState 'Sealrun' 'Stopped' 15
    Start-Sleep -Seconds 7
    Assert-True ((Get-Service 'Sealrun').Status -eq 'Stopped') 'unprovisioned agent stays stopped (no restart loop)'
    Assert-Event 'Sealrun' 1002 'unprovisioned-agent'

    # Provision via the documented steps, start, use.
    Provision-TestMaterial 'provisioned'
    Start-SealrunServices 'provisioned'
    $pipeInfo = Parse-AclLines (Invoke-Tool @('pipeacl'))
    Assert-AclInfo $pipeInfo 'provisioned live pipe DACL' $SysSid $SysSid '1' @(
        (Rule $SysSid $Full 0), (Rule $BaSid $Full 0), (Rule $AgentSid $PipeAgent 0))
    $auditPath = Join-Path $PdRoot 'state\audit.log'
    $deadline = (Get-Date).AddSeconds(20)
    while (-not (Test-Path $auditPath) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
    Assert-True (Test-Path $auditPath) 'provisioned agent created state\audit.log'
    $helperPubPath = Join-Path $PdRoot 'helper-public\audit-public-key.pub'
    $pubDeadline = (Get-Date).AddSeconds(20)
    while (-not (Test-Path $helperPubPath) -and (Get-Date) -lt $pubDeadline) { Start-Sleep -Milliseconds 250 }
    Assert-True (Test-Path $helperPubPath) 'provisioned helper published helper-public/audit-public-key.pub'
    Start-Sleep -Seconds 3
    Assert-True ((Get-Service 'Sealrun').Status -eq 'Running') 'provisioned agent stays running against no server (degraded)'
    Assert-NoListeners 'provisioned'
    Assert-NoFirewall 'provisioned'
    Invoke-StandardUserProbes 'provisioned'
    Stop-SealrunServices 'provisioned-stop'
    Assert-Event 'Sealrun' 1000 'provisioned'
    Assert-Event 'Sealrun' 1001 'provisioned'
    Assert-Event 'SealrunHelper' 2000 'provisioned'
    Assert-Event 'SealrunHelper' 2001 'provisioned'

    # Sentinels (upgrade must preserve byte for byte),
    # tampered example (upgrade must refresh), loosened
    # ACL (upgrade must re-assert).
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::AppendAllText((Join-Path $PdRoot 'config.yaml'), "`n# smoke-sentinel`n", $ascii)
    [System.IO.File]::AppendAllText((Join-Path $PdRoot 'policy.yaml'), "`n# smoke-sentinel`n", $ascii)
    $anchorsPath = Join-Path $PdRoot 'operator-trust.json'
    [System.IO.File]::AppendAllText($anchorsPath, "`n", $ascii)
    Write-Ascii (Join-Path $PdRoot 'trust\sentinel.txt') "trust sentinel`n"
    Write-Ascii (Join-Path $PdRoot 'state\catalogue.json') "{}`n"
    Write-Ascii (Join-Path $PdRoot 'state\sentinel.txt') "state sentinel`n"
    Write-Ascii (Join-Path $PdRoot 'helper\sentinel.txt') "helper sentinel`n"
    Write-Ascii (Join-Path $PdRoot 'helper\state\sentinel.txt') "helper state sentinel`n"
    $markerState = '{"version":1,"replay_records":[],"idempotency_records":[]}   ' + "`n"
    Write-Ascii (Join-Path $PdRoot 'helper\state\state.json') $markerState
    Write-Ascii (Join-Path $PdRoot 'config.yaml.example') "tampered example`n"
    Start-SealrunServices 'pre-upgrade'
    Start-Sleep -Seconds 4
    Add-Sentinel 'config' (Join-Path $PdRoot 'config.yaml')
    Add-Sentinel 'policy' (Join-Path $PdRoot 'policy.yaml')
    Add-Sentinel 'anchors' $anchorsPath
    Add-Sentinel 'trust-sentinel' (Join-Path $PdRoot 'trust\sentinel.txt')
    Add-Sentinel 'state-catalogue' (Join-Path $PdRoot 'state\catalogue.json')
    Add-Sentinel 'state-audit' $auditPath
    Add-Sentinel 'state-sentinel' (Join-Path $PdRoot 'state\sentinel.txt')
    Add-Sentinel 'helper-sentinel' (Join-Path $PdRoot 'helper\sentinel.txt')
    Add-Sentinel 'helper-state-sentinel' (Join-Path $PdRoot 'helper\state\sentinel.txt')
    Add-Sentinel 'helper-marker-state' (Join-Path $PdRoot 'helper\state\state.json')
    Add-Sentinel 'machine-id' (Join-Path $PdRoot 'state\identity\machine-id')
    & icacls (Join-Path $PdRoot 'state') /grant "*$BuSid`:(OI)(CI)M" | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) 'loosened state ACL with icacls'
    $loosened = Parse-AclLines (Invoke-Tool @('acl', (Join-Path $PdRoot 'state')))
    Assert-True (($loosened.Aces | Where-Object { $_ -like "$BuSid|*" }).Count -ge 1) 'state ACL loosened with a Users ACE (pre-upgrade sanity)'

    # Retained .prev pair (signed update, amendment D):
    # created at runtime by updates, NOT MSI components, so
    # a major upgrade must leave planted copies untouched.
    # The dummies are removed again right after the
    # post-upgrade assertion below: the MSI does not own
    # them, and leaving them in %ProgramFiles%\Sealrun would
    # keep the install directory non-empty at uninstall and
    # break that stage's removal assertion.
    $prevAgentPath = Join-Path $PfRoot 'sealrun.prev.exe'
    $prevHelperPath = Join-Path $PfRoot 'sealrun-helper.prev.exe'
    Write-Ascii $prevAgentPath "prev agent sentinel`n"
    Write-Ascii $prevHelperPath "prev helper sentinel`n"

    # Major upgrade: services left stopped (M'),
    # sentinels and marker seed preserved, examples
    # refreshed, loosened ACL re-asserted.
    $code = Invoke-Msi $PrimaryMsi 'upgrade-primary.log'
    Assert-True ($code -eq 0) "major upgrade install (exit $code)"
    Assert-Equal $primaryVersion (Get-SealrunProduct).DisplayVersion 'upgraded DisplayVersion'
    Assert-True ((Get-Service 'Sealrun').Status -eq 'Stopped') 'upgrade leaves agent stopped (M)'
    Assert-True ((Get-Service 'SealrunHelper').Status -eq 'Stopped') 'upgrade leaves helper stopped (M)'
    Assert-Sentinels 'post-upgrade'
    Assert-True (Test-Path $prevAgentPath) 'post-upgrade sealrun.prev.exe survived major upgrade (not an MSI component)'
    Assert-True (Test-Path $prevHelperPath) 'post-upgrade sealrun-helper.prev.exe survived major upgrade (not an MSI component)'
    Assert-Equal "prev agent sentinel`n" ([System.IO.File]::ReadAllText($prevAgentPath)) 'post-upgrade sealrun.prev.exe content preserved'
    Assert-Equal "prev helper sentinel`n" ([System.IO.File]::ReadAllText($prevHelperPath)) 'post-upgrade sealrun-helper.prev.exe content preserved'
    Remove-Item $prevAgentPath -Force
    Remove-Item $prevHelperPath -Force
    # The audit log legitimately grows on later starts, so
    # its byte-identical assertion ends at the upgrade
    # itself (the point issue #43 pins); every other
    # sentinel keeps being asserted to the end.
    $script:Sentinels.Remove('state-audit')
    $markerNow = [System.IO.File]::ReadAllText((Join-Path $PdRoot 'helper\state\state.json'))
    Assert-Equal $markerState $markerNow 'post-upgrade marker state.json not re-seeded (B)'
    Assert-Examples 'post-upgrade'
    Assert-ServiceSettings 'post-upgrade'
    Assert-FilesystemTable 'post-upgrade'
    Assert-NoFirewall 'post-upgrade'
    Start-SealrunServices 'post-upgrade'
    Stop-SealrunServices 'post-upgrade-stop'

    # Downgrade refused, installation unchanged.
    $code = Invoke-Msi $OldMsi 'downgrade.log'
    Assert-True ($code -ne 0) "downgrade refused (exit $code)"
    Assert-Equal $primaryVersion (Get-SealrunProduct).DisplayVersion 'downgrade refusal kept primary version'
    Assert-True ((Get-Service 'Sealrun').Status -eq 'Stopped') 'downgrade refusal left agent stopped'

    # Repair restores a deleted binary and the pinned
    # ACL, and never touches state content.
    & icacls (Join-Path $PdRoot 'state') /grant "*$BuSid`:(OI)(CI)M" | Out-Null
    Remove-Item (Join-Path $PfRoot 'sealrun-helper.exe') -Force
    # REINSTALL properties rather than the /f switch: /f
    # hangs the msiexec client before transaction start in
    # non-interactive smoke sessions (proven against a
    # trivial one-file MSI on the test runner), while the
    # property form repairs missing files identically.
    $code = Invoke-Msi $PrimaryMsi 'repair.log' @('REINSTALL=ALL', 'REINSTALLMODE=vomus')
    Assert-True ($code -eq 0) "repair install (exit $code)"
    Assert-True (Test-Path (Join-Path $PfRoot 'sealrun-helper.exe')) 'repair restored helper binary'
    Assert-Sentinels 'post-repair'
    $stateInfo = Parse-AclLines (Invoke-Tool @('acl', (Join-Path $PdRoot 'state')))
    Assert-AclInfo $stateInfo 'post-repair state ACL re-asserted' $BaSid $BaSid '1' @(
        (Rule $SysSid $Full 3), (Rule $BaSid $Full 3), (Rule $AgentSid $Modify 3))

    # Uninstall removes services, binaries, install dir
    # and Event Log sources; the whole ProgramData tree
    # (identity, config, state, audit, helper state)
    # survives byte for byte.
    Uninstall-Sealrun 'uninstall.log'
    Assert-True ($null -eq (Get-Service 'Sealrun' -ErrorAction SilentlyContinue)) 'uninstall removed agent service'
    Assert-True ($null -eq (Get-Service 'SealrunHelper' -ErrorAction SilentlyContinue)) 'uninstall removed helper service'
    Assert-True (-not (Test-Path $PfRoot)) 'uninstall removed install directory'
    Assert-EventSource 'Sealrun' $false 'post-uninstall'
    Assert-EventSource 'SealrunHelper' $false 'post-uninstall'
    Assert-NoFirewall 'post-uninstall'
    Assert-Sentinels 'post-uninstall'
    # Issue #44 amendment C: serve migrates the legacy pair
    # to gen-0 + current.json on first start; the machine
    # identity is preserved in the generation layout.
    Assert-True ((Test-Path (Join-Path $PdRoot 'state\identity\machine-id')) -and (Test-Path (Join-Path $PdRoot 'state\identity\current.json')) -and (Test-Path (Join-Path $PdRoot 'state\identity\gen-0\identity.key'))) 'uninstall preserved machine identity'

    # Reinstall reuses the preserved identity and state.
    $code = Invoke-Msi $PrimaryMsi 'reinstall.log'
    Assert-True ($code -eq 0) "reinstall after uninstall (exit $code)"
    Assert-Sentinels 'post-reinstall'
    Start-SealrunServices 'post-reinstall'
    Stop-SealrunServices 'post-reinstall-stop'
    # The marker state.json (valid bytes, distinct from the
    # seed) must have survived reinstall too.
    $markerNow = [System.IO.File]::ReadAllText((Join-Path $PdRoot 'helper\state\state.json'))
    Assert-Equal $markerState $markerNow 'reinstall preserved marker state.json (B)'

    Write-Host 'SMOKE PASS'
} finally {
    try { Stop-SealrunServices 'cleanup' } catch { Write-Host "cleanup stop: $_" }
    try { Uninstall-Sealrun 'cleanup-uninstall.log' } catch { Write-Host "cleanup uninstall: $_" }
    try {
        if (Test-Path $PdRoot) { Remove-Item $PdRoot -Recurse -Force -ErrorAction Stop }
        if (Test-Path $PfRoot) { Remove-Item $PfRoot -Recurse -Force -ErrorAction Stop }
    } catch { Write-Host "cleanup tree removal: $_" }
    try {
        # Revoke the probe's batch-logon right if an early
        # failure skipped the in-function revoke.
        & (Resolve-Path $ProvisionTool).Path revokebatch $StdUser 2>$null | Out-Null
    } catch { Write-Host "cleanup revokebatch: $_" }
    try {
        if (Get-LocalUser -Name $StdUser -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $StdUser }
    } catch { Write-Host "cleanup user: $_" }
    Write-Host "smoke work dir left for logs: $WorkDir"
}
