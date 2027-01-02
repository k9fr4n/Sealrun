# ground-truth.ps1 - independent ground-truth observations (lab, issue #75).
# Observations made WITHOUT the sealrun binary, for field-by-field
# comparison against battery output. PS 5.1 compatible; every
# section is try/catch wrapped (completeness over fragility) and
# output goes to stdout and <OutDir>\ground-truth.txt.
# NOTE: the WUA COM search at the end is slow (minutes on a cold
# cache); run it deliberately, do not wrap the whole script in a
# short timeout.
param(
    [string]$OutDir = '.\ground-truth-out',
    [string]$LabCertFingerprint = '',
    [string]$FixtureService = 'SealrunLabSvc'
)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$script:OutFile = Join-Path $OutDir 'ground-truth.txt'
'' | Set-Content -Path $script:OutFile -Encoding UTF8

function Out-Line {
    param([string]$Text = '')
    Write-Host $Text
    Add-Content -Path $script:OutFile -Value $Text -Encoding UTF8
}

function Invoke-Section {
    param([string]$Name, [scriptblock]$Body)
    Out-Line "=== $Name ==="
    try {
        & $Body
    } catch {
        Out-Line ("ERROR: " + $_.Exception.Message)
    }
}

function Out-Cmd {
    param([scriptblock]$Cmd)
    $txt = (& $Cmd 2>&1 | Out-String -Width 4096)
    Out-Line $txt.TrimEnd()
}

Invoke-Section 'preamble' {
    Out-Line ("hostname: " + $env:COMPUTERNAME)
    Out-Line ("date: " + (Get-Date -Format o))
    Out-Cmd { $PSVersionTable.PSVersion.ToString() }
}

Invoke-Section 'volumes' {
    Out-Cmd {
        Get-Volume | Sort-Object DriveLetter |
            Select-Object DriveLetter, FileSystemLabel, FileSystem, Size, SizeRemaining |
            Format-Table -AutoSize | Out-String -Width 4096
    }
}

Invoke-Section 'adapters and IP configuration' {
    Out-Cmd {
        Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed |
            Format-Table -AutoSize | Out-String -Width 4096
    }
    Out-Cmd {
        Get-NetIPConfiguration | Format-List InterfaceAlias, IPv4Address, IPv6Address, IPv4DefaultGateway | Out-String -Width 4096
    }
}

Invoke-Section 'services (fixture + system sample)' {
    foreach ($name in @($FixtureService, 'WinRM', 'BITS', 'wuauserv')) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($svc) {
            Out-Line ("{0}: {1} ({2})" -f $name, $svc.Status, $svc.StartType)
        } else {
            Out-Line ($name + ': not found')
        }
    }
}

Invoke-Section 'processes (top by CPU + fixtures)' {
    Out-Cmd {
        Get-Process | Sort-Object CPU -Descending | Select-Object -First 30 |
            Select-Object Name, Id, CPU, WorkingSet64 | Format-Table -AutoSize | Out-String -Width 4096
    }
    Out-Cmd {
        Get-Process -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'fixtureproc*' -or $_.Name -like 'fixturesvc*' } |
            Select-Object Name, Id, StartTime | Format-Table -AutoSize | Out-String -Width 4096
    }
}

Invoke-Section 'installed programs (SealrunLab registry entries)' {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    Out-Cmd {
        Get-ItemProperty $roots -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -like 'SealrunLab*' } |
            Select-Object DisplayName, DisplayVersion, Publisher | Format-Table -AutoSize | Out-String -Width 4096
    }
}

Invoke-Section 'pending reboot markers (booleans)' {
    Out-Line ("CBS RebootRequired key: " + (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootRequired'))
    Out-Line ("WindowsUpdate RebootRequired key: " + (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))
    $pfro = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    Out-Line ("PendingFileRenameOperations present: " + ($null -ne $pfro.PendingFileRenameOperations))
}

Invoke-Section 'certificates LocalMachine\My' {
    $certs = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue
    Out-Line ("count: " + @($certs).Count)
    if ($LabCertFingerprint) {
        $found = $certs | Where-Object { $_.Thumbprint -eq $LabCertFingerprint }
        Out-Line ("lab cert fingerprint present: " + ($null -ne $found))
    } else {
        Out-Line 'lab cert fingerprint present: (no -LabCertFingerprint supplied)'
    }
}

Invoke-Section 'sessions (quser)' {
    Out-Cmd { quser.exe }
}

Invoke-Section 'Defender status (booleans)' {
    Out-Cmd {
        Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AntivirusEnabled,
            NISEnabled, OnAccessProtectionEnabled, ComputerState | Format-List | Out-String -Width 4096
    }
}

Invoke-Section 'BitLocker status' {
    Out-Cmd { manage-bde.exe -status }
}

Invoke-Section 'TPM presence' {
    Out-Cmd {
        Get-Tpm | Select-Object TpmPresent, TpmReady, ManufacturerIdTxt, SpecificationVersion |
            Format-List | Out-String -Width 4096
    }
}

Invoke-Section 'WUA pending updates (slow COM search)' {
    # Microsoft.Update.Session search can take minutes on a cold
    # cache; this is expected, not a hang. Allow a long window.
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search('IsInstalled=0')
    Out-Line ("pending count: " + $result.Updates.Count)
    $result.Updates | ForEach-Object {
        Out-Line ("pending: " + $_.Identity.UpdateID + " " + $_.Title)
    }
}

Out-Line '=== end ground-truth ==='
