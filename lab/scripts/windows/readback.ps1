# readback.ps1 - installed Sealrun readback battery (lab, issue #75).
# Emits labelled sections to stdout and to <OutDir>\readback.txt.
# PS 5.1 compatible. Completeness over fragility: every section is
# wrapped in try/catch and $ErrorActionPreference is Continue, so
# one missing surface never aborts the battery. The output is raw
# lab-machine evidence input: the operator redacts identity data
# (see docs/installed-system-proofs.md) before anything leaves.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$SealrunRoot = 'C:\Program Files\Sealrun',
    [string]$DataRoot = 'C:\ProgramData\Sealrun'
)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$script:OutFile = Join-Path $OutDir 'readback.txt'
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
    Out-Cmd { whoami.exe }
    Out-Line ("SealrunRoot: " + $SealrunRoot)
    Out-Line ("DataRoot: " + $DataRoot)
}

Invoke-Section 'service config (Sealrun)' {
    Out-Cmd { sc.exe qc Sealrun }
    Out-Cmd { sc.exe qfailure Sealrun }
}

Invoke-Section 'service config (SealrunHelper)' {
    Out-Cmd { sc.exe qc SealrunHelper }
    Out-Cmd { sc.exe qfailure SealrunHelper }
}

Invoke-Section 'service accounts and SIDs' {
    Out-Cmd {
        Get-CimInstance Win32_Service -Filter "Name='Sealrun' OR Name='SealrunHelper'" |
            Select-Object Name, StartName, State, StartMode, PathName | Format-List | Out-String -Width 4096
    }
    Out-Cmd {
        Get-LocalUser -Name 'sealrun*' | Select-Object Name, Enabled, @{n='SID';e={$_.SID.Value}} |
            Format-Table -AutoSize | Out-String -Width 4096
    }
    Out-Cmd {
        Get-LocalGroup -Name 'sealrun*' | Select-Object Name | Format-Table -AutoSize | Out-String -Width 4096
    }
}

Invoke-Section 'installed files and hashes' {
    if (Test-Path $SealrunRoot) {
        Get-ChildItem $SealrunRoot -Recurse -File | ForEach-Object {
            $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
            Out-Line ("{0} {1} {2}" -f $_.Length, $hash, $_.FullName)
        }
    } else {
        Out-Line ("MISSING: " + $SealrunRoot)
    }
}

Invoke-Section 'icacls program tree' {
    Out-Cmd { icacls.exe $SealrunRoot }
    if (Test-Path $SealrunRoot) {
        Get-ChildItem $SealrunRoot -Directory | ForEach-Object {
            Out-Cmd { icacls.exe $_.FullName }
        }
    }
}

Invoke-Section 'icacls data tree' {
    Out-Cmd { icacls.exe $DataRoot }
    if (Test-Path $DataRoot) {
        Get-ChildItem $DataRoot -Directory | ForEach-Object {
            Out-Cmd { icacls.exe $_.FullName }
        }
    }
}

Invoke-Section 'helper pipe ACL attempt' {
    $pipes = [System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -match 'sealrun' }
    if (-not $pipes) {
        Out-Line 'no pipe with sealrun in its name under \\.\pipe\'
    }
    foreach ($pipe in $pipes) {
        Out-Line ("pipe: " + $pipe)
        Out-Cmd { icacls.exe $pipe }
    }
}

Invoke-Section 'firewall rules referencing sealrun' {
    Out-Cmd {
        Get-NetFirewallRule -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -match 'sealrun' -or $_.Name -match 'sealrun' } |
            Select-Object Name, DisplayName, Enabled, Direction, Action | Format-Table -AutoSize | Out-String -Width 4096
    }
    Out-Cmd {
        Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue |
            Where-Object { $_.Program -match 'sealrun' } |
            Select-Object Program, InstanceID | Format-Table -AutoSize | Out-String -Width 4096
    }
}

Invoke-Section 'listening sockets with owning process' {
    Out-Cmd {
        Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
            Sort-Object LocalPort |
            ForEach-Object {
                $procName = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
                "{0}:{1} pid={2} process={3}" -f $_.LocalAddress, $_.LocalPort, $_.OwningProcess, $procName
            } | Out-String -Width 4096
    }
    Out-Cmd {
        Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
            Sort-Object LocalPort |
            ForEach-Object {
                $procName = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
                "udp {0}:{1} pid={2} process={3}" -f $_.LocalAddress, $_.LocalPort, $_.OwningProcess, $procName
            } | Out-String -Width 4096
    }
}

Invoke-Section 'event log sources' {
    Out-Cmd { Get-WinEvent -ListLog '*sealrun*' -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String -Width 4096 }
    Out-Cmd { Get-WinEvent -ListProvider '*sealrun*' -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String -Width 4096 }
}

Invoke-Section 'example files presence' {
    if (Test-Path $SealrunRoot) {
        Get-ChildItem $SealrunRoot -Recurse -File -Filter '*.example' | ForEach-Object {
            Out-Line ("example present: " + $_.FullName)
        }
        Get-ChildItem $SealrunRoot -Recurse -File -Filter '*.example' -ErrorAction SilentlyContinue | Measure-Object | ForEach-Object {
            Out-Line ("example count: " + $_.Count)
        }
    } else {
        Out-Line ("MISSING: " + $SealrunRoot)
    }
}

Invoke-Section 'seeded state files' {
    if (Test-Path $DataRoot) {
        Get-ChildItem $DataRoot -Recurse -File -Include 'state.json', 'update-state.json' -ErrorAction SilentlyContinue |
            ForEach-Object {
                Out-Line ("file: " + $_.FullName + " bytes=" + $_.Length)
                Out-Line (Get-Content $_.FullName -Raw)
            }
    } else {
        Out-Line ("MISSING: " + $DataRoot)
    }
}

Out-Line '=== end readback ==='
