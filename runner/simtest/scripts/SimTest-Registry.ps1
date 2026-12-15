<#
.SYNOPSIS
    Save, restore and verify registry values around a SimTest test run by hand.
    Generated from runner/simtest/registry.py; do not edit by hand.
.EXAMPLE
    .\SimTest-Registry.ps1 -Action Save -Items '[{"key":"HKCU\\Software\\X","value":"Y"}]' -Path $env:TEMP\snap.txt
    .\SimTest-Registry.ps1 -Action Restore -Path $env:TEMP\snap.txt
    .\SimTest-Registry.ps1 -Action Verify -Path $env:TEMP\snap.txt
#>
param(
    [Parameter(Mandatory)][ValidateSet('Save', 'Restore', 'Verify')][string]$Action,
    [string]$Items,
    [Parameter(Mandatory)][string]$Path
)

function Open-SimTestHive([string]$key) {
    $hive, $sub = $key -split '\\', 2
    switch -Regex ($hive) {
        '^(HKLM|HKEY_LOCAL_MACHINE)$' { return [Microsoft.Win32.Registry]::LocalMachine, $sub }
        '^(HKCU|HKEY_CURRENT_USER)$'  { return [Microsoft.Win32.Registry]::CurrentUser, $sub }
        '^(HKU|HKEY_USERS)$'          { return [Microsoft.Win32.Registry]::Users, $sub }
        '^(HKCR|HKEY_CLASSES_ROOT)$'  { return [Microsoft.Win32.Registry]::ClassesRoot, $sub }
        default { throw "Unsupported registry hive in $key" }
    }
}

function Get-SimTestState($items) {
    foreach ($i in $items) {
        $base, $sub = Open-SimTestHive $i.key
        $rec = [ordered]@{ key = $i.key; value = [string]$i.value; exists = $false; kind = $null; data = $null; created_root = $null }
        $k = $base.OpenSubKey($sub)
        if ($k) {
            if ($k.GetValueNames() -contains $rec.value) {
                $rec.exists = $true
                $rec.kind = $k.GetValueKind($rec.value).ToString()
                $rec.data = $k.GetValue($rec.value, $null, 'DoNotExpandEnvironmentNames')
            }
            $k.Close()
        } else {
            # The highest ancestor that does not exist yet is removed again by Restore.
            $parts = $sub -split '\\'
            for ($n = 1; $n -le $parts.Count; $n++) {
                $probe = ($parts[0..($n - 1)] -join '\')
                $pk = $base.OpenSubKey($probe)
                if (-not $pk) { $rec.created_root = (($i.key -split '\\', 2)[0] + '\' + $probe); break }
                $pk.Close()
            }
        }
        [pscustomobject]$rec
    }
}

function Save-SimTestRegistry([string]$ItemsJson) {
    # Windows PowerShell 5.1 returns a JSON array as one object; piping it unrolls the elements.
    $items = @(ConvertFrom-Json $ItemsJson | ForEach-Object { $_ })
    $state = @(Get-SimTestState $items)
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $state -Depth 5 -Compress)))
}

function Read-SimTestSnapshot([string]$Snapshot) {
    $text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Snapshot.Trim()))
    @(ConvertFrom-Json $text | ForEach-Object { $_ })
}

function Restore-SimTestRegistry([string]$Snapshot) {
    $snap = Read-SimTestSnapshot $Snapshot
    foreach ($r in $snap) {
        $base, $sub = Open-SimTestHive $r.key
        if ($r.exists) {
            switch ($r.kind) {
                'DWord'       { $data = [int]$r.data }
                'QWord'       { $data = [long]$r.data }
                'Binary'      { $data = [byte[]]@($r.data) }
                'MultiString' { $data = [string[]]@($r.data) }
                default       { $data = [string]$r.data }
            }
            $k = $base.CreateSubKey($sub)
            $k.SetValue([string]$r.value, $data, [Microsoft.Win32.RegistryValueKind]$r.kind)
            $k.Close()
        } else {
            $k = $base.OpenSubKey($sub, $true)
            if ($k) { $k.DeleteValue([string]$r.value, $false); $k.Close() }
        }
    }
    foreach ($root in @($snap | Where-Object { $_.created_root } | ForEach-Object { $_.created_root } | Select-Object -Unique)) {
        $base, $sub = Open-SimTestHive $root
        try { $base.DeleteSubKeyTree($sub, $false) } catch { }
    }
}

function Test-SimTestRegistry([string]$Snapshot) {
    # Returns the values (or created keys) that are not back to their recorded state.
    $snap = Read-SimTestSnapshot $Snapshot
    $now = @(Get-SimTestState $snap)
    $bad = @()
    for ($n = 0; $n -lt $snap.Count; $n++) {
        $a = $snap[$n]; $b = $now[$n]
        $same = ($a.exists -eq $b.exists) -and ($a.kind -eq $b.kind) -and
                ((ConvertTo-Json -InputObject $a.data -Compress) -eq (ConvertTo-Json -InputObject $b.data -Compress))
        if (-not $same) { $bad += "$($a.key) [$($a.value)]" }
        if ($a.created_root) {
            $base, $sub = Open-SimTestHive $a.created_root
            $k = $base.OpenSubKey($sub)
            if ($k) { $k.Close(); $bad += "$($a.created_root) (created by the test, still exists)" }
        }
    }
    @($bad | Select-Object -Unique)
}

switch ($Action) {
    'Save'    { Set-Content -Path $Path -Value (Save-SimTestRegistry $Items) -NoNewline; Write-Output "Saved the current values to $Path" }
    'Restore' { Restore-SimTestRegistry (Get-Content -Raw -Path $Path); Write-Output "Restored the values saved in $Path" }
    'Verify'  {
        $bad = @(Test-SimTestRegistry (Get-Content -Raw -Path $Path))
        if ($bad.Count) { Write-Output ("Not restored: " + ($bad -join '; ')); exit 1 }
        Write-Output "All values match what was saved."; exit 0
    }
}
