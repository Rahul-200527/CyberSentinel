param(
    [Parameter(Mandatory=$true)][string]$KeyPath,
    [Parameter(Mandatory=$true)][string]$Server,
    [switch]$Watch
)
$ErrorActionPreference = 'Stop'
if ($Server -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$') { throw 'Invalid server address' }
if (-not (Test-Path -LiteralPath $KeyPath -PathType Leaf)) { throw 'SSH key not found' }
$dir = Join-Path (Split-Path -Parent $PSScriptRoot) 'database'
[void][IO.Directory]::CreateDirectory($dir)
$destination = Join-Path $dir 'server-snapshot.json'
do {
    $tmp = Join-Path $dir ('server-snapshot-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $lines = & ssh.exe -i $KeyPath -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 -o StrictHostKeyChecking=yes "ubuntu@$Server" 'cat /var/lib/cybersentinel-agent/snapshot.json'
        if ($LASTEXITCODE -ne 0) { throw 'SSH snapshot request failed. Reconnect after group membership changes.' }
        $json = $lines -join "`n"
        if ($json.Length -gt 65536) { throw 'Snapshot too large' }
        $data = ConvertFrom-Json -InputObject $json
        if ($data.version -ne 1 -or -not $data.collected_at -or -not $data.metrics) { throw 'Invalid snapshot' }
        [IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
        if ([IO.File]::Exists($destination)) { [IO.File]::Replace($tmp, $destination, [NullString]::Value) }
        else { [IO.File]::Move($tmp, $destination) }
        Write-Host "Snapshot updated: $($data.collected_at)"
    } catch {
        Write-Warning $_.Exception.Message
        if (-not $Watch) { exit 1 }
    } finally {
        if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
    }
    if ($Watch) { Start-Sleep -Seconds 60 }
} while ($Watch)
