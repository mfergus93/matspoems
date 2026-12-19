param (
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$snapshotPath = Join-Path $OutputDirectory ('matspoems-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'))
[IO.Directory]::CreateDirectory($snapshotPath) | Out-Null
$secureToken = Import-Clixml -LiteralPath (Join-Path $PSScriptRoot 'visitor-log-token.secret.clixml')
$tokenPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
$tables = @('visits', 'security_events', 'analytics_events', 'classification_events', 'sessions', 'visitor_profiles')
$manifest = [ordered]@{ site = 'matspoems.com'; started_at = [DateTime]::UtcNow.ToString('o'); complete = $false; tables = @() }

try {
    $headers = @{ Authorization = 'Bearer ' + [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPtr) }
    foreach ($table in $tables) {
        $filePath = Join-Path $snapshotPath ($table + '.jsonl')
        $writer = New-Object IO.StreamWriter($filePath, $false, $utf8)
        $cursor = if ($table -in @('sessions', 'visitor_profiles')) { '' } else { '0' }
        $through = $null
        $count = 0
        try {
            do {
                $url = 'https://matspoems.com/_visitor-export?table=' + $table + '&limit=500&after=' + [Uri]::EscapeDataString([string]$cursor)
                if ($null -ne $through) { $url += '&through=' + [Uri]::EscapeDataString([string]$through) }
                $page = Invoke-RestMethod -Uri $url -Headers $headers -Method Get
                if ($page.table -ne $table -or $null -eq $page.count) { throw 'Unexpected export response; the export endpoint may not be deployed.' }
                $through = $page.through
                foreach ($record in $page.records) {
                    $writer.WriteLine(($record | ConvertTo-Json -Depth 50 -Compress))
                    $count++
                }
                if ($null -ne $page.next_cursor -and [string]$page.next_cursor -eq [string]$cursor) { throw 'Export cursor did not advance.' }
                $cursor = $page.next_cursor
            } while ($null -ne $cursor)
        } finally { $writer.Dispose() }
        $manifest.tables += [ordered]@{ name = $table; rows = $count; through = $through; sha256 = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash }
    }
    $manifest.complete = $true
    $manifest.finished_at = [DateTime]::UtcNow.ToString('o')
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPtr)
    $headers = $null
    [IO.File]::WriteAllText((Join-Path $snapshotPath 'manifest.json'), ($manifest | ConvertTo-Json -Depth 10), $utf8)
}

Write-Output ('Export saved to ' + $snapshotPath)
$manifest.tables | ForEach-Object { [pscustomobject]$_ } | Select-Object name, rows
