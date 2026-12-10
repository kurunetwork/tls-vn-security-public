$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$manifestPath = Join-Path $projectRoot '.tmp/preview-processes.json'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    Write-Output 'Khong co ban preview cua phien nay dang duoc ghi nhan.'
    exit 0
}
$expectedExecutable = [regex]::Escape((Join-Path $projectRoot '.venv\Scripts\python.exe'))
$previewEntries = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
foreach ($entry in $previewEntries) {
    $previewId = [int]$entry.Id
    $processInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $previewId"
    if ($processInfo -and $processInfo.CommandLine -match $expectedExecutable) {
        & taskkill.exe /PID $previewId /T /F
    }
}
Remove-Item -LiteralPath $manifestPath
Write-Output 'Da dung cac dich vu preview duoc ghi nhan cua du an.'
