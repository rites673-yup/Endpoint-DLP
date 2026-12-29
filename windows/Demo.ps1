param([ValidatePattern('^[A-Za-z]$')][string]$Drive='C',
      [switch]$Network,[switch]$Marker)
$ErrorActionPreference='Stop'
$source='C:\DLP-Lab\Confidential'
if (!(Test-Path -LiteralPath $source)) { throw 'Create the monitored folder first. See README step 4.' }
$dest=$Drive + ":\DLP-Export"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$id=[guid]::NewGuid().ToString('N')
$file=Join-Path $source "dummy-$id.csv"
@("employee,department","Demo01,Training") | Set-Content -LiteralPath $file -Encoding ascii
Write-Host "Created $file"
Start-Sleep 6
Add-Content -LiteralPath $file -Value 'Demo02,Testing' -Encoding ascii
Write-Host 'Modified the dummy CSV'
Start-Sleep 6
Copy-Item -LiteralPath $file -Destination $dest
Write-Host "Copied to $dest"
Start-Sleep 6
Remove-Item -LiteralPath $file
Write-Host 'Deleted only the original generated CSV. The export copy remains.'
if ($Marker) {
    $lab=Join-Path $env:APPDATA 'DLP-Lab'
    New-Item -ItemType Directory -Force -Path $lab | Out-Null
    $markerPath=Join-Path $lab "empty-$id.exe"
    New-Item -ItemType File -Path $markerPath | Out-Null
    Write-Host "Empty test file only, never executed: $markerPath"
}
if ($Network) {
    & "$env:SystemRoot\System32\curl.exe" -q -4 --limit-rate 50 --max-time 30 https://example.com -o NUL
    if ($LASTEXITCODE -ne 0) { Write-Warning 'HTTP check failed. Check DNS and connectivity.' }
}

