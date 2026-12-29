# Run interactively on your own Windows lab endpoint in Windows PowerShell 5.1.
[CmdletBinding()]
param([ValidateRange(1,300)][int]$Seconds = 60)
$ErrorActionPreference = 'Stop'
if (-not ('DLPClipboard' -as [type])) {
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public class DLPClipboard {
    [DllImport("user32.dll")]
    public static extern uint GetClipboardSequenceNumber();
}
'@
}
$last = [DLPClipboard]::GetClipboardSequenceNumber()
$timer = [Diagnostics.Stopwatch]::StartNew()
Write-Host "Watching clipboard changes for $Seconds seconds. Copy dummy text in Notepad. Ctrl+C stops the demo."
while ($timer.Elapsed.TotalSeconds -lt $Seconds) {
    Start-Sleep -Milliseconds 500
    $current = [DLPClipboard]::GetClipboardSequenceNumber()
    if ($current -eq 0) { continue }
    if ($last -ne 0 -and $current -ne $last) {
        Write-EventLog -LogName Application -Source 'DLP-Clipboard' -EventId 7001 -EntryType Information -Message 'DLP Lab - Clipboard activity detected'
        Write-Host 'Clipboard change detected'
    }
    $last = $current
}
