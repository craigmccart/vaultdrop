<#
.SYNOPSIS
  Logs when Windows' own BitLocker prompt appears and disappears.

.DESCRIPTION
  Run this alongside the smoke test, then compare timestamps with
  smoke.log to see exactly which stage summons the prompt. Answers the
  question "which operation makes Windows ask for a password" with a
  timestamp instead of a guess.

  Needs no admin: it only reads window titles.
#>
[CmdletBinding()]
param(
    [int]$Seconds = 120,
    [string]$LogPath = 'C:\tmp\VaultDropTest\prompt-watch.log'
)

Add-Type @'
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public class WinEnum {
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr p);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int max);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int max);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    delegate bool EnumProc(IntPtr h, IntPtr p);

    public static List<string> Visible() {
        var found = new List<string>();
        EnumWindows((h, p) => {
            if (!IsWindowVisible(h)) return true;
            var t = new StringBuilder(256); GetWindowText(h, t, 256);
            if (t.Length == 0) return true;
            var c = new StringBuilder(128); GetClassName(h, c, 128);
            uint pid; GetWindowThreadProcessId(h, out pid);
            found.Add(t + "\u0001" + c + "\u0001" + pid);
            return true;
        }, IntPtr.Zero);
        return found;
    }
}
'@

New-Item -ItemType Directory -Force -Path (Split-Path $LogPath) | Out-Null
Set-Content -Path $LogPath -Value "" -Encoding utf8

# Title-agnostic on purpose. Windows names this UI inconsistently across
# versions, and a toast is not a titled window at all, so anything that
# appears during the run gets logged and filtered by eye afterwards.
$baseline = @{}
foreach ($w in [WinEnum]::Visible()) { $baseline[$w] = $true }
$seen = @{}
$deadline = (Get-Date).AddSeconds($Seconds)

function Note($text) {
    $line = "[{0:HH:mm:ss.fff}] {1}" -f (Get-Date), $text
    Write-Host $line
    Add-Content -Path $LogPath -Value $line -Encoding utf8
}

Note "watching for $Seconds seconds"

while ((Get-Date) -lt $deadline) {
    $now = @{}
    foreach ($w in [WinEnum]::Visible()) {
        if ($baseline.ContainsKey($w)) { continue }   # already there before we started
        $parts = $w -split "`u{0001}"
        $key = $w
        $now[$key] = $true
        if (-not $seen.ContainsKey($key)) {
            $seen[$key] = $true
            $proc = try { (Get-Process -Id ([int]$parts[2]) -ErrorAction Stop).ProcessName } catch { '?' }
            Note "APPEARED  title='$($parts[0])' class=$($parts[1]) process=$proc"
        }
    }
    foreach ($key in @($seen.Keys)) {
        if (-not $now.ContainsKey($key)) {
            $seen.Remove($key)
            Note "GONE      title='$(($key -split [char]1)[0])'"
        }
    }
    Start-Sleep -Milliseconds 150
}

Note "done"
