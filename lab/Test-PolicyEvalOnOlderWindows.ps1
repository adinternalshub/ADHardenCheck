<#
  Lab test: can MSHardenedPolicyEval.exe of Windows Server 2028 run on Windows Server 2025 or 2022?
  Use a test VM, never a production DC. Nothing is installed and no system file is replaced.

  1. On the 2028 server:   .\Test-PolicyEvalOnOlderWindows.ps1 -Collect -Folder C:\EvalTest
  2. Copy C:\EvalTest to the older test VM.
  3. On the older VM:      .\Test-PolicyEvalOnOlderWindows.ps1 -Folder C:\EvalTest
     This only checks whether Windows offers every function that the two files need. The tool is not started.
  4. If nothing is missing: .\Test-PolicyEvalOnOlderWindows.ps1 -Folder C:\EvalTest -Run
     This starts the copy with -v (evaluate only) and saves its output.

  Without -Folder the script uses the folder in which it is saved.
#>
[CmdletBinding()]
param(
    [string]$Folder,
    [switch]$Collect,
    [switch]$Run,
    [string[]]$Files = @('MSHardenedPolicyEval.exe', 'MSHardenedPolicy.dll')
)
$ErrorActionPreference = 'Stop'
if (-not $Folder) { $Folder = $PSScriptRoot }
if (-not [Environment]::Is64BitProcess) { throw 'Start this in 64-bit PowerShell.' }
$sys = Join-Path $env:SystemRoot 'System32'

if ($Collect) {
    New-Item -ItemType Directory -Force -Path $Folder | Out-Null
    foreach ($f in $Files) {
        $p = Join-Path $sys $f
        if (-not (Test-Path -LiteralPath $p)) { Write-Warning "$f is not in System32 of this server."; continue }
        Copy-Item -LiteralPath $p -Destination $Folder -Force
        Get-ChildItem -Path $sys -Directory -Filter '??-*' | ForEach-Object {
            $m = Join-Path $_.FullName "$f.mui"
            if (Test-Path -LiteralPath $m) { $d = Join-Path $Folder $_.Name; New-Item -ItemType Directory -Force -Path $d | Out-Null; Copy-Item -LiteralPath $m -Destination $d -Force }
        }
        Write-Host "Copied $f  $((Get-Item -LiteralPath $p).VersionInfo.FileVersion)"
    }
    return
}

Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.IO; using System.Runtime.InteropServices; using System.Text;
public static class HcImports {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr LoadLibraryExW(string f, IntPtr r, uint flags);
  [DllImport("kernel32.dll", CharSet=CharSet.Ansi, SetLastError=true)] static extern IntPtr GetProcAddress(IntPtr h, string n);
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr GetProcAddress(IntPtr h, IntPtr ordinal);
  static byte[] d; static List<uint[]> sec;
  static int At(uint rva) { foreach (uint[] s in sec) if (rva >= s[0] && rva < s[0] + s[1]) return (int)(rva - s[0] + s[2]); return -1; }
  static string Str(int p) { int e = p; while (d[e] != 0) e++; return Encoding.ASCII.GetString(d, p, e - p); }
  // One line per import: dll|function|delay
  public static List<string> Read(string file) {
    d = File.ReadAllBytes(file); sec = new List<uint[]>(); List<string> l = new List<string>();
    int pe = BitConverter.ToInt32(d, 0x3C); if (BitConverter.ToUInt32(d, pe) != 0x4550) throw new InvalidDataException("Not a program file: " + file);
    int n = BitConverter.ToUInt16(d, pe + 6), opt = pe + 24, size = BitConverter.ToUInt16(d, pe + 20); if (BitConverter.ToUInt16(d, opt) != 0x20B) throw new InvalidDataException("Not a 64-bit file: " + file);
    for (int i = 0; i < n; i++) { int s = opt + size + i * 40; sec.Add(new uint[] { BitConverter.ToUInt32(d, s + 12), Math.Max(BitConverter.ToUInt32(d, s + 8), BitConverter.ToUInt32(d, s + 16)), BitConverter.ToUInt32(d, s + 20) }); }
    uint imp = BitConverter.ToUInt32(d, opt + 112 + 8), del = BitConverter.ToUInt32(d, opt + 112 + 13 * 8);
    if (imp != 0) for (int p = At(imp); BitConverter.ToUInt32(d, p + 12) != 0; p += 20) { uint t = BitConverter.ToUInt32(d, p); if (t == 0) t = BitConverter.ToUInt32(d, p + 16); Names(l, Str(At(BitConverter.ToUInt32(d, p + 12))), t, "0"); }
    if (del != 0) for (int p = At(del); BitConverter.ToUInt32(d, p + 4) != 0; p += 32) Names(l, Str(At(BitConverter.ToUInt32(d, p + 4))), BitConverter.ToUInt32(d, p + 16), "1");
    return l;
  }
  static void Names(List<string> l, string dll, uint thunk, string delay) {
    for (int p = At(thunk); ; p += 8) { ulong v = BitConverter.ToUInt64(d, p); if (v == 0) break; l.Add(dll + "|" + ((v >> 63) != 0 ? "#" + (v & 0xFFFF) : Str(At((uint)v) + 2)) + "|" + delay); }
  }
  // "" = available. Files of the test folder are resolved by the caller, all others only from System32.
  public static string Test(string dll, string fn) {
    IntPtr h = LoadLibraryExW(dll, IntPtr.Zero, 0x800); if (h == IntPtr.Zero) return "DLL not found";
    IntPtr a = fn[0] == '#' ? GetProcAddress(h, new IntPtr(int.Parse(fn.Substring(1)))) : GetProcAddress(h, fn); return a == IntPtr.Zero ? "function not found" : "";
  }
}
'@

$os = Get-CimInstance Win32_OperatingSystem
Write-Host "$($os.Caption), build $($os.BuildNumber)"
$exe = Join-Path $Folder $Files[0]; $missing = @(); $total = 0
foreach ($f in $Files) {
    $p = Join-Path $Folder $f
    if (-not (Test-Path -LiteralPath $p)) { Write-Warning "$f is not in $Folder"; $missing += [pscustomobject]@{ File = $f; Needs = $f; Function = ''; Problem = 'not copied'; Delayed = $false }; continue }
    foreach ($line in [HcImports]::Read((Resolve-Path -LiteralPath $p).ProviderPath)) {
        $dll, $fn, $delay = $line -split '\|'; $total++
        if (Test-Path -LiteralPath (Join-Path $Folder $dll)) { continue }   # comes from the test folder
        $r = [HcImports]::Test($dll, $fn)
        if ($r) { $missing += [pscustomobject]@{ File = $f; Needs = $dll; Function = $fn; Problem = $r; Delayed = $delay -eq '1' } }
    }
}
$absent = @($missing | Where-Object { $_.Problem -eq 'not copied' } | ForEach-Object { $_.File })
if ($absent.Count) {
    Write-Host "Result: the check is not complete. $($absent -join ' and ') must be in $Folder."
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot $Files[0])) { Write-Host "The files are next to this script. Start it with: -Folder $PSScriptRoot" }
    return
}
$stop = @($missing | Where-Object { -not $_.Delayed })
if ($missing.Count) { $missing | Format-Table -AutoSize | Out-String -Width 200 | Write-Host }
Write-Host "$total needed functions checked, $($missing.Count) missing, $($stop.Count) of them prevent a start."
if ($stop.Count) { Write-Host 'Result: the copy cannot start like this.'
    Write-Host ' - "DLL not found": this DLL is new in 2028. Collect again on the 2028 server and add its name to -Files.'
    Write-Host ' - "function not found": this Windows version has an older DLL. Stop here. Never replace a system DLL.'
    return }
Write-Host 'Result: Windows can load the copy. That does not prove that its results are right.'
if (-not $Run) { return }

$out = Join-Path (Resolve-Path -LiteralPath $Folder).ProviderPath ("output_{0}_{1}.txt" -f $env:COMPUTERNAME, $os.BuildNumber); $err = "$out.err"
$exe = (Resolve-Path -LiteralPath $exe).ProviderPath
$info = New-Object System.Diagnostics.ProcessStartInfo $exe, '-v'
$info.UseShellExecute = $false; $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true; $info.WorkingDirectory = Split-Path $exe
$fo = [IO.File]::Create($out); $fe = [IO.File]::Create($err); $late = $false
try {
    $proc = [Diagnostics.Process]::Start($info)
    $t1 = $proc.StandardOutput.BaseStream.CopyToAsync($fo); $t2 = $proc.StandardError.BaseStream.CopyToAsync($fe)
    if (-not $proc.WaitForExit(120000)) { $late = $true; $proc.Kill() }
    $null = [Threading.Tasks.Task]::WaitAll(@($t1, $t2), 10000)
} finally { $fo.Dispose(); $fe.Dispose() }
if ($late) { Write-Host 'Result: no answer within 2 minutes, stopped.'; return }
Write-Host ('Exit code 0x{0:X}, {1} line(s) of output: {2}' -f $proc.ExitCode, @(Get-Content -LiteralPath $out).Count, $out)
Get-Content -LiteralPath $out -Tail 25
if ((Get-Item -LiteralPath $err).Length -gt 0) { Write-Host 'Errors that the tool printed:'; Get-Content -LiteralPath $err -Tail 25 }
Write-Host 'Open the output in HardenCheck:  ADHardenCheck.exe /open <file>'
