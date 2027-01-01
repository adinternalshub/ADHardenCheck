@echo off
rem ADInternals HardenCheck - build without Visual Studio (uses the C# compiler of the .NET Framework 4.x)
setlocal
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (
  echo csc.exe was not found. The .NET Framework 4.5 or later is required.
  exit /b 1
)
"%CSC%" /nologo /target:winexe /optimize+ /platform:anycpu /out:ADHardenCheck.exe /win32icon:res\app.ico /win32manifest:res\app.manifest /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.DirectoryServices.dll /r:System.Management.dll /r:System.IO.Compression.dll /r:System.Xml.dll src\*.cs
if errorlevel 1 (
  echo Build failed.
  exit /b 1
)
echo Built ADHardenCheck.exe
echo Start it with a double-click. Do not use "Run as administrator" unless you want a local full evaluation.
endlocal
