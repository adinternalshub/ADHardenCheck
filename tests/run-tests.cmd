@echo off
setlocal
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
set OUT=%TEMP%\ADHardenCheck_Tests.exe
"%CSC%" /nologo /target:exe /main:Tests /out:"%OUT%" /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.DirectoryServices.dll /r:System.Management.dll /r:System.IO.Compression.dll /r:System.Xml.dll Tests*.cs ..\src\*.cs
if errorlevel 1 exit /b 1
"%OUT%" "%~dp0sample-complete.txt"
if errorlevel 1 exit /b 1
rem The window again at 150 percent display scaling
"%OUT%" "%~dp0sample-complete.txt" 1.5
exit /b %errorlevel%
