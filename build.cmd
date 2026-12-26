@echo off
REM -----------------------------------------------------------
REM  Build MeqScanner.exe using the .NET Framework C# compiler
REM  that ships with Windows (no SDK / no project files needed).
REM -----------------------------------------------------------
setlocal
set CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe

if not exist "%CSC%" (
    echo C compiler not found at %CSC%
    exit /b 1
)

"%CSC%" /nologo /target:winexe /optimize+ /out:MeqScanner.exe ^
  /r:System.dll /r:System.Core.dll /r:System.Drawing.dll ^
  /r:System.Windows.Forms.dll /r:System.Security.dll ^
  /r:Microsoft.VisualBasic.dll MeqScanner.cs

if %errorlevel%==0 (
    echo.
    echo Build OK: MeqScanner.exe
) else (
    echo.
    echo Build FAILED.
)
endlocal
pause