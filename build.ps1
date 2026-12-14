param(
    [ValidateSet("Release", "Debug")]
    [string]$Config = "Release",
    [switch]$RunTests
)

$ErrorActionPreference = "Stop"

$vsPath = "C:\Program Files\Microsoft Visual Studio\2022\Community"
$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
$cmake  = Join-Path $vsPath "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
$ninja  = Join-Path $vsPath "Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"

if (-not (Test-Path $vcvars)) { throw "Visual Studio 2022 vcvars64.bat not found at $vcvars" }
if (-not (Test-Path $cmake))  { throw "CMake not found at $cmake" }
if (-not (Test-Path $ninja))  { throw "Ninja not found at $ninja" }

$root = $PSScriptRoot
$buildDir = Join-Path $root "build\$Config"

$bat = @"
@echo off
call "$vcvars" >nul
"$cmake" -S "$root" -B "$buildDir" -G Ninja -DCMAKE_BUILD_TYPE=$Config -DCMAKE_MAKE_PROGRAM="$ninja"
if errorlevel 1 exit /b 1
"$cmake" --build "$buildDir" --parallel
if errorlevel 1 exit /b 1
"@

$tmpBat = Join-Path $env:TEMP "winsidshift_build.bat"
Set-Content -Path $tmpBat -Value $bat -Encoding ASCII
try {
    & cmd.exe /c $tmpBat
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Remove-Item $tmpBat -ErrorAction SilentlyContinue
}

Write-Host "`nBuild succeeded: $buildDir\sidshift64.exe" -ForegroundColor Green

if ($RunTests) {
    Write-Host "`nRunning unit & isolated integration tests..." -ForegroundColor Cyan
    & (Join-Path $buildDir "sidshift_tests.exe")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
