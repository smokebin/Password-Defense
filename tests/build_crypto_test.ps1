# Builds and runs the vault_crypto round-trip test with the SAME settings the
# app uses (Release|x64: /MT static CRT, C++20, static libsodium v143).
# Usage:  powershell -ExecutionPolicy Bypass -File tests\build_crypto_test.ps1
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot

# Locate the VS2022 developer environment via vswhere.
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found at $vswhere" }
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }

Push-Location $repo
try {
    $cl = @(
        '/nologo','/std:c++20','/EHsc','/MT','/O2',
        '/I','libs\libsodium\include',
        'tests\crypto_roundtrip.cpp','credentials\crypto\vault_crypto.cpp',
        '/Fe:tests\crypto_roundtrip.exe','/Fo:tests\\',
        '/link','/LIBPATH:libs\libsodium\x64\Release\v143\static'
    ) -join ' '

    # vcvars sets the env, then cl compiles, then we run the exe.
    cmd /c "`"$vcvars`" >NUL && cl $cl && tests\crypto_roundtrip.exe"
    exit $LASTEXITCODE
}
finally { Pop-Location }
