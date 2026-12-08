# Builds and runs the bridge domain-matching test. Pure std, no libsodium.
# Usage:  powershell -ExecutionPolicy Bypass -File tests\build_bridge_domain_test.ps1
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found at $vswhere" }
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }

Push-Location $repo
try {
    $cl = @(
        '/nologo','/std:c++20','/EHsc','/MT','/O2','/W4',
        'tests\bridge_domain_test.cpp',
        '/Fe:tests\bridge_domain_test.exe','/Fo:tests\\'
    ) -join ' '
    cmd /c "`"$vcvars`" >NUL && cl $cl && tests\bridge_domain_test.exe"
    exit $LASTEXITCODE
}
finally { Pop-Location }
