# Build the C++ vulnerability lab with MSVC.
#   .\build.ps1            compile with AddressSanitizer
#   .\build.ps1 -NoAsan    compile without the sanitizer
#   .\build.ps1 -Run       also run the hardened binaries with safe inputs
param(
    [switch]$NoAsan,
    [switch]$Run
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $root
try {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) { throw "vswhere not found; install Visual Studio Build Tools" }
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw "MSVC toolset not found" }
    $vcvars = Join-Path $vs "VC\Auxiliary\Build\vcvars64.bat"
    if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found under $vs" }

    foreach ($d in @("build\vuln", "build\fixed", "build\obj")) {
        New-Item -ItemType Directory -Force -Path $d | Out-Null
    }

    $flags = "/nologo /std:c++20 /W4 /EHsc /Zi /O1"
    $asan = if ($NoAsan) { "" } else { "/fsanitize=address" }

    $jobs = @()
    foreach ($f in Get-ChildItem "vuln\*.cpp") {
        $jobs += [pscustomobject]@{
            Src = $f.FullName
            Exe = Join-Path $root "build\vuln\$($f.BaseName).exe"
            Obj = Join-Path $root "build\obj\vuln_$($f.BaseName).obj"
            Extra = "/GS- $asan"
        }
    }
    foreach ($f in Get-ChildItem "fixed\*.cpp") {
        $jobs += [pscustomobject]@{
            Src = $f.FullName
            Exe = Join-Path $root "build\fixed\$($f.BaseName).exe"
            Obj = Join-Path $root "build\obj\fixed_$($f.BaseName).obj"
            Extra = $asan
        }
    }

    $commands = foreach ($j in $jobs) {
        'cl {0} {1} /Fo"{2}" /Fe"{3}" "{4}"' -f $flags, $j.Extra, $j.Obj, $j.Exe, $j.Src
    }

    Write-Host "Compiling $($jobs.Count) samples with MSVC..." -ForegroundColor Cyan
    $line = "call `"$vcvars`" >nul && " + ($commands -join " && ")
    cmd /c $line
    if ($LASTEXITCODE -ne 0) { throw "compilation failed (exit $LASTEXITCODE)" }

    Write-Host "`nBuilt:" -ForegroundColor Green
    Get-ChildItem build\vuln, build\fixed -Filter *.exe |
        Sort-Object FullName |
        ForEach-Object { "  {0,-10} {1}" -f $_.Directory.Name, $_.Name }

    if ($Run) {
        Write-Host "`nRunning hardened samples with safe inputs:" -ForegroundColor Cyan
        $cases = @(
            @{ Exe = "build\fixed\01_buffer_overflow.exe"; Args = @("world") },
            @{ Exe = "build\fixed\02_use_after_free.exe"; Args = @() },
            @{ Exe = "build\fixed\03_integer_overflow.exe"; Args = @("640", "480") },
            @{ Exe = "build\fixed\04_format_string.exe"; Args = @("hello") },
            @{ Exe = "build\fixed\05_off_by_one.exe"; Args = @() }
        )
        # ASan binaries need the MSVC runtime DLLs from the toolset directory.
        $cl = Get-ChildItem (Join-Path $vs "VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe") |
            Select-Object -First 1
        if ($cl) { $env:PATH = (Split-Path $cl.FullName) + ";" + $env:PATH }

        foreach ($c in $cases) {
            if (-not (Test-Path $c.Exe)) { continue }
            $out = & $c.Exe @($c.Args) 2>&1
            "  {0,-32} exit={1}  {2}" -f (Split-Path $c.Exe -Leaf), $LASTEXITCODE, ($out -join " | ")
        }
    }
}
finally {
    Pop-Location
}
