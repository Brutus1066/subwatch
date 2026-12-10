# Installs the newest subwatch for Windows, so that it runs from any terminal.
#   irm https://raw.githubusercontent.com/Brutus1066/subwatch/main/install.ps1 | iex
# It goes to %LOCALAPPDATA%\Programs\subwatch, which is added to your PATH.
# No administrator rights needed. Run it again to update.

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

& {
    $repo = 'Brutus1066/subwatch'
    $dir = Join-Path $env:LOCALAPPDATA 'Programs\subwatch'

    $release = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest"
    $tag = $release.tag_name
    $file = "subwatch-$tag-windows-x64.zip"
    $base = "https://github.com/$repo/releases/download/$tag"

    $temp = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory $temp | Out-Null
    try {
        Write-Host "Downloading subwatch $tag"
        $zip = Join-Path $temp $file
        Invoke-WebRequest "$base/$file" -OutFile $zip -UseBasicParsing
        $sumsFile = Join-Path $temp 'SHA256SUMS.txt'
        Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile $sumsFile -UseBasicParsing
        $sums = Get-Content $sumsFile

        $line = $sums | Where-Object { $_ -match "\s\*?$([regex]::Escape($file))\s*$" }
        if (-not $line) { throw "SHA256SUMS.txt does not list $file" }
        $expected = ($line -split '\s+')[0].ToLower()
        $actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $expected) { throw "The download is damaged: its SHA-256 does not match." }

        Expand-Archive $zip -DestinationPath $temp
        $exe = Get-ChildItem $temp -Recurse -Filter subwatch.exe | Select-Object -First 1
        New-Item -ItemType Directory -Force $dir | Out-Null
        Copy-Item $exe.FullName (Join-Path $dir 'subwatch.exe') -Force
    }
    finally {
        Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue
    }

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @($userPath -split ';' | Where-Object { $_ })
    if ($parts -notcontains $dir) {
        [Environment]::SetEnvironmentVariable('Path', (($parts + $dir) -join ';'), 'User')
        Write-Host "Added $dir to your PATH."
    }
    if (($env:Path -split ';') -notcontains $dir) { $env:Path += ";$dir" }

    Write-Host "Installed $(& (Join-Path $dir 'subwatch.exe') --version) in $dir"
    Write-Host 'Try: subwatch add example.com   (other terminals pick up PATH when reopened)'
}
