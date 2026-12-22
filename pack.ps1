# Packages Spoke-Ego into release\Spoke-Ego-<version>-win-x64.zip + SHA256SUMS (3857A).
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

# The build stamps the commit into the binaries, so that commit must hold exactly this code.
if (git status --porcelain) { throw "Commit or remove your changes first: the release must match a commit." }

$version = ([xml](Get-Content Directory.Build.props)).Project.PropertyGroup.Version
$name = "Spoke-Ego-$version-win-x64"

if (Test-Path release) { Remove-Item release -Recurse -Force }
$dir = Join-Path $PSScriptRoot "release\$name"

Write-Host "==> 1/3 Running tests..."
dotnet test Spoke-Ego.slnx -c Release
if ($LASTEXITCODE -ne 0) { throw "Spoke-Ego tests failed." }

Write-Host "==> 2/3 Publishing ego-daemon.exe (win-x64)..."
dotnet publish src\Ego.Daemon\Ego.Daemon.csproj -c Release -r win-x64 --self-contained true -o $dir -p:DebugType=none
if ($LASTEXITCODE -ne 0) { throw "Publishing ego-daemon failed." }

Get-ChildItem $dir -Filter *.pdb -Recurse | Remove-Item -Force
Copy-Item LICENSE, THIRD-PARTY-NOTICES.md, README.md $dir -Force

foreach ($need in 'ego-daemon.exe', 'LICENSE', 'THIRD-PARTY-NOTICES.md', 'README.md') {
    if (-not (Test-Path (Join-Path $dir $need))) { throw "$need is missing from release staging folder." }
}

Write-Host "==> 3/3 Creating zip and SHA256SUMS..."
Compress-Archive -Path "$dir\*" -DestinationPath "release\$name.zip"
Remove-Item $dir -Recurse -Force

$sums = Get-ChildItem release -File | ForEach-Object {
    "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)`n"
}
[IO.File]::WriteAllText("$PSScriptRoot\release\SHA256SUMS", -join $sums)
Get-ChildItem release
