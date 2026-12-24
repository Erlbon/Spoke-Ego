# Starts the program in the packed zip, as a check before a release: it must open its window (or, with -NoWindow, keep
# running). Takes a picture of the window. For the build computers of GitHub, not for your own PC.
param([Parameter(Mandatory)][string]$Zip, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Pictures, [string[]]$Arguments, [switch]$NoWindow)
$ErrorActionPreference = 'Stop'

$dir = Join-Path ([IO.Path]::GetTempPath()) "packed-$([guid]::NewGuid().ToString('N'))"
Expand-Archive $Zip $dir
New-Item -ItemType Directory -Force $Pictures | Out-Null
$file = @(Get-ChildItem $dir -Recurse -Filter $Exe)[0]
if (-not $file) { throw "$Exe is not in the zip" }

$has = $file.VersionInfo.FileVersion
$four = (@($Version.Split('.')) + '0', '0')[0..3] -join '.'
if ($has -ne $four) { throw "$Exe has version $has, not $four" }

$start = @{ FilePath = $file.FullName; PassThru = $true; WorkingDirectory = $file.DirectoryName }
if ($Arguments) { $start.ArgumentList = $Arguments }
$p = Start-Process @start
$null = $p.Handle   # without this, the exit code is not kept
try {
    $until = (Get-Date).AddSeconds(45)
    do {
        Start-Sleep -Milliseconds 500
        $p.Refresh()
        if ($p.HasExited) { throw "$Exe ended with code $($p.ExitCode)" }
    } until ((-not $NoWindow -and $p.MainWindowHandle -ne 0) -or (Get-Date) -gt $until -or ($NoWindow -and (Get-Date) -gt $until.AddSeconds(-35)))
    if (-not $NoWindow -and $p.MainWindowHandle -eq 0) { throw "$Exe showed no window in 45 seconds" }
    Start-Sleep -Seconds 5
    $p.Refresh()
    if ($p.HasExited) { throw "$Exe started and then ended with code $($p.ExitCode)" }
    if (-not $NoWindow) {
        if (-not $p.Responding) { throw "$Exe does not respond" }
        try {
            Add-Type -AssemblyName System.Drawing, System.Windows.Forms
            $screen = [Windows.Forms.Screen]::PrimaryScreen.Bounds
            $picture = New-Object Drawing.Bitmap $screen.Width, $screen.Height
            [Drawing.Graphics]::FromImage($picture).CopyFromScreen($screen.Location, [Drawing.Point]::Empty, $picture.Size)
            $picture.Save((Join-Path $Pictures "$($file.BaseName).png"), [Drawing.Imaging.ImageFormat]::Png)
        }
        catch { Write-Warning "No picture: $_" }
    }
    Write-Host "$Exe runs. Its window: '$($p.MainWindowTitle)'"
}
finally { if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit() } }
