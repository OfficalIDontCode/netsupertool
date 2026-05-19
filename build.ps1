<#
.SYNOPSIS
    Compiles supertool.ps1 into a single supertool.exe using PS2EXE.

.DESCRIPTION
    Installs the PS2EXE module from PSGallery if it isn't already present
    (CurrentUser scope, no admin needed for the install itself), then wraps
    supertool.ps1 into a self-contained Windows .exe with:

      * Admin manifest baked in (UAC shield + auto-elevate on launch)
      * Console window kept (the tool is interactive)
      * Version metadata for the file's Properties dialog

    Output: supertool.exe in this folder. That single file is everything
    you need to drop on another PC.

.NOTES
    powershell -ExecutionPolicy Bypass -File build.ps1
#>

$ErrorActionPreference = 'Stop'
$here       = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$src        = Join-Path $here 'supertool.ps1'
$dst        = Join-Path $here 'supertool.exe'

if (-not (Test-Path $src)) {
    Write-Host "supertool.ps1 not found next to build.ps1" -ForegroundColor Red
    exit 1
}

# ----------------------------------------------------------------
# Ensure PS2EXE is available
# ----------------------------------------------------------------
if (-not (Get-Module -ListAvailable -Name ps2exe)) {
    Write-Host "Installing ps2exe module (CurrentUser scope)..." -ForegroundColor Yellow
    try {
        if (-not (Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
            Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force | Out-Null
        }
        Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction SilentlyContinue
        Install-Module -Name ps2exe -Scope CurrentUser -Force -AllowClobber
    } catch {
        Write-Host "Failed to install ps2exe: $_" -ForegroundColor Red
        Write-Host "Run manually:  Install-Module ps2exe -Scope CurrentUser" -ForegroundColor Yellow
        exit 1
    }
}
Import-Module ps2exe -Force

# ----------------------------------------------------------------
# Compile
# ----------------------------------------------------------------
Write-Host ""
Write-Host "Building $dst from $src ..." -ForegroundColor Cyan

$splat = @{
    inputFile     = $src
    outputFile    = $dst
    title         = 'NetSuperTool'
    description   = 'LAN scanner + device identity spoofer'
    company       = ''
    product       = 'NetSuperTool'
    version       = '1.0.0.0'
    requireAdmin  = $true
    iconFile      = $null     # optional: drop an .ico next to this script and reference here
    verbose       = $false
}

# Optional icon
$iconPath = Join-Path $here 'supertool.ico'
if (Test-Path $iconPath) { $splat.iconFile = $iconPath }

Invoke-ps2exe @splat

if (Test-Path $dst) {
    $info = Get-Item $dst
    Write-Host ""
    Write-Host "Built:  $dst ($([math]::Round($info.Length / 1KB)) KB)" -ForegroundColor Green
    Write-Host "Drop that single .exe on any Windows PC - admin prompt + tool window will appear on launch."
} else {
    Write-Host "Build failed." -ForegroundColor Red
    exit 1
}
