$ErrorActionPreference = 'Stop'

$packageArgs = @{
  packageName    = $env:ChocolateyPackageName
  fileType       = 'exe'
  url64bit       = 'https://github.com/brandvoxx/snipsera/releases/download/v2.0.2/Snipsera-2.0.2-setup-win-x64.exe'
  checksum64     = '0D37236ADD531B020963E857C4FD46F004D5E65565F4770F953171169AEC52E6'
  checksumType64 = 'sha256'
  silentArgs     = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-'
  validExitCodes = @(0)
  softwareName   = 'Snipsera*'
}

Install-ChocolateyPackage @packageArgs
