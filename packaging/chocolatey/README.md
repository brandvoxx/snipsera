# Chocolatey package

Source for the [snipsera](https://community.chocolatey.org/packages/snipsera) package on the Chocolatey Community Repository. It installs the unsigned GitHub EXE installer for the current user and checks its SHA256 before running it.

For each new official release, set `version` and `releaseNotes` in `snipsera.nuspec`, set `url64bit` and `checksum64` in `tools/chocolateyinstall.ps1` to the new EXE and its hash from `SHA256SUMS.txt`, then pack the package and upload it at community.chocolatey.org/packages/upload with the brandvoxx account. Every version goes through Chocolatey moderation before it is listed.
