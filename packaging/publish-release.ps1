# Publishes a release with the files that GitHub Actions built and attested for a tag, under the signed-in GitHub account.
#   git tag -a v2.9.2 -m "ADInternals HardenCheck 2.9.2"; git push origin v2.9.2; wait for the build; then:
#   .\packaging\publish-release.ps1 -Version 2.9.2
# Needs the GitHub CLI (gh), signed in. Nothing is built on this computer.
param([Parameter(Mandatory = $true)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version)
$ErrorActionPreference = 'Stop'
$repo = 'adinternalshub/ADHardenCheck'; $tag = "v$Version"
$dir  = Join-Path ([IO.Path]::GetTempPath()) ('ADHardenCheck_' + $tag + '_' + [Guid]::NewGuid().ToString('N'))

$run = gh run list --repo $repo --workflow build.yml --branch $tag --event push --status success --limit 1 --json databaseId --jq '.[0].databaseId'
if ($LASTEXITCODE -ne 0 -or -not $run) { throw "No successful build for $tag" }
gh run download $run --repo $repo --name release-files --dir $dir
if ($LASTEXITCODE -ne 0) { throw 'The release files were not downloaded' }

$exe  = Join-Path $dir 'ADHardenCheck.exe'; $sum = Join-Path $dir 'ADHardenCheck.exe.sha256'
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
if (((Get-Content $sum -TotalCount 1) -split '\s+')[0] -ne $hash) { throw 'The hash file does not match the exe' }
if ((Get-Item $exe).VersionInfo.FileVersion -ne "$Version.0") { throw 'The exe has another version' }
gh attestation verify $exe --repo $repo --source-ref "refs/tags/$tag" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The build attestation is not valid' }

gh release create $tag $exe $sum --repo $repo --verify-tag --title "ADInternals HardenCheck $tag" --notes-file (Join-Path $dir 'release-notes.md')
if ($LASTEXITCODE -ne 0) { throw 'The release was not created' }
"SHA-256: $hash"
"Files:   $dir"
