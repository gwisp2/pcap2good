# Downloads the game-data files read by build.rs. The revision is pinned so
# builds are reproducible; update it and build.rs's INPUT_FILES together.
# Also writes version.txt from the revision's commit message.
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$revision = "d54f6f0d423ded9d055bb740a3e5f3aa8f2667f1"
$base = "https://gitlab.com/Dimbreath/animegamedata2/-/raw/$revision"
$api = "https://gitlab.com/api/v4/projects/83871005/repository/commits/$revision"
$target = Join-Path $root "3rdparty/AnimeGameData"
$versionFile = Join-Path $target "version.txt"

$files = @(
    "TextMap/TextMap_MediumEN.json"
    "ExcelBinOutput/AvatarExcelConfigData.json"
    "ExcelBinOutput/AvatarSkillDepotExcelConfigData.json"
    "ExcelBinOutput/AvatarSkillExcelConfigData.json"
    "ExcelBinOutput/AchievementExcelConfigData.json"
    "ExcelBinOutput/BeyondHallFacilityExcelConfigData.json"
    "ExcelBinOutput/BydMaterialExcelConfigData.json"
    "ExcelBinOutput/ConstValueExcelConfigData.json"
    "ExcelBinOutput/DisplayItemExcelConfigData.json"
    "ExcelBinOutput/EquipAffixExcelConfigData.json"
    "ExcelBinOutput/HomeWorldFurnitureExcelConfigData.json"
    "ExcelBinOutput/MaterialExcelConfigData.json"
    "ExcelBinOutput/ReliquaryAffixExcelConfigData.json"
    "ExcelBinOutput/ReliquaryExcelConfigData.json"
    "ExcelBinOutput/ReliquaryMainPropExcelConfigData.json"
    "ExcelBinOutput/ReliquarySetExcelConfigData.json"
    "ExcelBinOutput/TpsWeaponExcelConfigData.json"
    "ExcelBinOutput/WeaponExcelConfigData.json"
)

New-Item -ItemType Directory -Force $target | Out-Null

foreach ($file in $files) {
    $destination = Join-Path $target $file
    if ((Test-Path $destination) -and -not $Force) {
        continue
    }

    New-Item -ItemType Directory -Force (Split-Path $destination) | Out-Null
    Write-Host "Downloading $file"
    Invoke-WebRequest -Uri "$base/$file" -OutFile $destination -UseBasicParsing
}

if (-not (Test-Path $versionFile) -or $Force) {
    $commit = Invoke-RestMethod -Uri $api -UseBasicParsing
    $title = [string]$commit.title
    if ($title -match '(\d+\.\d+(?:\.\d+)?)') {
        $version = $Matches[1]
    } else {
        throw "Could not determine the game version from commit $revision`: $title"
    }
    Write-Host "Writing version.txt ($version)"
    [System.IO.File]::WriteAllText($versionFile, "$version`n")
}

Write-Host "Game data is available at $target"
