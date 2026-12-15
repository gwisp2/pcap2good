#!/usr/bin/env bash
# Downloads the game-data files read by build.rs. The revision is pinned so
# builds are reproducible; update it and build.rs's INPUT_FILES together.
# Also writes version.txt from the revision's commit message.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
revision="ea9e30934a772cd8c63c4dd7ddb5620e2f63ab72"
base="https://gitlab.com/Dimbreath/animegamedata2/-/raw/$revision"
api="https://gitlab.com/api/v4/projects/83871005/repository/commits/$revision"
target="$root/3rdparty/AnimeGameData"
version_file="$target/version.txt"

files=(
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

mkdir -p "$target"

for file in "${files[@]}"; do
    destination="$target/$file"
    if [[ -f "$destination" ]]; then
        continue
    fi

    mkdir -p "$(dirname "$destination")"
    echo "Downloading $file"
    curl -fsSL "$base/$file" -o "$destination"
done

if [[ ! -f "$version_file" ]]; then
    commit="$(curl -fsSL "$api")"
    title="$(printf '%s' "$commit" | sed -n 's/.*"title":"\([^"]*\)".*/\1/p' | head -n 1)"
    version="$(printf '%s' "$title" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
    if [[ -z "$version" ]]; then
        echo "Could not determine the game version from commit $revision: $title" >&2
        exit 1
    fi
    echo "Writing version.txt ($version)"
    printf '%s\n' "$version" > "$version_file"
fi

echo "Game data is available at $target"
