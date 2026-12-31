#!/bin/bash

# Usage: ./build.sh --node-build --loco

# Function to handle copying
copy_items() {
  local source_dir="$1"
  local destination_dir="$2"
  shift 2
  local copy_list=("$@")

  # Delete existing files in the destination directory
  rm -rf "$destination_dir" && mkdir -p "$destination_dir"

  # Copy selected folders and files
  for item in "${copy_list[@]}"; do
    local source_path="$source_dir/$item"
    local destination_path="$destination_dir/$item"

    if [ -e "$source_path" ]; then
      cp -r "$source_path" "$destination_path"
      echo "Copied: $item"
    else
      echo "Warning: $item does not exist in the source directory."
    fi
  done

  echo -e "\nCopy completed."
}

# Function to handle compression
compress_items() {
  local destination_dir="$1"

  # Compress the copied content
  local dest_dir_basename
  dest_dir_basename=$(basename "$destination_dir")
  # Delete any previous archive first. `zip` merges into an existing file rather than
  # replacing it, so a file dropped from the build stays in the zip forever - that is how
  # a dist/public/fls_login.js from an earlier build was still being shipped.
  (cd "$(dirname "$destination_dir")" && rm -f "${dest_dir_basename}.zip" && zip -rq "${dest_dir_basename}.zip" "$dest_dir_basename" -x "*.DS_Store")

  # Check for errors
  if [ $? -ne 0 ]; then
    echo "Error occurred while compressing."
    exit 1
  fi

  echo -e "\nCompressing Completed. builds/${dest_dir_basename}.zip is ready. Check the builds directory. Thanks!\n"
}

# Parse command-line arguments
nodeBuild=true

for arg in "$@"; do
  case "$arg" in
    "--node-build") nodeBuild=true ;;
  esac
done

# Always regenerate the JS i18n string map before bundling — TransStrings.php
# is part of the shipped runtime, and stale entries would lose translations.
echo -e "\nRegenerating translation string map\n"
if ! node --max-old-space-size=4096 i18n.node.js; then echo 'translation map generation failed'; exit 1; fi
if ! node tests/lint/translation-map.js; then echo 'translation map lint failed'; exit 1; fi

# Execute build steps if required
if "$nodeBuild"; then
  echo -e "\nBuilding Main App\n"
  if ! npx mix --production; then echo 'frontend build failed'; exit 1; fi
  echo -e "\nBuild Completed for Main App\n"
fi


withLoco=false
for arg in "$@"; do
  case "$arg" in
    "--loco")
      withLoco=true
      ;;
  esac
done

if "$withLoco"; then
  echo -e "\nExtracting Translations\n"
  # WP-CLI's extractor keeps the translators comments that `wp loco extract` drops.
  wp i18n make-pot . language/fluent-security.pot --domain=fluent-security \
    --exclude=node_modules,vendor,assets,tests,dev,dev-docs,user-docs,docs,resources,language,builds,_docs,dist
  echo -e "\nSyncing Loco Translations\n"
  wp loco sync fluent-security
    # shellcheck disable=SC2164
  echo -e "\nLoco Translations synced\n"
fi

# Copy Fluent Security
copy_items "." "builds/fluent-security" "app" "dist" "language" "vendor_prefixed" "fluent-security.php" "index.php" "readme.txt"

# Strip macOS metadata files from the staged directory so the unzipped build is clean.
find "builds/fluent-security" -name '.DS_Store' -type f -delete

# Compress Fluent Security
compress_items "builds/fluent-security"

exit 0
