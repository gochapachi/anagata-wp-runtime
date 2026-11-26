#!/usr/bin/env sh
# Anagata Runtime v4 — Clean One-Liner Installer for WordPress Containers
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/gochapachi/anagata-wp-runtime/main/install.sh | sh
#   REPO_REF=v4.0.0 curl -fsSL https://raw.githubusercontent.com/gochapachi/anagata-wp-runtime/v4.0.0/install.sh | sh

set -eu

WP_ROOT="${WP_ROOT:-/var/www/html}"
REPO_REF="${REPO_REF:-main}"
RAW_BASE="${RAW_BASE:-https://raw.githubusercontent.com/gochapachi/anagata-wp-runtime/${REPO_REF}}"

MU_DIR="${WP_ROOT}/wp-content/mu-plugins"
ASSET_DIR="${MU_DIR}/anagata-runtime/assets"
UPLOADS_ASSETS="${WP_ROOT}/wp-content/uploads/anagata-assets"
STAGE_DIR="/tmp/anagata-runtime-stage-$$"

cleanup() {
  rm -rf "$STAGE_DIR"
}
trap cleanup EXIT INT TERM

echo "[anagata-runtime] Installing ref '${REPO_REF}' into '${MU_DIR}'..."

mkdir -p "$STAGE_DIR"

curl -fsSL --retry 3 --retry-delay 2 "${RAW_BASE}/anagata-runtime.php" -o "${STAGE_DIR}/anagata-runtime.php"
curl -fsSL --retry 3 --retry-delay 2 "${RAW_BASE}/assets/runtime.js" -o "${STAGE_DIR}/runtime.js"

if [ ! -s "${STAGE_DIR}/anagata-runtime.php" ] || [ ! -s "${STAGE_DIR}/runtime.js" ]; then
  echo "[anagata-runtime] ERROR: Downloaded runtime files are empty." >&2
  exit 1
fi

echo "[anagata-runtime] Linting anagata-runtime.php..."
php -l "${STAGE_DIR}/anagata-runtime.php"

mkdir -p "$MU_DIR" "$ASSET_DIR" "$UPLOADS_ASSETS"

# Atomically move verified files into place
cp "${STAGE_DIR}/anagata-runtime.php" "${MU_DIR}/anagata-runtime.php.new"
mv "${MU_DIR}/anagata-runtime.php.new" "${MU_DIR}/anagata-runtime.php"

cp "${STAGE_DIR}/runtime.js" "${ASSET_DIR}/runtime.js.new"
mv "${ASSET_DIR}/runtime.js.new" "${ASSET_DIR}/runtime.js"

# Cleanly remove obsolete legacy MU-plugin files superseded by v4
for legacy in \
  anagata-engine.php \
  anagata-experience.php \
  anagata-head-seo.php \
  anagata-global-styles.php \
  anagata-sticky-enqueue.php \
  anagata-seo-bridge.php
do
  if [ -f "${MU_DIR}/${legacy}" ]; then
    echo "[anagata-runtime] Removing obsolete MU-plugin: ${legacy}"
    rm -f "${MU_DIR}/${legacy}"
  fi
done

if [ -d "${MU_DIR}/anagata-experience" ]; then
  echo "[anagata-runtime] Removing obsolete legacy directory: anagata-experience/"
  rm -rf "${MU_DIR}/anagata-experience"
fi

# Set clean ownership & permissions for Apache/www-data
chmod 0644 "${MU_DIR}/anagata-runtime.php" "${ASSET_DIR}/runtime.js"
chmod 0775 "$UPLOADS_ASSETS" 2>/dev/null || true
if id www-data >/dev/null 2>&1; then
  chown -R www-data:www-data "${MU_DIR}/anagata-runtime.php" "${MU_DIR}/anagata-runtime" "$UPLOADS_ASSETS" 2>/dev/null || true
fi

# Verify runtime activation via WP-CLI when available
if command -v wp >/dev/null 2>&1 && wp core is-installed --path="$WP_ROOT" --allow-root >/dev/null 2>&1; then
  echo "[anagata-runtime] Verifying activation via WP-CLI..."
  wp eval '
    if (!defined("ANAGATA_RUNTIME_VERSION") || ANAGATA_RUNTIME_VERSION !== "4.0.0") {
      WP_CLI::error("ANAGATA_RUNTIME_VERSION mismatch");
    }
    if (!class_exists("Anagata_Experience") || Anagata_Experience::VERSION !== "4.0.0") {
      WP_CLI::error("Anagata_Experience class missing or wrong version");
    }
    foreach (array("anagata_blog_grid", "anagata_nav_menu", "anagata_form_nonce", "anagata_honeypot") as $sc) {
      if (!shortcode_exists($sc)) {
        WP_CLI::error("Missing shortcode: " . $sc);
      }
    }
    $compiled = anagata_compile_site_assets();
    wp_cache_flush();
    echo "Verified Anagata Runtime " . ANAGATA_RUNTIME_VERSION . " (site_css=" . ($compiled["site_css"] ?: "fallback") . ", chrome_js=" . ($compiled["chrome_js"] ?: "none") . ")\n";
  ' --path="$WP_ROOT" --allow-root
else
  echo "[anagata-runtime] Files installed and php -l passed (WP-CLI not installed or WordPress not initialized yet)."
fi

echo "[anagata-runtime] Done."
