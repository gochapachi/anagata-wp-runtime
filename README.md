# Anagata WordPress Runtime v4 (`anagata-wp-runtime`)

A single, zero-bloat WordPress MU-plugin (`4.0.0`) replacing the legacy `anagata-engine.php`, `anagata-experience.php`, `anagata-head-seo.php`, `anagata-global-styles.php`, and `anagata-seo-bridge.php` stack while maintaining 100% backwards compatibility with existing shortcodes, REST APIs, and `Anagata_Experience`.

## Quick Install (Coolify / Docker WordPress Container)

Run inside any WordPress container (`/var/www/html`):

```sh
curl -fsSL https://raw.githubusercontent.com/gochapachi/anagata-wp-runtime/main/install.sh | sh
```

Or pin an immutable tagged release:

```sh
REPO_REF=v4.0.0 curl -fsSL https://raw.githubusercontent.com/gochapachi/anagata-wp-runtime/v4.0.0/install.sh | sh
```

The installer:
1. Downloads `anagata-runtime.php` and `assets/runtime.js` to a staging directory.
2. Runs `php -l` syntax validation before touching `wp-content/mu-plugins/`.
3. Installs into `wp-content/mu-plugins/anagata-runtime.php` and `wp-content/mu-plugins/anagata-runtime/assets/runtime.js`.
4. Removes obsolete legacy MU-plugin files cleanly (`anagata-engine.php`, `anagata-experience.php`, `anagata-head-seo.php`, `anagata-global-styles.php`, `anagata-sticky-enqueue.php`, `anagata-seo-bridge.php`, and `anagata-experience/`).
5. Verifies activation, shortcodes, and initial static asset compilation via WP-CLI.

---

## Architecture & Performance Improvements

| Area | Legacy v3 | Runtime v4 |
|---|---|---|
| **HTTP Edge Caching** | Forced `Cache-Control: max-age=0` | Anonymous `GET`/`HEAD`: `public, max-age=300, s-maxage=3600, stale-while-revalidate=86400` + `Vary: Accept-Encoding` (no `Pragma`/`Expires`). Logged-in/preview: `private, no-store, max-age=0`. |
| **Cache Invalidation** | None (forced uncached HTML) | Authenticated `POST /wp-json/anagata/v1/purge-cache` flushes WP object/page cache + optional Cloudflare Zone Purge API. |
| **Site CSS & Chrome JS** | 49–129 KB inline `<style>` in `<body>` + base64 `blob:` `import()` waterfall | Deterministically compiled `/wp-content/uploads/anagata-assets/site.<sha8>.css` & `chrome.<sha8>.js` + optional per-page `page-<id>.<sha8>.css`/`.js`, served with immutable 1-year caching and `<script type="module" defer>`. |
| **Google Fonts** | Late JS injection / duplicate requests | Single deduplicated `<link rel="preconnect">` + `<link rel="stylesheet">` in `<head>` from `design_dna.typography.google_fonts_href`. |
| **LCP & Media** | No `srcset`/`sizes`, missing `fetchpriority` | Auto-injects `srcset`/`sizes`/`width`/`height`/`alt` (from WP attachment metadata), `decoding="async"`, `loading="lazy"` below fold, and `fetchpriority="high"` + `<link rel="preload" as="image">` on the hero LCP image. |
| **WP Core Bloat** | WP block CSS, `_wpemojiSettings`, `AnagataRouteRegistry`, global Three.js importmap | Dequeues unused WP block/theme CSS, removes emoji/oEmbed/RSD/generator bloat, removes `AnagataRouteRegistry`, and emits Three.js importmap **only** when `_anagata_requires_webgl` is explicitly enabled. |

---

## REST API Endpoints

### Design System, Chrome & Templates (`/wp-json/anagata/v1/*`)

| Method | Endpoint | Capability | Description |
|---|---|---|---|
| `GET` | `/wp-json/anagata/v1/design-system` | Public | Returns stored `anagata_design_system` JSON. |
| `POST` | `/wp-json/anagata/v1/design-system` | `edit_theme_options` | Saves Design DNA / tokens / CSS and recompiles `site.<sha8>.css` & `chrome.<sha8>.js`. |
| `GET` / `POST` | `/wp-json/anagata/v1/header` | `edit_theme_options` | Reads/saves header (`header_html`, optional `header_css`, `header_js`) and recompiles assets. |
| `GET` / `POST` | `/wp-json/anagata/v1/footer` | `edit_theme_options` | Reads/saves footer (`footer_html`, optional `footer_css`, `footer_js`) and recompiles assets. |
| `POST` | `/wp-json/anagata/v1/blog-css` | `edit_theme_options` | Saves `blog_css` into design system and recompiles `site.<sha8>.css`. |
| `GET` | `/wp-json/anagata/v1/templates` | `edit_theme_options` | Lists all allowed custom templates (`404`, `category`, `archive`, `search`, `tag`, `author`, `blog-card`, `blog-list`, `blog-filter`, `blog-more`). |
| `GET` / `POST` | `/wp-json/anagata/v1/templates/{type}` | `edit_theme_options` | Reads/writes an allowlisted template type (strict `$allowed_types` guard). |
| `POST` | `/wp-json/anagata/v1/menu` | `edit_theme_options` | Replaces a WordPress navigation menu and binds it to `theme_location`. |
| `POST` | `/wp-json/anagata/v1/purge-cache` | `edit_posts` | Flushes WordPress caches + optionally purges Cloudflare zone (`urls[]` or `purge_everything: true`, optional `recompile_assets: true`). |
| `GET` | `/wp-json/anagata/v1/runtime-status` | `edit_posts` | Returns runtime version, Yoast status, active Google Fonts URL, and compiled asset filenames. |

### Experience & Article Data (`/wp-json/anagata-experience/v1/*`)

| Method | Endpoint | Capability | Description |
|---|---|---|---|
| `GET` | `/wp-json/anagata-experience/v1/capabilities` | Public | Runtime version (`4.0.0`), compiled assets, templates, and form/article contracts. |
| `GET` | `/wp-json/anagata-experience/v1/posts` | Public | Paginated, category-filterable posts JSON + responsive HTML cards (`srcset`/`sizes`). |

---

## Cloudflare Targeted Cache Purge Configuration

To enable automatic Cloudflare cache invalidation when calling `POST /wp-json/anagata/v1/purge-cache`, store your zone ID and scoped Purge Cache API token in WordPress options (never commit tokens to code):

```sh
wp option update anagata_cf_zone_id "<YOUR_ZONE_ID>" --allow-root
wp option update anagata_cf_token "<YOUR_SCOPED_CF_TOKEN>" --allow-root
```

Example purge call:

```sh
curl -X POST https://example.com/wp-json/anagata/v1/purge-cache \
  -u "wp_user:app_password" \
  -H "Content-Type: application/json" \
  -d '{"urls":["https://example.com/","https://example.com/services/"]}'
```

---

## Canonical `design_dna` v4.0 Schema

Posted to `POST /wp-json/anagata/v1/design-system`:

```json
{
  "schema_version": "4.0",
  "genome_id": "gnm_2026_0482",
  "typography": {
    "heading_font": "Fraunces",
    "body_font": "Plus Jakarta Sans",
    "mono_font": null,
    "scale_ratio": 1.333,
    "google_fonts_href": "https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,500;9..144,700&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap"
  },
  "tokens": {
    "--color-bg": "#FAF8F4",
    "--color-surface": "#FFFFFF",
    "--color-surface-alt": "#F1ECE2",
    "--color-ink": "#172026",
    "--color-ink-muted": "#4B5563",
    "--color-brand": "#0F5C4D",
    "--color-on-brand": "#FFFFFF",
    "--color-accent": "#B45309",
    "--color-on-accent": "#FFFFFF",
    "--color-border": "rgba(23, 32, 38, 0.12)",
    "--radius-sm": "6px",
    "--radius-md": "14px",
    "--radius-lg": "24px",
    "--header-height-desktop": "72px",
    "--header-height-mobile": "60px",
    "--container-max": "1240px"
  },
  "complete_css": "",
  "header_css": "",
  "footer_css": "",
  "blog_css": "",
  "chrome_js": ""
}
```

### Per-Page Scoped Assets (Post Meta)

Registered for authenticated REST writes (`edit_posts`) on `post` and `page`:
- `_anagata_page_css` — compiled automatically to `uploads/anagata-assets/page-<id>.<sha8>.css`
- `_anagata_page_js` — compiled automatically to `uploads/anagata-assets/page-<id>.<sha8>.js` (loaded with `<script type="module" defer>`)
- `_anagata_lcp_image` — optional explicit hero LCP preload URL
- `_anagata_requires_webgl` — boolean opt-in for Three.js `<script type="importmap">`

---

## SEO & Security Protections

- **Yoast-Aware Head Bridge**:
  - Registers `_yoast_wpseo_title`, `_yoast_wpseo_metadesc`, `_yoast_wpseo_meta-robots-noindex`, `_yoast_wpseo_canonical`, `_yoast_wpseo_focuskw` for authenticated REST API read/write (`edit_posts`).
  - Auto-syncs `post_excerpt` → `_yoast_wpseo_metadesc` on `wp_after_insert_post` when empty.
  - Guarantees `<title>` is never missing on blog posts or pages without creating duplicates.
  - Automatically applies `noindex, nofollow` + `X-Robots-Tag: noindex, nofollow` and sitemap exclusion to any `free-download-*` slug.
  - Suppresses duplicate Twenty Twenty-Five `<h1 class="wp-block-post-title">` when content already renders an `<h1>`.
  - Provides complete standalone `<title>`, meta description, canonical, robots, OG, Twitter Card, and Schema.org `@graph` JSON-LD when Yoast SEO is inactive.
- **Security Hardening**:
  - Returns HTTP `410 Gone` + `X-Robots-Tag: noindex, nofollow` on legacy spam probes (`/events.php`, `/stores.php`, `/saiga.php`, `/?shop/p/`, `/?k=\d{6,}`).
  - Disables XML-RPC (`xmlrpc_enabled => __return_false`, empty methods, removes `X-Pingback`).
  - Blocks unauthenticated `/wp/v2/users` enumeration at both endpoint discovery and dispatch.
  - Enforces a strict `$allowed_types` allowlist on `/anagata/v1/templates/{type}`.

---

## Shortcodes & Frontend Hooks (`assets/runtime.js`)

- `[anagata_blog_grid posts="6" category="0"]` — Renders filterable, paginated blog grid enhanced by `assets/runtime.js`.
- `[anagata_nav_menu theme_location="anagata-main-menu" container="false" menu_class=""]` — Renders WordPress nav menu links.
- `[anagata_form_nonce]` — Outputs WP nonce field `anagata_nonce`.
- `[anagata_honeypot]` — Outputs hidden `website` honeypot input.
- Enquiry forms: `<form data-anagata-enquiry data-webhook="https://...">` with a `[data-anagata-result]` status element submits JSON truthfully and dispatches `anagata:enquiry-sent` / `anagata:enquiry-error`.
