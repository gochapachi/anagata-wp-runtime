<?php
/**
 * Plugin Name: Anagata Runtime v4
 * Description: High-performance, edge-cacheable WordPress runtime, static CSS/JS compiler, LCP media optimizer, Yoast-aware SEO bridge, and security hardening for Anagata websites.
 * Version: 4.0.0
 * Author: Anagata IT Solutions
 * License: MIT
 */

defined( 'ABSPATH' ) || exit;

define( 'ANAGATA_RUNTIME_VERSION', '4.0.0' );
define( 'ANAGATA_HEAD_SEO_ACTIVE', true );

if ( ! function_exists( 'wp_strip_tags' ) ) {
	function wp_strip_tags( $string, $remove_breaks = false ) {
		return wp_strip_all_tags( $string, $remove_breaks );
	}
}

/* ============================================================================
 * 1. SECURITY HARDENING (410 Spam Guard, XML-RPC Disable, REST User Block)
 * ============================================================================ */

add_filter( 'xmlrpc_enabled', '__return_false' );
add_filter( 'xmlrpc_methods', '__return_empty_array' );

/**
 * Return HTTP 410 Gone + X-Robots-Tag: noindex, nofollow for legacy spam URLs.
 */
add_action( 'init', function () {
	$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '';
	if ( $uri !== '' && preg_match( '#(^/(?:events|stores|saiga)\.php(?:[/?#]|$)|/\?\??shop/p/|\?\??shop/p/|^/\?k=\d{6,}(?:&|$))#i', $uri ) ) {
		status_header( 410 );
		if ( ! headers_sent() ) {
			header( 'X-Robots-Tag: noindex, nofollow', true );
			header( 'Cache-Control: public, max-age=86400', true );
			header( 'Content-Type: text/plain; charset=utf-8', true );
		}
		echo '410 Gone';
		exit;
	}
}, 1 );

/**
 * Block unauthenticated /wp/v2/users enumeration at both discovery and dispatch layers.
 */
add_filter( 'rest_endpoints', function ( $endpoints ) {
	if ( ! is_user_logged_in() ) {
		unset( $endpoints['/wp/v2/users'] );
		unset( $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
	}
	return $endpoints;
} );

add_filter( 'rest_pre_dispatch', function ( $result, $server, $request ) {
	if ( $result !== null ) {
		return $result;
	}
	$route = (string) $request->get_route();
	if ( preg_match( '#^/wp/v2/users(?:/|$)#', $route ) && ! current_user_can( 'list_users' ) ) {
		return new WP_Error(
			'rest_user_cannot_view',
			'Authentication is required to access user endpoints.',
			array( 'status' => is_user_logged_in() ? 403 : 401 )
		);
	}
	return $result;
}, 10, 3 );

/* ============================================================================
 * 2. HTTP EDGE CACHING HEADERS
 * ============================================================================ */

function anagata_is_public_cacheable_request() {
	$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( (string) $_SERVER['REQUEST_METHOD'] ) : 'GET';
	if ( ! in_array( $method, array( 'GET', 'HEAD' ), true ) ) {
		return false;
	}
	if ( is_admin() || is_user_logged_in() || is_preview() ) {
		return false;
	}
	if ( isset( $_GET['anagata_preview'] ) || isset( $_GET['preview'] ) ) {
		return false;
	}
	if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
		return false;
	}
	return true;
}

function anagata_apply_cache_headers() {
	if ( headers_sent() ) {
		return;
	}
	header( 'X-Anagata-Runtime: ' . ANAGATA_RUNTIME_VERSION, true );
	header_remove( 'X-Pingback' );

	if ( is_admin() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
		return;
	}

	if ( anagata_is_public_cacheable_request() ) {
		header( 'Cache-Control: public, max-age=300, s-maxage=3600, stale-while-revalidate=86400', true );
		header( 'Vary: Accept-Encoding', true );
		header_remove( 'Pragma' );
		header_remove( 'Expires' );
	} else {
		header( 'Cache-Control: private, no-store, max-age=0', true );
	}
}

add_filter( 'wp_headers', function ( $headers ) {
	unset( $headers['X-Pingback'] );
	$headers['X-Anagata-Runtime'] = ANAGATA_RUNTIME_VERSION;

	if ( is_admin() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
		return $headers;
	}

	if ( anagata_is_public_cacheable_request() ) {
		$headers['Cache-Control'] = 'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400';
		$headers['Vary']          = 'Accept-Encoding';
		unset( $headers['Pragma'], $headers['Expires'] );
	} else {
		$headers['Cache-Control'] = 'private, no-store, max-age=0';
	}

	return $headers;
}, 99 );

add_action( 'send_headers', 'anagata_apply_cache_headers', 99 );

/* ============================================================================
 * 3. STATIC HASHED EXTERNAL CSS & DEFERRED JS COMPILER
 * ============================================================================ */

function anagata_assets_dir_info() {
	$uploads = wp_upload_dir();
	$basedir = rtrim( (string) ( $uploads['basedir'] ?? WP_CONTENT_DIR . '/uploads' ), '/\\' ) . '/anagata-assets';
	$baseurl = rtrim( (string) ( $uploads['baseurl'] ?? content_url( 'uploads' ) ), '/' ) . '/anagata-assets';
	return array(
		'dir' => $basedir,
		'url' => $baseurl,
	);
}

function anagata_ensure_assets_dir() {
	$info = anagata_assets_dir_info();
	if ( ! is_dir( $info['dir'] ) ) {
		wp_mkdir_p( $info['dir'] );
	}
	if ( ! is_dir( $info['dir'] ) || ! is_writable( $info['dir'] ) ) {
		return false;
	}

	$htaccess = $info['dir'] . '/.htaccess';
	if ( ! file_exists( $htaccess ) ) {
		$rules = implode( "\n", array(
			'# Anagata Runtime v4 Static Assets',
			'<FilesMatch "\.(ph(p[3457]?|t|tml)|phtml)$">',
			'  Require all denied',
			'</FilesMatch>',
			'<IfModule mod_headers.c>',
			'  <FilesMatch "\.(css|js|webp|woff2?)$">',
			'    Header set Cache-Control "public, max-age=31536000, immutable"',
			'  </FilesMatch>',
			'</IfModule>',
			'',
		) );
		@file_put_contents( $htaccess, $rules );
	}

	return $info;
}

function anagata_write_file_atomic( $path, $content ) {
	$tmp = $path . '.tmp.' . getmypid() . '.' . wp_rand( 1000, 9999 );
	if ( @file_put_contents( $tmp, $content ) === false ) {
		return false;
	}
	@chmod( $tmp, 0644 );
	if ( ! @rename( $tmp, $path ) ) {
		@unlink( $tmp );
		return false;
	}
	return true;
}

function anagata_prune_hashed_assets( $dir, $prefix, $ext, $keep_filename ) {
	$pattern = rtrim( $dir, '/\\' ) . '/' . $prefix . '.*.' . $ext;
	$files   = glob( $pattern );
	if ( ! is_array( $files ) || count( $files ) <= 2 ) {
		return;
	}
	usort( $files, function ( $a, $b ) {
		return @filemtime( $b ) <=> @filemtime( $a );
	} );
	$kept = 0;
	foreach ( $files as $file ) {
		$base = basename( $file );
		if ( $base === $keep_filename ) {
			$kept++;
			continue;
		}
		if ( $kept < 2 ) {
			$kept++;
			continue;
		}
		@unlink( $file );
	}
}

function anagata_minify_css( $css ) {
	$css = (string) $css;
	if ( trim( $css ) === '' ) {
		return '';
	}
	// Strip Google Fonts @import rules because fonts are emitted once in <head>.
	$css = preg_replace( '/@import\s+(?:url\s*\(\s*)?[\'"]?https?:\/\/fonts\.googleapis\.com[^\)\'"]+[\'"]?\s*\)?\s*;?/i', '', $css );
	// Strip block comments (preserving license /*! comments).
	$css = preg_replace( '#/\*(?!!)[\s\S]*?\*/#', '', $css );
	// Collapse excessive whitespace while preserving descendant pseudo-selectors and calc() spaces.
	$css = preg_replace( '/[\r\n\t]+/', ' ', $css );
	$css = preg_replace( '/\s{2,}/', ' ', $css );
	$css = preg_replace( '/\s*([{};,])\s*/', '$1', $css );
	$css = str_replace( ';}', '}', $css );
	return trim( $css );
}

function anagata_extract_inline_assets( $html ) {
	$html    = (string) $html;
	$styles  = array();
	$scripts = array();
	$ext_js  = array();

	$clean = preg_replace_callback( '~<style\b[^>]*>([\s\S]*?)</style>~i', function ( $m ) use ( &$styles ) {
		$code = trim( (string) $m[1] );
		if ( $code !== '' ) {
			$styles[] = $code;
		}
		return '';
	}, $html );

	// Remove duplicate Google Fonts stylesheet links if authored inside header/footer HTML.
	$clean = preg_replace( '~<link\b[^>]*href\s*=\s*[\'"]https?://fonts\.googleapis\.com/[^\'">]+[\'"][^>]*>~i', '', (string) $clean );

	$clean = preg_replace_callback( '~<script\b([^>]*)>([\s\S]*?)</script>~i', function ( $m ) use ( &$scripts, &$ext_js ) {
		$attrs = (string) $m[1];
		$body  = trim( (string) $m[2] );

		// Preserve JSON-LD structured data blocks inline.
		if ( preg_match( '~application/ld\+json~i', $attrs ) ) {
			return $m[0];
		}
		// Unpack legacy data-anagata-module JSON blobs into real external JS.
		if ( stripos( $attrs, 'data-anagata-module' ) !== false ) {
			$data = json_decode( $body, true );
			if ( is_array( $data ) ) {
				if ( ! empty( $data['assets'] ) && is_array( $data['assets'] ) ) {
					foreach ( $data['assets'] as $asset ) {
						if ( is_array( $asset ) && ! empty( $asset['url'] ) && in_array( $asset['type'] ?? '', array( 'script', 'module' ), true ) ) {
							$ext_js[] = array(
								'url'  => esc_url_raw( (string) $asset['url'] ),
								'type' => (string) $asset['type'],
							);
						}
					}
				}
				if ( ! empty( $data['source_b64'] ) ) {
					$decoded = base64_decode( (string) $data['source_b64'], true );
					if ( is_string( $decoded ) && trim( $decoded ) !== '' ) {
						$scripts[] = trim( $decoded );
					}
				}
			}
			return '';
		}
		if ( preg_match( '~\bsrc\s*=\s*[\'"](https?://[^\'"]+)[\'"]~i', $attrs, $src ) ) {
			$ext_js[] = array(
				'url'  => esc_url_raw( $src[1] ),
				'type' => preg_match( '~\btype\s*=\s*[\'"]module[\'"]~i', $attrs ) ? 'module' : 'script',
			);
			return '';
		}
		if ( $body !== '' ) {
			$scripts[] = $body;
		}
		return '';
	}, (string) $clean );

	return array(
		'html'             => trim( (string) $clean ),
		'css'              => implode( "\n", $styles ),
		'js'               => implode( "\n", $scripts ),
		'external_scripts' => $ext_js,
	);
}

function anagata_build_root_tokens_css( $design ) {
	if ( ! is_array( $design ) ) {
		return '';
	}

	$vars = array();

	// 1. Canonical v4 role-based tokens (supports both top-level tokens and design_dna.tokens).
	$token_sources = array();
	if ( ! empty( $design['design_dna']['tokens'] ) && is_array( $design['design_dna']['tokens'] ) ) {
		$token_sources[] = $design['design_dna']['tokens'];
	}
	if ( ! empty( $design['tokens'] ) && is_array( $design['tokens'] ) ) {
		$token_sources[] = $design['tokens'];
	}
	foreach ( $token_sources as $src ) {
		foreach ( $src as $k => $v ) {
			if ( ! is_scalar( $v ) ) {
				continue;
			}
			$name = trim( (string) $k );
			$val  = trim( (string) $v );
			if ( $name === '' || $val === '' || preg_match( '/[{};<>]/', $val ) ) {
				continue;
			}
			if ( strpos( $name, '--' ) !== 0 ) {
				$name = '--' . ltrim( $name, '-' );
			}
			if ( ! preg_match( '/^--[a-zA-Z0-9_-]+$/', $name ) ) {
				continue;
			}
			$vars[ $name ] = $val;
		}
	}

	// 2. Typography variables from v4 design_dna.typography or top-level typography.
	$typo = array();
	if ( ! empty( $design['design_dna']['typography'] ) && is_array( $design['design_dna']['typography'] ) ) {
		$typo = $design['design_dna']['typography'];
	} elseif ( ! empty( $design['typography'] ) && is_array( $design['typography'] ) ) {
		$typo = $design['typography'];
	}
	if ( ! empty( $typo['heading_font'] ) && is_string( $typo['heading_font'] ) && ! preg_match( '/[{};<>]/', $typo['heading_font'] ) ) {
		$hf = trim( $typo['heading_font'] );
		if ( strpos( $hf, ',' ) === false && strpos( $hf, "'" ) === false && strpos( $hf, '"' ) === false ) {
			$hf = "'" . $hf . "', system-ui, -apple-system, sans-serif";
		}
		$vars['--font-heading'] = $hf;
	}
	if ( ! empty( $typo['body_font'] ) && is_string( $typo['body_font'] ) && ! preg_match( '/[{};<>]/', $typo['body_font'] ) ) {
		$bf = trim( $typo['body_font'] );
		if ( strpos( $bf, ',' ) === false && strpos( $bf, "'" ) === false && strpos( $bf, '"' ) === false ) {
			$bf = "'" . $bf . "', system-ui, -apple-system, sans-serif";
		}
		$vars['--font-body'] = $bf;
	}
	if ( ! empty( $typo['mono_font'] ) && is_string( $typo['mono_font'] ) && ! preg_match( '/[{};<>]/', $typo['mono_font'] ) ) {
		$mf = trim( $typo['mono_font'] );
		if ( strpos( $mf, ',' ) === false && strpos( $mf, "'" ) === false && strpos( $mf, '"' ) === false ) {
			$mf = "'" . $mf . "', ui-monospace, SFMono-Regular, monospace";
		}
		$vars['--font-mono'] = $mf;
	}
	if ( ! empty( $typo['scale_ratio'] ) && is_numeric( $typo['scale_ratio'] ) ) {
		$vars['--type-scale'] = (string) floatval( $typo['scale_ratio'] );
	}

	// 3. Backwards-compatible legacy v3 flat keys.
	$legacy_keys = array( 'primary', 'secondary', 'accent', 'bg_surface', 'text_main', 'text_light', 'font_heading', 'font_body', 'card_radius', 'card_shadow' );
	foreach ( $legacy_keys as $key ) {
		if ( isset( $design[ $key ] ) && is_scalar( $design[ $key ] ) ) {
			$val = trim( (string) $design[ $key ] );
			if ( $val === '' || preg_match( '/[{};<>]/', $val ) ) {
				continue;
			}
			$vars[ '--' . $key ] = $val;
			$vars[ '--' . str_replace( '_', '-', $key ) ] = $val;
		}
	}

	if ( empty( $vars ) ) {
		return '';
	}

	$pairs = array();
	foreach ( $vars as $k => $v ) {
		$pairs[] = $k . ':' . $v;
	}
	return ':root{' . implode( ';', $pairs ) . '}';
}

function anagata_base_primitives_css() {
	return <<<'CSS'
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
body{margin:0;background:var(--color-bg,var(--bg-surface,#ffffff));color:var(--color-ink,var(--text-main,#172026));font-family:var(--font-body,system-ui,-apple-system,sans-serif);line-height:1.6;overflow-x:clip}
img,picture,svg,video{max-width:100%;height:auto;display:block}
button,input,select,textarea{font:inherit;color:inherit}
h1,h2,h3,h4,h5,h6{font-family:var(--font-heading,inherit);line-height:1.15;margin-top:0}
a{color:inherit}
:where(.ag-container){width:min(100% - 2rem,var(--container-max,1240px));margin-inline:auto}
:where(.ag-section){padding-block:clamp(3rem,6vw,5.5rem)}
:where(.ag-grid){display:grid;gap:var(--ag-gap,clamp(1.25rem,2.5vw,2rem))}
:where(.ag-grid-2){grid-template-columns:repeat(auto-fit,minmax(min(100%,280px),1fr))}
:where(.ag-grid-3){grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr))}
:where(.ag-grid-4){grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr))}
:where(.ag-stack){display:flex;flex-direction:column;gap:var(--ag-stack-gap,1rem)}
:where(.ag-cluster){display:flex;flex-wrap:wrap;align-items:center;gap:var(--ag-cluster-gap,.75rem)}
:where(.ag-eyebrow){font-size:.8125rem;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--color-brand,inherit)}
:where(.ag-lead){font-size:clamp(1.0625rem,1.4vw,1.25rem);color:var(--color-ink-muted,inherit);max-width:65ch}
:where(.ag-muted){color:var(--color-ink-muted,inherit)}
:where(.ag-btn){display:inline-flex;align-items:center;justify-content:center;gap:.5rem;padding:.75rem 1.4rem;border-radius:var(--radius-sm,8px);border:1px solid transparent;font-weight:600;text-decoration:none;cursor:pointer;transition:transform .18s ease,background-color .18s ease,border-color .18s ease}
:where(.ag-btn:focus-visible){outline:2px solid var(--color-brand,currentColor);outline-offset:2px}
:where(.ag-btn-primary){background:var(--color-brand,#0f5c4d);color:var(--color-on-brand,#ffffff)}
:where(.ag-btn-secondary){background:var(--color-accent,#b45309);color:var(--color-on-accent,#ffffff)}
:where(.ag-btn-outline){background:transparent;border-color:var(--color-border,currentColor);color:var(--color-ink,inherit)}
:where(.ag-card){background:var(--color-surface,#ffffff);border:1px solid var(--color-border,rgba(0,0,0,.1));border-radius:var(--radius-md,14px);padding:clamp(1.25rem,2.5vw,2rem)}
:where(.ag-badge){display:inline-flex;align-items:center;padding:.25rem .65rem;border-radius:999px;font-size:.8125rem;font-weight:600;background:var(--color-surface-alt,#f1ece2);color:var(--color-ink,inherit)}
:where(.ag-form){display:grid;gap:1rem}
:where(.ag-field){display:flex;flex-direction:column;gap:.35rem}
:where(.ag-label){font-size:.875rem;font-weight:600}
:where(.ag-input){width:100%;padding:.7rem .9rem;border-radius:var(--radius-sm,6px);border:1px solid var(--color-border,rgba(0,0,0,.2));background:var(--color-surface,#ffffff)}
:where(.ag-form-status){margin:.25rem 0 0;font-size:.9375rem;min-height:1.4em}
.ag-sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}}
CSS;
}

/**
 * Compile site.<sha8>.css and chrome.<sha8>.js deterministically into uploads/anagata-assets/.
 */
function anagata_compile_site_assets() {
	$design      = get_option( 'anagata_design_system', array() );
	$header_raw  = (string) get_option( 'anagata_header_html', '' );
	$footer_raw  = (string) get_option( 'anagata_footer_html', '' );
	$header_css  = (string) get_option( 'anagata_header_css', '' );
	$footer_css  = (string) get_option( 'anagata_footer_css', '' );
	$header_js   = (string) get_option( 'anagata_header_js', '' );
	$footer_js   = (string) get_option( 'anagata_footer_js', '' );

	if ( ! is_array( $design ) ) {
		$design = array();
	}

	$header_parts = anagata_extract_inline_assets( $header_raw );
	$footer_parts = anagata_extract_inline_assets( $footer_raw );

	// Assemble unified site CSS: reset + primitives + :root tokens + design CSS + header/footer/blog CSS.
	$css_chunks = array(
		anagata_base_primitives_css(),
		anagata_build_root_tokens_css( $design ),
		(string) ( $design['complete_css'] ?? '' ),
		(string) ( $design['header_css'] ?? '' ),
		$header_css,
		$header_parts['css'],
		(string) ( $design['footer_css'] ?? '' ),
		$footer_css,
		$footer_parts['css'],
		(string) ( $design['blog_css'] ?? '' ),
	);
	$site_css = anagata_minify_css( implode( "\n", array_filter( $css_chunks, function ( $c ) {
		return is_string( $c ) && trim( $c ) !== '';
	} ) ) );

	// Assemble deferred ES module chrome JS.
	$js_chunks = array_values( array_filter( array(
		(string) ( $design['complete_js'] ?? '' ),
		(string) ( $design['chrome_js'] ?? '' ),
		$header_js,
		$header_parts['js'],
		$footer_js,
		$footer_parts['js'],
	), function ( $c ) {
		return is_string( $c ) && trim( $c ) !== '';
	} ) );

	$chrome_js = '';
	if ( ! empty( $js_chunks ) ) {
		$wrapped = array( '/* Anagata Runtime v4 Compiled Chrome Module */' );
		foreach ( $js_chunks as $idx => $chunk ) {
			$wrapped[] = "try {\n" . $chunk . "\n} catch (e) { console.error('[anagata-chrome:" . $idx . "]', e); }";
		}
		$chrome_js = implode( "\n", $wrapped ) . "\n";
	}

	// Collect external non-font script assets cleanly (deduplicated).
	$external_scripts = array();
	$seen_ext         = array();
	$raw_ext          = array_merge(
		is_array( $design['assets'] ?? null ) ? $design['assets'] : array(),
		$header_parts['external_scripts'],
		$footer_parts['external_scripts']
	);
	foreach ( $raw_ext as $asset ) {
		if ( ! is_array( $asset ) || empty( $asset['url'] ) ) {
			continue;
		}
		$type = (string) ( $asset['type'] ?? 'script' );
		if ( ! in_array( $type, array( 'script', 'module' ), true ) ) {
			continue;
		}
		$url = esc_url_raw( (string) $asset['url'] );
		if ( strpos( $url, 'https://' ) !== 0 ) {
			continue;
		}
		$key = $type . ':' . $url;
		if ( isset( $seen_ext[ $key ] ) ) {
			continue;
		}
		$seen_ext[ $key ]   = true;
		$external_scripts[] = array( 'type' => $type, 'url' => $url );
	}

	$state = array(
		'version'                 => ANAGATA_RUNTIME_VERSION,
		'site_css'                => '',
		'site_css_hash'           => '',
		'site_css_bytes'          => strlen( $site_css ),
		'chrome_js'               => '',
		'chrome_js_hash'          => '',
		'chrome_js_bytes'         => strlen( $chrome_js ),
		'chrome_external_scripts' => $external_scripts,
		'header_clean_html'       => $header_parts['html'],
		'footer_clean_html'       => $footer_parts['html'],
		'compiled_at'             => gmdate( 'c' ),
		'disk_writable'           => false,
	);

	$dir_info = anagata_ensure_assets_dir();
	if ( $dir_info !== false ) {
		$state['disk_writable'] = true;

		if ( $site_css !== '' ) {
			$css_hash = substr( hash( 'sha256', $site_css ), 0, 8 );
			$css_file = 'site.' . $css_hash . '.css';
			if ( anagata_write_file_atomic( $dir_info['dir'] . '/' . $css_file, $site_css ) ) {
				$state['site_css']      = $css_file;
				$state['site_css_hash'] = $css_hash;
				anagata_prune_hashed_assets( $dir_info['dir'], 'site', 'css', $css_file );
			}
		}

		if ( $chrome_js !== '' ) {
			$js_hash = substr( hash( 'sha256', $chrome_js ), 0, 8 );
			$js_file = 'chrome.' . $js_hash . '.js';
			if ( anagata_write_file_atomic( $dir_info['dir'] . '/' . $js_file, $chrome_js ) ) {
				$state['chrome_js']      = $js_file;
				$state['chrome_js_hash'] = $js_hash;
				anagata_prune_hashed_assets( $dir_info['dir'], 'chrome', 'js', $js_file );
			}
		}
	}

	update_option( 'anagata_compiled_assets', $state, true );
	return $state;
}

/**
 * Compile per-page scoped CSS/JS stored in _anagata_page_css / _anagata_page_js.
 */
function anagata_compile_page_assets( $post_id ) {
	$post_id = absint( $post_id );
	if ( ! $post_id || wp_is_post_revision( $post_id ) || wp_is_post_autosave( $post_id ) ) {
		return;
	}

	$page_css = (string) get_post_meta( $post_id, '_anagata_page_css', true );
	$page_js  = (string) get_post_meta( $post_id, '_anagata_page_js', true );
	$dir_info = anagata_ensure_assets_dir();

	if ( trim( $page_css ) !== '' && $dir_info !== false ) {
		$min      = anagata_minify_css( $page_css );
		$hash     = substr( hash( 'sha256', $min ), 0, 8 );
		$filename = 'page-' . $post_id . '.' . $hash . '.css';
		if ( anagata_write_file_atomic( $dir_info['dir'] . '/' . $filename, $min ) ) {
			update_post_meta( $post_id, '_anagata_compiled_page_css', $filename );
			anagata_prune_hashed_assets( $dir_info['dir'], 'page-' . $post_id, 'css', $filename );
		}
	} else {
		delete_post_meta( $post_id, '_anagata_compiled_page_css' );
	}

	if ( trim( $page_js ) !== '' && $dir_info !== false ) {
		$js       = "/* Anagata Scoped Page Module #" . $post_id . " */\n" . trim( $page_js ) . "\n";
		$hash     = substr( hash( 'sha256', $js ), 0, 8 );
		$filename = 'page-' . $post_id . '.' . $hash . '.js';
		if ( anagata_write_file_atomic( $dir_info['dir'] . '/' . $filename, $js ) ) {
			update_post_meta( $post_id, '_anagata_compiled_page_js', $filename );
			anagata_prune_hashed_assets( $dir_info['dir'], 'page-' . $post_id, 'js', $filename );
		}
	} else {
		delete_post_meta( $post_id, '_anagata_compiled_page_js' );
	}
}

add_action( 'added_post_meta', function ( $meta_id, $post_id, $meta_key ) {
	if ( $meta_key === '_anagata_page_css' || $meta_key === '_anagata_page_js' ) {
		anagata_compile_page_assets( $post_id );
	}
}, 10, 3 );

add_action( 'updated_post_meta', function ( $meta_id, $post_id, $meta_key ) {
	if ( $meta_key === '_anagata_page_css' || $meta_key === '_anagata_page_js' ) {
		anagata_compile_page_assets( $post_id );
	}
}, 10, 3 );

add_action( 'deleted_post_meta', function ( $meta_ids, $post_id, $meta_key ) {
	if ( $meta_key === '_anagata_page_css' || $meta_key === '_anagata_page_js' ) {
		anagata_compile_page_assets( $post_id );
	}
}, 10, 3 );

/* ============================================================================
 * 4. BLOAT REMOVAL, ASSET ENQUEUEING, GOOGLE FONTS & WEBGL OPT-IN
 * ============================================================================ */

add_action( 'init', function () {
	// Remove WP emoji inline script & styles (~3.4 KB bloat on every page).
	remove_action( 'wp_head', 'print_emoji_detection_script', 7 );
	remove_action( 'admin_print_scripts', 'print_emoji_detection_script' );
	remove_action( 'wp_print_styles', 'print_emoji_styles' );
	remove_action( 'admin_print_styles', 'print_emoji_styles' );
	remove_filter( 'the_content_feed', 'wp_staticize_emoji' );
	remove_filter( 'comment_text_rss', 'wp_staticize_emoji' );
	remove_filter( 'wp_mail', 'wp_staticize_emoji_for_email' );
	add_filter( 'emoji_svg_url', '__return_false' );

	// Remove unused discovery/meta clutter.
	remove_action( 'wp_head', 'wp_generator' );
	remove_action( 'wp_head', 'rsd_link' );
	remove_action( 'wp_head', 'wlwmanifest_link' );
	remove_action( 'wp_head', 'wp_shortlink_wp_head', 10 );
	remove_action( 'wp_head', 'wp_oembed_add_discovery_links' );
	remove_action( 'wp_head', 'wp_oembed_add_host_js' );
	remove_action( 'wp_head', 'rest_output_link_wp_head', 10 );
}, 5 );

function anagata_get_google_fonts_href() {
	$design = get_option( 'anagata_design_system', array() );
	if ( ! is_array( $design ) ) {
		return '';
	}

	$candidates = array(
		$design['typography']['google_fonts_href'] ?? '',
		$design['design_dna']['typography']['google_fonts_href'] ?? '',
		$design['google_fonts_href'] ?? '',
	);

	// Legacy fallback: check assets[] for a Google Fonts stylesheet URL.
	if ( ! empty( $design['assets'] ) && is_array( $design['assets'] ) ) {
		foreach ( $design['assets'] as $asset ) {
			if ( is_array( $asset ) && ( $asset['type'] ?? '' ) === 'style' && ! empty( $asset['url'] ) ) {
				$candidates[] = (string) $asset['url'];
			}
		}
	}

	foreach ( $candidates as $href ) {
		$href = trim( (string) $href );
		if ( $href !== '' && preg_match( '#^https://fonts\.googleapis\.com/css2?\?#i', $href ) ) {
			if ( stripos( $href, 'display=' ) === false ) {
				$href .= ( strpos( $href, '?' ) !== false ? '&' : '?' ) . 'display=swap';
			}
			return $href;
		}
	}

	return '';
}

function anagata_get_compiled_assets_state() {
	$compiled = get_option( 'anagata_compiled_assets', array() );
	if ( ! is_array( $compiled ) || empty( $compiled['version'] ) || $compiled['version'] !== ANAGATA_RUNTIME_VERSION ) {
		$compiled = anagata_compile_site_assets();
	}
	return $compiled;
}

add_action( 'wp_enqueue_scripts', function () {
	// Strip unused WordPress block/theme CSS on custom-canvas sites.
	$bloat = array(
		'global-styles',
		'classic-theme-styles',
		'wp-block-library',
		'wp-block-library-theme',
		'wp-block-navigation',
		'core-block-supports',
		'twentytwentyfive-style',
	);
	foreach ( $bloat as $handle ) {
		wp_dequeue_style( $handle );
		wp_deregister_style( $handle );
	}

	$compiled = anagata_get_compiled_assets_state();
	$dir_info = anagata_assets_dir_info();

	// 1. Compiled external hashed site stylesheet.
	if ( ! empty( $compiled['site_css'] ) && file_exists( $dir_info['dir'] . '/' . $compiled['site_css'] ) ) {
		wp_enqueue_style( 'anagata-site', $dir_info['url'] . '/' . $compiled['site_css'], array(), null );
	}

	// 2. Optional per-page scoped CSS file.
	if ( is_singular() ) {
		$post_id       = get_queried_object_id();
		$page_css_file = (string) get_post_meta( $post_id, '_anagata_compiled_page_css', true );
		if ( $page_css_file === '' && trim( (string) get_post_meta( $post_id, '_anagata_page_css', true ) ) !== '' ) {
			anagata_compile_page_assets( $post_id );
			$page_css_file = (string) get_post_meta( $post_id, '_anagata_compiled_page_css', true );
		}
		if ( $page_css_file !== '' && file_exists( $dir_info['dir'] . '/' . $page_css_file ) ) {
			wp_enqueue_style( 'anagata-page', $dir_info['url'] . '/' . $page_css_file, array( 'anagata-site' ), null );
		}
	}

	// 3. Lean core ES module runtime (blog grid + truthful enquiry forms, <4 KB).
	$runtime_rel  = 'anagata-runtime/assets/runtime.js';
	$runtime_path = WPMU_PLUGIN_DIR . '/' . $runtime_rel;
	if ( file_exists( $runtime_path ) ) {
		wp_enqueue_script( 'anagata-runtime', WPMU_PLUGIN_URL . '/' . $runtime_rel, array(), ANAGATA_RUNTIME_VERSION, true );
	}

	// 4. External non-font script dependencies (if any).
	if ( ! empty( $compiled['chrome_external_scripts'] ) && is_array( $compiled['chrome_external_scripts'] ) ) {
		foreach ( $compiled['chrome_external_scripts'] as $idx => $ext ) {
			if ( empty( $ext['url'] ) ) {
				continue;
			}
			$handle = 'anagata-ext-' . $idx;
			wp_enqueue_script( $handle, $ext['url'], array(), null, true );
			if ( ( $ext['type'] ?? '' ) === 'module' ) {
				wp_script_add_data( $handle, 'anagata_module', true );
			}
		}
	}

	// 5. Compiled deferred chrome ES module (header/footer JS).
	if ( ! empty( $compiled['chrome_js'] ) && file_exists( $dir_info['dir'] . '/' . $compiled['chrome_js'] ) ) {
		wp_enqueue_script( 'anagata-chrome', $dir_info['url'] . '/' . $compiled['chrome_js'], array(), null, true );
	}

	// 6. Optional per-page deferred scoped ES module.
	if ( is_singular() ) {
		$post_id      = get_queried_object_id();
		$page_js_file = (string) get_post_meta( $post_id, '_anagata_compiled_page_js', true );
		if ( $page_js_file === '' && trim( (string) get_post_meta( $post_id, '_anagata_page_js', true ) ) !== '' ) {
			anagata_compile_page_assets( $post_id );
			$page_js_file = (string) get_post_meta( $post_id, '_anagata_compiled_page_js', true );
		}
		if ( $page_js_file !== '' && file_exists( $dir_info['dir'] . '/' . $page_js_file ) ) {
			wp_enqueue_script( 'anagata-page-js', $dir_info['url'] . '/' . $page_js_file, array(), null, true );
		}
	}
}, 1000 );

/**
 * Emit type="module" defer for Anagata ES module scripts.
 */
add_filter( 'script_loader_tag', function ( $tag, $handle, $src ) {
	$module_handles = array( 'anagata-runtime', 'anagata-chrome', 'anagata-page-js' );
	$is_module      = in_array( $handle, $module_handles, true ) || (bool) wp_scripts()->get_data( $handle, 'anagata_module' );
	if ( $is_module ) {
		return '<script type="module" defer src="' . esc_url( $src ) . '" id="' . esc_attr( $handle ) . '-js"></script>' . "\n";
	}
	return $tag;
}, 10, 3 );

/**
 * Emit single deduplicated Google Fonts <head> links, LCP preload, fallback inline CSS (only if disk unwritable),
 * and opt-in Three.js importmap (strictly when page sets requires_webgl).
 */
add_action( 'wp_head', function () {
	$fonts_href = anagata_get_google_fonts_href();
	if ( $fonts_href !== '' ) {
		echo '<link rel="preconnect" href="https://fonts.googleapis.com">' . "\n";
		echo '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>' . "\n";
		echo '<link rel="stylesheet" href="' . esc_url( $fonts_href ) . '">' . "\n";
	}

	// Preload hero LCP image when detectable.
	$lcp = anagata_detect_lcp_image();
	if ( ! empty( $lcp['src'] ) ) {
		$attrs = 'rel="preload" as="image" href="' . esc_url( $lcp['src'] ) . '" fetchpriority="high"';
		if ( ! empty( $lcp['srcset'] ) ) {
			$attrs .= ' imagesrcset="' . esc_attr( $lcp['srcset'] ) . '"';
		}
		if ( ! empty( $lcp['sizes'] ) ) {
			$attrs .= ' imagesizes="' . esc_attr( $lcp['sizes'] ) . '"';
		}
		echo '<link ' . $attrs . '>' . "\n";
	}

	// Only emit Three.js importmap if explicitly requested by the page or design system.
	$requires_webgl = false;
	if ( is_singular() ) {
		$requires_webgl = (bool) get_post_meta( get_queried_object_id(), '_anagata_requires_webgl', true );
	}
	if ( ! $requires_webgl ) {
		$design         = get_option( 'anagata_design_system', array() );
		$requires_webgl = ! empty( $design['requires_webgl'] );
	}
	if ( $requires_webgl ) {
		$importmap = array(
			'imports' => array(
				'three'          => 'https://cdn.jsdelivr.net/npm/three@0.170.0/build/three.module.js',
				'three/addons/'  => 'https://cdn.jsdelivr.net/npm/three@0.170.0/examples/jsm/',
			),
		);
		echo '<script type="importmap">' . wp_json_encode( $importmap, JSON_UNESCAPED_SLASHES ) . "</script>\n";
	}

	// Graceful fallback ONLY when uploads/anagata-assets is not writable on disk.
	$compiled = anagata_get_compiled_assets_state();
	if ( empty( $compiled['site_css'] ) ) {
		$design = get_option( 'anagata_design_system', array() );
		$css    = anagata_minify_css( anagata_base_primitives_css() . "\n" . anagata_build_root_tokens_css( is_array( $design ) ? $design : array() ) . "\n" . (string) ( $design['complete_css'] ?? '' ) );
		if ( $css !== '' ) {
			echo '<style id="anagata-site-fallback">' . str_ireplace( '</style', '<\/style', $css ) . "</style>\n";
		}
	}
}, 2 );

/* ============================================================================
 * 5. LCP & RESPONSIVE MEDIA OPTIMIZER (srcset, sizes, decoding, fetchpriority)
 * ============================================================================ */

function anagata_resolve_attachment_id( $img_tag, $src ) {
	static $cache = array();

	if ( preg_match( '/\bwp-image-(\d+)\b/', $img_tag, $m ) ) {
		return absint( $m[1] );
	}
	if ( $src === '' || strpos( $src, 'data:' ) === 0 ) {
		return 0;
	}
	if ( isset( $cache[ $src ] ) ) {
		return $cache[ $src ];
	}

	$uploads = wp_upload_dir();
	$baseurl = (string) ( $uploads['baseurl'] ?? '' );
	if ( $baseurl !== '' && strpos( $src, $baseurl ) === 0 ) {
		$att_id = absint( attachment_url_to_postid( $src ) );
		if ( ! $att_id ) {
			// Strip WordPress resized suffix (-800x600) or .webp mirror to locate parent attachment.
			$clean_url = preg_replace( '/-\d+x\d+(?=\.[a-zA-Z0-9]+$)/', '', preg_replace( '/\.webp$/i', '', $src ) );
			if ( $clean_url !== $src ) {
				$att_id = absint( attachment_url_to_postid( $clean_url ) );
			}
		}
		$cache[ $src ] = $att_id;
		return $att_id;
	}

	$cache[ $src ] = 0;
	return 0;
}

function anagata_detect_lcp_image() {
	if ( ! is_singular() ) {
		return array();
	}
	$post_id = get_queried_object_id();
	if ( ! $post_id ) {
		return array();
	}

	$meta_lcp = trim( (string) get_post_meta( $post_id, '_anagata_lcp_image', true ) );
	if ( $meta_lcp !== '' ) {
		$att_id = anagata_resolve_attachment_id( '', $meta_lcp );
		return array(
			'src'    => $meta_lcp,
			'srcset' => $att_id ? (string) wp_get_attachment_image_srcset( $att_id, 'full' ) : '',
			'sizes'  => $att_id ? (string) wp_get_attachment_image_sizes( $att_id, 'full' ) : '(max-width: 768px) 100vw, 1200px',
		);
	}

	$post = get_post( $post_id );
	if ( $post && preg_match_all( '/<img\b[^>]*>/i', (string) $post->post_content, $matches ) ) {
		$fallback_tag = '';
		foreach ( $matches[0] as $tag ) {
			if ( ! preg_match( '/\bsrc\s*=\s*[\'"]([^\'"]+)[\'"]/i', $tag, $sm ) ) {
				continue;
			}
			$src = html_entity_decode( $sm[1], ENT_QUOTES, 'UTF-8' );
			if ( strpos( $src, 'data:' ) === 0 || preg_match( '/\.svg(?:[?#]|$)/i', $src ) ) {
				continue;
			}
			if ( stripos( $tag, 'data-anagata-lcp' ) !== false || stripos( $tag, 'fetchpriority="high"' ) !== false || stripos( $tag, "fetchpriority='high'" ) !== false ) {
				$att_id = anagata_resolve_attachment_id( $tag, $src );
				return array(
					'src'    => $src,
					'srcset' => $att_id ? (string) wp_get_attachment_image_srcset( $att_id, 'full' ) : '',
					'sizes'  => $att_id ? (string) wp_get_attachment_image_sizes( $att_id, 'full' ) : '(max-width: 768px) 100vw, 1200px',
				);
			}
			if ( $fallback_tag === '' ) {
				$fallback_tag = $tag;
			}
		}
		if ( $fallback_tag !== '' && preg_match( '/\bsrc\s*=\s*[\'"]([^\'"]+)[\'"]/i', $fallback_tag, $sm ) ) {
			$src    = html_entity_decode( $sm[1], ENT_QUOTES, 'UTF-8' );
			$att_id = anagata_resolve_attachment_id( $fallback_tag, $src );
			return array(
				'src'    => $src,
				'srcset' => $att_id ? (string) wp_get_attachment_image_srcset( $att_id, 'full' ) : '',
				'sizes'  => $att_id ? (string) wp_get_attachment_image_sizes( $att_id, 'full' ) : '(max-width: 768px) 100vw, 1200px',
			);
		}
	}

	if ( is_singular( 'post' ) ) {
		$thumb_id = get_post_thumbnail_id( $post_id );
		if ( $thumb_id ) {
			$thumb_url = wp_get_attachment_image_url( $thumb_id, 'large' );
			if ( $thumb_url ) {
				return array(
					'src'    => $thumb_url,
					'srcset' => (string) wp_get_attachment_image_srcset( $thumb_id, 'large' ),
					'sizes'  => (string) wp_get_attachment_image_sizes( $thumb_id, 'large' ),
				);
			}
		}
	}

	return array();
}

function anagata_optimize_content_images( $html ) {
	$html = (string) $html;
	if ( stripos( $html, '<img' ) === false ) {
		return $html;
	}

	$index = 0;
	return preg_replace_callback( '/<img\b[^>]*>/i', function ( $m ) use ( &$index ) {
		$tag = $m[0];
		if ( ! preg_match( '/\bsrc\s*=\s*[\'"]([^\'"]+)[\'"]/i', $tag, $sm ) ) {
			return $tag;
		}
		$src = html_entity_decode( $sm[1], ENT_QUOTES, 'UTF-8' );
		if ( strpos( $src, 'data:' ) === 0 || preg_match( '/\.svg(?:[?#]|$)/i', $src ) ) {
			return $tag;
		}

		$is_lcp = ( $index === 0 )
			|| stripos( $tag, 'data-anagata-lcp' ) !== false
			|| preg_match( '/\bfetchpriority\s*=\s*[\'"]high[\'"]/i', $tag );
		$index++;

		$att_id = anagata_resolve_attachment_id( $tag, $src );
		$add    = '';

		if ( $att_id > 0 ) {
			if ( ! preg_match( '/\bsrcset\s*=/i', $tag ) ) {
				$srcset = wp_get_attachment_image_srcset( $att_id, 'full' );
				if ( $srcset ) {
					$add .= ' srcset="' . esc_attr( $srcset ) . '"';
					if ( ! preg_match( '/\bsizes\s*=/i', $tag ) ) {
						$sizes = wp_get_attachment_image_sizes( $att_id, 'full' );
						$add  .= ' sizes="' . esc_attr( $sizes ? $sizes : '(max-width: 768px) 100vw, 1200px' ) . '"';
					}
				}
			}
			$img_meta = wp_get_attachment_image_src( $att_id, 'full' );
			if ( is_array( $img_meta ) ) {
				if ( ! preg_match( '/\bwidth\s*=/i', $tag ) && ! empty( $img_meta[1] ) ) {
					$add .= ' width="' . absint( $img_meta[1] ) . '"';
				}
				if ( ! preg_match( '/\bheight\s*=/i', $tag ) && ! empty( $img_meta[2] ) ) {
					$add .= ' height="' . absint( $img_meta[2] ) . '"';
				}
			}
			// Fill missing or empty alt attribute from WP media metadata.
			if ( ! preg_match( '/\balt\s*=/i', $tag ) ) {
				$alt = trim( (string) get_post_meta( $att_id, '_wp_attachment_image_alt', true ) );
				if ( $alt === '' ) {
					$alt = trim( (string) get_the_title( $att_id ) );
				}
				if ( $alt !== '' ) {
					$add .= ' alt="' . esc_attr( $alt ) . '"';
				}
			}
		}

		if ( ! preg_match( '/\bdecoding\s*=/i', $tag ) ) {
			$add .= ' decoding="async"';
		}

		if ( $is_lcp ) {
			// Ensure hero LCP image is never lazy-loaded.
			$tag = preg_replace( '/\s+loading\s*=\s*[\'"]lazy[\'"]/i', '', $tag );
			if ( ! preg_match( '/\bfetchpriority\s*=/i', $tag ) ) {
				$add .= ' fetchpriority="high"';
			}
		} else {
			if ( ! preg_match( '/\bloading\s*=/i', $tag ) ) {
				$add .= ' loading="lazy"';
			}
		}

		if ( $add === '' ) {
			return $tag;
		}
		return preg_replace( '/\s*\/?>$/', $add . '>', $tag, 1 );
	}, $html );
}

/* ============================================================================
 * 6. YOAST-AWARE SEO BRIDGE, META REGISTRATION, DUPLICATE H1 & NOINDEX GUARD
 * ============================================================================ */

function anagata_is_yoast_active() {
	return defined( 'WPSEO_VERSION' ) || class_exists( 'WPSEO_Options' );
}

function anagata_is_noindex_slug( $post = null ) {
	$explicit = ( $post !== null );
	if ( ! $explicit ) {
		$post = get_queried_object();
	}
	if ( $post instanceof WP_Post ) {
		$slug = strtolower( (string) $post->post_name );
		if ( $slug === 'free-download' || strpos( $slug, 'free-download-' ) === 0 ) {
			return true;
		}
		if ( $explicit ) {
			return false;
		}
	}
	if ( ! $explicit ) {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? strtolower( (string) $_SERVER['REQUEST_URI'] ) : '';
		if ( preg_match( '#^/free-download(?:-|/|$)#', $uri ) ) {
			return true;
		}
	}
	return false;
}

/**
 * Register Yoast SEO meta keys + Anagata scoped CSS/JS/WebGL post meta for authenticated REST writes.
 */
add_action( 'init', function () {
	$yoast_keys = array(
		'_yoast_wpseo_title',
		'_yoast_wpseo_metadesc',
		'_yoast_wpseo_meta-robots-noindex',
		'_yoast_wpseo_canonical',
		'_yoast_wpseo_focuskw',
	);
	$edit_auth = function () {
		return current_user_can( 'edit_posts' );
	};

	foreach ( array( 'post', 'page' ) as $post_type ) {
		foreach ( $yoast_keys as $key ) {
			register_post_meta( $post_type, $key, array(
				'show_in_rest'      => true,
				'single'            => true,
				'type'              => 'string',
				'auth_callback'     => $edit_auth,
				'sanitize_callback' => 'sanitize_text_field',
			) );
		}

		register_post_meta( $post_type, '_anagata_page_css', array(
			'show_in_rest'      => true,
			'single'            => true,
			'type'              => 'string',
			'auth_callback'     => $edit_auth,
			'sanitize_callback' => function ( $val ) {
				return str_ireplace( '</style', '', (string) $val );
			},
		) );

		register_post_meta( $post_type, '_anagata_page_js', array(
			'show_in_rest'      => true,
			'single'            => true,
			'type'              => 'string',
			'auth_callback'     => $edit_auth,
			'sanitize_callback' => function ( $val ) {
				return str_ireplace( '</script', '', (string) $val );
			},
		) );

		register_post_meta( $post_type, '_anagata_lcp_image', array(
			'show_in_rest'      => true,
			'single'            => true,
			'type'              => 'string',
			'auth_callback'     => $edit_auth,
			'sanitize_callback' => 'esc_url_raw',
		) );

		register_post_meta( $post_type, '_anagata_requires_webgl', array(
			'show_in_rest'      => true,
			'single'            => true,
			'type'              => 'boolean',
			'default'           => false,
			'auth_callback'     => $edit_auth,
			'sanitize_callback' => 'rest_sanitize_boolean',
		) );
	}
}, 20 );

/**
 * Auto-sync post_excerpt -> _yoast_wpseo_metadesc when empty, and auto-noindex free-download-* slugs.
 */
add_action( 'wp_after_insert_post', function ( $post_id, $post ) {
	if ( ! ( $post instanceof WP_Post ) ) {
		return;
	}
	if ( wp_is_post_revision( $post_id ) || wp_is_post_autosave( $post_id ) ) {
		return;
	}
	if ( ! in_array( $post->post_type, array( 'post', 'page' ), true ) ) {
		return;
	}

	$excerpt = trim( (string) $post->post_excerpt );
	if ( $excerpt !== '' ) {
		$existing_meta = trim( (string) get_post_meta( $post_id, '_yoast_wpseo_metadesc', true ) );
		if ( $existing_meta === '' ) {
			update_post_meta( $post_id, '_yoast_wpseo_metadesc', anagata_head_seo_clamp( $excerpt, 155 ) );
		}
	}

	if ( anagata_is_noindex_slug( $post ) ) {
		update_post_meta( $post_id, '_yoast_wpseo_meta-robots-noindex', '1' );
	}
}, 20, 2 );

/**
 * Suppress duplicate Twenty Twenty-Five <h1 class="wp-block-post-title"> when post_content already has <h1>.
 */
add_filter( 'render_block_core/post-title', function ( $block_content ) {
	if ( is_singular() ) {
		$post = get_post();
		if ( $post && ( preg_match( '/<h1\b/i', (string) $post->post_content ) || strpos( (string) $post->post_content, 'hero-heading' ) !== false ) ) {
			return '';
		}
	}
	return $block_content;
} );

/**
 * Yoast filters for free-download-* noindex & sitemap exclusion + X-Robots-Tag header.
 */
add_filter( 'wpseo_robots', function ( $robots ) {
	if ( anagata_is_noindex_slug() ) {
		return 'noindex, nofollow';
	}
	return $robots;
}, 99 );

add_filter( 'wpseo_robots_array', function ( $robots ) {
	if ( anagata_is_noindex_slug() && is_array( $robots ) ) {
		$robots['index']  = 'noindex';
		$robots['follow'] = 'nofollow';
	}
	return $robots;
}, 99 );

add_filter( 'wpseo_sitemap_entry', function ( $url, $type, $object ) {
	if ( $type === 'post' && $object instanceof WP_Post && anagata_is_noindex_slug( $object ) ) {
		return false;
	}
	return $url;
}, 99, 3 );

add_action( 'send_headers', function () {
	if ( ! headers_sent() && anagata_is_noindex_slug() ) {
		header( 'X-Robots-Tag: noindex, nofollow', true );
	}
}, 98 );

/* --- Standalone Head SEO Helpers & Fallback (when Yoast is inactive) --- */

function anagata_head_seo_is_prompt_leak( $text ) {
	if ( ! is_string( $text ) ) {
		return true;
	}
	$t = strtolower( trim( $text ) );
	if ( $t === '' || strlen( $t ) > 90 ) {
		return true;
	}
	foreach ( array( 'website for', 'create an', 'create a ', 'build a ', 'build an ', 'premium,', 'cinematic', 'conversion-focused', 'headless', 'wordpress site' ) as $needle ) {
		if ( strpos( $t, $needle ) !== false ) {
			return true;
		}
	}
	return false;
}

function anagata_head_seo_clean( $text ) {
	$t = wp_strip_all_tags( (string) $text, true );
	$t = html_entity_decode( $t, ENT_QUOTES, 'UTF-8' );
	$t = preg_replace( '/\s+/', ' ', $t );
	$t = trim( (string) $t );
	$t = rtrim( $t, " \t\n\r\0\x0B,;:|/-" );
	return trim( $t );
}

function anagata_head_seo_clamp( $text, $max ) {
	$t = anagata_head_seo_clean( $text );
	if ( strlen( $t ) <= $max ) {
		return $t;
	}
	$cut = substr( $t, 0, $max - 1 );
	$sp  = strrpos( $cut, ' ' );
	if ( $sp !== false && $sp > ( $max * 0.5 ) ) {
		$cut = substr( $cut, 0, $sp );
	}
	return rtrim( anagata_head_seo_clean( $cut ), ' ,.;:-' );
}

function anagata_head_seo_tagline() {
	$tagline = anagata_head_seo_clean( get_bloginfo( 'description' ) );
	return anagata_head_seo_is_prompt_leak( $tagline ) ? '' : $tagline;
}

function anagata_head_seo_title() {
	$site = anagata_head_seo_clean( get_bloginfo( 'name' ) );

	if ( is_singular() ) {
		$custom = anagata_head_seo_clean( (string) get_post_meta( get_queried_object_id(), '_yoast_wpseo_title', true ) );
		if ( $custom !== '' ) {
			return anagata_head_seo_clamp( $custom, 70 );
		}
	}
	if ( is_404() ) {
		return 'Page not found - ' . $site;
	}
	if ( is_front_page() ) {
		$tagline = anagata_head_seo_tagline();
		return $tagline ? $site . ' - ' . $tagline : $site;
	}
	if ( is_singular() ) {
		$t = anagata_head_seo_clean( get_the_title() );
		if ( $t === '' ) {
			$t = $site;
		}
		if ( $site !== '' && stripos( $t, $site ) === false ) {
			$t .= ' - ' . $site;
		}
		return anagata_head_seo_clamp( $t, 65 );
	}
	if ( is_category() || is_tag() || is_tax() ) {
		return anagata_head_seo_clamp( single_term_title( '', false ) . ' - ' . $site, 65 );
	}
	if ( is_search() ) {
		return 'Search results - ' . $site;
	}
	if ( is_archive() ) {
		return anagata_head_seo_clamp( post_type_archive_title( '', false ) . ' - ' . $site, 65 );
	}
	return $site;
}

function anagata_head_seo_description() {
	$desc = '';
	$site = anagata_head_seo_clean( get_bloginfo( 'name' ) );

	if ( is_singular() ) {
		$meta_desc = anagata_head_seo_clean( (string) get_post_meta( get_queried_object_id(), '_yoast_wpseo_metadesc', true ) );
		if ( $meta_desc !== '' ) {
			return anagata_head_seo_clamp( $meta_desc, 155 );
		}
	}

	if ( is_front_page() ) {
		$desc = anagata_head_seo_tagline();
		if ( strlen( $desc ) < 60 ) {
			$desc = trim( $desc . ' ' . $site . ' provides professional services with clear pricing, experienced specialists and easy online booking.' );
		}
	} elseif ( is_singular() ) {
		$post = get_queried_object();
		if ( $post instanceof WP_Post ) {
			$desc = anagata_head_seo_clean( $post->post_excerpt );
			if ( strlen( $desc ) < 60 ) {
				$stripped = preg_replace( '~<(style|script)\b[^>]*>[\s\S]*?</\1>~i', '', (string) $post->post_content );
				$desc     = anagata_head_seo_clamp( wp_strip_all_tags( $stripped, true ), 155 );
			}
		}
	} elseif ( is_category() || is_tag() || is_tax() ) {
		$desc = anagata_head_seo_clean( category_description() );
		if ( strlen( $desc ) < 60 ) {
			$term = anagata_head_seo_clean( single_term_title( '', false ) );
			$desc = anagata_head_seo_clamp( 'Practical guidance on ' . $term . ' from ' . $site . '.', 155 );
		}
	} elseif ( is_404() ) {
		$desc = 'The page you were looking for is not available. Browse ' . $site . ' for services, resources and contact details.';
	} else {
		$desc = anagata_head_seo_tagline();
	}

	$desc = anagata_head_seo_clamp( $desc, 155 );
	if ( strlen( $desc ) < 50 ) {
		$desc = anagata_head_seo_clamp( $site . ' - professional services, experienced team and straightforward online booking.', 155 );
	}
	return $desc;
}

function anagata_head_seo_canonical() {
	if ( is_singular() ) {
		$custom = trim( (string) get_post_meta( get_queried_object_id(), '_yoast_wpseo_canonical', true ) );
		if ( $custom !== '' ) {
			return $custom;
		}
		$link = get_permalink();
		if ( $link ) {
			return $link;
		}
	}
	if ( is_front_page() ) {
		return home_url( '/' );
	}
	if ( is_category() || is_tag() || is_tax() ) {
		$link = get_term_link( get_queried_object_id() );
		return is_wp_error( $link ) ? '' : (string) $link;
	}
	if ( is_archive() ) {
		$link = get_post_type_archive_link( get_post_type() );
		return $link ? (string) $link : home_url( '/' );
	}
	return '';
}

function anagata_head_seo_image() {
	if ( is_singular() ) {
		$thumb = get_the_post_thumbnail_url( get_queried_object_id(), 'full' );
		if ( $thumb ) {
			return $thumb;
		}
	}
	$logo_id = get_theme_mod( 'custom_logo' );
	if ( $logo_id ) {
		$logo = wp_get_attachment_image_url( $logo_id, 'full' );
		if ( $logo ) {
			return $logo;
		}
	}
	return '';
}

function anagata_head_seo_jsonld() {
	$site  = anagata_head_seo_clean( get_bloginfo( 'name' ) );
	$home  = home_url( '/' );
	$desc  = anagata_head_seo_description();
	$graph = array();

	$org  = array(
		'@type' => 'Organization',
		'@id'   => $home . '#organization',
		'name'  => $site,
		'url'   => $home,
	);
	$logo = anagata_head_seo_image();
	if ( $logo ) {
		$org['logo'] = $logo;
	}
	$social = array();
	foreach ( array( 'anagata_facebook', 'anagata_instagram', 'anagata_linkedin', 'anagata_youtube', 'anagata_x' ) as $key ) {
		$v = get_option( $key );
		if ( is_string( $v ) && strpos( $v, 'http' ) === 0 ) {
			$social[] = esc_url_raw( $v );
		}
	}
	if ( $social ) {
		$org['sameAs'] = $social;
	}
	$graph[] = $org;

	$graph[] = array(
		'@type'           => 'WebSite',
		'@id'             => $home . '#website',
		'url'             => $home,
		'name'            => $site,
		'inLanguage'      => get_bloginfo( 'language' ),
		'publisher'       => array( '@id' => $home . '#organization' ),
		'potentialAction' => array(
			'@type'       => 'SearchAction',
			'target'      => array( '@type' => 'EntryPoint', 'urlTemplate' => $home . '?s={search_term_string}' ),
			'query-input' => 'required name=search_term_string',
		),
	);

	if ( is_front_page() ) {
		$business = array(
			'@type'       => 'LocalBusiness',
			'@id'         => $home . '#business',
			'name'        => $site,
			'url'         => $home,
			'description' => $desc,
			'image'       => $logo,
			'address'     => array_filter( array(
				'@type'           => 'PostalAddress',
				'streetAddress'   => (string) get_option( 'anagata_address', '' ),
				'addressLocality' => (string) get_option( 'anagata_city', '' ),
				'addressRegion'   => (string) get_option( 'anagata_region', '' ),
				'postalCode'      => (string) get_option( 'anagata_postal_code', '' ),
				'addressCountry'  => (string) ( get_option( 'anagata_country' ) ?: 'IN' ),
			) ),
			'telephone'   => (string) get_option( 'anagata_phone', '' ),
			'priceRange'  => (string) ( get_option( 'anagata_price_range' ) ?: '$$' ),
		);
		if ( empty( $business['telephone'] ) ) {
			unset( $business['telephone'] );
		}
		if ( empty( $business['image'] ) ) {
			unset( $business['image'] );
		}
		$graph[] = $business;
		$crumbs  = array(
			array( '@type' => 'ListItem', 'position' => 1, 'name' => 'Home', 'item' => $home ),
		);
	} elseif ( is_singular( 'post' ) ) {
		$permalink = (string) get_permalink();
		$graph[]   = array(
			'@type'            => 'BlogPosting',
			'@id'              => $permalink . '#article',
			'headline'         => anagata_head_seo_clamp( get_the_title(), 110 ),
			'description'      => $desc,
			'datePublished'    => get_the_date( 'c' ),
			'dateModified'     => get_the_modified_date( 'c' ),
			'mainEntityOfPage' => array( '@id' => $permalink ),
			'image'            => anagata_head_seo_image(),
			'author'           => array( '@id' => $home . '#organization' ),
			'publisher'        => array( '@id' => $home . '#organization' ),
		);
		$blog_url = get_permalink( get_option( 'page_for_posts' ) );
		$crumbs   = array(
			array( '@type' => 'ListItem', 'position' => 1, 'name' => 'Home', 'item' => $home ),
			array( '@type' => 'ListItem', 'position' => 2, 'name' => 'Blog', 'item' => $blog_url ? $blog_url : $home ),
			array( '@type' => 'ListItem', 'position' => 3, 'name' => anagata_head_seo_clamp( get_the_title(), 90 ), 'item' => $permalink ),
		);
	} else {
		$canonical = anagata_head_seo_canonical();
		$crumbs    = array(
			array( '@type' => 'ListItem', 'position' => 1, 'name' => 'Home', 'item' => $home ),
			array( '@type' => 'ListItem', 'position' => 2, 'name' => anagata_head_seo_clamp( anagata_head_seo_title(), 90 ), 'item' => $canonical ? $canonical : $home ),
		);
	}

	$canonical = anagata_head_seo_canonical();
	$graph[]   = array(
		'@type'           => 'BreadcrumbList',
		'@id'             => ( $canonical ? $canonical : $home ) . '#breadcrumb',
		'itemListElement' => $crumbs,
	);

	return array( '@context' => 'https://schema.org', '@graph' => $graph );
}

function anagata_head_seo_render() {
	// Always emit llms.txt discovery link and theme-color (never duplicates Yoast).
	echo '<meta name="theme-color" content="' . esc_attr( get_option( 'anagata_theme_color', '#ffffff' ) ) . '">' . "\n";
	echo '<link rel="alternate" type="text/plain" href="' . esc_url( home_url( '/llms.txt' ) ) . '" title="LLMs.txt">' . "\n";

	if ( anagata_is_yoast_active() ) {
		// Yoast owns <title>, meta description, canonical, OG, Twitter, JSON-LD, and sitemap_index.xml.
		// Guarantee <title> is never missing on singular posts is enforced in template_redirect buffer check.
		return;
	}

	$title   = anagata_head_seo_title();
	$desc    = anagata_head_seo_description();
	$url     = anagata_head_seo_canonical();
	$image   = anagata_head_seo_image();
	$site    = anagata_head_seo_clean( get_bloginfo( 'name' ) );
	$noindex = anagata_is_noindex_slug()
		|| ( is_singular() && get_post_meta( get_queried_object_id(), '_yoast_wpseo_meta-robots-noindex', true ) === '1' );

	$robots = $noindex
		? 'noindex, nofollow'
		: ( ( is_404() || is_search() ) ? 'noindex, follow' : 'index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1' );

	echo '<title>' . esc_html( $title ) . "</title>\n";
	if ( $desc ) {
		echo '<meta name="description" content="' . esc_attr( $desc ) . '">' . "\n";
	}
	if ( $url ) {
		echo '<link rel="canonical" href="' . esc_url( $url ) . '">' . "\n";
	}
	echo '<meta name="robots" content="' . esc_attr( $robots ) . '">' . "\n";
	echo '<link rel="sitemap" type="application/xml" title="Sitemap" href="' . esc_url( home_url( '/wp-sitemap.xml' ) ) . '">' . "\n";

	echo '<meta property="og:site_name" content="' . esc_attr( $site ) . '">' . "\n";
	echo '<meta property="og:locale" content="' . esc_attr( str_replace( '-', '_', get_bloginfo( 'language' ) ) ) . '">' . "\n";
	echo '<meta property="og:type" content="' . ( is_singular( 'post' ) ? 'article' : 'website' ) . '">' . "\n";
	echo '<meta property="og:title" content="' . esc_attr( $title ) . '">' . "\n";
	if ( $desc ) {
		echo '<meta property="og:description" content="' . esc_attr( $desc ) . '">' . "\n";
	}
	if ( $url ) {
		echo '<meta property="og:url" content="' . esc_url( $url ) . '">' . "\n";
	}
	if ( $image ) {
		echo '<meta property="og:image" content="' . esc_url( $image ) . '">' . "\n";
	}
	echo '<meta name="twitter:card" content="summary_large_image">' . "\n";
	echo '<meta name="twitter:title" content="' . esc_attr( $title ) . '">' . "\n";
	if ( $desc ) {
		echo '<meta name="twitter:description" content="' . esc_attr( $desc ) . '">' . "\n";
	}
	if ( $image ) {
		echo '<meta name="twitter:image" content="' . esc_url( $image ) . '">' . "\n";
	}
	echo '<script type="application/ld+json">' . wp_json_encode( anagata_head_seo_jsonld(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "</script>\n";
}

add_action( 'after_setup_theme', function () {
	register_nav_menus( array(
		'anagata-main-menu'   => 'Main Menu',
		'anagata-footer-menu' => 'Footer Menu',
	) );
	add_theme_support( 'post-thumbnails' );
	add_theme_support( 'title-tag' );

	if ( ! anagata_is_yoast_active() ) {
		remove_action( 'wp_head', '_wp_render_title_tag', 1 );
		remove_action( 'wp_head', 'wp_title', 10 );
		remove_action( 'wp_head', 'rel_canonical' );
		remove_action( 'wp_head', 'wp_robots', 1 );
	}
	add_action( 'wp_head', 'anagata_head_seo_render', 1 );
}, 5 );

add_action( 'init', function () {
	$tagline = get_bloginfo( 'description' );
	if ( anagata_head_seo_is_prompt_leak( $tagline ) && get_bloginfo( 'name' ) !== '' ) {
		$clean = 'Comprehensive ' . anagata_head_seo_clean( get_bloginfo( 'name' ) ) . ' services - experienced team and easy online booking.';
		update_option( 'blogdescription', anagata_head_seo_clamp( $clean, 120 ) );
	}
}, 5 );

/* ============================================================================
 * 7. SHORTCODES & ANAGATA_EXPERIENCE BACKWARDS-COMPATIBLE DATA ENGINE
 * ============================================================================ */

add_shortcode( 'anagata_nav_menu', function ( $atts ) {
	$atts = shortcode_atts( array(
		'theme_location' => 'anagata-main-menu',
		'container'      => 'false',
		'menu_class'     => '',
	), $atts );

	return (string) wp_nav_menu( array(
		'theme_location' => $atts['theme_location'],
		'container'      => $atts['container'] === 'false' ? false : $atts['container'],
		'menu_class'     => $atts['menu_class'],
		'echo'           => false,
		'fallback_cb'    => false,
	) );
} );

add_shortcode( 'anagata_form_nonce', function () {
	return wp_nonce_field( 'anagata_form_submit', 'anagata_nonce', true, false );
} );

add_shortcode( 'anagata_honeypot', function () {
	return '<input type="hidden" name="website" value="" tabindex="-1" autocomplete="off" aria-hidden="true">';
} );

final class Anagata_Experience {
	const VERSION = ANAGATA_RUNTIME_VERSION;

	public static function boot() {
		add_action( 'init', function () {
			add_shortcode( 'anagata_blog_grid', array( __CLASS__, 'grid' ) );
			add_shortcode( 'anagata_category_filters', '__return_empty_string' );
			add_shortcode( 'anagata_load_more', '__return_empty_string' );
		}, 100 );

		add_action( 'rest_api_init', array( __CLASS__, 'routes' ) );
		add_filter( 'query_vars', function ( $vars ) {
			return array_merge( $vars, array( 'anagata_page', 'anagata_category' ) );
		} );
	}

	public static function routes() {
		register_rest_route( 'anagata-experience/v1', '/capabilities', array(
			'methods'             => 'GET',
			'permission_callback' => '__return_true',
			'callback'            => function () {
				$templates = array();
				foreach ( anagata_allowed_template_types() as $type ) {
					$templates[ $type ] = (bool) get_option( 'anagata_template_' . $type, '' );
				}
				$compiled = anagata_get_compiled_assets_state();
				return rest_ensure_response( array(
					'version'        => self::VERSION,
					'runtime'        => 'anagata-runtime-v4',
					'design_ownership' => 'ai-authored',
					'visual_presets' => array(),
					'motion_presets' => array(),
					'compiled_assets' => array(
						'site_css'  => $compiled['site_css'] ?? '',
						'chrome_js' => $compiled['chrome_js'] ?? '',
					),
					'shared_footer'  => array(
						'available'  => true,
						'configured' => (bool) get_option( 'anagata_footer_html', '' ),
					),
					'articles'       => array(
						'endpoint'  => rest_url( 'anagata-experience/v1/posts' ),
						'templates' => $templates,
					),
					'forms'          => 'data-anagata-enquiry/data-webhook/data-anagata-result hooks provide truthful JSON submission with honeypot and nonce.',
					'cache_purge'    => rest_url( 'anagata/v1/purge-cache' ),
				) );
			},
		) );

		$args = array();
		foreach ( array( 'page' => 1, 'per_page' => 6, 'category' => 0, 'author' => 0, 'tag' => 0, 'year' => 0, 'month' => 0, 'exclude_post' => 0 ) as $key => $default ) {
			$args[ $key ] = array(
				'type'              => 'integer',
				'default'           => $default,
				'minimum'           => ( $key === 'page' || $key === 'per_page' ) ? 1 : 0,
				'maximum'           => $key === 'per_page' ? 24 : 10000,
				'validate_callback' => 'rest_validate_request_arg',
				'sanitize_callback' => 'absint',
			);
		}
		$args['search'] = array(
			'type'              => 'string',
			'default'           => '',
			'sanitize_callback' => 'sanitize_text_field',
		);

		register_rest_route( 'anagata-experience/v1', '/posts', array(
			'methods'             => 'GET',
			'permission_callback' => '__return_true',
			'callback'            => array( __CLASS__, 'posts' ),
			'args'                => $args,
		) );
	}

	private static function query( $params ) {
		$args = array(
			'post_type'           => 'post',
			'post_status'         => 'publish',
			'has_password'        => false,
			'posts_per_page'      => $params['per_page'],
			'paged'               => $params['page'],
			'ignore_sticky_posts' => true,
			'post__not_in'        => array_values( array_filter( array( absint( $params['exclude_post'] ?? 0 ) ) ) ),
			'orderby'             => array( 'date' => 'DESC', 'ID' => 'DESC' ),
		);
		foreach ( array( 'category' => 'cat', 'author' => 'author', 'tag' => 'tag_id', 'year' => 'year', 'month' => 'monthnum', 'search' => 's' ) as $from => $to ) {
			if ( ! empty( $params[ $from ] ) ) {
				$args[ $to ] = $params[ $from ];
			}
		}
		return new WP_Query( $args );
	}

	private static function terms() {
		return array_map( function ( $term ) {
			return array(
				'id'   => (int) $term->term_id,
				'name' => $term->name,
				'url'  => get_category_link( $term->term_id ),
			);
		}, get_categories( array( 'hide_empty' => true ) ) );
	}

	private static function items( $posts ) {
		$items = array();
		foreach ( $posts as $post ) {
			$id       = $post->ID;
			$thumb_id = get_post_thumbnail_id( $id );
			$image    = $thumb_id ? wp_get_attachment_image_src( $thumb_id, 'large' ) : false;
			$srcset   = $thumb_id ? (string) wp_get_attachment_image_srcset( $thumb_id, 'large' ) : '';
			$sizes    = $thumb_id ? (string) wp_get_attachment_image_sizes( $thumb_id, 'large' ) : '';
			$items[]  = array(
				'id'           => (int) $id,
				'title'        => get_the_title( $id ),
				'url'          => get_permalink( $id ),
				'excerpt'      => wp_trim_words( wp_strip_all_tags( strip_shortcodes( $post->post_excerpt ?: preg_replace( '~<(style|script)\b[^>]*>[\s\S]*?</\1>~i', '', $post->post_content ) ) ), 28 ),
				'date'         => get_the_date( '', $id ),
				'datetime'     => get_the_date( 'c', $id ),
				'image_url'    => $image ? $image[0] : '',
				'image_width'  => $image ? (int) $image[1] : 0,
				'image_height' => $image ? (int) $image[2] : 0,
				'image_srcset' => $srcset,
				'image_sizes'  => $sizes,
				'categories'   => array_map( function ( $term ) {
					return array( 'id' => (int) $term->term_id, 'name' => $term->name );
				}, get_the_category( $id ) ),
			);
		}
		return $items;
	}

	private static function render( $type, $values, $fallback = '' ) {
		$template = (string) get_option( 'anagata_template_' . $type, '' );
		return strtr( $template !== '' ? $template : $fallback, $values );
	}

	private static function cards( $items ) {
		$html = '';
		foreach ( $items as $item ) {
			$image = '';
			if ( ! empty( $item['image_url'] ) ) {
				$srcset_attr = ! empty( $item['image_srcset'] ) ? ' srcset="' . esc_attr( $item['image_srcset'] ) . '"' : '';
				$sizes_attr  = ! empty( $item['image_sizes'] ) ? ' sizes="' . esc_attr( $item['image_sizes'] ) . '"' : '';
				$image       = '<img src="' . esc_url( $item['image_url'] ) . '" width="' . (int) $item['image_width'] . '" height="' . (int) $item['image_height'] . '" alt="' . esc_attr( $item['title'] ) . '"' . $srcset_attr . $sizes_attr . ' loading="lazy" decoding="async">';
			}
			$values = array(
				'{{post_id}}'           => (string) $item['id'],
				'{{post_title}}'        => esc_html( $item['title'] ),
				'{{post_url}}'          => esc_url( $item['url'] ),
				'{{post_excerpt}}'      => esc_html( $item['excerpt'] ),
				'{{post_date}}'         => esc_html( $item['date'] ),
				'{{post_datetime}}'     => esc_attr( $item['datetime'] ),
				'{{post_image}}'        => $image,
				'{{post_image_url}}'    => esc_url( $item['image_url'] ),
				'{{post_image_width}}'  => (string) $item['image_width'],
				'{{post_image_height}}' => (string) $item['image_height'],
			);
			$html .= self::render( 'blog-card', $values, '<article class="ag-card" data-post-id="{{post_id}}">{{post_image}}<h2><a href="{{post_url}}">{{post_title}}</a></h2><p>{{post_excerpt}}</p></article>' );
		}
		return $html;
	}

	public static function posts( $request ) {
		$params = array();
		foreach ( array( 'page', 'per_page', 'category', 'author', 'tag', 'year', 'month', 'search', 'exclude_post' ) as $key ) {
			$params[ $key ] = $request->get_param( $key );
		}
		$query = self::query( $params );
		$items = self::items( $query->posts );
		return rest_ensure_response( array(
			'items'      => $items,
			'html'       => self::cards( $items ),
			'categories' => self::terms(),
			'page'       => (int) $params['page'],
			'pages'      => (int) $query->max_num_pages,
			'total'      => (int) $query->found_posts,
			'has_more'   => (int) $params['page'] < (int) $query->max_num_pages,
		) );
	}

	public static function grid( $atts ) {
		$atts   = shortcode_atts( array( 'posts' => 6, 'category' => 0 ), $atts );
		$params = array(
			'page'     => max( 1, (int) get_query_var( 'anagata_page', 1 ) ),
			'per_page' => max( 1, min( 24, (int) $atts['posts'] ) ),
			'category' => absint( get_query_var( 'anagata_category', $atts['category'] ) ),
			'author'   => 0,
			'tag'      => 0,
			'year'     => 0,
			'month'    => 0,
			'search'   => '',
		);
		if ( is_category() && ! $params['category'] ) {
			$params['category'] = get_queried_object_id();
		}
		if ( is_tag() ) {
			$params['tag'] = get_queried_object_id();
		}
		if ( is_author() ) {
			$params['author'] = get_queried_object_id();
		}
		if ( is_search() ) {
			$params['search'] = get_search_query();
		}
		if ( is_date() ) {
			$params['year']  = absint( get_query_var( 'year' ) );
			$params['month'] = absint( get_query_var( 'monthnum' ) );
		}
		$params['exclude_post'] = is_singular( 'post' ) ? get_queried_object_id() : 0;

		$query = self::query( $params );
		$items = self::items( $query->posts );
		$base  = get_permalink() ?: home_url( '/' );
		if ( is_archive() || is_search() ) {
			$base = home_url( add_query_arg( array(), $GLOBALS['wp']->request ?? '' ) );
		}
		$link = function ( $page, $category ) use ( $base ) {
			return add_query_arg( array( 'anagata_page' => $page, 'anagata_category' => $category ), $base );
		};

		$filters = '';
		$terms   = array_merge( array( array( 'id' => 0, 'name' => 'All articles' ) ), self::terms() );
		foreach ( $terms as $term ) {
			$filters .= self::render(
				'blog-filter',
				array(
					'{{category_id}}'      => (string) $term['id'],
					'{{category_name}}'    => esc_html( $term['name'] ),
					'{{category_url}}'     => esc_url( $link( 1, $term['id'] ) ),
					'{{category_current}}' => $params['category'] === $term['id'] ? 'true' : 'false',
				),
				'<a data-anagata-filter data-category="{{category_id}}" href="{{category_url}}" aria-current="{{category_current}}">{{category_name}}</a>'
			);
		}

		$values = array(
			'{{widget_id}}'   => esc_attr( wp_unique_id( 'anagata-articles-' ) ),
			'{{endpoint}}'    => esc_url( add_query_arg( array_diff_key( $params, array_flip( array( 'page', 'per_page', 'category' ) ) ), rest_url( 'anagata-experience/v1/posts' ) ) ),
			'{{page}}'        => (string) $params['page'],
			'{{per_page}}'    => (string) $params['per_page'],
			'{{category}}'    => (string) $params['category'],
			'{{items}}'       => self::cards( $items ),
			'{{filters}}'     => $filters,
			'{{status}}'      => $query->found_posts ? sprintf( '%d articles available.', $query->found_posts ) : ( $params['exclude_post'] ? 'No other articles are available.' : 'No articles are available.' ),
			'{{next_url}}'    => esc_url( $link( $params['page'] + 1, $params['category'] ) ),
			'{{more_hidden}}' => $params['page'] < $query->max_num_pages ? '' : 'hidden',
		);
		$values['{{more}}'] = self::render( 'blog-more', $values, '<a class="ag-btn ag-btn-outline" data-anagata-more href="{{next_url}}" {{more_hidden}}>More articles</a>' );

		return self::render(
			'blog-list',
			$values,
			'<div data-anagata-articles data-endpoint="{{endpoint}}" data-page="{{page}}" data-per-page="{{per_page}}" data-category="{{category}}"><nav class="ag-cluster" aria-label="Article categories">{{filters}}</nav><div class="ag-grid ag-grid-3" data-anagata-posts>{{items}}</div><p class="ag-muted" data-anagata-status role="status" aria-live="polite">{{status}}</p>{{more}}</div>'
		);
	}
}
Anagata_Experience::boot();

/* ============================================================================
 * 8. AUTHENTICATED REST APIs (/anagata/v1/* + TARGETED CACHE PURGE)
 * ============================================================================ */

function anagata_allowed_template_types() {
	return array(
		'404',
		'category',
		'archive',
		'search',
		'tag',
		'author',
		'blog-card',
		'blog-list',
		'blog-filter',
		'blog-more',
	);
}

function anagata_validate_authored_template( $type, $content ) {
	if ( ! in_array( $type, anagata_allowed_template_types(), true ) ) {
		return new WP_Error( 'invalid_template_type', 'Template type is not in the allowed list.', array( 'status' => 400 ) );
	}
	$hooks = array(
		'blog-card'   => array( 'data-post-id', '{{post_id}}', '{{post_url}}', '{{post_title}}' ),
		'blog-list'   => array( 'data-anagata-articles', 'data-endpoint', '{{endpoint}}', 'data-page', '{{page}}', 'data-per-page', '{{per_page}}', 'data-category', '{{category}}', 'data-anagata-posts', '{{items}}', '{{filters}}', '{{more}}', 'data-anagata-status', '{{status}}' ),
		'blog-filter' => array( 'data-anagata-filter', 'data-category', '{{category_id}}', '{{category_name}}', '{{category_url}}', '{{category_current}}' ),
		'blog-more'   => array( 'data-anagata-more', '{{next_url}}', '{{more_hidden}}' ),
	);
	foreach ( $hooks[ $type ] ?? array() as $hook ) {
		if ( strpos( $content, $hook ) === false ) {
			return new WP_Error( 'missing_template_data_hook', 'The authored ' . $type . ' template is missing data integration token: ' . $hook, array( 'status' => 400 ) );
		}
	}
	if ( in_array( $type, array( '404', 'category', 'archive', 'search', 'tag', 'author' ), true ) ) {
		if ( ! preg_match( '/data-anagata-page-root/', $content ) || preg_match_all( '/<h1\b/i', $content ) !== 1 ) {
			return new WP_Error( 'invalid_template_structure', 'System templates need data-anagata-page-root and exactly one h1.', array( 'status' => 400 ) );
		}
	}
	return true;
}

function anagata_purge_caches( $urls = array(), $purge_everything = false ) {
	// 1. Flush WordPress object cache and common page-cache plugins.
	wp_cache_flush();
	if ( function_exists( 'wp_cache_clear_cache' ) ) {
		wp_cache_clear_cache();
	}
	if ( function_exists( 'rocket_clean_domain' ) ) {
		rocket_clean_domain();
	}
	if ( function_exists( 'w3tc_flush_all' ) ) {
		w3tc_flush_all();
	}
	if ( class_exists( 'LiteSpeed_Cache_API' ) && method_exists( 'LiteSpeed_Cache_API', 'purge_all' ) ) {
		LiteSpeed_Cache_API::purge_all();
	}

	// Normalize URLs list.
	$clean_urls = array();
	if ( is_array( $urls ) ) {
		foreach ( $urls as $u ) {
			$u = esc_url_raw( trim( (string) $u ) );
			if ( $u !== '' && preg_match( '#^https?://#i', $u ) ) {
				$clean_urls[] = $u;
			}
		}
		$clean_urls = array_values( array_unique( $clean_urls ) );
	}

	// 2. Optional Cloudflare Zone Purge API when configured in options.
	$cf_zone  = trim( (string) get_option( 'anagata_cf_zone_id', '' ) );
	$cf_token = trim( (string) get_option( 'anagata_cf_token', '' ) );
	$cf_res   = array(
		'attempted' => false,
		'success'   => false,
		'status'    => 0,
		'message'   => 'Cloudflare credentials not configured.',
	);

	if ( $cf_zone !== '' && $cf_token !== '' ) {
		$cf_res['attempted'] = true;
		$endpoint            = 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode( $cf_zone ) . '/purge_cache';
		$batches             = ( $purge_everything || empty( $clean_urls ) )
			? array( array( 'purge_everything' => true ) )
			: array_map( function ( $chunk ) {
				return array( 'files' => $chunk );
			}, array_chunk( $clean_urls, 30 ) );

		$all_ok     = true;
		$last_code  = 200;
		$last_error = '';

		foreach ( $batches as $payload ) {
			$resp = wp_remote_post( $endpoint, array(
				'timeout' => 15,
				'headers' => array(
					'Authorization' => 'Bearer ' . $cf_token,
					'Content-Type'  => 'application/json',
				),
				'body'    => wp_json_encode( $payload ),
			) );
			if ( is_wp_error( $resp ) ) {
				$all_ok     = false;
				$last_code  = 0;
				$last_error = $resp->get_error_message();
				break;
			}
			$last_code = (int) wp_remote_retrieve_response_code( $resp );
			$decoded   = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
			if ( $last_code < 200 || $last_code >= 300 || empty( $decoded['success'] ) ) {
				$all_ok     = false;
				$last_error = isset( $decoded['errors'][0]['message'] ) ? (string) $decoded['errors'][0]['message'] : 'HTTP ' . $last_code;
				break;
			}
		}

		$cf_res['success'] = $all_ok;
		$cf_res['status']  = $last_code;
		$cf_res['message'] = $all_ok ? 'Cloudflare cache purged.' : ( 'Cloudflare purge failed: ' . $last_error );
	}

	return array(
		'success'          => true,
		'wp_cache_flushed' => true,
		'purged_urls'      => $clean_urls,
		'purge_everything' => (bool) ( $purge_everything || empty( $clean_urls ) ),
		'cloudflare'       => $cf_res,
		'timestamp'        => gmdate( 'c' ),
	);
}

add_action( 'rest_api_init', function () {
	$can_theme = function () {
		return current_user_can( 'edit_theme_options' );
	};
	$can_edit = function () {
		return current_user_can( 'edit_posts' );
	};

	register_rest_route( 'anagata/v1', '/design-system', array(
		'methods'             => 'GET',
		'callback'            => function () {
			return rest_ensure_response( get_option( 'anagata_design_system', array() ) );
		},
		'permission_callback' => '__return_true',
	) );

	register_rest_route( 'anagata/v1', '/design-system', array(
		'methods'             => 'POST',
		'callback'            => function ( $r ) {
			$params = $r->get_json_params();
			if ( ! is_array( $params ) ) {
				return new WP_Error( 'invalid_payload', 'Expected JSON object.', array( 'status' => 400 ) );
			}
			update_option( 'anagata_design_system', $params );
			$compiled = anagata_compile_site_assets();
			return rest_ensure_response( array(
				'success'  => true,
				'compiled' => array(
					'site_css'  => $compiled['site_css'],
					'chrome_js' => $compiled['chrome_js'],
				),
			) );
		},
		'permission_callback' => $can_theme,
	) );

	register_rest_route( 'anagata/v1', '/header', array(
		'methods'             => 'GET',
		'callback'            => function () {
			return rest_ensure_response( array(
				'header_html' => (string) get_option( 'anagata_header_html', '' ),
				'header_css'  => (string) get_option( 'anagata_header_css', '' ),
				'header_js'   => (string) get_option( 'anagata_header_js', '' ),
			) );
		},
		'permission_callback' => $can_theme,
	) );

	register_rest_route( 'anagata/v1', '/header', array(
		'methods'             => 'POST',
		'callback'            => function ( $r ) {
			if ( $r->get_param( 'header_html' ) !== null ) {
				update_option( 'anagata_header_html', (string) $r->get_param( 'header_html' ) );
			}
			if ( $r->get_param( 'header_css' ) !== null ) {
				update_option( 'anagata_header_css', (string) $r->get_param( 'header_css' ) );
			}
			if ( $r->get_param( 'header_js' ) !== null ) {
				update_option( 'anagata_header_js', (string) $r->get_param( 'header_js' ) );
			}
			$compiled = anagata_compile_site_assets();
			return rest_ensure_response( array(
				'success'  => true,
				'compiled' => array(
					'site_css'  => $compiled['site_css'],
					'chrome_js' => $compiled['chrome_js'],
				),
			) );
		},
		'permission_callback' => $can_theme,
	) );

	register_rest_route( 'anagata/v1', '/footer', array(
		'methods'             => 'GET',
		'callback'            => function () {
			return rest_ensure_response( array(
				'footer_html' => (string) get_option( 'anagata_footer_html', '' ),
				'footer_css'  => (string) get_option( 'anagata_footer_css', '' ),
				'footer_js'   => (string) get_option( 'anagata_footer_js', '' ),
			) );
		},
		'permission_callback' => $can_theme,
	) );

	register_rest_route( 'anagata/v1', '/footer', array(
		'methods'             => 'POST',
		'callback'            => function ( $r ) {
			if ( $r->get_param( 'footer_html' ) !== null ) {
				update_option( 'anagata_footer_html', (string) $r->get_param( 'footer_html' ) );
			}
			if ( $r->get_param( 'footer_css' ) !== null ) {
				update_option( 'anagata_footer_css', (string) $r->get_param( 'footer_css' ) );
			}
			if ( $r->get_param( 'footer_js' ) !== null ) {
				update_option( 'anagata_footer_js', (string) $r->get_param( 'footer_js' ) );
			}
			$compiled = anagata_compile_site_assets();
			return rest_ensure_response( array(
				'success'  => true,
				'compiled' => array(
					'site_css'  => $compiled['site_css'],
					'chrome_js' => $compiled['chrome_js'],
				),
			) );
		},
		'permission_callback' => $can_theme,
	) );

	register_rest_route( 'anagata/v1', '/blog-css', array(
		'methods'             => 'POST',
		'callback'            => function ( $r ) {
			$d = get_option( 'anagata_design_system', array() );
			if ( ! is_array( $d ) ) {
				$d = array();
			}
			$d['blog_css'] = (string) $r->get_param( 'css' );
			update_option( 'anagata_design_system', $d );
			$compiled = anagata_compile_site_assets();
			return rest_ensure_response( array(
				'success'  => true,
				'message'  => 'Blog CSS saved and compiled',
				'compiled' => array(
					'site_css' => $compiled['site_css'],
				),
			) );
		},
		'permission_callback' => $can_theme,
	) );

	register_rest_route( 'anagata/v1', '/templates', array(
		'methods'             => 'GET',
		'callback'            => function () {
			$result = array();
			foreach ( anagata_allowed_template_types() as $t ) {
				$content  = (string) get_option( 'anagata_template_' . $t, '' );
				$result[] = array(
					'type'               => $t,
					'has_custom_content' => $content !== '',
					'content_length'     => strlen( $content ),
				);
			}
			return rest_ensure_response( $result );
		},
		'permission_callback' => $can_theme,
	) );

	register_rest_route( 'anagata/v1', '/templates/(?P<type>[a-z0-9-]+)', array(
		'methods'             => 'GET',
		'callback'            => function ( $r ) {
			$type = (string) $r['type'];
			if ( ! in_array( $type, anagata_allowed_template_types(), true ) ) {
				return new WP_Error( 'invalid_template_type', 'Template type is not allowed.', array( 'status' => 400 ) );
			}
			$content = (string) get_option( 'anagata_template_' . $type, '' );
			return rest_ensure_response( array(
				'type'               => $type,
				'content'            => $content,
				'has_custom_content' => $content !== '',
			) );
		},
		'permission_callback' => $can_theme,
	) );

	register_rest_route( 'anagata/v1', '/templates/(?P<type>[a-z0-9-]+)', array(
		'methods'             => 'POST',
		'callback'            => function ( $r ) {
			$type    = (string) $r['type'];
			$content = (string) $r->get_param( 'content' );
			$valid   = anagata_validate_authored_template( $type, $content );
			if ( is_wp_error( $valid ) ) {
				return $valid;
			}
			update_option( 'anagata_template_' . $type, $content );
			return rest_ensure_response( array( 'success' => true ) );
		},
		'permission_callback' => $can_theme,
	) );

	register_rest_route( 'anagata/v1', '/menu', array(
		'methods'             => 'POST',
		'callback'            => function ( $r ) {
			$data      = $r->get_json_params();
			$menu_name = sanitize_text_field( (string) ( $data['menu_name'] ?? 'Main Menu' ) );
			$location  = sanitize_text_field( (string) ( $data['theme_location'] ?? 'anagata-main-menu' ) );
			$items     = is_array( $data['items'] ?? null ) ? $data['items'] : array();

			$existing = wp_get_nav_menu_object( $menu_name );
			if ( $existing ) {
				wp_delete_nav_menu( $existing->term_id );
			}

			$menu_id = wp_create_nav_menu( $menu_name );
			if ( is_wp_error( $menu_id ) ) {
				return rest_ensure_response( array( 'success' => false, 'error' => $menu_id->get_error_message() ) );
			}

			$parent_map = array();
			foreach ( $items as $item ) {
				if ( ! is_array( $item ) ) {
					continue;
				}
				$parent_id = 0;
				if ( ! empty( $item['parent'] ) && isset( $parent_map[ $item['parent'] ] ) ) {
					$parent_id = $parent_map[ $item['parent'] ];
				}
				$item_id = wp_update_nav_menu_item( $menu_id, 0, array(
					'menu-item-title'     => sanitize_text_field( (string) ( $item['title'] ?? '' ) ),
					'menu-item-url'       => esc_url_raw( (string) ( $item['url'] ?? '#' ) ),
					'menu-item-status'    => 'publish',
					'menu-item-parent-id' => $parent_id,
					'menu-item-position'  => intval( $item['order'] ?? 0 ),
				) );
				if ( ! is_wp_error( $item_id ) && isset( $item['title'] ) ) {
					$parent_map[ $item['title'] ] = $item_id;
				}
			}

			$locations              = get_theme_mod( 'nav_menu_locations', array() );
			$locations[ $location ] = $menu_id;
			set_theme_mod( 'nav_menu_locations', $locations );

			return rest_ensure_response( array(
				'success'     => true,
				'menu_id'     => $menu_id,
				'location'    => $location,
				'items_count' => count( $items ),
			) );
		},
		'permission_callback' => $can_theme,
	) );

	register_rest_route( 'anagata/v1', '/purge-cache', array(
		'methods'             => 'POST',
		'callback'            => function ( $r ) {
			$data = $r->get_json_params();
			if ( ! is_array( $data ) ) {
				$data = array();
			}
			if ( ! empty( $data['recompile_assets'] ) ) {
				anagata_compile_site_assets();
			}
			$urls             = is_array( $data['urls'] ?? null ) ? $data['urls'] : array();
			$purge_everything = ! empty( $data['purge_everything'] );
			return rest_ensure_response( anagata_purge_caches( $urls, $purge_everything ) );
		},
		'permission_callback' => $can_edit,
	) );

	register_rest_route( 'anagata/v1', '/runtime-status', array(
		'methods'             => 'GET',
		'callback'            => function () {
			$compiled = anagata_get_compiled_assets_state();
			return rest_ensure_response( array(
				'version'      => ANAGATA_RUNTIME_VERSION,
				'yoast_active' => anagata_is_yoast_active(),
				'google_fonts' => anagata_get_google_fonts_href(),
				'compiled'     => array(
					'site_css'        => $compiled['site_css'] ?? '',
					'site_css_bytes'  => $compiled['site_css_bytes'] ?? 0,
					'chrome_js'       => $compiled['chrome_js'] ?? '',
					'chrome_js_bytes' => $compiled['chrome_js_bytes'] ?? 0,
					'disk_writable'   => (bool) ( $compiled['disk_writable'] ?? false ),
					'compiled_at'     => $compiled['compiled_at'] ?? '',
				),
				'cloudflare_configured' => ( get_option( 'anagata_cf_zone_id', '' ) !== '' && get_option( 'anagata_cf_token', '' ) !== '' ),
			) );
		},
		'permission_callback' => $can_edit,
	) );
} );

/* ============================================================================
 * 9. HEADER / FOOTER INJECTION & CLEAN SEMANTIC DOCUMENT SHELL
 * ============================================================================ */

add_action( 'wp_body_open', function () {
	$compiled = anagata_get_compiled_assets_state();
	$header   = isset( $compiled['header_clean_html'] )
		? (string) $compiled['header_clean_html']
		: (string) get_option( 'anagata_header_html', '' );
	if ( $header !== '' ) {
		echo do_shortcode( $header );
	}
}, 10 );

add_action( 'wp_footer', function () {
	$compiled = anagata_get_compiled_assets_state();
	$footer   = isset( $compiled['footer_clean_html'] )
		? (string) $compiled['footer_clean_html']
		: (string) get_option( 'anagata_footer_html', '' );
	if ( $footer !== '' ) {
		echo do_shortcode( $footer );
	}
}, 10 );

/**
 * Clean semantic HTML5 shell for authored pages, posts, archives, search, and 404.
 * Guarantees exactly one <title>, zero block-theme chrome duplication, and LCP/responsive media.
 */
add_action( 'template_redirect', function () {
	if ( is_admin() || is_feed() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
		return;
	}
	if ( ! ( is_page() || is_single() || is_404() || is_archive() || is_search() ) ) {
		return;
	}

	status_header( is_404() ? 404 : 200 );
	if ( ! headers_sent() ) {
		header( 'Content-Type: text/html; charset=utf-8', true );
	}
	anagata_apply_cache_headers();
	if ( ! headers_sent() && anagata_is_noindex_slug() ) {
		header( 'X-Robots-Tag: noindex, nofollow', true );
	}

	// Prevent WP wptexturize from corrupting authored HTML attributes or code.
	add_filter( 'run_wptexturize', '__return_false' );

	ob_start();
	wp_head();
	$head_html = (string) ob_get_clean();

	// Guarantee <title> is NEVER missing (e.g. on blog posts when theme or plugin drops title-tag).
	if ( stripos( $head_html, '<title' ) === false ) {
		$fallback_title = wp_get_document_title();
		if ( trim( (string) $fallback_title ) === '' ) {
			$fallback_title = anagata_head_seo_title();
		}
		$head_html = '<title>' . esc_html( $fallback_title ) . "</title>\n" . $head_html;
	}

	echo '<!DOCTYPE html><html ';
	language_attributes();
	echo '><head><meta charset="';
	bloginfo( 'charset' );
	echo '"><meta name="viewport" content="width=device-width, initial-scale=1">' . "\n";
	echo $head_html;
	echo '</head><body ';
	body_class();
	echo '>';
	wp_body_open();
	echo '<main id="main-content">';

	if ( is_page() || is_single() ) {
		while ( have_posts() ) {
			the_post();
			$raw_content = (string) get_post_field( 'post_content', get_the_ID() );
			$rendered    = do_shortcode( do_blocks( $raw_content ) );
			echo anagata_optimize_content_images( $rendered );
		}
	} else {
		$type     = is_404() ? '404' : ( is_category() ? 'category' : ( is_tag() ? 'tag' : ( is_author() ? 'author' : ( is_search() ? 'search' : 'archive' ) ) ) );
		$template = (string) get_option( 'anagata_template_' . $type, '' );
		if ( $template !== '' ) {
			echo anagata_optimize_content_images( do_shortcode( $template ) );
		} elseif ( is_404() ) {
			echo '<section class="ag-section"><div class="ag-container ag-stack" data-anagata-page-root><h1>Page not found</h1><p class="ag-lead">The page you requested could not be found.</p><p><a class="ag-btn ag-btn-primary" href="' . esc_url( home_url( '/' ) ) . '">Return home</a></p></div></section>';
		} else {
			echo do_shortcode( '[anagata_blog_grid posts="6"]' );
		}
	}

	echo '</main>';
	wp_footer();
	echo '</body></html>';
	exit;
}, 1 );
