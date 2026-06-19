<?php
/**
 * WordPress Malware Scanner Pro
 * Combines pattern-based malware detection + WordPress core MD5 checksum verification.
 * Upload to server, access via browser, DELETE after use.
 */

// ── Security ──────────────────────────────────────────────────────────────────
define('SCANNER_PASSWORD', 'qwQW'); // Optional: set e.g. 'mysecret123'

session_start();
if (SCANNER_PASSWORD !== '') {
    if (isset($_POST['scanner_login']) && $_POST['scanner_login'] === SCANNER_PASSWORD) {
        $_SESSION['scanner_auth'] = true;
    }
    if (!isset($_SESSION['scanner_auth'])) { showLogin(); exit; }
}

// ── Config ────────────────────────────────────────────────────────────────────
define('MAX_FILE_MB',     5);
define('SCAN_EXTENSIONS', ['php', 'js', 'html', 'htm', 'phtml', 'inc']);
define('SKIP_DIRS',       ['vendor', 'node_modules', '.git',
                            'wp-includes/sodium_compat', 'wp-includes/random_compat']);
define('WP_CHECKSUMS_API', 'https://api.wordpress.org/core/checksums/1.0/');

// ── Malware patterns ──────────────────────────────────────────────────────────
$PATTERNS = [
    'eval_base64'             => ['regex' => '/eval\s*\(\s*base64_decode\s*\(/i',                                                                              'severity' => 'CRITICAL', 'desc' => 'eval(base64_decode(...)) — obfuscated payload execution'],
    'eval_gzinflate'          => ['regex' => '/eval\s*\(\s*(gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(/i',                                                'severity' => 'CRITICAL', 'desc' => 'eval() + decompression — obfuscated code loader'],
    'eval_variable'           => ['regex' => '/eval\s*\(\s*\$[a-zA-Z_]\w*/i',                                                                                 'severity' => 'CRITICAL', 'desc' => 'eval($variable) — dynamic code execution'],
    'preg_replace_e'          => ['regex' => '/preg_replace\s*\(\s*[\'"].*\/e[\'"\s,]/i',                                                                     'severity' => 'CRITICAL', 'desc' => 'preg_replace /e modifier — executes replacement as PHP'],
    'assert_payload'          => ['regex' => '/assert\s*\(\s*(\$|base64_decode|gzip|str_rot)/i',                                                               'severity' => 'CRITICAL', 'desc' => 'assert() executing dynamic/encoded code'],
    'request_to_exec'         => ['regex' => '/(eval|assert|system|passthru)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)/i',                                    'severity' => 'CRITICAL', 'desc' => 'Direct execution of user input — RCE'],
    'base64_decode_input'     => ['regex' => '/base64_decode\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i',                                                           'severity' => 'CRITICAL', 'desc' => 'base64_decode() of user input — payload delivery'],
    'tempnam_include'         => ['regex' => '/tempnam\s*\(.*\).*include/is',                                                                                  'severity' => 'CRITICAL', 'desc' => 'Write to temp file then include — backdoor pattern'],
    'file_put_include'        => ['regex' => '/file_put_contents\s*\(.*\$.*\)[\s\S]{0,200}include/i',                                                          'severity' => 'CRITICAL', 'desc' => 'file_put_contents() + include — dynamic execution'],
    'system_call'             => ['regex' => '/(^|[^a-zA-Z_])(system|shell_exec|passthru|popen|proc_open)\s*\(/i',                                             'severity' => 'CRITICAL', 'desc' => 'OS command execution function'],
    'wp_option_backdoor'      => ['regex' => '/update_option\s*\(\s*[\'"][^\'"]+[\'"]\s*,\s*(base64_decode|eval|gzip)/i',                                      'severity' => 'CRITICAL', 'desc' => 'Encoded payload in WP options — persistent backdoor'],
    'add_action_exec'         => ['regex' => '/add_action\s*\(.*eval|add_filter\s*\(.*eval/i',                                                                 'severity' => 'CRITICAL', 'desc' => 'eval() hooked into WP action/filter'],
    'server_header_exec'      => ['regex' => '/\$_SERVER\s*\[\s*[\'"]HTTP_[A-Z0-9_]{6,}[\'"]\s*\][\s\S]{0,300}(include|eval|exec|system|file_put_contents)/is','severity' => 'CRITICAL', 'desc' => '$_SERVER[HTTP_*] flowing into exec — header injection backdoor'],
    'create_function'         => ['regex' => '/create_function\s*\(\s*[\'"].*[\'"]\s*,/i',                                                                     'severity' => 'HIGH',     'desc' => 'create_function() — deprecated, hides dynamic eval'],
    'include_variable'        => ['regex' => '/(include|require)(_once)?\s*\(\s*\$[a-zA-Z_]/i',                                                                'severity' => 'HIGH',     'desc' => 'include/require with variable path'],
    'backtick_exec'           => ['regex' => '/`[^`]{5,}`/',                                                                                                   'severity' => 'HIGH',     'desc' => 'Backtick shell execution operator'],
    'hex_encoded_string'      => ['regex' => '/(\\\x[0-9a-fA-F]{2}){6,}/',                                                                                    'severity' => 'HIGH',     'desc' => 'Long hex-encoded string — obfuscation'],
    'chr_concat'              => ['regex' => '/(chr\s*\(\s*\d+\s*\)\.){4,}/i',                                                                                 'severity' => 'HIGH',     'desc' => 'chr() concatenation chain — function name obfuscation'],
    'urldecode_exec'          => ['regex' => '/urldecode\s*\(\s*[\'"](%[0-9a-fA-F]{2}){4,}/i',                                                                 'severity' => 'HIGH',     'desc' => 'urldecode() of percent-encoded string — hides payload'],
    'register_shutdown_write' => ['regex' => '/register_shutdown_function\s*\(.*unlink/i',                                                                      'severity' => 'HIGH',     'desc' => 'register_shutdown_function() + unlink — cover-tracks pattern'],
    'fsockopen_connect'       => ['regex' => '/fsockopen\s*\(\s*\$[a-zA-Z_]/i',                                                                                'severity' => 'HIGH',     'desc' => 'fsockopen() with variable host — possible C2 connection'],
    'wp_redirect_inject'      => ['regex' => '/wp_redirect\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i',                                                             'severity' => 'HIGH',     'desc' => 'Open redirect from user input'],
    'str_rot13_eval'          => ['regex' => '/str_rot13\s*\(\s*[\'"][^\'"]{20,}/i',                                                                           'severity' => 'MEDIUM',   'desc' => 'str_rot13() on long literal — obfuscated string'],
    'file_get_url'            => ['regex' => '/file_get_contents\s*\(\s*[\'"]https?:\/\//i',                                                                   'severity' => 'MEDIUM',   'desc' => 'file_get_contents() fetching remote URL'],
    'curl_variable_url'       => ['regex' => '/curl_setopt\s*\(.*CURLOPT_URL.*\$[a-zA-Z_]/i',                                                                  'severity' => 'MEDIUM',   'desc' => 'cURL with variable URL — may phone home'],
    'chmod_777'               => ['regex' => '/chmod\s*\(\s*[^\)]+,\s*0?777\s*\)/i',                                                                           'severity' => 'MEDIUM',   'desc' => 'chmod 777 — making files world-writable'],
];

// ── WordPress version detection ───────────────────────────────────────────────
function detectWpVersion(string $root): ?string {
    $versionFile = rtrim($root, '/\\') . '/wp-includes/version.php';
    if (!file_exists($versionFile)) return null;
    $content = file_get_contents($versionFile);
    if (preg_match('/\$wp_version\s*=\s*[\'"]([^\'"]+)[\'"]/i', $content, $m)) {
        return trim($m[1]);
    }
    return null;
}

function detectWpLocale(string $root): string {
    $configFile = rtrim($root, '/\\') . '/wp-config.php';
    if (file_exists($configFile)) {
        $content = file_get_contents($configFile);
        if (preg_match("/define\s*\(\s*['\"]WPLANG['\"]\s*,\s*['\"]([^'\"]*)['\"]/",$content,$m)) {
            return $m[1] ?: 'en_US';
        }
    }
    return 'en_US';
}

// ── Fetch official checksums from WordPress API ───────────────────────────────
function fetchChecksums(string $version, string $locale): array|false {
    $url = WP_CHECKSUMS_API . '?' . http_build_query(['version' => $version, 'locale' => $locale]);
    $ctx = stream_context_create(['http' => ['timeout' => 15, 'user_agent' => 'WP-Malware-Scanner/1.3']]);
    $json = @file_get_contents($url, false, $ctx);
    if (!$json) return false;
    $data = json_decode($json, true);
    return $data['checksums'] ?? false;
}

// ── Detect all installed plugins and their versions ───────────────────────────
function detectPlugins(string $root): array {
    $pluginsDir = rtrim($root, '/\\') . '/wp-content/plugins';
    if (!is_dir($pluginsDir)) return [];
    
    $plugins = [];
    $dh = @opendir($pluginsDir);
    if (!$dh) return [];
    
    while (($file = readdir($dh)) !== false) {
        if ($file === '.' || $file === '..' || !is_dir($pluginsDir . '/' . $file)) continue;
        
        $pluginSlug = $file;
        $pluginPath = $pluginsDir . '/' . $pluginSlug;
        
        // Scan .php files in this plugin's root folder
        $pdh = @opendir($pluginPath);
        if ($pdh) {
            while (($pf = readdir($pdh)) !== false) {
                if (pathinfo($pf, PATHINFO_EXTENSION) !== 'php') continue;
                
                $fullPf = $pluginPath . '/' . $pf;
                if (!is_file($fullPf)) continue;
                
                // Read first 8KB (plugin headers are always at the start)
                $fp = @fopen($fullPf, 'r');
                if (!$fp) continue;
                $header = fread($fp, 8192);
                fclose($fp);
                
                if (preg_match('/Plugin Name:\s*([^\r\n]+)/i', $header, $mName)) {
                    $name = trim($mName[1]);
                    $version = null;
                    if (preg_match('/Version:\s*([0-9a-zA-Z\.-]+)/i', $header, $mVer)) {
                        $version = trim($mVer[1]);
                    }
                    if ($version) {
                        $plugins[$pluginSlug] = [
                            'name' => $name,
                            'version' => $version,
                            'main_file' => $pf
                        ];
                        // Found the main plugin file, no need to scan other files in this folder
                        break;
                    }
                }
            }
            closedir($pdh);
        }
    }
    closedir($dh);
    return $plugins;
}

// ── Fetch plugin checksums from WordPress.org ─────────────────────────────────
function fetchPluginChecksums(string $slug, string $version): array|false {
    $url = "https://downloads.wordpress.org/plugin-checksums/{$slug}/{$version}.json";
    $ctx = stream_context_create(['http' => ['timeout' => 10, 'user_agent' => 'WP-Malware-Scanner/1.3']]);
    $json = @file_get_contents($url, false, $ctx);
    if (!$json) return false;
    $data = json_decode($json, true);
    if (isset($data['files']) && is_array($data['files'])) {
        $checksums = [];
        foreach ($data['files'] as $file => $info) {
            if (isset($info['md5'])) {
                $checksums[$file] = $info['md5'];
            }
        }
        return $checksums;
    }
    return false;
}

// ── Run checksum verification ─────────────────────────────────────────────────
function verifyChecksums(string $root, array $checksums): array {
    $root = rtrim($root, '/\\');
    $results = ['modified' => [], 'extra' => [], 'missing' => []];

    // Check each official file
    foreach ($checksums as $relPath => $expectedMd5) {
        $fullPath = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relPath);
        if (!file_exists($fullPath)) {
            $results['missing'][] = $relPath;
            continue;
        }
        $actualMd5 = md5_file($fullPath);
        if ($actualMd5 !== $expectedMd5) {
            $results['modified'][] = [
                'path'     => $relPath,
                'expected' => $expectedMd5,
                'actual'   => $actualMd5,
            ];
        }
    }

    // Find extra files in wp-admin and wp-includes (should only contain core files)
    $coreDirs = [$root . '/wp-admin', $root . '/wp-includes'];
    foreach ($coreDirs as $dir) {
        if (!is_dir($dir)) continue;
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            if (!$f->isFile()) continue;
            $rel = ltrim(str_replace($root, '', $f->getPathname()), '/\\');
            $rel = str_replace('\\', '/', $rel);
            if (!isset($checksums[$rel])) {
                $results['extra'][] = $rel;
            }
        }
    }

    return $results;
}

// ── Pattern scanner helpers ───────────────────────────────────────────────────
function severityRank(string $s): int {
    return match($s) { 'CRITICAL' => 4, 'HIGH' => 3, 'MEDIUM' => 2, default => 1 };
}
function shouldSkip(string $path): bool {
    foreach (SKIP_DIRS as $d) {
        if (str_contains($path, DIRECTORY_SEPARATOR . $d . DIRECTORY_SEPARATOR) ||
            str_ends_with($path, DIRECTORY_SEPARATOR . $d)) return true;
    }
    return false;
}

/**
 * Scan a single file for malware patterns.
 *
 * If $checksums (the official WP MD5 map) or $pluginChecksums (plugins MD5 map)
 * is provided and the file's MD5 matches exactly, it is a pristine file → return []
 * immediately so it never appears as a false positive.
 *
 * If checksums are available but the file's MD5 does NOT match, we still scan
 * AND tag each finding with 'core_modified' = true or 'plugin_modified' = true.
 */
function scanFile(string $path, array $patterns, array $checksums = [], array $pluginChecksums = [], string $root = ''): array {
    if (filesize($path) > MAX_FILE_MB * 1024 * 1024) return [];
    $content = @file_get_contents($path);
    if (!$content) return [];

    // ── MD5 whitelist check ──────────────────────────────────────────────────
    $isCoreFile       = false;
    $isCoreModified   = false;
    $isPluginFile     = false;
    $isPluginModified = false;
    $pluginName       = '';

    if ($root !== '') {
        $rel = ltrim(str_replace($root, '', $path), '/\\');
        $rel = str_replace('\\', '/', $rel);

        // 1. WordPress Core MD5 Check
        if ($checksums && isset($checksums[$rel])) {
            $isCoreFile = true;
            $actualMd5  = md5_file($path);
            if ($actualMd5 === $checksums[$rel]) {
                // Pristine core file — guaranteed not malware, skip entirely
                return [];
            }
            // Core file with wrong MD5 — definitely tampered
            $isCoreModified = true;
        }

        // 2. Plugin MD5 Check
        if (!$isCoreFile && $pluginChecksums) {
            // Check if file is inside wp-content/plugins/<slug>/
            if (preg_match('/^wp-content\/plugins\/([^\/]+)\/(.+)$/i', $rel, $m)) {
                $slug    = strtolower($m[1]);
                $subPath = $m[2];
                if (isset($pluginChecksums[$slug])) {
                    $isPluginFile = true;
                    $pluginName   = $slug;
                    if (isset($pluginChecksums[$slug][$subPath])) {
                        $actualMd5 = md5_file($path);
                        if ($actualMd5 === $pluginChecksums[$slug][$subPath]) {
                            // Pristine plugin file — guaranteed not malware, skip entirely
                            return [];
                        }
                        // Plugin file with wrong MD5 — tampered or customized
                        $isPluginModified = true;
                    }
                }
            }
        }
    }

    // ── Pattern matching ─────────────────────────────────────────────────────
    $lines = explode("\n", $content);
    $findings = []; $seen = [];
    foreach ($patterns as $id => $p) {
        if (preg_match_all($p['regex'], $content, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $lineNum = substr_count(substr($content, 0, $m[1]), "\n") + 1;
                $key = $id . ':' . $lineNum;
                if (!isset($seen[$key])) {
                    $seen[$key] = true;
                    $findings[] = [
                        'pattern'         => $id,
                        'severity'        => ($isCoreModified || $isPluginModified) ? 'CRITICAL' : $p['severity'],
                        'desc'            => $p['desc'],
                        'line'            => $lineNum,
                        'snippet'         => mb_strimwidth(trim($lines[$lineNum-1] ?? ''), 0, 150, '…'),
                        'core_modified'   => $isCoreModified,
                        'plugin_modified' => $isPluginModified,
                        'plugin_name'     => $pluginName,
                    ];
                }
            }
        }
    }
    return $findings;
}

function walkDir(string $dir, array &$list): void {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) {
        if (!$f->isFile() || shouldSkip($f->getPathname())) continue;
        if (in_array(strtolower($f->getExtension()), SCAN_EXTENSIONS)) $list[] = $f->getPathname();
    }
}

// ── Handle POST ───────────────────────────────────────────────────────────────
$scanResults   = null;
$checksumResult = null;
$wpVersion     = null;
$wpLocale      = null;
$checksumError = null;
$scanError     = null;
$scanPath      = '';
$scanTime      = 0;
$activeTab     = 'pattern';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['scan_path'])) {
    $scanPath  = rtrim(trim($_POST['scan_path']), '/\\');
    $activeTab = $_POST['active_tab'] ?? 'both';

    if (!is_dir($scanPath)) {
        $scanError = "Directory not found: " . htmlspecialchars($scanPath);
    } else {
        $start = microtime(true);

        // ── Always fetch checksums first (used by both tabs + pattern whitelist) ──
        $wpVersion = detectWpVersion($scanPath);
        $wpLocale  = detectWpLocale($scanPath);
        $checksums = [];   // empty = whitelist disabled gracefully
        $checksumFetchNote = null;

        if ($wpVersion) {
            $fetched = fetchChecksums($wpVersion, $wpLocale);
            if ($fetched !== false) {
                $checksums = $fetched;   // keyed by relative path e.g. "wp-cron.php"
            } else {
                $checksumFetchNote = "Could not reach api.wordpress.org — MD5 whitelist disabled for this scan. Pattern results may include false positives.";
            }
        } else {
            $checksumFetchNote = "WordPress version not detected — MD5 whitelist disabled.";
        }

        // ── Detect and fetch plugin checksums ──
        $pluginChecksums = [];
        $loadedPlugins   = [];
        $failedPlugins   = [];
        $detectedPlugins = detectPlugins($scanPath);
        foreach ($detectedPlugins as $slug => $info) {
            $fetched = fetchPluginChecksums($slug, $info['version']);
            if ($fetched !== false) {
                $pluginChecksums[$slug] = $fetched;
                $loadedPlugins[] = "{$info['name']} (v{$info['version']})";
            } else {
                $failedPlugins[] = "{$info['name']} (v{$info['version']})";
            }
        }

        // ── Tab: Pattern scan (with MD5 whitelist) ──
        if (in_array($activeTab, ['pattern', 'both'])) {
            $files = [];
            walkDir($scanPath, $files);
            $infected   = [];
            $whitelisted = 0;   // count of files skipped because pristine core or plugin
            foreach ($files as $fp) {
                $findings = scanFile($fp, $PATTERNS, $checksums, $pluginChecksums, $scanPath);
                if ($findings) {
                    $rel = ltrim(str_replace($scanPath, '', $fp), DIRECTORY_SEPARATOR);
                    $infected[$rel] = ['findings' => $findings, 'full_path' => $fp];
                } else {
                    $rel = ltrim(str_replace($scanPath, '', $fp), '/\\');
                    $rel = str_replace('\\', '/', $rel);
                    // Count files that were skipped by MD5 whitelist
                    if ($checksums && isset($checksums[$rel])) {
                        $whitelisted++;
                    } elseif ($pluginChecksums) {
                        if (preg_match('/^wp-content\/plugins\/([^\/]+)\/(.+)$/i', $rel, $m)) {
                            $slug    = strtolower($m[1]);
                            $subPath = $m[2];
                            if (isset($pluginChecksums[$slug]) && isset($pluginChecksums[$slug][$subPath])) {
                                $whitelisted++;
                            }
                        }
                    }
                }
            }
            $scanResults = [
                'total'          => count($files),
                'infected'       => $infected,
                'whitelisted'    => $whitelisted,
                'fetch_note'     => $checksumFetchNote,
                'loaded_plugins' => $loadedPlugins,
                'failed_plugins' => $failedPlugins,
            ];
        }

        // ── Tab: Checksum verify ──
        if (in_array($activeTab, ['checksum', 'both'])) {
            if (!$wpVersion) {
                $checksumError = "Could not detect WordPress version. Is this a WordPress directory?";
            } elseif (!$checksums) {
                $checksumError = $checksumFetchNote;
            } else {
                $checksumResult = verifyChecksums($scanPath, $checksums);
            }
        }

        $scanTime = round(microtime(true) - $start, 2);
    }
}

// ── Login page ────────────────────────────────────────────────────────────────
function showLogin() { ?>
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Scanner Login</title>
<style>*{box-sizing:border-box;margin:0;padding:0}body{background:#0d1117;color:#e6edf3;font-family:'Courier New',monospace;display:flex;align-items:center;justify-content:center;min-height:100vh}.box{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:2.5rem;width:360px}h1{font-size:1.1rem;color:#f78166;margin-bottom:1.5rem}input{width:100%;padding:.65rem .9rem;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#e6edf3;font-family:inherit;font-size:.95rem}button{margin-top:1rem;width:100%;padding:.7rem;background:#f78166;border:none;border-radius:6px;color:#0d1117;font-weight:700;font-size:.95rem;cursor:pointer}</style>
</head><body><div class="box"><h1>🔒 WP Malware Scanner</h1>
<form method="POST"><input type="password" name="scanner_login" placeholder="Password" autofocus><button type="submit">Unlock</button></form>
</div></body></html>
<?php }

// ── Badge helper ──────────────────────────────────────────────────────────────
function badge(string $sev): string {
    $c = ['CRITICAL'=>'#f78166','HIGH'=>'#e3b341','MEDIUM'=>'#58a6ff','LOW'=>'#3fb950'];
    $bg = $c[$sev] ?? '#8b949e';
    return "<span class='badge' style='background:{$bg}'>{$sev}</span>";
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WP Malware Scanner Pro</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --bg: #0d1117; --surface: #161b22; --surface2: #1c2128;
    --border: #30363d; --text: #e6edf3; --muted: #8b949e;
    --red: #f78166; --yellow: #e3b341; --blue: #58a6ff; --green: #3fb950; --purple: #bc8cff;
    --font-mono: 'Courier New', monospace; --font-ui: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  }
  body { background: var(--bg); color: var(--text); font-family: var(--font-ui); font-size: .95rem; line-height: 1.6; }

  /* Header */
  header { border-bottom: 1px solid var(--border); padding: 1rem 2rem; display: flex; align-items: center; gap: .75rem; }
  .logo  { font-family: var(--font-mono); color: var(--red); font-size: 1.1rem; font-weight: 700; }
  .tag   { font-size: .72rem; color: var(--muted); background: var(--surface); border: 1px solid var(--border); padding: 2px 8px; border-radius: 20px; }
  .warn  { margin-left: auto; color: var(--yellow); border-color: #5a3a00; background: #2d1b00; }
  .banner { background: #2d1b00; border-bottom: 1px solid #5a3a00; padding: .55rem 2rem; font-size: .8rem; color: var(--yellow); }

  main { max-width: 1060px; margin: 0 auto; padding: 1.75rem 2rem; }

  /* Scan card */
  .scan-card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.5rem; margin-bottom: 1.75rem; }
  .scan-card h2 { font-size: .95rem; color: var(--muted); margin-bottom: 1rem; text-transform: uppercase; letter-spacing: .05em; }
  .input-row { display: flex; gap: .65rem; }
  .input-row input { flex: 1; padding: .6rem 1rem; background: var(--bg); border: 1px solid var(--border); border-radius: 6px; color: var(--text); font-family: var(--font-mono); font-size: .88rem; transition: border-color .15s; }
  .input-row input:focus { outline: none; border-color: var(--blue); }

  /* Mode selector */
  .mode-row { display: flex; gap: .5rem; margin-top: .9rem; flex-wrap: wrap; align-items: center; }
  .mode-row label { font-size: .82rem; color: var(--muted); margin-right: .25rem; }
  .mode-btn { padding: .3rem .85rem; border: 1px solid var(--border); border-radius: 20px; background: transparent;
              color: var(--muted); font-size: .8rem; cursor: pointer; transition: all .15s; }
  .mode-btn.active, .mode-btn:hover { background: var(--surface2); color: var(--text); border-color: var(--blue); }
  .btn-scan { padding: .6rem 1.4rem; background: var(--red); border: none; border-radius: 6px;
              color: #0d1117; font-weight: 700; font-size: .9rem; cursor: pointer; white-space: nowrap; }
  .btn-scan:hover { opacity: .85; }
  .hint { font-size: .78rem; color: var(--muted); margin-top: .6rem; }

  /* Tabs */
  .tabs { display: flex; gap: 0; border-bottom: 1px solid var(--border); margin-bottom: 1.5rem; }
  .tab  { padding: .65rem 1.25rem; font-size: .88rem; cursor: pointer; border-bottom: 2px solid transparent;
           color: var(--muted); transition: all .15s; user-select: none; }
  .tab:hover { color: var(--text); }
  .tab.active { color: var(--text); border-bottom-color: var(--red); }

  /* Summary stats */
  .summary { display: flex; gap: 1rem; margin-bottom: 1.5rem; flex-wrap: wrap; }
  .stat { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: .85rem 1.1rem; flex: 1; min-width: 120px; }
  .stat .num { font-size: 1.8rem; font-weight: 700; font-family: var(--font-mono); line-height: 1; }
  .stat .lbl { font-size: .72rem; color: var(--muted); margin-top: .2rem; }
  .stat.red    .num { color: var(--red); }
  .stat.yellow .num { color: var(--yellow); }
  .stat.green  .num { color: var(--green); }
  .stat.purple .num { color: var(--purple); }
  .stat.blue   .num { color: var(--blue); }

  /* File blocks */
  .file-block { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; margin-bottom: .75rem; overflow: hidden; }
  .file-header { display: flex; align-items: center; gap: .65rem; padding: .8rem 1rem; cursor: pointer; user-select: none; transition: background .1s; }
  .file-header:hover { background: var(--surface2); }
  .file-header.open { border-bottom: 1px solid var(--border); }
  .file-path { font-family: var(--font-mono); font-size: .82rem; flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .chevron { color: var(--muted); font-size: .75rem; transition: transform .2s; }
  .chevron.open { transform: rotate(90deg); }

  .findings-list {}
  .finding { padding: .8rem 1rem; border-bottom: 1px solid var(--border); }
  .finding:last-child { border-bottom: none; }
  .finding-meta { display: flex; align-items: center; gap: .5rem; flex-wrap: wrap; margin-bottom: .3rem; }
  .finding-line { font-size: .75rem; color: var(--muted); font-family: var(--font-mono); }
  .finding-id   { font-size: .72rem; color: var(--muted); font-family: var(--font-mono); }
  .finding-desc { font-size: .87rem; color: var(--text); margin-bottom: .35rem; }
  .snippet { font-family: var(--font-mono); font-size: .77rem; background: var(--bg); border-left: 3px solid var(--border); padding: .35rem .7rem; border-radius: 0 4px 4px 0; color: var(--muted); overflow-x: auto; white-space: pre; }

  /* Checksum result tables */
  .cs-section { margin-bottom: 1.5rem; }
  .cs-section h3 { font-size: .88rem; margin-bottom: .75rem; display: flex; align-items: center; gap: .5rem; }
  .cs-table { width: 100%; border-collapse: collapse; font-size: .82rem; font-family: var(--font-mono); }
  .cs-table th { text-align: left; padding: .45rem .75rem; background: var(--surface2); color: var(--muted); font-size: .75rem; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; border-bottom: 1px solid var(--border); }
  .cs-table td { padding: .45rem .75rem; border-bottom: 1px solid var(--border); vertical-align: top; word-break: break-all; }
  .cs-table tr:last-child td { border-bottom: none; }
  .cs-table tr:hover td { background: var(--surface2); }
  .md5-old { color: var(--red); }
  .md5-new { color: var(--green); }

  /* Filter bar */
  .filter-bar { display: flex; gap: .45rem; margin-bottom: 1rem; flex-wrap: wrap; }
  .filter-btn { padding: .35rem .9rem; border: 1px solid var(--border); border-radius: 20px; background: transparent; color: var(--muted); font-size: .8rem; cursor: pointer; transition: all .15s; font-weight: 500; }
  .filter-btn:hover { border-color: var(--text); color: var(--text); background: var(--surface); }
  .filter-btn.active { border-color: var(--text); color: var(--bg); background: var(--text); }
  .filter-btn.btn-critical.active { border-color: var(--red); color: var(--red); background: #2d1217; }
  .filter-btn.btn-critical:hover { border-color: var(--red); color: var(--red); }
  .filter-btn.btn-high.active { border-color: var(--yellow); color: var(--yellow); background: #2d2412; }
  .filter-btn.btn-high:hover { border-color: var(--yellow); color: var(--yellow); }
  .filter-btn.btn-medium.active { border-color: var(--blue); color: var(--blue); background: #0c1a30; }
  .filter-btn.btn-medium:hover { border-color: var(--blue); color: var(--blue); }

  /* Clean / error / info boxes */
  .clean-box { text-align: center; padding: 2.5rem; }
  .clean-box .icon { font-size: 2.5rem; margin-bottom: .75rem; }
  .clean-box h3 { color: var(--green); margin-bottom: .4rem; }
  .clean-box p  { color: var(--muted); font-size: .88rem; }
  .error-box { background: #2d1217; border: 1px solid #6e2233; border-radius: 8px; padding: .9rem 1.1rem; color: var(--red); font-family: var(--font-mono); font-size: .85rem; margin-bottom: 1rem; }
  .info-box  { background: #0c2d4a; border: 1px solid #1a4a72; border-radius: 8px; padding: .9rem 1.1rem; color: var(--blue); font-size: .85rem; margin-bottom: 1rem; }
  .wp-ver-badge { background: var(--surface2); border: 1px solid var(--border); border-radius: 6px; padding: .3rem .75rem; font-family: var(--font-mono); font-size: .82rem; display: inline-flex; align-items: center; gap: .4rem; }

  .badge { padding: 1px 7px; border-radius: 4px; font-size: .72rem; font-weight: 700; color: #0d1117; }

  footer { text-align: center; padding: 2rem; font-size: .75rem; color: var(--muted); border-top: 1px solid var(--border); margin-top: 2rem; }

  .tab-content { display: none; }
  .tab-content.active { display: block; }

  .section-divider { display: flex; align-items: center; gap: .75rem; margin: 1.5rem 0 1rem; color: var(--muted); font-size: .8rem; text-transform: uppercase; letter-spacing: .06em; }
  .section-divider::before, .section-divider::after { content: ''; flex: 1; height: 1px; background: var(--border); }
</style>
</head>
<body>

<header>
  <div class="logo">⚡ WP Malware Scanner Pro</div>
  <span class="tag">v2.0</span>
  <span class="tag">Pattern + MD5 Checksum</span>
  <span class="tag warn">⚠ Delete after use</span>
</header>
<div class="banner">🔒 This tool has filesystem access — run in a protected context and delete when done.</div>

<main>

  <!-- Scan Form -->
  <div class="scan-card">
    <h2>Scan target</h2>
    <form method="POST" id="scanForm">
      <div class="input-row">
        <input type="text" name="scan_path" id="pathInput"
               value="<?= htmlspecialchars($scanPath ?: dirname(__FILE__)) ?>"
               placeholder="/var/www/html/wordpress" autocomplete="off" spellcheck="false">
        <button type="submit" class="btn-scan" id="scanBtn">Scan →</button>
      </div>
      <div class="mode-row">
        <label>Mode:</label>
        <button type="button" class="mode-btn active" data-mode="both"     onclick="setMode('both',this)">Both</button>
        <button type="button" class="mode-btn"        data-mode="pattern"  onclick="setMode('pattern',this)">Pattern only</button>
        <button type="button" class="mode-btn"        data-mode="checksum" onclick="setMode('checksum',this)">MD5 Checksum only</button>
        <input type="hidden" name="active_tab" id="modeInput" value="both">
      </div>
    </form>
    <p class="hint">Absolute path to WordPress root. Checksum check requires internet access (api.wordpress.org).</p>
  </div>

  <?php if ($scanError): ?>
    <div class="error-box">✗ <?= htmlspecialchars($scanError) ?></div>

  <?php elseif ($scanResults !== null || $checksumResult !== null):

    // ── Aggregate numbers ──
    $patternFiles   = $scanResults ? count($scanResults['infected']) : 0;
    $patternTotal   = $scanResults ? $scanResults['total'] : 0;
    $modifiedFiles  = $checksumResult ? count($checksumResult['modified']) : 0;
    $extraFiles     = $checksumResult ? count($checksumResult['extra'])    : 0;
    $missingFiles   = $checksumResult ? count($checksumResult['missing'])  : 0;
    $totalIssues    = $patternFiles + $modifiedFiles + $extraFiles;

    $patCounts = ['CRITICAL' => 0, 'HIGH' => 0, 'MEDIUM' => 0];
    if ($scanResults) {
        foreach ($scanResults['infected'] as $d)
            foreach ($d['findings'] as $f)
                if (isset($patCounts[$f['severity']])) $patCounts[$f['severity']]++;
    }

    $globalCritical = $patCounts['CRITICAL'] + $modifiedFiles;
    $globalHigh     = $patCounts['HIGH'] + $extraFiles;
    $globalMedium   = $patCounts['MEDIUM'];
  ?>

  <!-- Global summary -->
  <div class="summary">
    <div class="stat <?= $totalIssues > 0 ? 'red' : 'green' ?>">
      <div class="num"><?= $totalIssues ?></div>
      <div class="lbl">Total issues</div>
    </div>
    <?php if ($scanResults !== null): ?>
    <div class="stat <?= $patternFiles > 0 ? 'red' : 'green' ?>">
      <div class="num"><?= $patternFiles ?></div>
      <div class="lbl">Suspicious files</div>
    </div>
    <div class="stat <?= $patCounts['CRITICAL'] > 0 ? 'red' : 'green' ?>">
      <div class="num"><?= $patCounts['CRITICAL'] ?></div>
      <div class="lbl">Critical patterns</div>
    </div>
    <div class="stat green" title="Pristine core files skipped by MD5 whitelist">
      <div class="num"><?= $scanResults['whitelisted'] ?? 0 ?></div>
      <div class="lbl">Core files whitelisted</div>
    </div>
    <?php endif; ?>
    <?php if ($checksumResult !== null): ?>
    <div class="stat <?= $modifiedFiles > 0 ? 'red' : 'green' ?>">
      <div class="num"><?= $modifiedFiles ?></div>
      <div class="lbl">Core files modified</div>
    </div>
    <div class="stat <?= $extraFiles > 0 ? 'yellow' : 'green' ?>">
      <div class="num"><?= $extraFiles ?></div>
      <div class="lbl">Unknown core files</div>
    </div>
    <?php endif; ?>
    <div class="stat blue">
      <div class="num"><?= $scanTime ?>s</div>
      <div class="lbl">Scan time</div>
    </div>
  </div>

  <!-- Global Severity Filter Bar -->
  <?php if ($totalIssues > 0): ?>
  <div class="filter-bar" style="margin-top:0.5rem;margin-bottom:1.5rem">
    <button class="filter-btn active" onclick="filterSev('ALL',this)">All (<?= $totalIssues ?>)</button>
    <?php if ($globalCritical > 0): ?>
    <button class="filter-btn btn-critical" onclick="filterSev('CRITICAL',this)">Critical (<?= $globalCritical ?>)</button>
    <?php endif; ?>
    <?php if ($globalHigh > 0): ?>
    <button class="filter-btn btn-high" onclick="filterSev('HIGH',this)">High (<?= $globalHigh ?>)</button>
    <?php endif; ?>
    <?php if ($globalMedium > 0): ?>
    <button class="filter-btn btn-medium" onclick="filterSev('MEDIUM',this)">Medium (<?= $globalMedium ?>)</button>
    <?php endif; ?>
  </div>
  <?php endif; ?>

  <!-- Tabs (only if both ran) -->
  <?php $showTabs = ($scanResults !== null && $checksumResult !== null); ?>
  <?php if ($showTabs): ?>
  <div class="tabs">
    <div class="tab active" onclick="switchTab('pattern',this)">🔍 Pattern Scan <?= $patternFiles > 0 ? "({$patternFiles})" : '✓' ?></div>
    <div class="tab"        onclick="switchTab('checksum',this)">🔐 MD5 Checksum <?= ($modifiedFiles+$extraFiles) > 0 ? "(".($modifiedFiles+$extraFiles).")" : '✓' ?></div>
  </div>
  <?php endif; ?>

  <!-- ═══════════════════════════════════════════════════════════════
       TAB: Pattern Scan
  ════════════════════════════════════════════════════════════════ -->
  <?php if ($scanResults !== null): ?>
  <div class="tab-content active" id="tab-pattern">

    <?php if (!empty($scanResults['fetch_note'])): ?>
    <div class="error-box" style="background:#2d1b00;border-color:#5a3a00;color:var(--yellow);margin-bottom:1rem">
      ⚠ <?= htmlspecialchars($scanResults['fetch_note']) ?>
    </div>
    <?php else: ?>
    <div class="info-box" style="margin-bottom:1rem">
      <div style="font-weight:600;margin-bottom:0.35rem">✓ MD5 Whitelist active:</div>
      <div style="margin-bottom:0.25rem;font-size:0.82rem;color:var(--muted)">
        Excluded <strong><?= number_format($scanResults['whitelisted'] ?? 0) ?></strong> pristine files (WordPress core & plugins) from pattern scanning.
      </div>
      <?php if (!empty($scanResults['loaded_plugins'])): ?>
      <div style="font-size:0.82rem;margin-top:0.25rem">
        <strong>Whitelisted Plugins:</strong> <?= implode(', ', array_map('htmlspecialchars', $scanResults['loaded_plugins'])) ?>
      </div>
      <?php endif; ?>
      <?php if (!empty($scanResults['failed_plugins'])): ?>
      <div style="font-size:0.82rem;margin-top:0.25rem;color:var(--yellow)">
        <strong>No official checksums found:</strong> <?= implode(', ', array_map('htmlspecialchars', $scanResults['failed_plugins'])) ?> <span style="font-size:0.75rem">(non-repo/premium/custom)</span>
      </div>
      <?php endif; ?>
    </div>
    <?php endif; ?>

    <?php if ($patternFiles === 0): ?>
      <div class="file-block"><div class="clean-box">
        <div class="icon">✅</div>
        <h3>No malicious patterns found</h3>
        <p>Scanned <?= $patternTotal ?> files. No known malware signatures detected.</p>
      </div></div>

    <?php else:
      // Global severity filter is placed above the tabs, so no inline filter bar is needed here.
    ?>

      <?php foreach ($scanResults['infected'] as $relPath => $data):
        $findings = $data['findings'];
        $topSev   = array_reduce($findings, fn($c,$f) => severityRank($f['severity']) > severityRank($c) ? $f['severity'] : $c, 'MEDIUM');
        $bid      = 'b_' . md5($relPath);
      ?>
      <div class="file-block" data-severity="<?= $topSev ?>">
        <div class="file-header" onclick="toggleBlock('<?= $bid ?>',this)">
          <?= badge($topSev) ?>
          <span class="file-path" title="<?= htmlspecialchars($data['full_path']) ?>"><?= htmlspecialchars($relPath) ?></span>
          <span style="font-size:.75rem;color:var(--muted)"><?= count($findings) ?> finding<?= count($findings)>1?'s':'' ?></span>
          <span class="chevron" id="chev_<?= $bid ?>">▶</span>
        </div>
        <div id="<?= $bid ?>" style="display:none">
          <?php foreach ($findings as $f): ?>
          <div class="finding" data-severity="<?= $f['severity'] ?>">
            <div class="finding-meta">
              <?= badge($f['severity']) ?>
              <?php if (!empty($f['core_modified'])): ?>
              <span class="badge" style="background:#bc8cff">CORE TAMPERED</span>
              <?php endif; ?>
              <span class="finding-line">Line <?= $f['line'] ?></span>
              <span class="finding-id"><?= htmlspecialchars($f['pattern']) ?></span>
            </div>
            <div class="finding-desc"><?= htmlspecialchars($f['desc']) ?></div>
            <?php if ($f['snippet']): ?><div class="snippet"><?= htmlspecialchars($f['snippet']) ?></div><?php endif; ?>
          </div>
          <?php endforeach; ?>
        </div>
      </div>
      <?php endforeach; ?>
    <?php endif; ?>
  </div>
  <?php endif; ?>

  <!-- ═══════════════════════════════════════════════════════════════
       TAB: MD5 Checksum
  ════════════════════════════════════════════════════════════════ -->
  <?php if ($checksumError): ?>
    <div class="error-box">✗ Checksum: <?= htmlspecialchars($checksumError) ?></div>
  <?php elseif ($checksumResult !== null): ?>
  <div class="tab-content <?= !$showTabs ? 'active' : '' ?>" id="tab-checksum">

    <div class="info-box" style="margin-bottom:1.25rem">
      WordPress detected:
      <span class="wp-ver-badge">v<?= htmlspecialchars($wpVersion) ?></span>
      <span class="wp-ver-badge" style="margin-left:.4rem"><?= htmlspecialchars($wpLocale) ?></span>
      — checksums fetched from api.wordpress.org
    </div>

    <?php if ($modifiedFiles === 0 && $extraFiles === 0 && $missingFiles === 0): ?>
      <div class="file-block"><div class="clean-box">
        <div class="icon">✅</div>
        <h3>All core files match official checksums</h3>
        <p>No modified, extra, or missing WordPress core files found.</p>
      </div></div>

    <?php else: ?>

      <!-- Modified core files -->
      <?php if ($modifiedFiles > 0): ?>
      <div class="cs-section" data-severity="CRITICAL">
        <h3><?= badge('CRITICAL') ?> Modified core files <span style="color:var(--muted);font-weight:400">(<?= $modifiedFiles ?>)</span></h3>
        <div class="file-block">
          <table class="cs-table">
            <thead><tr><th>File</th><th>Expected MD5</th><th>Actual MD5</th></tr></thead>
            <tbody>
            <?php foreach ($checksumResult['modified'] as $m): ?>
            <tr>
              <td><?= htmlspecialchars($m['path']) ?></td>
              <td class="md5-old"><?= $m['expected'] ?></td>
              <td class="md5-new"><?= $m['actual'] ?></td>
            </tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <p style="font-size:.78rem;color:var(--muted);margin-top:.4rem">
          ⚠ These WordPress core files differ from the official release. Could be injected malware or manual edits. Re-download core to restore.
        </p>
      </div>
      <?php endif; ?>

      <!-- Extra files in core dirs -->
      <?php if ($extraFiles > 0): ?>
      <div class="cs-section" data-severity="HIGH">
        <h3><?= badge('HIGH') ?> Unknown files in wp-admin / wp-includes <span style="color:var(--muted);font-weight:400">(<?= $extraFiles ?>)</span></h3>
        <div class="file-block">
          <table class="cs-table">
            <thead><tr><th>File (not in official WordPress release)</th></tr></thead>
            <tbody>
            <?php foreach ($checksumResult['extra'] as $ep): ?>
            <tr><td><?= htmlspecialchars($ep) ?></td></tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <p style="font-size:.78rem;color:var(--muted);margin-top:.4rem">
          ⚠ These files should not exist in wp-admin or wp-includes. Backdoors are commonly hidden here.
        </p>
      </div>
      <?php endif; ?>

      <!-- Missing core files (informational) -->
      <?php if ($missingFiles > 0): ?>
      <div class="cs-section" data-severity="LOW">
        <h3><span class="badge" style="background:var(--muted)">INFO</span> Missing core files <span style="color:var(--muted);font-weight:400">(<?= $missingFiles ?>)</span></h3>
        <div class="file-block">
          <table class="cs-table">
            <thead><tr><th>File (expected but not found)</th></tr></thead>
            <tbody>
            <?php
            $shown = 0;
            foreach ($checksumResult['missing'] as $mp):
              if ($shown++ > 40) { echo "<tr><td style='color:var(--muted)'>… and " . ($missingFiles - 40) . " more</td></tr>"; break; }
            ?>
            <tr><td><?= htmlspecialchars($mp) ?></td></tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <p style="font-size:.78rem;color:var(--muted);margin-top:.4rem">
          These files are in the official release but absent here — usually harmless (e.g. language files), but worth checking.
        </p>
      </div>
      <?php endif; ?>

    <?php endif; ?>
  </div>
  <?php endif; ?>

  <?php endif; // end if results ?>

</main>

<footer>
  WP Malware Scanner Pro — always review manually before deleting files. False positives are possible.<br>
  After a compromise: re-install WP core · change all passwords · check <code>wp-config.php</code> · audit DB.
</footer>

<script>
// ── Mode selector ──
function setMode(mode, btn) {
  document.querySelectorAll('.mode-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('modeInput').value = mode;
}

// ── Tab switch ──
function switchTab(tab, el) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
  el.classList.add('active');
  const tc = document.getElementById('tab-' + tab);
  if (tc) tc.classList.add('active');
}

// ── Toggle file block ──
function toggleBlock(id, header) {
  const el   = document.getElementById(id);
  const chev = document.getElementById('chev_' + id);
  const open = el.style.display === 'none';
  el.style.display = open ? 'block' : 'none';
  header.classList.toggle('open', open);
  chev.classList.toggle('open', open);
}

// ── Severity filter ──
function filterSev(sev, btn) {
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  
  // Filter pattern scanner file blocks
  document.querySelectorAll('#tab-pattern .file-block').forEach(block => {
    let hasVisibleFinding = false;
    block.querySelectorAll('.finding').forEach(finding => {
      const match = (sev === 'ALL' || finding.dataset.severity === sev);
      finding.style.display = match ? '' : 'none';
      if (match) hasVisibleFinding = true;
    });
    block.style.display = (sev === 'ALL' || hasVisibleFinding) ? '' : 'none';
  });
  
  // Filter checksum verification sections
  document.querySelectorAll('#tab-checksum .cs-section[data-severity]').forEach(b => {
    b.style.display = (sev === 'ALL' || b.dataset.severity === sev) ? '' : 'none';
  });
}

// ── Auto-expand critical ──
document.querySelectorAll('#tab-pattern .file-block[data-severity="CRITICAL"]').forEach(block => {
  const h = block.querySelector('.file-header');
  if (h) h.click();
});

// ── Scan loading state ──
document.getElementById('scanForm').addEventListener('submit', function() {
  const btn = document.getElementById('scanBtn');
  btn.textContent = 'Scanning…';
  btn.disabled = true;
});
</script>
</body>
</html>

