<?php
declare(strict_types=1);

/* ================= SETTINGS: change these ================= */
const ADMIN_USER     = 'palmgrove';
const ADMIN_PASS     = 'N0YmlUXwDdsZ8ZuMlZSu';
const MAX_UPLOAD_MB  = 8;          // largest photo accepted (also capped by the server's PHP upload limit)
const MAX_PIXELS     = 25000000;   // 25 MP: blocks "image bombs"
const IDLE_MINUTES   = 30;         // auto sign-out
const GOOD_MAX_PX    = 2000;       // advice: longest side of a web photo
const GOOD_MAX_KB    = 500;        // advice: file size of a web photo
/* ========================================================== */

date_default_timezone_set('America/Chicago'); // Plano, TX: times in the change log
define('SITE_ROOT', realpath(dirname(__DIR__)));
const DATA_DIR  = __DIR__ . '/.data';
const DATA_HEAD = "<?php http_response_code(404); exit; ?>\n"; // data files can never be read over the web
const IMG_TYPES = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp'];
const IMG_RE    = '/<img\b[^>]*?\ssrc="([^"]*)"[^>]*>/i';

final class UserError extends RuntimeException {}

/** Real upload limit in bytes: our setting, capped by the server's PHP limits. */
function ini_bytes(string $k): int {
    $v = trim((string)ini_get($k)); $n = (int)$v;
    if ($n <= 0) return PHP_INT_MAX; // 0 or -1 = no limit
    return match (strtolower(substr($v, -1))) { 'g' => $n << 30, 'm' => $n << 20, 'k' => $n << 10, default => $n };
}
define('UPLOAD_LIMIT', min(MAX_UPLOAD_MB * 1048576, ini_bytes('upload_max_filesize'), ini_bytes('post_max_size')));
define('UPLOAD_LIMIT_TXT', round(UPLOAD_LIMIT / 1048576, 1) . ' MB');

/* ---------- security headers ---------- */
ob_start(); // PHP warnings (e.g. an over-size POST) must not block headers or redirects
$nonce = base64_encode(random_bytes(16));
header("Content-Security-Policy: default-src 'none'; img-src 'self' blob: data:; style-src 'nonce-$nonce' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'nonce-$nonce' 'wasm-unsafe-eval'; frame-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: same-origin');
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');

/* ---------- session ---------- */
$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
session_name('pg_admin');
session_set_cookie_params(['lifetime' => 0, 'path' => rtrim(dirname($_SERVER['SCRIPT_NAME']), '/') . '/', 'secure' => $https, 'httponly' => true, 'samesite' => 'Strict']);
session_start();

if (!empty($_SESSION['user']) && time() - ($_SESSION['seen'] ?? 0) > IDLE_MINUTES * 60) {
    $_SESSION = [];
    session_regenerate_id(true);
    flash('err', 'You were signed out after ' . IDLE_MINUTES . ' minutes of inactivity.');
}
$_SESSION['seen'] = time();
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
$authed = !empty($_SESSION['user']);

/* ---------- helpers ---------- */
function h(?string $s): string { return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
// $focus: web path of a photo to highlight after the redirect (display only)
function flash(string $type, string $msg, string $focus = ''): void { $_SESSION['flash'] = [$type, $msg, $focus]; }
function clean_text(string $s): string { return trim(preg_replace('/\s+/u', ' ', html_entity_decode(strip_tags($s), ENT_QUOTES | ENT_HTML5, 'UTF-8'))); }
function web_path(string $rel): string { return '/' . implode('/', array_map('rawurlencode', explode('/', $rel))); }
function page_url(string $rel): string {
    if ($rel === 'index.html') return '/';
    return str_ends_with($rel, '/index.html') ? web_path(substr($rel, 0, -10)) : web_path($rel);
}
function redirect(string $page = ''): never {
    header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?') . ($page !== '' ? '?p=' . rawurlencode($page) : ''), true, 303);
    exit;
}

/* ---------- private data (log + login attempts) ---------- */
function data_dir(): string {
    if (!is_dir(DATA_DIR) && !@mkdir(DATA_DIR, 0755)) throw new UserError('Cannot create the admin/.data folder. Make the admin folder writable (755).');
    if (!is_file(DATA_DIR . '/.htaccess')) @file_put_contents(DATA_DIR . '/.htaccess', "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
    if (!is_file(DATA_DIR . '/index.html')) @file_put_contents(DATA_DIR . '/index.html', '');
    return DATA_DIR;
}
function store_read(string $name): array {
    $raw = @file_get_contents(data_dir() . "/$name.php");
    return $raw ? (json_decode(substr($raw, strlen(DATA_HEAD)), true) ?: []) : [];
}
function store_update(string $name, callable $fn): mixed {
    $path = data_dir() . "/$name.php";
    $fp = @fopen($path, 'c+');
    if (!$fp) throw new UserError('Cannot write to admin/.data. Check its permissions (755).');
    flock($fp, LOCK_EX);
    $raw  = stream_get_contents($fp);
    $data = $raw ? (json_decode(substr($raw, strlen(DATA_HEAD)), true) ?: []) : [];
    $ret  = $fn($data);
    ftruncate($fp, 0); rewind($fp);
    // JSON_HEX_TAG: no "<?" can ever appear after the guard line, so the file always parses and exits
    fwrite($fp, DATA_HEAD . json_encode($data, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_HEX_TAG));
    fflush($fp); flock($fp, LOCK_UN); fclose($fp);
    @chmod($path, 0644);
    return $ret;
}

/* ---------- site index: every <img> on every page ---------- */
function site_pages(): array {
    $it = new RecursiveIteratorIterator(new RecursiveCallbackFilterIterator(
        new RecursiveDirectoryIterator(SITE_ROOT, FilesystemIterator::SKIP_DOTS),
        fn(SplFileInfo $f) => $f->isDir()
            ? !in_array($f->getFilename()[0], ['.', '_'], true) && !in_array($f->getFilename(), ['admin', 'node_modules'], true)
            : str_ends_with(strtolower($f->getFilename()), '.html')
    ));
    $pages = [];
    foreach ($it as $f) $pages[] = str_replace('\\', '/', substr($f->getPathname(), strlen(SITE_ROOT) + 1));
    usort($pages, fn($a, $b) => [$a !== 'index.html', substr_count($a, '/'), $a] <=> [$b !== 'index.html', substr_count($b, '/'), $b]);
    return $pages;
}

function page_imgs(string $html): array {
    preg_match_all(IMG_RE, $html, $m, PREG_OFFSET_CAPTURE | PREG_SET_ORDER);
    return $m;
}

/** Resolve an <img src> to a file path relative to the site root, or null if external/missing. */
function resolve_src(string $page, string $src): ?string {
    $p = rawurldecode(html_entity_decode(preg_replace('/[?#].*$/s', '', $src), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
    if ($p === '' || preg_match('~^([a-z][a-z0-9+.-]*:|//)~i', $p)) return null;
    $dir  = dirname($page) === '.' ? '' : dirname($page) . '/';
    $real = realpath($p[0] === '/' ? SITE_ROOT . $p : SITE_ROOT . '/' . $dir . $p);
    if (!$real || !is_file($real) || !str_starts_with($real, SITE_ROOT . DIRECTORY_SEPARATOR)) return null;
    $rel = str_replace('\\', '/', substr($real, strlen(SITE_ROOT) + 1));
    return str_starts_with($rel, 'admin/') ? null : $rel;
}

/** Short sidebar name: the site's own menu/footer label ("Our Program"), else the title cut before ":" or "|". */
function short_name(string $rel, string $title, array $menuNames): string {
    $names = array_keys($menuNames[$rel] ?? []);
    if ($names) return $names[0];
    $t = trim(preg_replace('/\s*(:|\s[|–—·-])\s.*$/u', '', $title));
    return mb_strimwidth($t !== '' ? $t : $rel, 0, 42, '…');
}

/** Page a site link points to (e.g. "/Contact-Us/" -> "Contact-Us/index.html"), or null for external/missing. */
function link_target(string $page, string $href): ?string {
    $p = rawurldecode(html_entity_decode(preg_replace('/[?#].*$/s', '', $href), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
    if ($p === '' || preg_match('~^([a-z][a-z0-9+.-]*:|//)~i', $p)) return null;
    $dir  = dirname($page) === '.' ? '' : dirname($page) . '/';
    $path = $p[0] === '/' ? ltrim($p, '/') : $dir . $p;
    if ($path === '' || str_ends_with($path, '/')) $path .= 'index.html';
    elseif (!str_contains(basename($path), '.')) $path .= '/index.html';
    $real = realpath(SITE_ROOT . '/' . $path);
    if (!$real || !is_file($real) || !str_starts_with($real, SITE_ROOT . DIRECTORY_SEPARATOR)) return null;
    return str_replace('\\', '/', substr($real, strlen(SITE_ROOT) + 1));
}

function parse_page(string $rel, string $html): array {
    $title = preg_match('~<title[^>]*>(.*?)</title>~is', $html, $t) ? clean_text($t[1]) : $rel;
    preg_match_all('~<(/?)(section|header|footer|nav)\b([^>]*)>~i', $html, $tags, PREG_OFFSET_CAPTURE | PREG_SET_ORDER);
    $stack = []; $ti = 0; $slots = []; $seen = []; $labels = [];
    foreach (page_imgs($html) as $n => $m) {
        $off = $m[0][1];
        while ($ti < count($tags) && $tags[$ti][0][1] < $off) {
            $t = $tags[$ti++]; $name = strtolower($t[2][0]);
            if ($t[1][0] === '/') {
                for ($k = count($stack) - 1; $k >= 0; $k--) if ($stack[$k]['tag'] === $name) { array_splice($stack, $k); break; }
            } else {
                $stack[] = ['tag' => $name, 'off' => $t[0][1] + strlen($t[0][0]), 'attrs' => $t[3][0], 'ti' => $ti];
            }
        }
        $chrome = null; $sec = null;
        foreach ($stack as $s) {
            if ($s['tag'] === 'footer') $chrome = 'footer';
            elseif ($s['tag'] !== 'section') $chrome ??= 'header';
            else $sec = $s;
        }
        if ($chrome) {
            [$key, $label] = $chrome === 'footer' ? ['chrome-footer', 'Site footer'] : ['chrome-header', 'Site header & menu'];
        } elseif ($sec) {
            $key = 's' . $sec['off'];
            if (!isset($labels[$key])) {
                $limit = $tags[$sec['ti']][0][1] ?? strlen($html);
                $label = '';
                if (preg_match('~<h[1-3]\b[^>]*>(.*?)</h[1-3]>~is', $html, $hm, PREG_OFFSET_CAPTURE, $sec['off']) && $hm[0][1] < $limit) $label = clean_text($hm[1][0]);
                if ($label === '' && preg_match('~class="([^"]+)"~', $sec['attrs'], $cm)) $label = ucfirst(str_replace(['-', '_'], ' ', explode(' ', trim($cm[1]))[0])) . ' section';
                $labels[$key] = mb_strimwidth($label ?: 'Untitled section', 0, 80, '…');
            }
            $label = $labels[$key];
        } else {
            [$key, $label] = ['body', 'Main page area'];
        }
        $raw  = $m[1][0];
        $k    = $seen[$raw] = ($seen[$raw] ?? -1) + 1;
        $site = $chrome !== null && str_starts_with($raw, '/');
        $slots[] = [
            'id'      => substr(sha1($site ? "site|$raw" : "$rel|$n|$raw"), 0, 16),
            'page'    => $rel, 'n' => $n, 'k' => $k, 'src' => $raw,
            'alt'     => preg_match('/\salt="([^"]*)"/i', $m[0][0], $am) ? html_entity_decode($am[1], ENT_QUOTES | ENT_HTML5, 'UTF-8') : '',
            'file'    => resolve_src($rel, $raw),
            'sec'     => $key, 'section' => $label, 'site' => $site,
        ];
    }
    // names this site's menu and footer use for other pages ("Our Program", "Contact Us"...), for the sidebar search
    $links = [];
    preg_match_all('~<(nav|header|footer)\b.*?</\1>~is', $html, $blocks);
    foreach ($blocks[0] as $blk) {
        preg_match_all('~<a\b[^>]*\shref="([^"]*)"[^>]*>(.*?)</a>~is', $blk, $am, PREG_SET_ORDER);
        foreach ($am as $a) {
            $txt = clean_text($a[2]);
            if ($txt !== '' && mb_strlen($txt) <= 40 && ($to = link_target($rel, $a[1]))) $links[$to][$txt] = true;
        }
    }
    return ['title' => $title, 'slots' => $slots, 'links' => $links];
}

function site_index(): array {
    $idx = [];
    foreach (site_pages() as $rel) {
        $html = @file_get_contents(SITE_ROOT . '/' . $rel);
        if ($html !== false) $idx[$rel] = parse_page($rel, $html);
    }
    return $idx;
}

/** Id meaning "every spot on the site that shows this file". */
function file_id(string $file): string { return 'f' . substr(sha1("file|$file"), 0, 15); }

/** All spots that one id stands for: one spot, every header/footer copy, or (file id) every use of a file. */
function slot_targets(array $idx, string $id): array {
    $out = [];
    foreach ($idx as $p) foreach ($p['slots'] as $s) {
        if ($s['id'] === $id || ($s['file'] && file_id($s['file']) === $id)) $out[] = $s;
    }
    return $out;
}

/** Same src, new file name: keeps the folder part (absolute or relative) so it still points next to the old file. */
function swap_name(string $src, string $name): string {
    $base = preg_replace('/[?#].*$/s', '', $src);
    $cut  = strrpos($base, '/');
    return ($cut === false ? '' : substr($base, 0, $cut + 1)) . $name;
}

/** Pages a list of spots appears on, ignoring templates such as nav-foot.html. */
function real_pages(array $spots): array {
    $pages = [];
    foreach ($spots as $s) if (str_ends_with($s['page'], 'index.html')) $pages[$s['page']] = true;
    return array_keys($pages);
}

/* ---------- upload validation (trust boundary) ---------- */
function validate_upload(mixed $f): array {
    if (!is_array($f) || !isset($f['error']) || is_array($f['error'])) throw new UserError('Choose one photo to upload.');
    switch ($f['error']) {
        case UPLOAD_ERR_OK: break;
        case UPLOAD_ERR_NO_FILE: throw new UserError('Choose a photo first.');
        case UPLOAD_ERR_INI_SIZE: case UPLOAD_ERR_FORM_SIZE: throw new UserError('That photo is too large. The limit is ' . UPLOAD_LIMIT_TXT . '.');
        default: throw new UserError('The upload failed. Please try again.');
    }
    if ($f['size'] <= 0 || $f['size'] > UPLOAD_LIMIT) throw new UserError('That photo is too large. The limit is ' . UPLOAD_LIMIT_TXT . '.');
    if (!is_uploaded_file($f['tmp_name'])) throw new UserError('The upload failed. Please try again.');

    $ext = strtolower(pathinfo((string)$f['name'], PATHINFO_EXTENSION));
    if (in_array($ext, ['heic', 'heif'], true)) throw new UserError('iPhone HEIC photos are converted by this page before upload. Turn JavaScript on, or export the photo as JPG.');
    if (!in_array($ext, ['jpg', 'jpeg', 'png', 'webp'], true)) throw new UserError('Only JPG, PNG or WebP photos are allowed.');
    if (!class_exists('finfo')) throw new UserError('This server is missing the PHP "fileinfo" extension, so uploads are switched off. Ask your host to enable it.');
    $mime = (new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']);
    if (!isset(IMG_TYPES[$mime])) throw new UserError('That file is not a real JPG, PNG or WebP image.');
    if (IMG_TYPES[$mime] !== ($ext === 'jpeg' ? 'jpg' : $ext)) throw new UserError('The file name says .' . $ext . ' but the file is actually ' . IMG_TYPES[$mime] . '. Please export it again.');
    $info = @getimagesize($f['tmp_name']);
    if (!$info || $info['mime'] !== $mime) throw new UserError('That file is not a valid image.');
    [$w, $hgt] = $info;
    if ($w < 50 || $hgt < 50) throw new UserError('That photo is too small (under 50 px).');
    if ($w * $hgt > MAX_PIXELS) throw new UserError('That photo has too many pixels (' . $w . '×' . $hgt . '). Resize it to under ' . round(MAX_PIXELS / 1e6) . ' megapixels.');
    return ['tmp' => $f['tmp_name'], 'mime' => $mime, 'ext' => IMG_TYPES[$mime]];
}

/** Decode and re-encode with GD: strips metadata and anything hidden inside the file.
 *  Also shrinks to GOOD_MAX_PX and, with $toJpg, converts to JPG (transparency becomes white). */
function reencode(string $tmp, string $mime, string $dest, bool $toJpg = false, int $quality = 82): void {
    if (!extension_loaded('gd')) throw new UserError('This server is missing the PHP "GD" extension, so uploads are switched off. Ask your host to enable it.');
    if ($mime === 'image/webp' && !function_exists('imagewebp')) throw new UserError('This server cannot process WebP. Upload a JPG or PNG instead.');
    @ini_set('memory_limit', '512M');
    // decoding needs ~5 bytes/pixel, twice over when rotating: refuse early instead of a blank 500 error
    $limit = ini_bytes('memory_limit');
    [$w, $hgt] = getimagesize($tmp);
    if ($limit !== PHP_INT_MAX && $w * $hgt * 10 > $limit - memory_get_usage()) {
        throw new UserError('That photo is too big for this server to process (' . $w . '×' . $hgt . '). Resize it to about 3000 px wide and try again.');
    }
    $im = match ($mime) {
        'image/jpeg' => @imagecreatefromjpeg($tmp),
        'image/png'  => @imagecreatefrompng($tmp),
        'image/webp' => @imagecreatefromwebp($tmp),
    };
    if (!$im) throw new UserError('That image could not be read. Try exporting it again.');
    if ($mime === 'image/jpeg' && function_exists('exif_read_data')) {
        $o  = (int)((@exif_read_data($tmp) ?: [])['Orientation'] ?? 1);
        $im = match ($o) { 3 => imagerotate($im, 180, 0), 6 => imagerotate($im, -90, 0), 8 => imagerotate($im, 90, 0), default => $im };
    }
    $w = imagesx($im); $hgt = imagesy($im);
    if (max($w, $hgt) > GOOD_MAX_PX) { // safety net: the browser normally shrinks it already
        $k = GOOD_MAX_PX / max($w, $hgt);
        imagealphablending($im, false); imagesavealpha($im, true);
        $im = imagescale($im, max(1, (int)round($w * $k)), max(1, (int)round($hgt * $k)), IMG_BICUBIC);
        $w = imagesx($im); $hgt = imagesy($im);
    }
    $quality = max(40, min(95, $quality));
    if ($toJpg || $mime === 'image/jpeg') {
        if ($mime !== 'image/jpeg') { // flatten transparency onto white
            $bg = imagecreatetruecolor($w, $hgt);
            imagefill($bg, 0, 0, imagecolorallocate($bg, 255, 255, 255));
            imagecopy($bg, $im, 0, 0, 0, 0, $w, $hgt);
            $im = $bg;
        }
        imageinterlace($im, true); $ok = imagejpeg($im, $dest, $quality);
    }
    elseif ($mime === 'image/png') { imagealphablending($im, false); imagesavealpha($im, true); $ok = imagepng($im, $dest, 6); }
    else { imagealphablending($im, false); imagesavealpha($im, true); $ok = imagewebp($im, $dest, $quality); }
    if (!$ok || !is_file($dest)) { @unlink($dest); throw new UserError('Could not save the photo. Check that the image folder is writable.'); }
    @chmod($dest, 0644); // readable by the web server: avoids 403s
}

/** Swap src values at exact spots (each target: page, n, from, to); verifies every page first, then writes in place (keeps owner and permissions). */
function rewrite_pages(array $targets): void {
    $byPage = [];
    foreach ($targets as $t) $byPage[$t['page']][$t['n']] = [$t['from'], $t['to']];
    $open = [];
    try {
        foreach ($byPage as $page => $ns) {
            $fp = @fopen(SITE_ROOT . '/' . $page, 'r+');
            if (!$fp) throw new UserError("Cannot edit $page. Its permissions should be 644 and it must be owned by your hosting account.");
            $open[$page] = [$fp, '', ''];
            flock($fp, LOCK_EX);
            $html = $open[$page][2] = stream_get_contents($fp);
            $imgs = page_imgs($html);
            krsort($ns); // back to front so earlier offsets stay valid
            foreach ($ns as $n => [$from, $to]) {
                if (($imgs[$n][1][0] ?? null) !== $from) throw new UserError("$page was changed since this screen was loaded. Reload and try again.");
                $html = substr_replace($html, $to, $imgs[$n][1][1], strlen($from));
            }
            $open[$page][1] = $html;
        }
        $put = fn($fp, string $s) => ftruncate($fp, 0) && rewind($fp) && fwrite($fp, $s) === strlen($s) && fflush($fp);
        $done = [];
        foreach ($open as $page => [$fp, $html]) {
            if (!$put($fp, $html)) { // disk full or similar: put every touched page back as it was
                foreach ([...$done, $page] as $p) $put($open[$p][0], $open[$p][2]);
                throw new UserError("Could not save $page (is the disk full?). Nothing was changed.");
            }
            $done[] = $page;
        }
    } finally {
        foreach ($open as [$fp]) { flock($fp, LOCK_UN); fclose($fp); }
    }
}

/* ---------- POST actions ---------- */
// Over PHP's post_max_size the whole body is dropped: say so on this same page (no redirect needed).
$tooBig = $_SERVER['REQUEST_METHOD'] === 'POST' && empty($_POST) && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0;
if ($tooBig) flash('err', 'That photo is larger than this server accepts. Use a file under ' . UPLOAD_LIMIT_TXT . '.');

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$tooBig) {
    $back = is_string($_POST['p'] ?? null) ? $_POST['p'] : '';
    if (!hash_equals($_SESSION['csrf'], (string)($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        exit('Your session expired. Go back and reload the page.');
    }
    $action = (string)($_POST['action'] ?? '');
    try {
        if ($action === 'login') {
            $ip  = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
            $now = time();
            $match = hash_equals(ADMIN_USER, (string)($_POST['user'] ?? '')) & hash_equals(ADMIN_PASS, (string)($_POST['pass'] ?? ''));
            // check the lock and record the attempt under one file lock, so parallel requests can't slip past the limit
            [$ok, $wait] = store_update('attempts', function (array &$d) use ($ip, $now, $match) {
                $d = array_filter($d, fn($a) => ($a['until'] ?? 0) > $now || ($a['last'] ?? 0) > $now - 86400);
                if (($d[$ip]['until'] ?? 0) > $now) return [false, $d[$ip]['until'] - $now];
                if ($match) { unset($d[$ip]); return [true, 0]; }
                $n = ($d[$ip]['n'] ?? 0) + 1;
                $d[$ip] = $n >= 5 ? ['n' => 0, 'until' => $now + 900, 'last' => $now] : ['n' => $n, 'until' => 0, 'last' => $now];
                return [false, 0];
            });
            if ($wait > 0) throw new UserError('Too many wrong attempts. Try again in ' . ceil($wait / 60) . ' minutes.');
            if (!$ok) { usleep(400000); throw new UserError('Wrong username or password.'); }
            session_regenerate_id(true);
            $_SESSION['user'] = ADMIN_USER;
            $_SESSION['csrf'] = bin2hex(random_bytes(32));
            redirect();
        }
        if (!$authed) redirect();

        if ($action === 'logout') {
            $_SESSION = [];
            session_destroy();
            redirect();
        }

        if ($action === 'replace') {
            $idx     = site_index();
            $targets = slot_targets($idx, (string)($_POST['slot'] ?? ''));
            if (!$targets) throw new UserError('That photo spot no longer exists. Reload the page.');
            $slot = $targets[0];
            if (!$slot['file']) throw new UserError('This photo is not stored on this website, so it cannot be replaced here.');
            $up = validate_upload($_FILES['photo'] ?? null);

            $dirRel = dirname($slot['file']) === '.' ? '' : dirname($slot['file']) . '/';
            if (!is_writable(SITE_ROOT . '/' . $dirRel)) throw new UserError('The folder /' . $dirRel . ' is not writable by the server (needs 755).');
            $stem = trim(preg_replace('/[^a-z0-9_-]+/', '-', strtolower(pathinfo($slot['file'], PATHINFO_FILENAME))), '-');
            $stem = substr(preg_replace('/-[0-9a-f]{8}$/', '', $stem), 0, 40) ?: 'photo';
            $toJpg   = ($_POST['jpg'] ?? '') === '1';
            $q       = $_POST['quality'] ?? '';
            $quality = is_string($q) && ctype_digit($q) ? (int)$q : 82; // reencode() clamps it to 40-95
            $name = $stem . '-' . bin2hex(random_bytes(4)) . '.' . ($toJpg ? 'jpg' : $up['ext']);
            reencode($up['tmp'], $up['mime'], SITE_ROOT . '/' . $dirRel . $name, $toJpg, $quality);
            clearstatcache();
            $saved = round(filesize(SITE_ROOT . '/' . $dirRel . $name) / 1024) . ' KB ' . strtoupper(pathinfo($name, PATHINFO_EXTENSION));

            $spots = array_map(fn($t) => ['page' => $t['page'], 'n' => $t['n'], 'from' => $t['src'], 'to' => swap_name($t['src'], $name)], $targets);
            try {
                rewrite_pages($spots);
            } catch (Throwable $e) {
                @unlink(SITE_ROOT . '/' . $dirRel . $name);
                throw $e;
            }
            $pageCount = count(real_pages($targets));
            $everywhere = file_id($slot['file']) === (string)$_POST['slot']; // spot ids are hex and may start with "f" too
            store_update('changes', function (array &$d) use ($slot, $spots, $pageCount, $everywhere, $dirRel, $name) {
                array_unshift($d, [
                    'id' => bin2hex(random_bytes(6)), 'time' => time(),
                    'page' => $pageCount > 1 ? "$pageCount pages" : $slot['page'],
                    'section' => $everywhere ? 'Shared image, every use' : $slot['section'],
                    'targets' => $spots, 'oldFile' => $slot['file'], 'newFile' => $dirRel . $name, 'reverted' => false,
                ]);
                $d = array_slice($d, 0, 300);
            });
            flash('ok', 'Photo replaced (' . $saved . ')' . (count($targets) > 1 ? ' on ' . count($targets) . ' spots' . ($pageCount > 1 ? " across $pageCount pages" : '') : '') . '. It is live now.', web_path($dirRel . $name));
            redirect($back);
        }

        if ($action === 'revert') {
            $id = (string)($_POST['change'] ?? '');
            $entry = null;
            foreach (store_read('changes') as $c) if ($c['id'] === $id) $entry = $c;
            if (!$entry || $entry['reverted']) throw new UserError('That change was already undone.');
            try {
                rewrite_pages(array_map(fn($t) => ['page' => $t['page'], 'n' => $t['n'], 'from' => $t['to'] ?? $entry['to'], 'to' => $t['from'] ?? $entry['from']], $entry['targets']));
            } catch (UserError $e) {
                throw str_contains($e->getMessage(), 'was changed since')
                    ? new UserError('This spot was changed again later. Undo the newer change first.') : $e;
            }
            store_update('changes', function (array &$d) use ($id) {
                foreach ($d as &$c) if ($c['id'] === $id) $c['reverted'] = true;
            });
            flash('ok', 'Change undone. The previous photo is back.', web_path($entry['oldFile']));
            redirect($back);
        }
        throw new UserError('Unknown action.');
    } catch (UserError $e) {
        flash('err', $e->getMessage());
    } catch (Throwable $e) {
        error_log('[photo admin] ' . $e);
        flash('err', 'The server hit an unexpected error, so nothing was changed. Try once more; if it happens again, check the PHP error log in cPanel.');
    }
    redirect($back);
}

/* ---------- view data ---------- */
$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

if ($authed) {
    $idx = site_index();
    $p   = $_GET['p'] ?? '';
    $cur = is_string($p) && ($p === '@shared' || isset($idx[$p])) ? $p : (array_key_first($idx) ?? '');
    // files used on more than one page (logos, reused photos)
    $shared = [];
    foreach ($idx as $pg) foreach ($pg['slots'] as $s) if ($s['file']) $shared[$s['file']][] = $s;
    $shared = array_filter($shared, fn($spots) => count(real_pages($spots)) > 1);
    uasort($shared, fn($a, $b) => count(real_pages($b)) <=> count(real_pages($a)));
    $menuNames = [];
    foreach ($idx as $pg) foreach ($pg['links'] as $to => $names) $menuNames[$to] = ($menuNames[$to] ?? []) + $names;
    $uses = [];
    foreach ($idx as $p) foreach ($p['slots'] as $s) if ($s['file']) $uses[$s['file']][$s['id']] = true;
    $groups = [];
    foreach ($idx[$cur]['slots'] ?? [] as $s) {
        $groups[$s['sec']]['label'] = $s['section'];
        $groups[$s['sec']]['slots'][$s['id']] = $s; // site-wide copies collapse into one
    }
    $changes = store_read('changes');
    $live    = array_values(array_filter($changes, fn($c) => !$c['reverted']));
    $changedPages = []; $newFiles = [];
    foreach ($live as $c) { foreach ($c['targets'] as $t) $changedPages[$t['page']] = true; $newFiles[$c['newFile']] = true; }
    $canUpload = extension_loaded('gd') && class_exists('finfo');
}
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Photo manager · Palm Grove</title>
<link rel="icon" href="/img/logo/pglogo.png">
<script nonce="<?= h($nonce) ?>">document.documentElement.classList.add('js')</script>
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Nunito:wght@400;600;700;800;900&display=swap">
<style nonce="<?= h($nonce) ?>">
:root{--amber:#f0a030;--amber-hover:#d48a1a;--amber-light:#fdf3e0;--amber-deep:#8a5208;--bg:#faf8f5;--border:#eee8e0;--dark:#2d2d42;--text:#4a4a5a;--muted:#6a6a7a;--white:#fff;--ok:#2f7d4f;--err:#b3261e;--r:12px;--ease:cubic-bezier(.2,.7,.2,1);--top:61px;accent-color:var(--amber);caret-color:var(--amber-hover)}
@property --mix{syntax:'<percentage>';inherits:true;initial-value:50%}
@view-transition{navigation:auto}
*{box-sizing:border-box}
[hidden]{display:none!important}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%;touch-action:manipulation;-webkit-tap-highlight-color:transparent;scrollbar-width:thin;scrollbar-color:#d9cfc2 transparent;scroll-padding-top:calc(var(--top) + 70px)}
body{margin:0;font:16px/1.55 Nunito,system-ui,sans-serif;color:var(--text);background:var(--bg)}
::selection{background:var(--amber);color:var(--dark)}
h1,h2,h3{color:var(--dark);line-height:1.2;margin:0}
a{color:var(--dark)}
:focus-visible{outline:3px solid var(--dark);outline-offset:2px}
button,.btn{font:inherit;font-weight:700;cursor:pointer;border-radius:999px;min-height:44px;padding:0 20px;border:2px solid transparent;display:inline-flex;align-items:center;justify-content:center;gap:8px;text-decoration:none;position:relative;transition:background-color .15s,border-color .15s,color .15s,transform .12s var(--ease)}
button:active,.btn:active{transform:scale(.97)}
.btn-primary{background:var(--amber);color:var(--dark)}
.btn-primary:disabled{opacity:.5;cursor:not-allowed;transform:none}
.btn-ghost{background:transparent;color:var(--dark);border-color:var(--border)}
.btn-link{background:none;border:0;padding:0 4px;min-height:44px;color:var(--dark);text-decoration:underline;text-decoration-color:#d9cfc2;text-underline-offset:4px;text-decoration-thickness:2px;transition:text-decoration-color .15s,transform .12s var(--ease)}
input[type=text],input[type=password],input[type=search]{font:inherit;width:100%;min-height:44px;padding:8px 14px;border:2px solid var(--border);border-radius:var(--r);background:var(--white);color:var(--dark);transition:border-color .15s}
input:focus{border-color:var(--amber);outline:none}
input[type=text]:focus-visible,input[type=password]:focus-visible,input[type=search]:focus-visible{box-shadow:0 0 0 3px var(--amber-light)}
label{font-weight:700;color:var(--dark);display:block;margin:0 0 6px}
kbd{font:700 .75rem/1 ui-monospace,monospace;border:1px solid #d9cfc2;border-bottom-width:2px;border-radius:5px;padding:2px 6px;color:var(--muted);background:var(--white)}
.note{padding:12px 16px;border-radius:var(--r);margin:0 0 20px;font-weight:600;animation:drop .35s var(--ease) both}
.note-ok{background:#e6f3eb;color:var(--ok)}
.note-err{background:#fbe9e7;color:var(--err)}

/* login: a palm grove morning on one half, the form on the other; the scene plays once on load */
.login{min-height:100vh;min-height:100dvh;display:grid;grid-template-columns:1fr 1fr;background:var(--bg)}
.scene{position:relative;margin:0;overflow:hidden;background:#f9cf92;border-radius:0 28px 28px 0}
.scene svg{position:absolute;inset:0;width:100%;height:100%;display:block}
.scene figcaption{position:absolute;left:40px;right:40px;bottom:36px;color:#fff;font-weight:700;animation:rise .6s var(--ease) .7s both}
.scene figcaption b{display:block;max-width:14em;font-size:clamp(1.5rem,2.6vw,2.25rem);font-weight:900;line-height:1.15;margin-bottom:4px}
.scene .sun{animation:sunup 1.2s var(--ease) both}
.scene .cloud{animation:drift 1.4s var(--ease) both}
.scene .hill{animation:hillup .9s var(--ease) both}
.scene .h2{animation-delay:.08s}.scene .h3{animation-delay:.16s}
.scene .palm{transform-box:fill-box;transform-origin:50% 100%;animation:grow .9s var(--ease) .25s both}
.scene .palm:nth-of-type(2n){animation-delay:.35s}
.panel{display:grid;place-items:center;padding:48px 24px}
.login form{width:100%;max-width:360px}
.login form>*{animation:rise .45s var(--ease) both}
.login form>:nth-child(2){animation-delay:.05s}.login form>:nth-child(3){animation-delay:.1s}.login form>:nth-child(n+4){animation-delay:.15s}
.login form.shake{animation:shake .35s ease-in-out}
.login img{height:56px;display:block;margin:0 0 32px}
.login h1{font-size:2rem;font-weight:900;margin-bottom:6px}
.login p{margin:0 0 28px;color:var(--muted)}
.login .field{margin-bottom:16px}
.login button{width:100%;margin-top:8px}
@media (max-height:520px) and (orientation:landscape){
  .login{grid-template-columns:2fr 3fr}
  .login img,.login p{display:none}
  .panel{padding:20px 24px}
  .login h1{font-size:1.4rem;margin-bottom:12px}
  .login .field{margin-bottom:10px}
  .scene figcaption{left:20px;right:20px;bottom:16px;font-size:.85rem}
  .scene figcaption b{font-size:1.2rem}
}
@media (max-width:820px) and (min-height:521px),(max-width:820px) and (orientation:portrait){
  .login{grid-template-columns:minmax(0,1fr);grid-template-rows:34vh auto}
  .scene{border-radius:0 0 24px 24px}
  .scene figcaption{left:16px;right:16px;bottom:14px;font-size:.9rem}
  .scene figcaption b{font-size:1.3rem}
  .panel{place-items:start center;padding:28px 16px 40px}
  .login img{display:none}
  .scene{min-height:200px}
  .login h1{font-size:1.6rem}
}

/* app */
.top{display:flex;align-items:center;gap:16px;padding:10px 24px;background:var(--white);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:6;height:var(--top)}
.top img{height:40px}
.top h1{font-size:1.1rem;font-weight:800;margin-right:auto}
.count{background:var(--dark);color:var(--white);border-radius:999px;font-size:.8rem;padding:1px 8px;display:inline-block}
.count.bump{animation:bump .5s var(--ease) .2s both}
.app{display:grid;min-height:calc(100vh - var(--top))}
.side{background:var(--white);border-right:1px solid var(--border);padding:20px 16px;position:sticky;top:var(--top);height:calc(100vh - var(--top));overflow:auto}
.side .find{display:flex;justify-content:space-between;align-items:center}
.side ol{list-style:none;margin:14px 0 0;padding:0}
.side a{display:flex;justify-content:space-between;gap:10px;padding:10px 12px;border-radius:10px;text-decoration:none;color:var(--text);font-size:.92rem;position:relative;transition:background-color .15s,color .15s}
.side a::before{content:'';position:absolute;left:0;top:10px;bottom:10px;width:3px;border-radius:3px;background:var(--amber);transform:scaleY(0);transition:transform .2s var(--ease)}
.side a span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.side a small{color:var(--muted);flex:none;font-variant-numeric:tabular-nums}
#pages a[aria-current]{background:var(--amber-light);color:var(--dark);font-weight:800;view-transition-name:active-page}
#pages a[aria-current]::before{transform:none}
.side mark{background:none;color:var(--amber-deep);font-weight:900;text-decoration:underline 2px var(--amber);text-underline-offset:3px}
.side .none{padding:12px;color:var(--muted);font-size:.9rem}
.side-note{font-size:.85rem;color:var(--muted);margin:16px 12px 0}
.side .side-note a{display:inline;padding:0 2px;border-radius:4px;color:var(--dark);font-weight:700;font-size:inherit;text-decoration:underline;text-underline-offset:3px}
.side .side-note a::before{content:none}
.side .side-note a[aria-current]{background:var(--amber-light)}
.side .group{font-size:.85rem;font-weight:800;color:var(--dark);padding:18px 12px 4px}
main{padding:28px 32px 64px;min-width:0;view-transition-name:main}
.page-head{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:12px;margin:0 0 20px;padding:24px 28px;border-radius:20px;background:var(--amber-light);position:relative;overflow:hidden}
.page-head::after{content:'';position:absolute;right:-60px;top:-60px;width:220px;height:220px;border-radius:50%;background:repeating-radial-gradient(circle,transparent 0 22px,rgba(240,160,48,.18) 22px 24px);pointer-events:none}
.page-head>*{position:relative;z-index:1}
.page-head h2{font-size:clamp(1.5rem,1.1rem + 1.4vw,2.05rem);font-weight:900;letter-spacing:-.01em}
.page-head p{margin:6px 0 0;color:var(--text)}
.page-head p a{font-weight:700;text-underline-offset:3px}
/* section jump bar */
.jump{position:sticky;top:var(--top);z-index:4;display:flex;gap:8px;overflow-x:auto;scrollbar-width:none;margin:0 -32px 8px;padding:10px 32px;background:var(--bg);border-bottom:1px solid transparent;transition:border-color .2s}
.jump.stuck{border-bottom-color:var(--border)}
.jump a{flex:none;display:inline-flex;align-items:center;gap:6px;min-height:36px;padding:0 14px;border-radius:999px;text-decoration:none;font-size:.88rem;font-weight:700;color:var(--text);background:var(--white);border:1px solid var(--border);transition:background-color .2s,color .2s,border-color .2s}
.jump a small{color:var(--muted);font-weight:700;transition:color .2s}
.jump a[aria-current]{background:var(--dark);border-color:var(--dark);color:var(--white)}
.jump a[aria-current] small{color:var(--amber)}
.section{margin-top:36px;padding-top:24px;border-top:1px solid var(--border)}
.section:first-of-type{border-top:0;padding-top:8px;margin-top:0}
.section h3{font-size:1.25rem;font-weight:800;margin-bottom:16px;display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 10px}
.section h3 .n{font-size:.88rem;font-weight:700;color:var(--muted)}
.site-flag{display:inline-block;background:var(--amber-light);color:var(--dark);font-weight:700;font-size:.85rem;padding:4px 10px;border-radius:6px;margin:0 0 16px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:32px 24px}
.grid-wide{grid-template-columns:repeat(auto-fill,minmax(min(340px,100%),1fr))}
.photo{margin:0;scroll-margin-top:calc(var(--top) + 70px)}
.frame{border-radius:var(--r);overflow:hidden;aspect-ratio:4/3;background:repeating-conic-gradient(#f1ebe3 0 25%,#fff 0 50%) 0 0/16px 16px;transition:box-shadow .3s var(--ease)}
.frame img{width:100%;height:100%;object-fit:cover;display:block;transition:transform .4s var(--ease),filter .6s ease,opacity .6s ease}
/* photos "develop" when they arrive (only with JS, so they never get stuck blurred) */
.js .frame img:not(.in){filter:blur(8px) sepia(.5) saturate(.6);opacity:.55;transform:scale(1.06)}
.frame.missing{display:grid;place-items:center;color:var(--muted);font-size:.9rem;background:var(--bg);border:2px dashed var(--border)}
.photo.just .frame,.photo:target .frame{animation:ring 1.8s var(--ease) .15s 1 both}
.photo .name{font-weight:800;color:var(--dark);margin:12px 0 0;word-break:break-all;font-size:.95rem}
.photo .name span{background:linear-gradient(var(--amber),var(--amber)) 0 100%/0 2px no-repeat;transition:background-size .3s var(--ease)}
.photo .meta{color:var(--muted);font-size:.85rem;margin:2px 0 0;font-variant-numeric:tabular-nums}
.photo .alt{font-size:.88rem;margin:6px 0 0;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.photo .uses{font-size:.85rem;color:var(--dark);margin:6px 0 0}
.photo .actions{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:center;margin-top:8px}
.photo .actions .btn-primary{min-height:40px;padding:0 16px}
.empty{padding:48px 0;color:var(--muted)}
.where{font-size:.85rem;margin:6px 0 0}
.where summary{cursor:pointer;font-weight:700;color:var(--dark);min-height:32px;display:flex;align-items:center;gap:6px;list-style:none}
.where summary::-webkit-details-marker{display:none}
.where summary::before{content:'';width:7px;height:7px;border:solid var(--dark);border-width:0 2px 2px 0;transform:rotate(-45deg);transition:transform .2s var(--ease)}
.where[open] summary::before{transform:rotate(45deg)}
.where ul{margin:4px 0 0;padding-left:18px;max-height:180px;overflow:auto}
.uses a{color:var(--dark);font-weight:700}

/* dialogs: scale in, fade out */
dialog{overscroll-behavior:contain;border:0;border-radius:20px;padding:0;max-width:min(960px,calc(100vw - 32px));width:100%;color:var(--text);box-shadow:0 30px 80px -30px rgba(45,45,66,.5);opacity:0;transform:translateY(14px) scale(.97);transition:opacity .2s ease,transform .25s var(--ease),overlay .25s allow-discrete,display .25s allow-discrete}
dialog[open]{opacity:1;transform:none}
@starting-style{dialog[open]{opacity:0;transform:translateY(14px) scale(.97)}}
dialog::backdrop{background:rgba(45,45,66,0);transition:background-color .25s,overlay .25s allow-discrete,display .25s allow-discrete}
dialog[open]::backdrop{background:rgba(45,45,66,.55)}
@starting-style{dialog[open]::backdrop{background:rgba(45,45,66,0)}}
.dlg-head{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:16px 24px;border-bottom:1px solid var(--border)}
.dlg-head h3{font-size:1.15rem;font-weight:800;overflow-wrap:anywhere}
.dlg-body{padding:24px}
#viewer{max-width:min(1280px,calc(100vw - 32px))}
#viewer iframe{width:100%;height:72vh;border:0;display:block;background:var(--bg)}
#viewer .dlg-body{padding:12px 24px}
/* before/after wipe: the new photo sits over the current one, a native range input moves the cut */
.dlg-head h3{margin-right:auto}
.now{display:flex;align-items:center;gap:10px;margin:0;min-width:0}
.now img{width:64px;height:48px;object-fit:cover;border-radius:10px;background:var(--bg);box-shadow:0 0 0 1px var(--border);flex:none}
.now figcaption{display:grid;font-size:.78rem;line-height:1.35;color:var(--muted);font-variant-numeric:tabular-nums}
.now .lbl{font-weight:800;color:var(--dark)}
.now a{color:var(--dark);font-weight:700;text-underline-offset:2px}
.compare{margin:16px 0}
.stage{position:relative;aspect-ratio:16/9;border-radius:var(--r);overflow:hidden;background:var(--bg)}
.stage img{position:absolute;inset:0;width:100%;height:100%;object-fit:contain;transition:transform .35s var(--ease)}
.stage.zoom img{transform:scale(2.5)}
/* checkerboard only behind images that have transparent areas */
.stage.alpha #r-new,.stage.alpha #r-orig{background:repeating-conic-gradient(#f1ebe3 0 25%,#fff 0 50%) 0 0/16px 16px}
#r-new{clip-path:inset(0 0 0 var(--mix));opacity:0;transition:opacity .3s,transform .35s var(--ease)}
.stage-bar{display:flex;flex-wrap:wrap;justify-content:flex-end;align-items:center;gap:4px 16px;margin-top:6px}
.stage-bar .dims{margin:0}
.stage.has-new #r-new{opacity:1}
.stage.anim{transition:--mix .7s var(--ease)}
.stage .cut{position:absolute;top:0;bottom:0;left:var(--mix);width:3px;margin-left:-1.5px;background:var(--white);box-shadow:0 0 0 1px rgba(45,45,66,.25);display:none;pointer-events:none}
.stage .cut::after{content:'';position:absolute;top:50%;left:50%;width:36px;height:36px;margin:-18px 0 0 -18px;border-radius:50%;background:var(--white) linear-gradient(90deg,transparent 11px,var(--dark) 11px 13px,transparent 13px 23px,var(--dark) 23px 25px,transparent 25px) center/100% 12px no-repeat;box-shadow:0 4px 14px -4px rgba(45,45,66,.5)}
.stage.has-new .cut{display:block}
.stage input{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:ew-resize}
.stage:has(input:focus-visible){outline:3px solid var(--dark);outline-offset:2px}
.stage .tag{position:absolute;top:10px;padding:2px 10px;border-radius:999px;font-size:.8rem;font-weight:800;background:rgba(45,45,66,.8);color:var(--white);pointer-events:none}
.stage .tag-old{left:10px}.stage .tag-new{right:10px;background:var(--amber);color:var(--dark)}
.squeeze{display:grid;gap:10px;padding:16px 18px;border-radius:var(--r);background:var(--bg);margin:0 0 16px;animation:drop .3s var(--ease)}
.squeeze label{margin:0}
.sizes{border:0;margin:0;padding:0;min-width:0}
.sizes legend{font-weight:800;color:var(--dark);padding:0;margin:0 0 8px}
.size-opts{display:grid;grid-template-columns:repeat(auto-fill,minmax(118px,1fr));gap:8px}
.size{display:grid!important;gap:1px;padding:10px 12px;border:2px solid var(--border);border-radius:12px;background:var(--white);cursor:pointer;font-weight:600;font-size:.8rem;color:var(--muted);font-variant-numeric:tabular-nums;transition:border-color .15s,background-color .15s,transform .12s var(--ease)}
.size input{position:absolute;opacity:0;pointer-events:none}
.size .pct{font-size:1.05rem;font-weight:900;color:var(--dark)}
.size .kb{font-weight:800;color:var(--ok)}
.size .kb.heavy{color:var(--err)}
.size.busy .kb{opacity:.45}
.size:has(input:checked){border-color:var(--dark);background:var(--amber-light)}
.size:has(input:focus-visible){outline:3px solid var(--dark);outline-offset:2px}
.size:active{transform:scale(.97)}
.size .rec{margin-left:6px;padding:1px 7px;border-radius:999px;background:var(--amber);color:var(--dark);font-size:.68rem;font-weight:800;vertical-align:3px}
.q label{display:flex;justify-content:space-between;align-items:center}
.q output{font-variant-numeric:tabular-nums;background:var(--dark);color:var(--white);border-radius:999px;padding:1px 10px;font-size:.85rem;min-width:3ch;text-align:center}
.q input{width:100%;min-height:32px;margin:4px 0 0}
.q input:disabled{opacity:.4}
.q-ends{display:flex;justify-content:space-between;font-size:.8rem;color:var(--muted)}
.check{display:inline-flex!important;align-items:center;gap:10px;min-height:44px;cursor:pointer;width:max-content}
.check input{width:20px;height:20px;margin:0}
.check:has(input:disabled){cursor:not-allowed;opacity:.7}
.squeeze .hint{margin:-6px 0 0}
.squeeze .hint:empty{display:none}
.result{display:flex;flex-wrap:wrap;align-items:center;gap:8px 14px;margin:4px 0 0;padding:12px 16px;border-radius:12px;background:var(--white);color:var(--dark);font-variant-numeric:tabular-nums;transition:opacity .15s}
.result .stat{display:grid;line-height:1.25}
.result small{font-size:.75rem;color:var(--muted);font-weight:700}
.result b{font-size:1.1rem;font-weight:900}
.result .from b{color:var(--muted);text-decoration:line-through 2px rgba(106,106,122,.5)}
.result .to b{color:var(--ok)}
.result.heavy .to b{color:var(--err)}
.result .arrow{font-size:1.3rem;color:var(--muted)}
.result .pill{margin-left:auto;padding:4px 12px;border-radius:999px;background:#e6f3eb;color:var(--ok);font-weight:900}
.result.heavy .pill{background:#fbe9e7;color:var(--err)}
.result .hint{flex-basis:100%;margin:0}
.result.busy{opacity:.55}
.file-hidden{position:absolute;width:1px;height:1px;opacity:0;pointer-events:none}
.drop{display:grid;justify-items:center;gap:6px;margin:0;padding:26px 20px;border:2px dashed #e0d5c6;border-radius:16px;text-align:center;background:var(--bg);cursor:pointer;font-weight:600;color:var(--text);transition:border-color .2s,background-color .2s}
.drop-icon{width:40px;height:40px;padding:8px;border-radius:50%;background:var(--amber);color:var(--dark);transition:transform .25s var(--ease)}
.drop-main strong{color:var(--dark)}
.drop .pick{color:var(--dark);font-weight:800;text-decoration:underline 2px var(--amber);text-underline-offset:4px}
.drop-file{font-weight:800;color:var(--dark);overflow-wrap:anywhere}
.drop-file small{font-weight:600;color:var(--muted)}
.drop .hint{margin:0}
.drop.has-file{grid-template-columns:auto 1fr;justify-items:start;text-align:left;padding:12px 16px;gap:2px 14px;border-style:solid;border-color:var(--border);background:var(--white)}
.drop.has-file .drop-icon{grid-row:span 2;width:36px;height:36px;padding:7px}
.drop.has-file .drop-main,.drop.has-file .hint{display:none}
.drop:has(+ .file-hidden:focus-visible){outline:3px solid var(--dark);outline-offset:2px}
.drop:active .drop-icon{transform:scale(.92)}
.drop.over{border-color:transparent;background:linear-gradient(90deg,var(--amber) 50%,transparent 0) repeat-x 0 0/16px 3px,linear-gradient(90deg,var(--amber) 50%,transparent 0) repeat-x 0 100%/16px 3px,linear-gradient(0deg,var(--amber) 50%,transparent 0) repeat-y 0 0/3px 16px,linear-gradient(0deg,var(--amber) 50%,transparent 0) repeat-y 100% 0/3px 16px,var(--amber-light);animation:ants .5s linear infinite}
.drop.over .drop-icon{transform:translateY(-4px)}
.hint{font-size:.85rem;color:var(--muted);margin:8px 0 0}
#r-msg{min-height:1.5em;font-weight:600;margin:12px 0 0}
#r-msg.bad{color:var(--err);animation:drop .3s var(--ease)}
.dims{font-size:.88rem;font-weight:700;color:var(--dark);margin:2px 0 0;font-variant-numeric:tabular-nums}
.dims.big{color:var(--err)}
.advice{background:var(--amber-light);border-radius:var(--r);padding:14px 18px;margin:0 0 16px;color:var(--dark);font-size:.92rem}
.advice p{margin:6px 0 0}
.warn{background:#fbe9e7;color:var(--err);border-radius:var(--r);padding:12px 18px 12px 34px;margin:12px 0 0;font-weight:600;font-size:.92rem;animation:drop .3s var(--ease)}
.warn li+li{margin-top:4px}
.dlg-foot{display:flex;justify-content:flex-end;align-items:center;gap:12px;padding:16px 24px;border-top:1px solid var(--border)}
#replace .dlg-foot{position:sticky;bottom:0;z-index:3;background:var(--white)}
.foot-sum{margin-right:auto;font-weight:800;color:var(--dark);font-variant-numeric:tabular-nums}
.foot-sum.heavy{color:var(--err)}
#r-go{overflow:hidden}
#r-go.busy{opacity:1}
#r-go.busy::after{content:'';position:absolute;left:0;bottom:0;height:4px;width:40%;background:var(--dark);animation:slide 1s var(--ease) infinite}
.change{display:grid;grid-template-columns:72px 72px 1fr auto;gap:14px;align-items:center;padding:14px 0;border-bottom:1px solid var(--border)}
.change img{width:72px;height:54px;object-fit:cover;border-radius:8px;background:var(--bg)}
.change p{margin:0;font-size:.9rem}
.change .when{color:var(--muted);font-size:.82rem}
.files{background:var(--bg);border-radius:var(--r);padding:14px 18px;margin:0 0 20px;font-size:.88rem}
.files ul{margin:6px 0 0;padding-left:18px;word-break:break-all}

/* hover effects only where a pointer can hover */
@media (hover:hover){
  .btn-primary:hover:not(:disabled){background:var(--amber-hover)}
  .btn-ghost:hover{border-color:var(--amber);background:var(--white)}
  .btn-link:hover{text-decoration-color:var(--amber)}
  .side a:hover::before{transform:scaleY(.6)}
  .side a:hover{background:var(--bg)}
  .jump a:hover{border-color:var(--amber)}
  .drop:hover{border-color:var(--amber)}
  .size:hover:not(:has(input:checked)){border-color:var(--amber)}
  .drop:hover .drop-icon{transform:translateY(-3px)}
  .photo:hover .frame{box-shadow:0 18px 32px -20px rgba(45,45,66,.45)}
  .photo:hover .frame img.in{transform:scale(1.04)}
  .photo:hover .name span{background-size:100% 2px}
}

/* page-to-page: the sidebar marker glides to the new row, the content slides in */
::view-transition-group(active-page){animation-duration:.32s;animation-timing-function:var(--ease)}
::view-transition-old(main){animation:.12s ease-in both fade-out}
::view-transition-new(main){animation:.3s var(--ease) both rise}

@keyframes rise{from{opacity:0;transform:translateY(10px)}}
@keyframes drop{from{opacity:0;transform:translateY(-8px)}}
@keyframes fade-out{to{opacity:0}}
@keyframes sunup{from{transform:translateY(140px)}}
@keyframes drift{from{transform:translateX(-40px);opacity:0}}
@keyframes hillup{from{transform:translateY(80px)}}
@keyframes grow{from{transform:scaleY(.15);opacity:0}}
@keyframes shake{20%,60%{transform:translateX(-8px)}40%,80%{transform:translateX(8px)}}
@keyframes bump{40%{transform:scale(1.35)}}
@keyframes ring{0%{box-shadow:0 0 0 0 rgba(240,160,48,.9)}70%{box-shadow:0 0 0 14px rgba(240,160,48,0)}100%{box-shadow:0 0 0 0 rgba(240,160,48,0)}}
@keyframes ants{to{background-position:16px 0,-16px 100%,0 -16px,100% 16px,0 0}}
@keyframes slide{from{transform:translateX(-100%)}to{transform:translateX(260%)}}

.side-toggle{display:none}
.app{grid-template-columns:clamp(220px,28vw,300px) minmax(0,1fr)}
#r-mix{touch-action:pan-y}
@media (hover:none){.side .find kbd{display:none}}
@media (pointer:coarse){
  .jump a{min-height:44px}
  .side .side-note a,.uses a,.page-head p a{display:inline-block;padding:12px 8px;margin:-12px -8px}
}
@media (max-width:1024px){main{padding:24px 20px 48px}.jump{margin:0 -20px 8px;padding:10px 20px}}
@media (max-width:700px){
  .app{grid-template-columns:minmax(0,1fr)}
  .side{position:static;height:auto;border-right:0;border-bottom:1px solid var(--border);padding:12px 16px}
  .side .find{display:none}
  .side-toggle{display:flex;width:100%;justify-content:space-between;margin-top:10px;background:var(--bg);color:var(--text);border-color:var(--border);border-radius:var(--r);padding:0 14px;font-weight:600}
  .side-toggle b{color:var(--dark);font-weight:800}
  .side-toggle .chev{color:var(--amber-deep);font-weight:800;display:inline-flex;align-items:center;gap:6px}
  .side-toggle .chev::after{content:'';display:inline-block;width:8px;height:8px;border:solid currentColor;border-width:0 2px 2px 0;transform:translateY(-2px) rotate(45deg);transition:transform .2s var(--ease)}
  .side.open .side-toggle .chev::after{transform:translateY(2px) rotate(-135deg)}
  .side:not(.open) #pages,.side:not(.open) .side-note,.side:not(.open) #no-match{display:none}
  main{padding:20px 16px 48px}
  .jump{margin:0 -16px 8px;padding:10px 16px}
  .page-head{padding:20px}
  .top{padding:10px 16px}
  .top h1{font-size:1rem}
  dialog,#viewer{max-width:100vw;width:100vw;max-height:100dvh;height:100dvh;margin:0;border-radius:0}
  dialog:not([open]){transform:translateY(24px)}
  @starting-style{dialog[open]{opacity:0;transform:translateY(24px)}}
  #viewer iframe{height:calc(100dvh - 150px)}
  #replace .dlg-head{flex-wrap:wrap;padding:12px 16px}
  #replace .dlg-head h3{flex:1 1 0;min-width:0}
  .dlg-head{padding:12px 16px}.dlg-body{padding:16px}.dlg-foot{padding:12px 16px}
  .now{order:3;flex-basis:100%}
  .stage{aspect-ratio:4/3}
  .change{grid-template-columns:56px 56px 1fr}
  .change form{grid-column:1/-1}
}
@media (max-width:480px){.top h1{display:none}.top .btn-ghost{margin-left:auto}}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{transition:none!important;animation:none!important;scroll-behavior:auto!important}
  ::view-transition-group(*),::view-transition-old(*),::view-transition-new(*){animation:none!important}
  .js .frame img:not(.in){filter:none;opacity:1;transform:none}
}
</style>
</head>
<body>
<?php if (!$authed): ?>
<div class="login">
  <figure class="scene">
    <svg viewBox="0 0 800 1000" preserveAspectRatio="xMidYMax slice" aria-hidden="true">
      <defs>
        <linearGradient id="sky" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fdf3e0"/><stop offset=".55" stop-color="#fbdcab"/><stop offset="1" stop-color="#f6bd73"/></linearGradient>
        <symbol id="palm" viewBox="0 0 200 400" overflow="visible">
          <path d="M100 400C104 300 92 200 116 112" fill="none" stroke="#8a5a2b" stroke-width="14" stroke-linecap="round"/>
          <path d="M100 400C104 300 92 200 116 112" fill="none" stroke="#6b4320" stroke-width="14" stroke-dasharray="3 16"/>
          <g fill="#3f6b35">
            <path d="M116 110C80 78 40 88 6 132C48 104 84 104 116 110Z"/>
            <path d="M116 110C152 70 190 80 202 124C172 100 146 100 116 110Z"/>
            <path d="M116 110C100 58 70 38 36 40C74 56 96 80 116 110Z"/>
            <path d="M116 110C130 58 160 38 194 48C162 60 140 82 116 110Z"/>
            <path d="M116 110C88 122 68 152 62 194C84 156 100 136 116 110Z"/>
            <path d="M116 110C146 126 166 156 168 198C150 160 134 140 116 110Z"/>
          </g>
          <circle cx="110" cy="118" r="7" fill="#6b4320"/><circle cx="123" cy="120" r="7" fill="#6b4320"/>
        </symbol>
      </defs>
      <rect width="800" height="1000" fill="url(#sky)"/>
      <g class="sun"><circle cx="560" cy="560" r="190" fill="#f0a030" opacity=".16"/><circle cx="560" cy="560" r="120" fill="#f0a030"/></g>
      <g fill="#fff" opacity=".85">
        <path class="cloud" d="M90 300a34 34 0 0 1 62-18a28 28 0 0 1 50 10a22 22 0 0 1 4 44H96a26 26 0 0 1-6-36Z"/>
        <path class="cloud" d="M520 200a26 26 0 0 1 48-14a22 22 0 0 1 40 8a18 18 0 0 1 2 34H526a20 20 0 0 1-6-28Z"/>
      </g>
      <path d="M300 380q10-10 20 0q10-10 20 0M360 350q8-8 16 0q8-8 16 0M250 420q7-7 14 0q7-7 14 0" fill="none" stroke="#2d2d42" stroke-width="3" stroke-linecap="round" opacity=".55"/>
      <path class="hill" d="M0 640C200 560 380 600 520 622S760 560 800 590V1000H0Z" fill="#c9d79a"/>
      <g class="hill h2">
        <path d="M0 720C160 660 320 690 460 702S700 652 800 682V1000H0Z" fill="#9fbf6e"/>
        <path d="M540 574V536" stroke="#2d2d42" stroke-width="3"/><path d="M541 537h28l-8 9l8 9h-28Z" fill="#fdf3e0"/>
        <rect x="482" y="622" width="116" height="82" fill="#fdf3e0"/>
        <path d="M468 628L540 572L612 628Z" fill="#c4572e"/>
        <rect x="496" y="642" width="22" height="20" rx="3" fill="#2d2d42"/><rect x="562" y="642" width="22" height="20" rx="3" fill="#2d2d42"/>
        <path d="M528 704V680a12 12 0 0 1 24 0V704Z" fill="#2d2d42"/>
      </g>
      <use class="palm" href="#palm" x="372" y="610" width="110" height="220"/>
      <path class="hill h3" d="M0 830C180 770 340 806 480 836S720 792 800 806V1000H0Z" fill="#4f7a3a"/>
      <path class="hill h3" d="M520 1000C486 900 556 800 536 704H546C578 800 540 900 640 1000Z" fill="#fdf3e0" opacity=".55"/>
      <use class="palm" href="#palm" x="-30" y="400" width="310" height="620"/>
      <use class="palm" href="#palm" x="200" y="620" width="170" height="340"/>
      <use class="palm" href="#palm" x="620" y="500" width="250" height="500"/>
      <path class="hill h3" d="M0 920C200 890 420 930 800 900V1000H0Z" fill="#3d6630"/>
    </svg>
    <figcaption><b>Palm Grove Montessori Academy</b>Photo manager for the website</figcaption>
  </figure>
  <div class="panel">
  <form method="post" autocomplete="on"<?= $flash && $flash[0] === 'err' ? ' class="shake"' : '' ?>>
    <img src="/img/logo/pglogo.png" alt="Palm Grove Montessori Academy">
    <h1>Sign in</h1>
    <p>Use the admin username and password to change photos on the website.</p>
    <?php if ($flash): ?><div class="note note-<?= h($flash[0]) ?>" role="alert"><?= h($flash[1]) ?></div><?php endif; ?>
    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
    <input type="hidden" name="action" value="login">
    <div class="field"><label for="user">Username</label><input type="text" id="user" name="user" autocomplete="username" autocapitalize="none" spellcheck="false" required></div>
    <div class="field"><label for="pass">Password</label><input type="password" id="pass" name="pass" autocomplete="current-password" required></div>
    <button class="btn-primary" type="submit">Sign in</button>
  </form>
  <script nonce="<?= h($nonce) ?>">if (matchMedia('(pointer:fine)').matches) document.getElementById('user').focus()</script>
  </div>
</div>
<?php else:
  $page = $idx[$cur] ?? ['title' => '', 'slots' => []];
  $count = count($page['slots']);
?>
<header class="top">
  <img src="/img/logo/pglogo.png" alt="Palm Grove">
  <h1>Photo manager</h1>
  <button class="btn-ghost" type="button" data-open="changes">Changes <span class="count<?= $flash && $flash[0] === 'ok' ? ' bump' : '' ?>"><?= count($live) ?></span></button>
  <form method="post">
    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
    <input type="hidden" name="action" value="logout">
    <button class="btn-link" type="submit">Sign out</button>
  </form>
</header>

<div class="app">
  <nav class="side" aria-label="Website pages">
    <div class="find"><label for="filter">Find a page</label><kbd title="Press / to search">/</kbd></div>
    <input type="search" id="filter" placeholder="Page or menu name" aria-keyshortcuts="/">
    <button class="side-toggle" type="button" aria-expanded="false" aria-controls="pages"><span>Page: <b><?= h($cur === '@shared' ? 'Shared images' : short_name($cur, $idx[$cur]['title'] ?? '', $menuNames)) ?></b></span><span class="chev">Change</span></button>
    <ol id="pages">
    <?php
    // main pages in the same order as the site menu, then the rest; articles after them
    $menuOrder = array_flip(array_keys($menuNames));
    $isArticle = fn($r) => str_starts_with($r, 'resources/') && $r !== 'resources/index.html';
    $order = array_keys($idx);
    usort($order, fn($a, $b) => [$isArticle($a), $menuOrder[$a] ?? PHP_INT_MAX, $a] <=> [$isArticle($b), $menuOrder[$b] ?? PHP_INT_MAX, $b]);
    $lastGroup = null; $hidden = 0; foreach ($order as $rel): $p = $idx[$rel];
        if (!str_ends_with($rel, 'index.html')) continue; // templates like nav-foot.html are not pages
        // pages that only show shared images (e.g. just the logos) are managed from "Shared images"
        $own = array_filter($p['slots'], fn($s) => $s['file'] && !isset($shared[$s['file']]));
        $extra = !$own && $rel !== $cur; // shown only when a search matches it
        if ($extra) $hidden++;
        $group = $isArticle($rel) ? 'Resource articles' : 'Main pages';
        if ($group !== $lastGroup): $lastGroup = $group; ?>
        <li class="group"><?= h($group) ?></li>
    <?php endif;
        $short = short_name($rel, $p['title'], $menuNames);
        $names = implode(' · ', array_keys($menuNames[$rel] ?? [])); ?>
      <li data-row <?= $extra ? 'data-extra hidden' : '' ?> data-names="<?= h($names) ?>"><a href="?p=<?= h(rawurlencode($rel)) ?>" <?= $rel === $cur ? 'aria-current="page"' : '' ?> title="<?= h($p['title'] . ($names !== '' ? "\nMenu name: $names" : '')) ?>"><span><?= h($short) ?></span><small><?= count($p['slots']) ?></small></a></li>
    <?php endforeach; ?>
    </ol>
    <p class="none" id="no-match" role="status" hidden>No page matches.</p>
    <?php if ($shared): ?>
    <p class="side-note"><?php if ($hidden): ?><?= $hidden ?> more pages only show shared images (like the logos), so they are not listed here (search still finds them). <?php endif; ?>Change logos and photos used on several pages in <a href="?p=@shared" <?= $cur === '@shared' ? 'aria-current="page"' : '' ?>>Shared images</a>.</p>
    <?php endif; ?>
  </nav>

  <main data-just="<?= h($flash[2] ?? '') ?>">
    <?php if ($flash): ?><div class="note note-<?= h($flash[0]) ?>" role="<?= $flash[0] === 'err' ? 'alert' : 'status' ?>"><?= h($flash[1]) ?></div><?php endif; ?>
    <?php if (!$canUpload): ?><div class="note note-err" role="alert">Uploads are switched off: this server is missing the PHP GD or fileinfo extension. Ask your host to enable both.</div><?php endif; ?>

    <?php if ($cur === '@shared'): ?>
    <div class="page-head">
      <div>
        <h2>Shared images</h2>
        <p>Logos and photos that appear on more than one page. Replacing one here changes it everywhere at once.</p>
      </div>
    </div>
    <?php if (!$shared): ?><p class="empty">No image is used on more than one page.</p><?php endif; ?>
    <div class="grid grid-wide">
    <?php foreach ($shared as $file => $spots):
        $first = $spots[0];
        $pages = real_pages($spots);
        $dims  = @getimagesize(SITE_ROOT . '/' . $file);
        $size  = filesize(SITE_ROOT . '/' . $file);
        $url   = web_path($file);
        $fid   = file_id($file); ?>
      <figure class="photo" id="f-<?= h($fid) ?>">
        <div class="frame"><img src="<?= h($url) ?>" alt="" loading="lazy"></div>
        <figcaption>
          <p class="name"><span><?= h(basename($file)) ?></span></p>
          <p class="meta"><?= $dims ? $dims[0] . ' × ' . $dims[1] . ' px · ' : '' ?><?= round($size / 1024) ?> KB</p>
          <p class="uses">On <strong><?= count($pages) ?> pages</strong>, <?= count($spots) ?> spot<?= count($spots) === 1 ? '' : 's' ?> in total</p>
          <details class="where">
            <summary>Where it appears</summary>
            <ul>
            <?php foreach ($spots as $sp): if (!str_ends_with($sp['page'], 'index.html')) continue; ?>
              <li><a href="?p=<?= h(rawurlencode($sp['page'])) ?>#slot-<?= h($sp['id']) ?>"><?= h(short_name($sp['page'], $idx[$sp['page']]['title'], $menuNames)) ?></a> · <?= h($sp['section']) ?></li>
            <?php endforeach; ?>
            </ul>
          </details>
          <div class="actions">
            <button class="btn-link" type="button" data-show="<?= h(page_url($first['page'])) ?>" data-src="<?= h(html_entity_decode($first['src'], ENT_QUOTES | ENT_HTML5, 'UTF-8')) ?>" data-k="<?= (int)$first['k'] ?>" data-title="<?= h($first['section']) ?>">Show on page</button>
            <a class="btn btn-link" href="<?= h($url) ?>" download="<?= h(basename($file)) ?>">Download</a>
            <?php if ($canUpload): ?>
            <button class="btn btn-primary" type="button" data-replace="<?= h($fid) ?>" data-current="<?= h($url) ?>" data-name="<?= h(basename($file)) ?>" data-section="Shared image" data-site="1" data-w="<?= $dims ? (int)$dims[0] : '' ?>" data-h="<?= $dims ? (int)$dims[1] : '' ?>" data-kb="<?= (int)round($size / 1024) ?>">Replace everywhere</button>
            <?php endif; ?>
          </div>
        </figcaption>
      </figure>
    <?php endforeach; ?>
    </div>
    <?php else: ?>
    <div class="page-head">
      <div>
        <h2><?= h($page['title']) ?></h2>
        <p><a href="<?= h(page_url($cur)) ?>" target="_blank" rel="noopener"><?= h(page_url($cur)) ?></a> · <?= $count ?> photo<?= $count === 1 ? '' : 's' ?> in <?= count($groups) ?> section<?= count($groups) === 1 ? '' : 's' ?></p>
      </div>
      <a class="btn btn-ghost" href="<?= h(page_url($cur)) ?>" target="_blank" rel="noopener">Open live page</a>
    </div>
    <?php $secId = fn($k) => 'sec-' . substr(md5((string)$k), 0, 8);
    if (count($groups) > 1): ?>
    <nav class="jump" aria-label="Sections on this page">
      <?php foreach ($groups as $key => $g): ?><a href="#<?= $secId($key) ?>"><?= h($g['label']) ?> <small><?= count($g['slots']) ?></small></a><?php endforeach; ?>
    </nav>
    <?php endif; ?>

    <?php if (!$groups): ?>
      <p class="empty">This page has no photos.</p>
    <?php endif; ?>

    <?php foreach ($groups as $key => $g): $isSite = str_starts_with($key, 'chrome-'); ?>
    <section class="section" id="<?= $secId($key) ?>">
      <h3><?= h($g['label']) ?> <span class="n"><?= count($g['slots']) ?> photo<?= count($g['slots']) === 1 ? '' : 's' ?></span></h3>
      <?php if ($isSite): ?><p class="site-flag">Shown on every page. Replacing a photo here changes it on all pages.</p><?php endif; ?>
      <div class="grid">
      <?php foreach ($g['slots'] as $s):
          $file = $s['file'];
          $dims = $file ? @getimagesize(SITE_ROOT . '/' . $file) : false;
          $size = $file ? filesize(SITE_ROOT . '/' . $file) : 0;
          $others = $file ? count($uses[$file]) - 1 : 0;
          $url = $file ? web_path($file) : '';
          $plain = html_entity_decode($s['src'], ENT_QUOTES | ENT_HTML5, 'UTF-8'); ?>
        <figure class="photo" id="slot-<?= h($s['id']) ?>">
          <?php if ($file): ?>
            <div class="frame"><img src="<?= h($url) ?>" alt="" loading="lazy"></div>
          <?php else: ?>
            <div class="frame missing">Image not found on this server</div>
          <?php endif; ?>
          <figcaption>
            <p class="name"><span><?= h(basename($plain)) ?></span></p>
            <p class="meta"><?= $dims ? $dims[0] . ' × ' . $dims[1] . ' px · ' : '' ?><?= $size ? round($size / 1024) . ' KB' : 'external' ?></p>
            <?php if ($s['alt'] !== ''): ?><p class="alt" title="<?= h($s['alt']) ?>">“<?= h($s['alt']) ?>”</p><?php endif; ?>
            <?php if ($others > 0): ?><p class="uses">The same file is used in <?= $others ?> other spot<?= $others === 1 ? '' : 's' ?>. Replacing here changes only this spot<?= isset($shared[$file]) ? ', or <a href="?p=@shared#f-' . h(file_id($file)) . '">replace it on every page</a>' : '' ?>.</p><?php endif; ?>
            <div class="actions">
              <button class="btn-link" type="button" data-show="<?= h(page_url($cur)) ?>" data-src="<?= h($plain) ?>" data-k="<?= (int)$s['k'] ?>" data-title="<?= h($g['label']) ?>">Show on page</button>
              <?php if ($file): ?><a class="btn btn-link" href="<?= h($url) ?>" download="<?= h(basename($file)) ?>">Download</a><?php endif; ?>
              <?php if ($file && $canUpload): ?>
              <button class="btn btn-primary" type="button" data-replace="<?= h($s['id']) ?>" data-current="<?= h($url) ?>" data-name="<?= h(basename($plain)) ?>" data-section="<?= h($g['label']) ?>" data-site="<?= $isSite ? '1' : '' ?>" data-w="<?= $dims ? (int)$dims[0] : '' ?>" data-h="<?= $dims ? (int)$dims[1] : '' ?>" data-kb="<?= (int)round($size / 1024) ?>">Replace photo</button>
              <?php endif; ?>
            </div>
          </figcaption>
        </figure>
      <?php endforeach; ?>
      </div>
    </section>
    <?php endforeach; ?>
    <?php endif; ?>
  </main>
</div>

<dialog id="viewer" aria-labelledby="v-title">
  <div class="dlg-head"><h3 id="v-title">Where this photo sits</h3><button class="btn-ghost" type="button" data-close>Close</button></div>
  <div class="dlg-body"><p id="v-note" role="status">Loading the page…</p></div>
  <iframe id="v-frame" title="Page preview" sandbox="allow-same-origin"></iframe>
</dialog>

<dialog id="replace" aria-labelledby="r-title">
  <form method="post" enctype="multipart/form-data" id="r-form">
    <div class="dlg-head">
      <h3 id="r-title">Replace photo</h3>
      <figure class="now">
        <img id="r-old" alt="The photo on the website now">
        <figcaption><span class="lbl">On the site now</span><span id="r-old-dims"></span><a id="r-dl" download>Download backup</a></figcaption>
      </figure>
      <button class="btn-ghost" type="button" data-close>Cancel</button>
    </div>
    <div class="dlg-body">
      <p class="site-flag" id="r-site" hidden>This changes the photo on every page that uses it.</p>
      <label class="drop" id="r-drop" for="r-file">
        <svg class="drop-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 16V4m0 0L7 9m5-5 5 5M4 15v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
        <span class="drop-main" id="r-drop-main"><strong>Drop the new photo here</strong> or <span class="pick">choose a file</span></span>
        <span class="drop-file" id="r-drop-file" hidden></span>
        <span class="hint">JPG, PNG, WebP or iPhone photos (HEIC), any size: the page shrinks it for you.</span>
      </label>
      <input class="file-hidden" type="file" id="r-file" name="photo" accept=".jpg,.jpeg,.png,.webp,.heic,.heif,image/jpeg,image/png,image/webp,image/heic,image/heif" required>
      <div class="compare" id="r-compare" hidden>
        <div class="stage" id="r-stage">
          <img id="r-orig" alt="Your photo before compression">
          <img id="r-new" alt="Your photo after compression">
          <span class="cut"></span><span class="tag tag-old">Original</span><span class="tag tag-new">Compressed</span>
          <input type="range" id="r-mix" min="0" max="100" value="50" aria-label="Slide to compare the original and the compressed photo">
        </div>
        <div class="stage-bar">
          <button class="btn-link" type="button" id="r-zoom" aria-pressed="false">Zoom in to check quality</button>
        </div>
      </div>
      <div class="squeeze" id="r-opts" hidden>
        <fieldset class="sizes" id="r-sizes" hidden>
          <legend>Resize</legend>
          <div class="size-opts" id="r-size-opts"></div>
        </fieldset>
        <div class="q">
          <label for="r-q">Compression quality <output id="r-qv" for="r-q">80</output></label>
          <input type="range" id="r-q" name="quality" min="40" max="95" value="80">
          <div class="q-ends" aria-hidden="true"><span>Smaller file</span><span>Sharper photo</span></div>
        </div>
        <label class="check"><input type="checkbox" id="r-jpg" name="jpg" value="1" checked> Convert to JPG</label>
        <p class="hint" id="r-why"></p>
        <div class="result" id="r-result" role="status" aria-live="polite"></div>
      </div>
      <div class="advice">
        <strong>The page shrinks and compresses your photo before it is uploaded.</strong>
        <p>Heavy photos slow the website down, and that directly lowers its Google PageSpeed Insights score and its SEO ranking. Photos are resized to <?= GOOD_MAX_PX ?> px on the longest side. Keep the result <strong>under <?= GOOD_MAX_KB ?> KB</strong>: a quality of 70–80 looks the same on the website and is much lighter.</p>
      </div>
      <p id="r-msg" role="status"></p>
      <ul id="r-warn" class="warn" role="alert" hidden></ul>
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
      <input type="hidden" name="action" value="replace">
      <input type="hidden" name="p" value="<?= h($cur) ?>">
      <input type="hidden" name="slot" id="r-slot">
    </div>
    <div class="dlg-foot"><span class="foot-sum" id="r-foot-sum" aria-hidden="true"></span><button class="btn-primary" type="submit" id="r-go" disabled>Replace this photo</button></div>
  </form>
</dialog>

<dialog id="changes" aria-labelledby="c-title">
  <div class="dlg-head"><h3 id="c-title">Changes made here</h3><button class="btn-ghost" type="button" data-close>Close</button></div>
  <div class="dlg-body">
    <?php if (!$changes): ?>
      <p class="empty">No photos have been changed yet.</p>
    <?php else: ?>
      <?php if ($live): ?>
      <div class="files">
        <strong>Copy these files back into your project folder before your next upload,</strong> or the upload will undo these changes:
        <ul>
          <?php foreach (array_keys($changedPages) as $f): ?><li><?= h($f) ?></li><?php endforeach; ?>
          <?php foreach (array_keys($newFiles) as $f): ?><li><?= h($f) ?></li><?php endforeach; ?>
        </ul>
      </div>
      <?php endif; ?>
      <?php foreach ($changes as $c): ?>
      <div class="change">
        <img src="<?= h(web_path($c['oldFile'])) ?>" alt="Before">
        <img src="<?= h(web_path($c['newFile'])) ?>" alt="After">
        <p><strong><?= h($c['section']) ?></strong> · <?= h($c['page']) ?><br><span class="when"><?= h(date('M j, Y g:i a', $c['time'])) ?><?= $c['reverted'] ? ' · undone' : '' ?></span></p>
        <?php if (!$c['reverted']): ?>
        <form method="post">
          <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
          <input type="hidden" name="action" value="revert">
          <input type="hidden" name="p" value="<?= h($cur) ?>">
          <input type="hidden" name="change" value="<?= h($c['id']) ?>">
          <button class="btn-ghost" type="submit">Undo</button>
        </form>
        <?php endif; ?>
      </div>
      <?php endforeach; ?>
    <?php endif; ?>
  </div>
</dialog>

<script nonce="<?= h($nonce) ?>">
(() => {
  const $ = id => document.getElementById(id);
  const NONCE = document.currentScript.nonce; // lets the HEIC converter load under the CSP
  const MAX = <?= UPLOAD_LIMIT ?>, TYPES = ['image/jpeg', 'image/png', 'image/webp'];

  document.addEventListener('click', e => {
    const t = e.target.closest('[data-close],[data-open],[data-show],[data-replace]');
    if (!t) return;
    if (t.dataset.close !== undefined) t.closest('dialog').close();
    else if (t.dataset.open) $(t.dataset.open).showModal();
    else if (t.dataset.show) showOnPage(t.dataset.show, t.dataset.src, +t.dataset.k, t.dataset.title);
    else openReplace(t.dataset);
  });

  // photos "develop" once they have actually loaded (cached ones show at once)
  document.querySelectorAll('.frame img').forEach(img => {
    const done = () => img.classList.add('in');
    if (img.complete) done(); else { img.addEventListener('load', done, { once: true }); img.addEventListener('error', done, { once: true }); }
  });

  // after a replace or undo: ring the photo that just changed
  const just = document.querySelector('main')?.dataset.just;
  if (just) {
    const hits = [...document.querySelectorAll('.photo .frame img')].filter(i => i.getAttribute('src') === just).map(i => i.closest('.photo'));
    hits.forEach(f => f.classList.add('just'));
    hits[0]?.scrollIntoView({ block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  }

  // section jump bar: mark the section in view
  const jump = document.querySelector('.jump');
  if (jump) {
    const chips = [...jump.querySelectorAll('a')].map(a => [a, $(a.hash.slice(1))]).filter(([, sec]) => sec);
    let last = null;
    const mark = () => { // the last section that starts in the top 40% of the screen
      let on = chips[0][0];
      for (const [a, sec] of chips) if (sec.getBoundingClientRect().top < innerHeight * .4) on = a;
      if (innerHeight + scrollY >= document.documentElement.scrollHeight - 2) on = chips.at(-1)[0];
      if (on === last) return;
      last?.removeAttribute('aria-current'); on.setAttribute('aria-current', 'true'); last = on;
      jump.scrollTo({ left: on.offsetLeft - 32, behavior: 'smooth' });
    };
    let queued = false;
    addEventListener('scroll', () => { if (!queued) { queued = true; requestAnimationFrame(() => { queued = false; mark(); }); } }, { passive: true });
    mark();
    new IntersectionObserver(([e]) => jump.classList.toggle('stuck', !e.isIntersecting), { rootMargin: '-62px 0px 0px 0px' }).observe(document.querySelector('.page-head'));
  }

  // page list filter: sidebar name, page title, or the name used in the site menu / footer
  const filter = $('filter');
  filter.addEventListener('input', () => { filterPages(filter.value.trim().toLowerCase()); if (filter.value) openSide(true); });
  // phones: the page list folds away behind one button
  const side = document.querySelector('.side'), sideBtn = side.querySelector('.side-toggle');
  const openSide = on => { side.classList.toggle('open', on); sideBtn.setAttribute('aria-expanded', on); };
  sideBtn.addEventListener('click', () => openSide(!side.classList.contains('open')));
  filter.addEventListener('keydown', e => { if (e.key === 'Escape' && filter.value) { e.preventDefault(); filter.value = ''; filterPages(''); } });
  document.addEventListener('keydown', e => {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || document.querySelector('dialog[open]') || e.target.closest('input,textarea,select,[contenteditable]')) return;
    e.preventDefault(); filter.focus(); filter.select();
  });
  function filterPages(q) {
    let shown = 0;
    document.querySelectorAll('#pages li[data-row]').forEach(li => {
      const span = li.querySelector('span'), name = span.dataset.t ??= span.textContent;
      const hay = (name + ' ' + li.querySelector('a').title + ' ' + (li.dataset.names || '')).toLowerCase();
      li.hidden = q ? !hay.includes(q) : li.dataset.extra !== undefined;
      if (!li.hidden) shown++;
      const at = q ? name.toLowerCase().indexOf(q) : -1;
      if (at < 0) span.textContent = name;
      else { const m = document.createElement('mark'); m.textContent = name.slice(at, at + q.length); span.replaceChildren(name.slice(0, at), m, name.slice(at + q.length)); }
    });
    document.querySelectorAll('#pages li.group').forEach(g => { // hide group headings with nothing under them
      let n = g.nextElementSibling, any = false;
      for (; n && !n.classList.contains('group'); n = n.nextElementSibling) if (!n.hidden) any = true;
      g.hidden = !any;
    });
    $('no-match').hidden = shown > 0;
  }
  filterPages('');
  document.querySelector('#pages [aria-current]')?.scrollIntoView({ block: 'center' });

  // "Show on page": load the real page (scripts off) and outline the exact photo
  function showOnPage(url, src, k, title) {
    const frame = $('v-frame'), note = $('v-note');
    $('v-title').textContent = 'Where this photo sits: ' + title;
    note.textContent = 'Loading the page…';
    frame.onload = () => {
      try {
        const d = frame.contentDocument, w = frame.contentWindow;
        const img = [...d.querySelectorAll('img')].filter(i => i.getAttribute('src') === src)[k];
        if (!img) { note.textContent = 'Could not find this photo on the page.'; return; }
        for (let el = img; el && el !== d.body; el = el.parentElement) {
          const cs = w.getComputedStyle(el);
          if (cs.opacity === '0') el.style.opacity = '1';
          if (cs.visibility === 'hidden') el.style.visibility = 'visible';
        }
        img.style.outline = '6px solid #f0a030';
        img.style.outlineOffset = '4px';
        img.scrollIntoView({ block: 'center' });
        const r = img.getBoundingClientRect();
        note.textContent = r.width < 2 || r.height < 2
          ? 'This photo is hidden on the page right now (for example in a slider or the mobile menu).'
          : 'The photo is outlined in orange.';
      } catch { note.textContent = 'Preview is not available for this page.'; }
    };
    frame.src = url;
    $('viewer').showModal();
  }

  // Replace: decode in the browser (HEIC too), shrink, compress, preview the real result.
  // The server validates and re-encodes everything again.
  const GOOD_PX = <?= GOOD_MAX_PX ?>, GOOD_KB = <?= GOOD_MAX_KB ?>;
  // libheif (WebAssembly) decodes iPhone HEIC; pinned + integrity-checked, needs only 'wasm-unsafe-eval'
  const HEIC_JS = 'https://cdn.jsdelivr.net/npm/libheif-js@1.19.8/libheif-wasm/libheif-bundle.js';
  const HEIC_SRI = 'sha384-HXIRij9wEcFbMeYe8lcO83/544aNPhd8574RnlD/cQVbNPdq5iBkjgGPpxtsycNv';
  const stage = $('r-stage'), mix = $('r-mix'), q = $('r-q'), jpg = $('r-jpg'), go = $('r-go'), msg = $('r-msg');
  const canvas = document.createElement('canvas');
  const drop = $('r-drop');
  let cur = null, src = null, out = null, outUrl = null, refUrl = null, warnings = [], job = 0, timer = 0;
  const kb = b => b >= 1048576 ? (b / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(b / 1024)) + ' KB';
  const isHeic = f => /\.(heic|heif)$/i.test(f.name) || /^image\/hei[cf]/.test(f.type);
  const setMix = v => stage.style.setProperty('--mix', v + '%');
  mix.addEventListener('input', () => setMix(mix.value));
  stage.addEventListener('transitionend', e => { if (e.propertyName === '--mix') stage.classList.remove('anim'); });

  let heicLib = null; // loaded only when a HEIC is picked in a browser that cannot open it (Safari can)
  const loadHeic = () => heicLib ??= new Promise((ok, no) => {
    const s = document.createElement('script');
    s.src = HEIC_JS; s.integrity = HEIC_SRI; s.crossOrigin = 'anonymous'; s.nonce = NONCE;
    s.onload = async () => { try { const lib = window.libheif; ok(typeof lib === 'function' ? await lib() : lib); } catch { heicLib = null; no(new Error('heic')); } };
    s.onerror = () => { heicLib = null; no(new Error('heic')); };
    document.head.append(s);
  });
  async function decode(f) {
    try { return await createImageBitmap(f); } catch {}
    if (!isHeic(f)) throw new Error('bad');
    msg.className = ''; msg.textContent = 'Opening the iPhone photo…';
    const lh = await loadHeic();
    const imgs = new lh.HeifDecoder().decode(new Uint8Array(await f.arrayBuffer()));
    if (!imgs?.length) throw new Error('bad');
    const im = imgs[0], w = im.get_width(), h = im.get_height(), c = document.createElement('canvas');
    c.width = w; c.height = h;
    const x = c.getContext('2d'), d = x.createImageData(w, h);
    await new Promise((ok, no) => im.display(d, r => r ? ok() : no(new Error('bad'))));
    x.putImageData(d, 0, 0);
    imgs.forEach(i => i.free?.());
    return createImageBitmap(c);
  }
  function hasAlpha(bmp) { // look for transparent pixels on a small copy
    const k = Math.min(1, 256 / Math.max(bmp.width, bmp.height)), c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(bmp.width * k)); c.height = Math.max(1, Math.round(bmp.height * k));
    const x = c.getContext('2d'); x.drawImage(bmp, 0, 0, c.width, c.height);
    const d = x.getImageData(0, 0, c.width, c.height).data;
    for (let i = 3; i < d.length; i += 4) if (d[i] < 250) return true;
    return false;
  }
  const outType = () => jpg.checked || src.type === 'image/jpeg' ? 'image/jpeg' : src.type === 'image/webp' ? 'image/webp' : 'image/png';

  function resetStage() {
    $('r-compare').hidden = true;
    stage.classList.remove('has-new', 'anim', 'zoom');
    $('r-zoom').setAttribute('aria-pressed', 'false'); $('r-zoom').textContent = 'Zoom in to check quality';
    mix.value = 50; setMix(50);
    $('r-new').removeAttribute('src'); $('r-orig').removeAttribute('src');
  }
  $('r-zoom').addEventListener('click', e => {
    const on = stage.classList.toggle('zoom');
    e.currentTarget.setAttribute('aria-pressed', on); e.currentTarget.textContent = on ? 'Zoom out' : 'Zoom in to check quality';
  });
  function resetNew() {
    clearTimeout(sizeTimer); sizeJob++;
    src?.bmp.close?.(); src = null; out = null;
    if (outUrl) { URL.revokeObjectURL(outUrl); outUrl = null; }
    if (refUrl) { URL.revokeObjectURL(refUrl); refUrl = null; }
    drop.classList.remove('has-file'); $('r-drop-file').hidden = true;
    warnings = []; $('r-warn').hidden = true; $('r-warn').replaceChildren();
    $('r-opts').hidden = true; go.disabled = true; $('r-foot-sum').textContent = '';
    resetStage();
  }
  function openReplace(d) {
    $('r-form').reset();
    cur = d; resetNew();
    $('r-slot').value = d.replace;
    $('r-old').src = d.current;
    $('r-dl').href = d.current; $('r-dl').download = d.name;
    $('r-old-dims').textContent = (d.w ? d.w + ' × ' + d.h + ' px · ' : '') + d.kb + ' KB';
    $('r-title').textContent = 'Replace ' + d.name;
    $('r-site').hidden = !d.site;
    msg.textContent = ''; msg.className = '';
    go.classList.remove('busy'); go.textContent = 'Replace this photo';
    $('replace').showModal();
  }

  // drag a photo onto the drop area: it goes into the same file input
  ['dragenter', 'dragover'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(t => drop.addEventListener(t, e => { if (t === 'dragleave' && drop.contains(e.relatedTarget)) return; drop.classList.remove('over'); }));
  drop.addEventListener('drop', e => {
    e.preventDefault();
    const f = e.dataTransfer.files[0];
    if (!f) return;
    const dt = new DataTransfer(); dt.items.add(f);
    $('r-file').files = dt.files;
    $('r-file').dispatchEvent(new Event('change'));
  });

  $('r-file').addEventListener('change', async e => {
    const f = e.target.files[0], my = ++job;
    resetNew(); msg.className = 'bad'; msg.textContent = '';
    if (!f) return;
    if (!TYPES.includes(f.type) && !isHeic(f)) { msg.textContent = 'Only JPG, PNG, WebP or iPhone (HEIC) photos are allowed.'; return; }
    let bmp;
    try { bmp = await decode(f); }
    catch (err) { if (my === job) msg.textContent = err.message === 'heic' ? 'Could not load the iPhone photo converter. Check the internet connection, or export the photo as JPG.' : 'That file could not be opened as an image.'; return; }
    if (my !== job) { bmp.close?.(); return; }
    const heic = isHeic(f) && !TYPES.includes(f.type);
    src = { file: f, bmp, size: f.size, type: heic ? 'image/jpeg' : f.type, heic, alpha: !heic && f.type !== 'image/jpeg' && hasAlpha(bmp) };
    msg.className = ''; msg.textContent = '';
    const fl = $('r-drop-file');
    fl.replaceChildren(f.name, document.createElement('br'), Object.assign(document.createElement('small'), { textContent: kb(f.size) + ' · ' + bmp.width + ' × ' + bmp.height + ' · click to choose another' }));
    fl.hidden = false; drop.classList.add('has-file');
    buildSizes();
    if (src.heic) { const full = await render(1, 'image/jpeg', .92); if (my !== job) return; refUrl = URL.createObjectURL(full); }
    else refUrl = URL.createObjectURL(f);
    $('r-orig').src = refUrl;
    stage.classList.toggle('alpha', src.alpha);
    // Convert to JPG: on for photos; off for logos/graphics (PNG/WebP spots) and transparent images
    const graphic = /\.(png|webp|gif|svg)$/i.test(cur.name);
    jpg.disabled = src.heic || src.type === 'image/jpeg';
    jpg.checked = jpg.disabled || !(graphic || src.alpha);
    $('r-why').textContent = src.heic ? 'iPhone photos are always converted to JPG.'
      : src.type === 'image/jpeg' ? 'This photo is already a JPG.'
      : src.alpha ? 'This image has transparent areas. JPG would fill them with white, so it stays ' + (src.type === 'image/webp' ? 'WebP' : 'PNG') + '. Tick the box to convert anyway.'
      : graphic ? 'Kept in its own format because the current image is a logo or graphic. Tick the box for a smaller JPG.'
      : 'JPG gives the smallest file for photos.';
    $('r-opts').hidden = false;
    await encode(true);
  });
  // Resize choices: share of the original size; options over GOOD_PX are switched off (the server caps there)
  const SIZES = [['75%', .75], ['66.66%', 2 / 3], ['50%', .5], ['33.33%', 1 / 3], ['25%', .25]];
  let scale = 1, sizeJob = 0, sizeTimer = 0;
  const dimsAt = k => [Math.max(1, Math.round(src.bmp.width * k)), Math.max(1, Math.round(src.bmp.height * k))];
  function render(k, type, quality) { // draw + snapshot happen in one go, so one canvas is enough
    const [w, h] = dimsAt(k), x = canvas.getContext('2d');
    canvas.width = w; canvas.height = h;
    x.imageSmoothingQuality = 'high';
    if (type === 'image/jpeg') { x.fillStyle = '#fff'; x.fillRect(0, 0, w, h); } else x.clearRect(0, 0, w, h);
    x.drawImage(src.bmp, 0, 0, w, h);
    return new Promise(r => canvas.toBlob(r, type, quality));
  }
  function buildSizes() {
    const big = Math.max(src.bmp.width, src.bmp.height), fit = Math.min(1, GOOD_PX / big);
    scale = fit;
    // sizes over GOOD_PX are left out: the server caps there and they would slow the site down
    const box = $('r-size-opts'), opts = [[fit < 1 ? 'Auto' : 'Full size', fit], ...SIZES.filter(([, k]) => k < fit - 1e-9)];
    box.replaceChildren(...opts.map(([label, k], i) => {
      const [w, h] = dimsAt(k), el = document.createElement('label');
      el.className = 'size';
      el.innerHTML = '<input type="radio" name="size"><span class="pct"></span><span class="px"></span><span class="kb"></span>';
      const inp = el.firstChild;
      inp.value = k; inp.checked = i === 0;
      el.querySelector('.pct').textContent = label;
      if (i === 0) el.querySelector('.pct').append(Object.assign(document.createElement('span'), { className: 'rec', textContent: 'Best' }));
      el.title = i === 0 ? 'Fits the website (' + GOOD_PX + ' px max)' : label + ' of the original';
      el.querySelector('.px').textContent = w + ' × ' + h;
      el.querySelector('.kb').textContent = '…';
      inp.addEventListener('change', () => { scale = k; $('r-result').classList.add('busy'); encode(); });
      return el;
    }));
    $('r-sizes').hidden = big <= GOOD_PX / 2; // only worth offering for big photos
  }
  async function estimateSizes() { // size of every choice at the current quality and format
    if (!src) return;
    const my = ++sizeJob, type = outType(), qq = q.value / 100;
    for (const el of $('r-size-opts').children) {
      const inp = el.firstChild, out_ = el.querySelector('.kb');
      const k = +inp.value, blob = k === scale && out ? out : await render(k, type, qq);
      if (my !== sizeJob || !blob) return;
      out_.textContent = kb(blob.size); out_.classList.toggle('heavy', blob.size > GOOD_KB * 1024);
      el.classList.remove('busy');
    }
  }
  const sizesBusy = () => { for (const el of $('r-size-opts').children) el.classList.add('busy'); };
  q.addEventListener('input', () => { $('r-qv').value = q.value; clearTimeout(timer); $('r-result').classList.add('busy'); sizesBusy(); timer = setTimeout(encode, 120); });
  jpg.addEventListener('change', () => { sizesBusy(); encode(); });

  async function encode(first) {
    if (!src) return;
    const my = ++job, { bmp } = src, type = outType(), k = scale, [w, h] = dimsAt(k);
    q.disabled = type === 'image/png';
    const blob = await render(k, type, q.value / 100);
    if (my !== job || !blob) return;
    out = blob;
    if (outUrl) URL.revokeObjectURL(outUrl);
    outUrl = URL.createObjectURL(blob);
    const img = $('r-new');
    img.src = outUrl;
    const name = type === 'image/jpeg' ? 'JPG' : type === 'image/webp' ? 'WebP' : 'PNG';
    const saved = Math.round((1 - blob.size / src.size) * 100), res = $('r-result');
    res.classList.remove('busy');
    res.classList.toggle('heavy', blob.size > GOOD_KB * 1024);
    const stat = (lbl, big, px, cls) => { const d = document.createElement('div'); d.className = 'stat ' + cls; d.append(Object.assign(document.createElement('small'), { textContent: lbl }), Object.assign(document.createElement('b'), { textContent: big }), Object.assign(document.createElement('small'), { textContent: px })); return d; };
    res.replaceChildren(stat('Before', kb(src.size), bmp.width + ' × ' + bmp.height, 'from'), Object.assign(document.createElement('span'), { className: 'arrow', textContent: '→' }), stat('Upload', kb(blob.size) + ' ' + name, w + ' × ' + h, 'to'));
    if (saved > 0) res.append(Object.assign(document.createElement('span'), { className: 'pill', textContent: '−' + saved + '%' }));
    $('r-foot-sum').textContent = kb(blob.size) + ' ' + name + (saved > 0 ? ' · −' + saved + '%' : '');
    $('r-foot-sum').classList.toggle('heavy', blob.size > GOOD_KB * 1024);
    if (q.disabled) res.append(Object.assign(document.createElement('p'), { className: 'hint', textContent: 'PNG is lossless, so quality does not apply.' }));
    // warnings that still matter after compression
    warnings = [];
    if (cur.w) {
      const was = cur.w / cur.h, now = w / h;
      if (Math.abs(was - now) / was > 0.25) warnings.push('The shape is different from the current photo (' + (now > 1 ? 'wide' : 'tall') + ' instead of ' + (was > 1 ? 'wide' : 'tall') + '). It may be cropped on the page.');
      if (w / cur.w <= 0.6) warnings.push('The new photo is much smaller than the current one, so it may look blurry.');
    }
    if (blob.size > GOOD_KB * 1024) warnings.push('The result is still heavy: ' + kb(blob.size) + '. Lower the quality, pick a smaller size' + (type === 'image/png' ? ' or tick Convert to JPG' : '') + ' to get under ' + GOOD_KB + ' KB.');
    $('r-warn').replaceChildren(...warnings.map(t => Object.assign(document.createElement('li'), { textContent: t })));
    $('r-warn').hidden = !warnings.length;
    const tooBig = blob.size > MAX;
    msg.className = tooBig ? 'bad' : ''; msg.textContent = tooBig ? 'Still over the server limit of <?= h(UPLOAD_LIMIT_TXT) ?>. Lower the quality or pick a smaller size.' : '';
    go.disabled = tooBig;
    if (first) { // wipe in: the compressed version slides over the original, then the slider is yours
      $('r-compare').hidden = false; setMix(100); stage.classList.add('has-new');
      requestAnimationFrame(() => requestAnimationFrame(() => { stage.classList.add('anim'); setMix(50); }));
    }
    clearTimeout(sizeTimer); sizeTimer = setTimeout(estimateSizes, 150);
  }

  $('r-form').addEventListener('submit', e => {
    if (!out) { e.preventDefault(); return; }
    if (warnings.length && !confirm('Before you upload:\n\n- ' + warnings.join('\n- ') + '\n\nUpload it anyway?')) { e.preventDefault(); return; }
    // send the compressed photo instead of the original
    const ext = { 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/png': 'png' }[out.type];
    const stem = src.file.name.replace(/\.[^.]+$/, '') || 'photo', dt = new DataTransfer();
    dt.items.add(new File([out], stem + '.' + ext, { type: out.type }));
    $('r-file').files = dt.files;
    go.disabled = true; go.classList.add('busy'); go.textContent = 'Uploading…';
  });
})();
</script>
<?php endif; ?>
</body>
</html>
