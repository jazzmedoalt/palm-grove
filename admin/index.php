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
header("Content-Security-Policy: default-src 'none'; img-src 'self' blob: data:; style-src 'nonce-$nonce' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'nonce-$nonce'; frame-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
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
function flash(string $type, string $msg): void { $_SESSION['flash'] = [$type, $msg]; }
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

/** Decode and re-encode with GD: strips metadata and anything hidden inside the file. */
function reencode(string $tmp, string $mime, string $dest): void {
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
    if ($mime === 'image/jpeg') { imageinterlace($im, true); $ok = imagejpeg($im, $dest, 85); }
    elseif ($mime === 'image/png') { imagealphablending($im, false); imagesavealpha($im, true); $ok = imagepng($im, $dest, 6); }
    else { imagealphablending($im, false); imagesavealpha($im, true); $ok = imagewebp($im, $dest, 82); }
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
            $name = $stem . '-' . bin2hex(random_bytes(4)) . '.' . $up['ext'];
            reencode($up['tmp'], $up['mime'], SITE_ROOT . '/' . $dirRel . $name);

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
            flash('ok', 'Photo replaced' . (count($targets) > 1 ? ' on ' . count($targets) . ' spots' . ($pageCount > 1 ? " across $pageCount pages" : '') : '') . '. It is live now.');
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
            flash('ok', 'Change undone. The previous photo is back.');
            redirect($back);
        }
        throw new UserError('Unknown action.');
    } catch (UserError $e) {
        flash('err', $e->getMessage());
    } catch (Throwable $e) {
        error_log('[photo admin] ' . $e);
        flash('err', 'Something went wrong. Nothing was changed.');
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
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Nunito:wght@400;600;700;800&display=swap">
<style nonce="<?= h($nonce) ?>">
:root{--amber:#f0a030;--amber-hover:#d48a1a;--amber-light:#fdf3e0;--bg:#faf8f5;--border:#eee8e0;--dark:#2d2d42;--text:#4a4a5a;--muted:#6a6a7a;--white:#fff;--ok:#2f7d4f;--err:#b3261e;--r:10px}
*{box-sizing:border-box}
[hidden]{display:none!important}
html{scrollbar-width:thin;scrollbar-color:#d9cfc2 transparent}
body{margin:0;font:16px/1.55 Nunito,system-ui,sans-serif;color:var(--text);background:var(--bg)}
h1,h2,h3{color:var(--dark);line-height:1.2;margin:0}
a{color:var(--dark)}
:focus-visible{outline:3px solid var(--dark);outline-offset:2px}
button,.btn{font:inherit;font-weight:700;cursor:pointer;border-radius:999px;min-height:44px;padding:0 20px;border:2px solid transparent;display:inline-flex;align-items:center;justify-content:center;gap:8px;text-decoration:none;transition:background .15s,border-color .15s}
.btn-primary{background:var(--amber);color:var(--dark)}
.btn-primary:hover{background:var(--amber-hover)}
.btn-primary:disabled{opacity:.5;cursor:not-allowed}
.btn-ghost{background:transparent;color:var(--dark);border-color:var(--border)}
.btn-ghost:hover{border-color:var(--amber)}
.btn-link{background:none;border:0;padding:0 4px;min-height:44px;color:var(--dark);text-decoration:underline;text-underline-offset:3px}
input[type=text],input[type=password],input[type=search]{font:inherit;width:100%;min-height:44px;padding:8px 14px;border:2px solid var(--border);border-radius:var(--r);background:var(--white);color:var(--dark)}
input:focus{border-color:var(--amber);outline:none}
label{font-weight:700;color:var(--dark);display:block;margin:0 0 6px}
.note{padding:12px 16px;border-radius:var(--r);margin:0 0 20px;font-weight:600}
.note-ok{background:#e6f3eb;color:var(--ok)}
.note-err{background:#fbe9e7;color:var(--err)}

/* login */
.login{min-height:100vh;display:grid;place-items:center;padding:24px 16px}
.login form{width:100%;max-width:380px;background:var(--white);padding:36px 28px;border-radius:18px;box-shadow:0 20px 50px -30px rgba(45,45,66,.35)}
.login img{height:64px;display:block;margin:0 auto 20px}
.login h1{text-align:center;font-size:1.5rem;margin-bottom:4px}
.login p{text-align:center;margin:0 0 24px;color:var(--muted)}
.login .field{margin-bottom:16px}
.login button{width:100%;margin-top:8px}

/* app */
.top{display:flex;align-items:center;gap:16px;padding:10px 24px;background:var(--white);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:5}
.top img{height:40px}
.top h1{font-size:1.1rem;margin-right:auto}
.count{background:var(--dark);color:var(--white);border-radius:999px;font-size:.8rem;padding:1px 8px}
.app{display:grid;grid-template-columns:300px 1fr;min-height:calc(100vh - 61px)}
.side{background:var(--white);border-right:1px solid var(--border);padding:20px 16px;position:sticky;top:61px;height:calc(100vh - 61px);overflow:auto}
.side ol{list-style:none;margin:14px 0 0;padding:0}
.side a{display:flex;justify-content:space-between;gap:10px;padding:10px 12px;border-radius:8px;text-decoration:none;color:var(--text);font-size:.92rem}
.side a span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.side a small{color:var(--muted);flex:none}
.side a:hover{background:var(--bg)}
.side a[aria-current]{background:var(--amber-light);color:var(--dark);font-weight:700}
.side-note{font-size:.85rem;color:var(--muted);margin:16px 12px 0}
.side .side-note a{display:inline;padding:0 2px;border-radius:4px;color:var(--dark);font-weight:700;font-size:inherit;text-decoration:underline;text-underline-offset:3px}
.side .side-note a[aria-current]{background:var(--amber-light)}
.side .group{font-size:.75rem;font-weight:800;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;padding:16px 12px 4px}
main{padding:28px 32px 64px;min-width:0}
.page-head{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:12px;margin-bottom:24px}
.page-head h2{font-size:1.6rem}
.page-head p{margin:4px 0 0;color:var(--muted)}
.section{margin-top:36px;padding-top:24px;border-top:1px solid var(--border)}
.section:first-of-type{border-top:0;padding-top:0;margin-top:0}
.section h3{font-size:1.15rem}
.section .sub{color:var(--muted);margin:4px 0 16px;font-size:.92rem}
.site-flag{display:inline-block;background:var(--amber-light);color:var(--dark);font-weight:700;font-size:.85rem;padding:4px 10px;border-radius:6px;margin:0 0 16px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:28px 24px}
.grid-wide{grid-template-columns:repeat(auto-fill,minmax(min(340px,100%),1fr))}
.photo img{width:100%;aspect-ratio:4/3;object-fit:cover;border-radius:var(--r);background:repeating-conic-gradient(#f1ebe3 0 25%,#fff 0 50%) 0 0/16px 16px;display:block}
.photo .name{font-weight:800;color:var(--dark);margin:10px 0 0;word-break:break-all;font-size:.95rem}
.photo .meta{color:var(--muted);font-size:.85rem;margin:2px 0 0}
.photo .alt{font-size:.88rem;margin:6px 0 0;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.photo .uses{font-size:.85rem;color:var(--dark);margin:6px 0 0}
.photo .actions{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:center;margin-top:8px}
.photo .actions .btn-primary{min-height:40px;padding:0 16px}
.empty{padding:48px 0;color:var(--muted)}
.where{font-size:.85rem;margin:6px 0 0}
.where summary{cursor:pointer;font-weight:700;color:var(--dark);min-height:32px;display:flex;align-items:center}
.where ul{margin:4px 0 0;padding-left:18px;max-height:180px;overflow:auto}
.uses a{color:var(--dark);font-weight:700}

/* dialogs */
dialog{border:0;border-radius:18px;padding:0;max-width:min(960px,calc(100vw - 32px));width:100%;color:var(--text);box-shadow:0 30px 80px -30px rgba(45,45,66,.5)}
dialog::backdrop{background:rgba(45,45,66,.55)}
.dlg-head{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:16px 24px;border-bottom:1px solid var(--border)}
.dlg-head h3{font-size:1.15rem}
.dlg-body{padding:24px}
#viewer{max-width:min(1280px,calc(100vw - 32px))}
#viewer iframe{width:100%;height:72vh;border:0;display:block;background:var(--bg)}
#viewer .dlg-body{padding:12px 24px}
.compare{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-bottom:20px}
.compare figure{margin:0}
.compare figcaption{font-weight:700;color:var(--dark);margin-bottom:6px}
#r-new:not([src]){visibility:hidden}
.compare img{width:100%;aspect-ratio:4/3;object-fit:contain;background:var(--bg);border-radius:var(--r);display:block}
.drop{border:2px dashed #e0d5c6;border-radius:var(--r);padding:18px;text-align:center;background:var(--bg)}
.drop input{max-width:100%}
.hint{font-size:.85rem;color:var(--muted);margin:8px 0 0}
#r-msg{min-height:1.5em;font-weight:600;margin:12px 0 0}
#r-msg.bad{color:var(--err)}
.dims{font-size:.88rem;font-weight:700;color:var(--dark);margin:6px 0 0}
.dims.big{color:var(--err)}
.advice{background:var(--amber-light);border-radius:var(--r);padding:14px 18px;margin:0 0 16px;color:var(--dark);font-size:.92rem}
.advice p{margin:6px 0 0}
.warn{background:#fbe9e7;color:var(--err);border-radius:var(--r);padding:12px 18px 12px 34px;margin:12px 0 0;font-weight:600;font-size:.92rem}
.warn li+li{margin-top:4px}
.dlg-foot{display:flex;justify-content:flex-end;gap:12px;padding:16px 24px;border-top:1px solid var(--border)}
.change{display:grid;grid-template-columns:72px 72px 1fr auto;gap:14px;align-items:center;padding:14px 0;border-bottom:1px solid var(--border)}
.change img{width:72px;height:54px;object-fit:cover;border-radius:6px;background:var(--bg)}
.change p{margin:0;font-size:.9rem}
.change .when{color:var(--muted);font-size:.82rem}
.files{background:var(--bg);border-radius:var(--r);padding:14px 18px;margin:0 0 20px;font-size:.88rem}
.files ul{margin:6px 0 0;padding-left:18px;word-break:break-all}

@media (max-width:860px){
  .app{grid-template-columns:1fr}
  .side{position:static;height:auto;max-height:45vh;border-right:0;border-bottom:1px solid var(--border)}
  main{padding:20px 16px 48px}
  .top{padding:10px 16px}
  .top h1{font-size:1rem}
  .compare{grid-template-columns:1fr}
  .change{grid-template-columns:56px 56px 1fr}
  .change form{grid-column:1/-1}
}
@media (prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}
</style>
</head>
<body>
<?php if (!$authed): ?>
<div class="login">
  <form method="post" autocomplete="on">
    <img src="/img/logo/pglogo.png" alt="Palm Grove Montessori Academy">
    <h1>Photo manager</h1>
    <p>Sign in to change the photos on the website.</p>
    <?php if ($flash): ?><div class="note note-<?= h($flash[0]) ?>" role="alert"><?= h($flash[1]) ?></div><?php endif; ?>
    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
    <input type="hidden" name="action" value="login">
    <div class="field"><label for="user">Username</label><input type="text" id="user" name="user" autocomplete="username" required autofocus></div>
    <div class="field"><label for="pass">Password</label><input type="password" id="pass" name="pass" autocomplete="current-password" required></div>
    <button class="btn-primary" type="submit">Sign in</button>
  </form>
</div>
<?php else:
  $page = $idx[$cur] ?? ['title' => '', 'slots' => []];
  $count = count($page['slots']);
?>
<header class="top">
  <img src="/img/logo/pglogo.png" alt="Palm Grove">
  <h1>Photo manager</h1>
  <button class="btn-ghost" type="button" data-open="changes">Changes <span class="count"><?= count($live) ?></span></button>
  <form method="post">
    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
    <input type="hidden" name="action" value="logout">
    <button class="btn-link" type="submit">Sign out</button>
  </form>
</header>

<div class="app">
  <nav class="side" aria-label="Website pages">
    <label for="filter">Find a page</label>
    <input type="search" id="filter" placeholder="Type a page name">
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
    <?php if ($shared): ?>
    <p class="side-note"><?php if ($hidden): ?><?= $hidden ?> more pages only show shared images (like the logos), so they are not listed here (search still finds them). <?php endif; ?>Change logos and photos used on several pages in <a href="?p=@shared" <?= $cur === '@shared' ? 'aria-current="page"' : '' ?>>Shared images</a>.</p>
    <?php endif; ?>
  </nav>

  <main>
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
        <img src="<?= h($url) ?>" alt="" loading="lazy">
        <figcaption>
          <p class="name"><?= h(basename($file)) ?></p>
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
        <p><?= h(page_url($cur)) ?> · <?= $count ?> photo<?= $count === 1 ? '' : 's' ?></p>
      </div>
      <a class="btn btn-ghost" href="<?= h(page_url($cur)) ?>" target="_blank" rel="noopener">Open live page</a>
    </div>

    <?php if (!$groups): ?>
      <p class="empty">This page has no photos.</p>
    <?php endif; ?>

    <?php foreach ($groups as $key => $g): $isSite = str_starts_with($key, 'chrome-'); ?>
    <section class="section">
      <h3><?= h($g['label']) ?></h3>
      <p class="sub"><?= count($g['slots']) ?> photo<?= count($g['slots']) === 1 ? '' : 's' ?> in this section</p>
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
            <img src="<?= h($url) ?>" alt="" loading="lazy">
          <?php else: ?>
            <div class="empty">Image not found on this server</div>
          <?php endif; ?>
          <figcaption>
            <p class="name"><?= h(basename($plain)) ?></p>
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
    <div class="dlg-head"><h3 id="r-title">Replace photo</h3><button class="btn-ghost" type="button" data-close>Cancel</button></div>
    <div class="dlg-body">
      <p class="site-flag" id="r-site" hidden>This changes the photo on every page that uses it.</p>
      <div class="compare">
        <figure><figcaption>Now</figcaption><img id="r-old" alt="Current photo"><p class="dims" id="r-old-dims"></p><a class="btn btn-link" id="r-dl" download>Download the current photo (full size) as a backup</a></figure>
        <figure><figcaption>New</figcaption><img id="r-new" alt="New photo preview"><p class="dims" id="r-new-dims">Choose a photo to compare</p></figure>
      </div>
      <div class="advice">
        <strong>Please upload a small, compressed JPG photo, not a large PNG.</strong>
        <p>Heavy photos slow the website down. That directly lowers the site's Google PageSpeed Insights score and its SEO ranking. Aim for <strong>under <?= GOOD_MAX_KB ?> KB</strong> and <strong>no wider than <?= GOOD_MAX_PX ?> px</strong>. You can shrink a photo for free at squoosh.app (choose MozJPEG, quality about 75).</p>
      </div>
      <div class="drop">
        <label for="r-file">Choose the new photo</label>
        <input type="file" id="r-file" name="photo" accept=".jpg,.jpeg,.png,.webp,image/jpeg,image/png,image/webp" required>
        <p class="hint">JPG recommended (PNG and WebP also accepted) · up to <?= h(UPLOAD_LIMIT_TXT) ?> · a similar shape to the current photo looks best.</p>
      </div>
      <p id="r-msg" role="status"></p>
      <ul id="r-warn" class="warn" role="alert" hidden></ul>
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
      <input type="hidden" name="action" value="replace">
      <input type="hidden" name="p" value="<?= h($cur) ?>">
      <input type="hidden" name="slot" id="r-slot">
    </div>
    <div class="dlg-foot"><button class="btn-primary" type="submit" id="r-go" disabled>Replace this photo</button></div>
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
  const MAX = <?= UPLOAD_LIMIT ?>, TYPES = ['image/jpeg', 'image/png', 'image/webp'];

  document.addEventListener('click', e => {
    const t = e.target.closest('[data-close],[data-open],[data-show],[data-replace]');
    if (!t) return;
    if (t.dataset.close !== undefined) t.closest('dialog').close();
    else if (t.dataset.open) $(t.dataset.open).showModal();
    else if (t.dataset.show) showOnPage(t.dataset.show, t.dataset.src, +t.dataset.k, t.dataset.title);
    else openReplace(t.dataset);
  });

  // page list filter
  $('filter').addEventListener('input', e => {
    const q = e.target.value.trim().toLowerCase();
    filterPages(e.target.value.trim().toLowerCase());
  });
  // matches the sidebar name, the page title, or the name used in the site menu / footer
  function filterPages(q) {
    document.querySelectorAll('#pages li[data-row]').forEach(li => {
      const hay = (li.textContent + ' ' + li.querySelector('a').title + ' ' + (li.dataset.names || '')).toLowerCase();
      li.hidden = q ? !hay.includes(q) : li.dataset.extra !== undefined;
    });
    document.querySelectorAll('#pages li.group').forEach(g => { // hide group headings with nothing under them
      let n = g.nextElementSibling, any = false;
      for (; n && !n.classList.contains('group'); n = n.nextElementSibling) if (!n.hidden) any = true;
      g.hidden = !any;
    });
  }
  filterPages('');
  document.querySelector('.side [aria-current]')?.scrollIntoView({ block: 'center' });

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

  // Replace: preview + quick checks (the server checks everything again)
  let blobUrl = null, cur = null, warnings = [];
  const GOOD_PX = <?= GOOD_MAX_PX ?>, GOOD_KB = <?= GOOD_MAX_KB ?>;
  function openReplace(d) {
    $('r-form').reset();
    $('r-slot').value = d.replace;
    $('r-old').src = d.current;
    $('r-dl').href = d.current; $('r-dl').download = d.name;
    $('r-old-dims').textContent = (d.w ? d.w + ' × ' + d.h + ' px · ' : '') + d.kb + ' KB';
    $('r-new-dims').textContent = 'Choose a photo to compare';
    $('r-warn').hidden = true; $('r-warn').replaceChildren();
    cur = d;
    $('r-new').removeAttribute('src');
    $('r-title').textContent = 'Replace ' + d.name;
    $('r-site').hidden = !d.site;
    $('r-msg').textContent = ''; $('r-msg').className = '';
    $('r-go').disabled = true; $('r-go').textContent = 'Replace this photo';
    $('replace').showModal();
  }
  $('r-file').addEventListener('change', e => {
    const f = e.target.files[0], msg = $('r-msg'), go = $('r-go');
    if (blobUrl) URL.revokeObjectURL(blobUrl);
    go.disabled = true; msg.className = 'bad';
    warnings = []; $('r-warn').hidden = true; $('r-warn').replaceChildren();
    $('r-new-dims').textContent = 'Choose a photo to compare';
    if (!f) { msg.textContent = ''; return; }
    if (!TYPES.includes(f.type)) { msg.textContent = 'Only JPG, PNG or WebP photos are allowed.'; return; }
    if (f.size > MAX) { msg.textContent = 'That photo is ' + (f.size / 1048576).toFixed(1) + ' MB. The limit is <?= h(UPLOAD_LIMIT_TXT) ?>.'; return; }
    blobUrl = URL.createObjectURL(f);
    const img = $('r-new');
    img.onload = () => {
      const w = img.naturalWidth, h = img.naturalHeight, kb = Math.round(f.size / 1024), dims = $('r-new-dims');
      msg.className = ''; msg.textContent = '';
      dims.textContent = w + ' × ' + h + ' px · ' + kb + ' KB';
      if (cur.w) {
        const ratio = w / cur.w;
        dims.append(document.createElement('br'), ratio >= 1.5 ? (ratio.toFixed(1) + '× wider than the current photo') : ratio <= 0.6 ? 'Much smaller than the current photo, it may look blurry' : 'Similar size to the current photo');
        const was = cur.w / cur.h, now = w / h;
        if (Math.abs(was - now) / was > 0.25) warnings.push('The shape is different from the current photo (' + (now > 1 ? 'wide' : 'tall') + ' instead of ' + (was > 1 ? 'wide' : 'tall') + '). It may be cropped on the page.');
      }
      if (Math.max(w, h) > GOOD_PX) warnings.push('The resolution is too big: ' + w + ' × ' + h + ' px. Resize it to ' + GOOD_PX + ' px or less on the longest side.');
      if (kb > GOOD_KB) warnings.push('The file is heavy: ' + (kb >= 1024 ? (kb / 1024).toFixed(1) + ' MB' : kb + ' KB') + '. Compress it to under ' + GOOD_KB + ' KB.');
      if (f.type === 'image/png') warnings.push('This is a PNG. Photos are much lighter as JPG. Please export it as JPG.');
      if (warnings.length) {
        dims.classList.add('big');
        warnings.forEach(t => { const li = document.createElement('li'); li.textContent = t; $('r-warn').append(li); });
        $('r-warn').hidden = false;
      } else dims.classList.remove('big');
      go.disabled = false;
    };
    img.onerror = () => { msg.textContent = 'That file could not be opened as an image.'; };
    img.src = blobUrl;
  });
  $('r-form').addEventListener('submit', e => {
    if (warnings.length && !confirm('This photo may slow the website down and hurt its Google score:\n\n- ' + warnings.join('\n- ') + '\n\nUpload it anyway?')) { e.preventDefault(); return; }
    $('r-go').disabled = true; $('r-go').textContent = 'Uploading…';
  });
})();
</script>
<?php endif; ?>
</body>
</html>
