<?php
declare(strict_types=1);

/* ================= SETTINGS: change these ================= */
// Prefer host environment (Docker `environment:` / cPanel SetEnv) over the fallback below.
// The fallback keeps the live site working until the env vars are set; rotate the password there,
// because the old one is in git history. define() (not const) so getenv() can run.
define('ADMIN_USER', getenv('PG_ADMIN_USER') ?: 'palmgrove');
define('ADMIN_PASS', getenv('PG_ADMIN_PASS') ?: 'N0YmlUXwDdsZ8ZuMlZSu');
const MAX_UPLOAD_MB  = 8;          // largest photo accepted (also capped by the server's PHP upload limit)
const MAX_PIXELS     = 25000000;   // 25 MP: blocks "image bombs"
const IDLE_MINUTES   = 30;         // auto sign-out
const GOOD_MAX_PX    = 2000;       // advice: longest side of a web photo
const GOOD_MAX_KB    = 500;        // advice: file size of a web photo
/* ========================================================== */

ini_set('display_errors', '0'); // never leak PHP warnings (file paths, line numbers) into a response, whatever the host php.ini says
date_default_timezone_set('America/Chicago'); // Plano, TX: times in the change log
define('SITE_ROOT', realpath(dirname(__DIR__)));
const DATA_DIR  = __DIR__ . '/.data';
const DATA_HEAD = "<?php http_response_code(404); exit; ?>\n"; // data files can never be read over the web
const IMG_TYPES = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp'];
const IMG_RE    = '/<img\b[^>]*?\ssrc="([^"]*)"[^>]*>/i';
// editable text: the innermost element of these kinds that holds only words and inline tags (links, bold...)
const TEXT_TAGS = 'p|li|h[1-6]|figcaption|blockquote|dt|dd|td|th|button|label|a|span';
const INLINE    = ['a', 'span', 'strong', 'b', 'em', 'i', 'u', 's', 'small', 'sup', 'sub', 'mark', 'abbr', 'time', 'code', 'q', 'cite', 'br', 'wbr'];
const TEXT_RE   = '~<(?<tag>' . TEXT_TAGS . ')\b[^>]*>(?<in>(?:[^<]|<(?!/?(?:p|li|h[1-6]|figcaption|blockquote|dt|dd|td|th|button|label|div|section|article|aside|main|header|footer|nav|ul|ol|table|tr|img|picture|svg|video|iframe|form|input|select|textarea)\b))*?)</(?P=tag)\s*>~i';
const TEXT_MAX  = 5000; // characters in one edited element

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
header_remove('X-Powered-By'); // don't advertise the PHP version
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
function clean_text(string $s): string { return trim(preg_replace('/[\s\x{00A0}]+/u', ' ', html_entity_decode(strip_tags($s), ENT_QUOTES | ENT_HTML5, 'UTF-8'))); }
function web_path(string $rel): string { return '/' . implode('/', array_map('rawurlencode', explode('/', $rel))); }
function page_url(string $rel): string {
    if ($rel === 'index.html') return '/';
    return str_ends_with($rel, '/index.html') ? web_path(substr($rel, 0, -10)) : web_path($rel);
}
function redirect(string $page = '', bool $text = false): never {
    $q = ($page !== '' ? '&p=' . rawurlencode($page) : '') . ($text ? '&m=text' : '');
    header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?') . ($q !== '' ? '?' . substr($q, 1) : ''), true, 303);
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

/** Inline tags inside an element's HTML, or null when it holds anything else (or they don't nest cleanly). */
function inline_tags(string $in): ?array {
    preg_match_all('~<(/?)([a-z][a-z0-9]*)\b[^>]*>~i', $in, $tm, PREG_SET_ORDER);
    $stack = []; $open = [];
    foreach ($tm as $t) {
        $name = strtolower($t[2]);
        if (!in_array($name, INLINE, true)) return null;
        if ($name === 'br' || $name === 'wbr') continue;
        if ($t[1] === '') { $stack[] = $name; $open[] = $t[0]; }
        elseif (array_pop($stack) !== $name) return null;
    }
    return $stack ? null : $open;
}

/** Editable text elements: [0] whole element, 'tag', 'in' (inner HTML), each [string, offset] like page_imgs().
 *  Null when PCRE gives up on the page (e.g. backtrack limit on a shared host): callers must not guess. */
function page_texts(string $html): ?array {
    $masked = mask_html($html);
    if ($masked === null || preg_match_all(TEXT_RE, $masked, $mm, PREG_OFFSET_CAPTURE | PREG_SET_ORDER) === false) {
        error_log('[site editor] text index failed: ' . preg_last_error_msg());
        return null;
    }
    $out = [];
    foreach ($mm as $m) {
        $tag = strtolower($m['tag'][0]); $off = $m['in'][1];
        $in = substr($html, $off, strlen($m['in'][0]));
        // <li><a>Menu</a></li> on one page, <a>Menu</a> on another: edit the link's words either way
        while (preg_match('~^(\s*<(a|span)\b[^>]*>)(.*)</\2\s*>\s*$~is', $in, $w) && inline_tags($w[3]) !== null) {
            $tag = strtolower($w[2]); $off += strlen($w[1]); $in = $w[3];
        }
        if (inline_tags($in) === null || !preg_match('/[\p{L}\p{N}]/u', clean_text($in))) continue;
        $out[] = [[substr($html, $m[0][1], strlen($m[0][0])), $m[0][1]], 'tag' => [$tag, $m['tag'][1]], 'in' => [$in, $off]];
    }
    return $out;
}

/** Inline tag names only, e.g. ['a','strong']: two copies of a menu text with the same skeleton can take the same edit. */
function tag_skeleton(string $raw): array {
    return array_map(fn($t) => strtolower(preg_replace('~^<([a-z0-9]+).*$~is', '$1', $t)), inline_tags($raw) ?? []);
}

/** One spot: page + position + exact HTML (so a stale screen can't overwrite newer text).
 *  Menu/footer text: its words, so every page's copy is found even where the markup differs slightly. */
function text_id(string $basis): string { return 't' . substr(sha1($basis), 0, 15); }

/** Turn the editor's markup (text plus <strong> <em> <br> and <kN>: "keep original inline tag N") into safe HTML.
 *  Nothing the browser sends becomes markup except those tokens; original links/spans can be kept or dropped, never added.
 *  A <kN> this copy doesn't have is unwrapped to its words: a menu copy written as <a> on one page and <li><a> on another. */
function build_text(string $raw, string $body): string {
    $body = trim(str_replace(["\r\n", "\r"], "\n", $body));
    if ($body === '' || clean_text(preg_replace('~</?(?:strong|em|k\d{1,3})>|<br>~', '', $body)) === '') throw new UserError('The text cannot be empty. To remove words, keep at least a few.');
    if (mb_strlen($body) > TEXT_MAX) throw new UserError('That text is too long (over ' . TEXT_MAX . ' characters).');
    $keep = inline_tags($raw) ?? [];
    $out = ''; $stack = [];
    foreach (preg_split('~(</?(?:strong|em|k\d{1,3})>|<br>)~', $body, -1, PREG_SPLIT_DELIM_CAPTURE) as $i => $part) {
        if ($i % 2 === 0) { $out .= htmlspecialchars(str_replace("\n", ' ', $part), ENT_NOQUOTES | ENT_SUBSTITUTE, 'UTF-8'); continue; }
        if ($part === '<br>') { $out .= '<br>'; continue; }
        preg_match('~^<(/?)(strong|em|k(\d+))>$~', $part, $m);
        $isKeep = ($m[3] ?? '') !== '';
        if ($isKeep && !isset($keep[(int)$m[3]])) continue; // this copy has no such tag (or a forged number): keep just the words
        if ($m[1] === '') {
            $stack[] = $m[2];
            $out .= $isKeep ? $keep[(int)$m[3]] : "<$m[2]>";
        } else {
            if (array_pop($stack) !== $m[2]) throw new UserError('The formatting got mixed up. Press Reset and try again.');
            $out .= '</' . ($isKeep ? strtolower(preg_replace('~^<([a-z0-9]+).*$~is', '$1', $keep[(int)$m[3]])) : $m[2]) . '>';
        }
    }
    if ($stack) throw new UserError('The formatting got mixed up. Press Reset and try again.');
    // same rule the indexer uses: text with no letter or digit would drop out of the index and break Undo
    if (!preg_match('/[\p{L}\p{N}]/u', clean_text($out))) throw new UserError('The text needs at least one letter or number.');
    preg_match('~^(\s*).*?(\s*)$~s', $raw, $ws); // keep the original line breaks/indent around the text
    return $ws[1] . trim($out) . $ws[2];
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

/* ---------- page layout: the sections the builder moves, copies and deletes ---------- */
const VOID_TAGS = ['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr'];

/** Blank out what is never edited (head, scripts, styles, comments...), same length so offsets still point into $html. */
function mask_html(string $html): ?string {
    return preg_replace_callback('~<(head|script|style|svg|noscript|template|select|textarea)\b.*?</\1\s*>|<!--.*?-->~is', fn($m) => str_repeat(' ', strlen($m[0])), $html);
}

/** Heading of a block (first h1-h3 inside it), else a name made from its class. */
function block_label(string $html, int $start, int $end, string $open): string {
    $label = '';
    if (preg_match('~<h[1-3]\b[^>]*>(.*?)</h[1-3]>~is', $html, $hm, PREG_OFFSET_CAPTURE, $start) && $hm[0][1] < $end) $label = clean_text($hm[1][0]);
    if ($label === '' && preg_match('~class="([^"]+)"~', $open, $cm)) $label = preg_replace('/(?<! section)$/', ' section', ucfirst(str_replace(['-', '_'], ' ', explode(' ', trim($cm[1]))[0])));
    return mb_strimwidth($label ?: 'Untitled section', 0, 80, '…');
}

/** Top-level blocks between the site header (nav) and the footer. The children of a <main> that holds 2+ elements
 *  are blocks too (their own container: they move only among themselves, the page's styles expect them there).
 *  'hdr'/'ftr': byte ranges of the site header and footer. Null when the page can't be read safely. */
function page_layout(string $html): ?array {
    $masked = mask_html($html);
    $body = $masked === null ? false : stripos($masked, '<body');
    if ($body === false || !preg_match_all('~<(/?)([a-z][a-z0-9-]*)\b[^>]*>~i', $masked, $tm, PREG_OFFSET_CAPTURE | PREG_SET_ORDER, $body)) return null;
    $stack = []; $nodes = [];
    foreach ($tm as $t) {
        $name = strtolower($t[2][0]); $at = $t[0][1]; $tag = $t[0][0];
        if ($t[1][0] === '') {
            $void = in_array($name, VOID_TAGS, true) || str_ends_with($tag, '/>');
            $d = count($stack); // body is $stack[0]
            $node = null;
            if ($d === 1 || ($d === 2 && $stack[1]['name'] === 'main')) {
                $node = count($nodes);
                $nodes[] = ['tag' => $name, 'start' => $at, 'end' => $void ? $at + strlen($tag) : null, 'open' => $tag, 'inner' => $at + strlen($tag), 'parent' => $d === 2 ? $stack[1]['node'] : null];
            }
            if (!$void) $stack[] = ['name' => $name, 'node' => $node];
            continue;
        }
        for ($k = count($stack) - 1; $k >= 0 && $stack[$k]['name'] !== $name; $k--);
        if ($k < 0) continue; // stray closing tag
        for ($j = count($stack) - 1; $j >= $k; $j--) {
            if ($stack[$j]['node'] !== null) {
                $nodes[$stack[$j]['node']]['end'] = $j === $k ? $at + strlen($tag) : $at; // unclosed (e.g. <p>) ends where its parent does
                $nodes[$stack[$j]['node']]['close'] = $at;
            }
        }
        array_splice($stack, $k);
    }
    foreach ($nodes as $n) if ($n['end'] === null) return null;
    $top = array_keys(array_filter($nodes, fn($n) => $n['parent'] === null));
    // site header: the nav (or a <header> holding it) and whatever site-header elements follow it directly
    $hdr = null; $ftr = null; $first = null;
    foreach ($top as $i) {
        $n = $nodes[$i];
        if ($n['tag'] === 'footer' && $hdr) { $ftr = [$n['start'], $n['end']]; break; }
        $isHead = $n['tag'] === 'nav' || ($n['tag'] === 'header' && stripos(substr($masked, $n['start'], $n['end'] - $n['start']), '<nav') !== false);
        if ($isHead && $first === null) { $hdr = $hdr ? [$hdr[0], $n['end']] : [$n['start'], $n['end']]; continue; }
        if ($hdr && $first === null) $first = $i;
    }
    if (!$hdr || !$ftr) return null;
    $containers = ['body' => [$hdr[1], $ftr[0]]];
    $blocks = [];
    foreach ($top as $i) {
        $n = $nodes[$i];
        if ($n['start'] < $hdr[1] || $n['end'] > $ftr[0]) continue;
        $kids = array_values(array_filter($nodes, fn($c) => $c['parent'] === $i));
        if ($n['tag'] === 'main' && count($kids) > 1) {
            $ck = 'main' . $n['start'];
            $containers[$ck] = [$n['inner'], $n['close']];
            foreach ($kids as $c) $blocks[] = $c + ['container' => $ck];
        } else {
            $blocks[] = $n + ['container' => 'body'];
        }
    }
    // a comment right before a block ("<!-- FAQ -->") travels with it
    $prev = [];
    foreach ($blocks as $bi => &$b) {
        $from = $prev[$b['container']] ?? $containers[$b['container']][0];
        if (preg_match('~(?:<!--(?:(?!-->).)*-->\s*)+$~s', substr($html, $from, $b['start'] - $from), $cm)) $b['start'] -= strlen($cm[0]);
        $prev[$b['container']] = $b['end'];
        $b['i'] = $bi;
        $b['html'] = substr($html, $b['start'], $b['end'] - $b['start']);
        $hasContent = preg_match('/[\p{L}\p{N}]/u', clean_text(substr($masked, $b['start'], $b['end'] - $b['start']))) || stripos($b['html'], '<img') !== false;
        $b['label'] = $hasContent ? block_label($html, $b['start'], $b['end'], $b['open'])
            : 'Decoration' . (preg_match('~class="([^"]+)"~', $b['open'], $cm) ? ' (' . str_replace(['-', '_'], ' ', explode(' ', trim($cm[1]))[0]) . ')' : '');
        // a copy loses its ids: blocks whose ids the page's own scripts or styles use would not work as a copy
        $b['copyable'] = true;
        if (preg_match_all('~\sid="([^"]+)"~', $b['html'], $im)) {
            preg_match_all('~<(script|style)\b[^>]*>(.*?)</\1\s*>~is', $html, $code);
            $code = implode("\n", $code[2]);
            foreach ($im[1] as $id) if (preg_match('~getElementById\(\s*[\'"]' . preg_quote($id, '~') . '[\'"]|#' . preg_quote($id, '~') . '(?![\w-])~', $code)) $b['copyable'] = false;
        }
        unset($b['parent'], $b['inner'], $b['close']);
    }
    unset($b);
    return ['blocks' => $blocks, 'containers' => $containers, 'hdr' => $hdr, 'ftr' => $ftr];
}

/** The page with one container's blocks replaced by $list (block HTML strings, new order/set).
 *  Inline scripts sitting between blocks move after the last block, so they still find every element they look for. */
function rebuild_layout(string $html, array $lay, string $ck, array $list): string {
    [$cs, $ce] = $lay['containers'][$ck];
    $bl = array_values(array_filter($lay['blocks'], fn($b) => $b['container'] === $ck));
    $gaps = []; $pos = $cs;
    foreach ($bl as $b) { $gaps[] = substr($html, $pos, $b['start'] - $pos); $pos = $b['end']; }
    $gaps[] = substr($html, $pos, $ce - $pos);
    $last = array_pop($gaps); $head = array_shift($gaps); $scripts = '';
    foreach ($gaps as &$g) $g = preg_replace_callback('~\s*(?:<!--(?:(?!-->).)*-->\s*)*<script\b.*?</script\s*>~is', function ($m) use (&$scripts) { $scripts .= $m[0]; return ''; }, $g);
    unset($g);
    // spacing for new gaps: the first inner gap, else the line break + indent before the first block
    $sep = $gaps[0] ?? ("\n\n" . (preg_match('~[ \t]*$~', $head, $im) ? $im[0] : ''));
    $out = $head;
    foreach (array_values($list) as $i => $b) $out .= ($i ? ($gaps[$i - 1] ?? $sep) : '') . $b;
    return substr($html, 0, $cs) . $out . $scripts . $last . substr($html, $ce);
}

/** Reverse one section change on a page that was edited since (so the snapshot no longer fits):
 *  the moved/copied/added section is found by its exact HTML; a deleted one is put back where it was. */
function undo_layout(string $html, array $u): string {
    $later = new UserError('This section was changed again later. Undo the newer changes on this page first.');
    $lay = page_layout($html) ?? throw $later;
    $ck = array_keys($lay['containers'])[$u['c']] ?? throw $later;
    $list = array_column(array_values(array_filter($lay['blocks'], fn($b) => $b['container'] === $ck)), 'html');
    $hits = array_keys($list, $u['block'], true);
    $at = in_array($u['to'], $hits, true) ? $u['to'] : (count($hits) === 1 ? $hits[0] : null);
    if ($u['op'] === 'del') array_splice($list, min($u['to'], count($list)), 0, [$u['block']]);
    elseif ($at === null) throw $later;
    elseif ($u['op'] === 'move') array_splice($list, $u['from'], 0, array_splice($list, $at, 1));
    else array_splice($list, $at, 1); // copy or new block: take it out
    return rebuild_layout($html, $lay, $ck, $list);
}

function parse_page(string $rel, string $html): array {
    $title = preg_match('~<title[^>]*>(.*?)</title>~is', $html, $t) ? clean_text($t[1]) : $rel;
    preg_match_all('~<(/?)(section|header|footer|nav)\b([^>]*)>~i', $html, $tags, PREG_OFFSET_CAPTURE | PREG_SET_ORDER);
    $stack = []; $ti = 0; $slots = []; $texts = []; $seen = []; $tseen = []; $labels = [];
    // Google's copy of the business facts (hours, phone...): edits to the visible text don't reach it
    preg_match_all('~<script[^>]*application/ld\+json[^>]*>(.*?)</script>~is', $html, $ldm);
    $ld = mb_strtolower(implode(' ', array_map(fn($j) => json_encode(json_decode($j), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?: $j, $ldm[1])));
    // photos and text in page order, so one walk over the section tags serves both
    $items = [];
    foreach (page_imgs($html) as $n => $m) $items[] = [$m[0][1], 'img', $n, $m];
    $pt = page_texts($html);
    foreach ($pt ?? [] as $n => $m) $items[] = [$m[0][1], 'text', $n, $m];
    usort($items, fn($a, $b) => $a[0] <=> $b[0]);
    $lay = page_layout($html);
    foreach ($items as [$off, $kind, $n, $m]) {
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
        // the builder's blocks decide: only the site's own header/footer is "every page"; a page's <header> is content
        $blk = null;
        if ($lay) {
            $chrome = $off >= $lay['hdr'][0] && $off < $lay['hdr'][1] ? 'header' : ($off >= $lay['ftr'][0] && $off < $lay['ftr'][1] ? 'footer' : null);
            foreach ($lay['blocks'] as $b) if ($off >= $b['start'] && $off < $b['end']) $blk = $b;
            if ($chrome) [$key, $label] = $chrome === 'footer' ? ['chrome-footer', 'Site footer'] : ['chrome-header', 'Site header & menu'];
            elseif ($blk) [$key, $label] = ['b' . $blk['i'], $blk['label']];
            else [$key, $label] = ['body', 'Main page area'];
        }
        if ($kind === 'text') {
            $tag = $m['tag'][0]; $raw = $m['in'][0]; $plain = clean_text($raw);
            $site = $chrome !== null; // menu/footer text is the same on every page: one edit changes all copies
            $texts[] = [
                'id'   => text_id($site ? "site|$chrome|$plain" : "$rel|$n|$raw"),
                'page' => $rel, 'n' => $n, 'k' => $tseen["$tag|$plain"] = ($tseen["$tag|$plain"] ?? -1) + 1,
                'tag'  => $tag, 'raw' => $raw, 'plain' => $plain,
                'sec'  => $key, 'section' => $label, 'site' => $site, 'file' => null, 'blk' => $blk['i'] ?? null,
                'ld'   => $ld !== '' && mb_strlen($plain) >= 5 && str_contains($ld, mb_strtolower($plain)),
            ];
            continue;
        }
        $raw  = $m[1][0];
        $k    = $seen[$raw] = ($seen[$raw] ?? -1) + 1;
        $site = $chrome !== null && str_starts_with($raw, '/');
        $slots[] = [
            'id'      => substr(sha1($site ? "site|$raw" : "$rel|$n|$raw"), 0, 16),
            'page'    => $rel, 'n' => $n, 'k' => $k, 'src' => $raw,
            'alt'     => preg_match('/\salt="([^"]*)"/i', $m[0][0], $am) ? html_entity_decode($am[1], ENT_QUOTES | ENT_HTML5, 'UTF-8') : '',
            'file'    => resolve_src($rel, $raw),
            'sec'     => $key, 'section' => $label, 'site' => $site, 'blk' => $blk['i'] ?? null,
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
    return ['title' => $title, 'slots' => $slots, 'texts' => $texts, 'textErr' => $pt === null, 'links' => $links,
        'blocks' => $lay ? array_map(fn($b) => ['i' => $b['i'], 'label' => $b['label'], 'container' => $b['container'], 'copyable' => $b['copyable'], 'tag' => $b['tag']], $lay['blocks']) : null,
        'hash' => sha1($html)];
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

/** What to highlight after a text save/undo: that element's position on the page being viewed (ids change with the text). */
function text_focus(array $spots, string $page): string {
    foreach ($spots as $s) if ($s['page'] === $page) return 'text:' . $s['n'];
    return '';
}

/** All copies of one text spot (one spot, or every page's copy of a menu/footer text). */
function text_targets(array $idx, string $id): array {
    $out = [];
    foreach ($idx as $p) foreach ($p['texts'] as $s) if ($s['id'] === $id) $out[] = $s;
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

/** Swap values at exact spots (each target: page, n, from, to, kind img|text): a photo's src or a text element's inner HTML.
 *  Verifies every page first, then writes in place (keeps owner and permissions). */
/** Lock every page, let $fn turn each one's HTML into the new HTML, then write them all or put them all back.
 *  Files are rewritten in place, so their owner and permissions stay as they are. Returns [page => [old, new]]. */
function edit_files(array $pages, callable $fn): array {
    $open = [];
    try {
        foreach ($pages as $page) {
            $fp = @fopen(SITE_ROOT . '/' . $page, 'r+');
            if (!$fp) throw new UserError("Cannot edit $page. Its permissions should be 644 and it must be owned by your hosting account.");
            $open[$page] = [$fp, '', ''];
            flock($fp, LOCK_EX);
            $old = $open[$page][2] = stream_get_contents($fp);
            $open[$page][1] = $fn($page, $old);
        }
        $put = fn($fp, string $s) => ftruncate($fp, 0) && rewind($fp) && fwrite($fp, $s) === strlen($s) && fflush($fp);
        $done = [];
        foreach ($open as $page => [$fp, $new, $old]) {
            if ($new === $old) continue;
            if (!$put($fp, $new)) { // disk full or similar: put every touched page back as it was
                foreach ([...$done, $page] as $p) $put($open[$p][0], $open[$p][2]);
                throw new UserError("Could not save $page (is the disk full?). Nothing was changed.");
            }
            $done[] = $page;
        }
    } finally {
        foreach ($open as [$fp]) { flock($fp, LOCK_UN); fclose($fp); }
    }
    return array_map(fn($o) => [$o[2], $o[1]], $open);
}

/** Spots on a page by kind: photos, text, menu/footer link lists. Each entry's [string, offset] is at [1] / ['in']. */
function page_spots(string $page, string $html): array {
    return [
        'img'  => page_imgs($html),
        'text' => page_texts($html) ?? throw new UserError("$page could not be read for text editing. Nothing was changed."),
        'menu' => page_menus($html),
    ];
}

function rewrite_pages(array $targets): void {
    $byPage = [];
    foreach ($targets as $t) $byPage[$t['page']][($t['kind'] ?? 'img') . ':' . $t['n']] = [$t['from'], $t['to']];
    edit_files(array_keys($byPage), function (string $page, string $html) use ($byPage) {
        $found = page_spots($page, $html);
        $spots = [];
        foreach ($byPage[$page] as $kn => [$from, $to]) {
            [$kind, $n] = explode(':', $kn);
            $at = $kind === 'img' ? 1 : 'in';
            $hit = $found[$kind][(int)$n][$at] ?? null;
            if (($hit[0] ?? null) !== $from) {
                // sections moved since (positions shift): the same content found exactly once is still this spot
                $same = array_values(array_filter($found[$kind], fn($f) => $f[$at][0] === $from));
                $hit = count($same) === 1 ? $same[0][$at] : throw new UserError("$page was changed since this screen was loaded. Reload and try again.");
            }
            $spots[$hit[1]] = [$from, $to, $kind];
        }
        krsort($spots); // back to front so earlier offsets stay valid
        foreach ($spots as $off => [$from, $to]) $html = substr_replace($html, $to, $off, strlen($from));
        // the new text must be found again, exactly as written, or Undo could never find it
        // (e.g. only a link left: the index would then see the link's words, not the paragraph)
        if (in_array('text', array_column($spots, 2), true)) {
            $again = page_texts($html);
            $texts = array_column(array_column($again ?? [], 'in'), 0);
            foreach ($spots as [, $to, $kind]) {
                if ($kind === 'text' && ($again === null || count($again) !== count($found['text']) || !in_array($to, $texts, true))) {
                    throw new UserError('Keep a few words outside the link or highlighted part, then save again. Nothing was changed.');
                }
            }
        }
        return $html;
    });
}

/* ---------- section changes: whole-page snapshots for Undo ---------- */
const SNAP_KEEP = 30; // newest layout changes that can be undone

function snap_write(string $id, array $pages): void {
    $dir = data_dir() . '/snap';
    if (!is_dir($dir) && !@mkdir($dir, 0755)) throw new UserError('Cannot create admin/.data/snap. Make admin/.data writable (755).');
    $raw = DATA_HEAD . base64_encode(gzcompress(json_encode($pages, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), 6));
    if (@file_put_contents("$dir/$id.php", $raw) !== strlen($raw)) throw new UserError('Could not save the Undo copy (is the disk full?).');
    @chmod("$dir/$id.php", 0644);
    $all = glob("$dir/*.php") ?: [];
    usort($all, fn($a, $b) => filemtime($b) <=> filemtime($a));
    foreach (array_slice($all, SNAP_KEEP) as $old) @unlink($old);
}
function snap_read(string $id): ?array {
    if (!preg_match('/^[0-9a-f]{12}$/', $id)) return null;
    $raw = @file_get_contents(data_dir() . "/snap/$id.php");
    if (!$raw) return null;
    $json = @gzuncompress((string)base64_decode(substr($raw, strlen(DATA_HEAD)), true));
    return $json === false ? null : json_decode($json, true);
}

/** Ready-made blocks: only tags the text editor and Replace already handle; styled by /css/blocks.css. */
function block_template(string $type, string $href): ?string {
    $e = fn(string $s) => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    return match ($type) {
        'text'  => "<section class=\"pgb pgb-text\">\n  <div class=\"pgb-inner\">\n    <h2>Your heading</h2>\n    <p>Write a few sentences here. Click this text to change it.</p>\n  </div>\n</section>",
        'photo' => "<section class=\"pgb pgb-photo\">\n  <div class=\"pgb-inner\">\n    <img src=\"/img/blocks/photo-placeholder.svg\" alt=\"Palm Grove Montessori Academy in Plano, TX\" width=\"800\" height=\"600\" loading=\"lazy\">\n    <div class=\"pgb-copy\">\n      <h2>Your heading</h2>\n      <p>Write a few sentences here. Click the photo to choose your own.</p>\n    </div>\n  </div>\n</section>",
        'cta'   => "<section class=\"pgb pgb-cta\">\n  <div class=\"pgb-inner\">\n    <h2>Come see our classrooms</h2>\n    <p>Meet our teachers and see a Montessori morning for yourself.</p>\n    <a class=\"pgb-btn\" href=\"" . $e($href) . "\">Schedule a Tour</a>\n  </div>\n</section>",
        'quote' => "<section class=\"pgb pgb-quote\">\n  <div class=\"pgb-inner\">\n    <blockquote>Write what a parent said about Palm Grove here.</blockquote>\n    <p class=\"pgb-by\">Parent name</p>\n  </div>\n</section>",
        'faq'   => "<section class=\"pgb pgb-faq\">\n  <div class=\"pgb-inner\">\n    <h2>Questions and answers</h2>\n"
                 . str_repeat("    <details>\n      <summary><h3>Write a question here</h3></summary>\n      <p>Write the answer here.</p>\n    </details>\n", 3)
                 . "  </div>\n</section>",
        default => null,
    };
}
const BLOCK_TYPES = ['text' => 'Heading and text', 'photo' => 'Text and photo', 'cta' => 'Call to action', 'quote' => 'Quote', 'faq' => 'Questions and answers'];

/** A link the client may set: a page of this site, a web address, a phone number or an email. Null when not allowed. */
function safe_href(string $href): ?string {
    $href = trim($href);
    if (preg_match('~^https?://~i', $href)) return filter_var($href, FILTER_VALIDATE_URL) && !preg_match('/[\s"<>]/', $href) ? $href : null;
    if (preg_match('~^tel:\+?[0-9 ().-]{3,20}$~', $href)) return preg_replace('/[^0-9+]/', '', substr($href, 4)) !== '' ? 'tel:' . preg_replace('/[^0-9+]/', '', substr($href, 4)) : null;
    if (preg_match('~^mailto:~i', $href)) return filter_var(substr($href, 7), FILTER_VALIDATE_EMAIL) ? 'mailto:' . substr($href, 7) : null;
    if (preg_match('~^/[A-Za-z0-9/_.-]*(?:#[A-Za-z0-9_-]+)?$~', $href) && link_target('index.html', $href)) return $href;
    return null;
}

/* ---------- menu & footer links (same on every page) ---------- */
const MENU_LISTS = ['Top menu', 'Footer: Explore', 'Footer: Legal', 'Footer: Social'];

/** The site's link lists, by position: 0 top menu, 1 footer "Explore", 2 footer legal links, 3 footer social links.
 *  [n => ['in' => [inner HTML, offset]]], only the lists this page has. */
function page_menus(string $html): array {
    $masked = mask_html($html) ?? $html;
    $found = [];
    if (preg_match('~<ul\b[^>]*\bid="navLinks"[^>]*>(.*?)</ul>~is', $masked, $m, PREG_OFFSET_CAPTURE)) $found[0] = $m[1];
    if (preg_match('~<footer\b.*?</footer>~is', $masked, $f, PREG_OFFSET_CAPTURE)) {
        preg_match_all('~<ul\b[^>]*\bclass="footer-links\b[^"]*"[^>]*>(.*?)</ul>~is', $f[0][0], $uls, PREG_OFFSET_CAPTURE | PREG_SET_ORDER);
        foreach (array_slice($uls, 0, 2) as $k => $u) $found[$k + 1] = [$u[1][0], $u[1][1] + $f[0][1]];
        if (preg_match('~<div\b[^>]*\bclass="footer-socials"[^>]*>(.*?)</div>~is', $f[0][0], $so, PREG_OFFSET_CAPTURE)) $found[3] = [$so[1][0], $so[1][1] + $f[0][1]];
    }
    return array_map(fn($x) => ['in' => [substr($html, $x[1], strlen($x[0])), $x[1]]], $found);
}

/** Links in one list: li/a attributes (without href), href, words, and whether it is the phone or the tour button. */
function menu_items(string $inner): array {
    preg_match_all('~(?:<li\b([^>]*)>\s*)?<a\b([^>]*)>(.*?)</a>~is', $inner, $m, PREG_SET_ORDER);
    return array_map(function ($x) {
        $href = preg_match('~\shref="([^"]*)"~i', $x[2], $hm) ? html_entity_decode($hm[1], ENT_QUOTES | ENT_HTML5, 'UTF-8') : '';
        $special = str_starts_with($href, 'tel:') ? 'phone' : (preg_match('~class="[^"]*\bnav-cta\b~', $x[2]) ? 'button' : null);
        return ['li' => $x[1] ?? '', 'a' => preg_replace('~\s+href="[^"]*"~i', '', $x[2]), 'href' => $href, 'text' => clean_text($x[3]), 'special' => $special];
    }, $m);
}

/** Fingerprint of the reference menu (home page) as the screen showed it: a stale screen can't overwrite newer links. */
function menus_hash(array $menus): string { return sha1(json_encode(array_map(fn($m) => $m['in'][0], $menus))); }

/** The list's new inner HTML, laid out with this page's own line breaks and indent. */
function menu_html(string $inner, array $items, bool $isList): string {
    $lead = preg_match('~^\s*~', $inner, $lm) ? $lm[0] : '';
    $tail = preg_match('~\s*$~', $inner, $tm) ? $tm[0] : '';
    $out = '';
    foreach ($items as $i => $it) {
        $a = '<a href="' . htmlspecialchars($it['href'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '"' . $it['a'] . '>' . htmlspecialchars($it['text'], ENT_NOQUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</a>';
        $out .= ($i ? $lead : '') . ($isList ? '<li' . $it['li'] . '>' . $a . '</li>' : $a);
    }
    return $lead . $out . $tail;
}

/* ---------- POST actions ---------- */
// Over PHP's post_max_size the whole body is dropped: say so on this same page (no redirect needed).
$tooBig = $_SERVER['REQUEST_METHOD'] === 'POST' && empty($_POST) && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0;
if ($tooBig) flash('err', 'That photo is larger than this server accepts. Use a file under ' . UPLOAD_LIMIT_TXT . '.');

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$tooBig) {
    $back = is_string($_POST['p'] ?? null) ? $_POST['p'] : '';
    $textMode = ($_POST['m'] ?? '') === 'text'; // come back to the same Photos / Text view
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

        if ($action === 'text') {
            $targets = text_targets(site_index(), (string)($_POST['slot'] ?? ''));
            if (!$targets) throw new UserError('This text was changed since this screen was loaded, or no longer exists. Reload the page and try again.');
            $body = $_POST['body'] ?? null;
            if (!is_string($body)) throw new UserError('Nothing to save.');
            // the copy on the page the editor was opened from is the one the body was written against
            $t0 = array_values(array_filter($targets, fn($t) => $t['page'] === $back))[0] ?? $targets[0];
            $new = build_text($t0['raw'], $body);
            if ($new === $t0['raw']) { flash('ok', 'No changes to save.'); redirect($back, true); }
            // other copies (menu/footer on every page) only when their links/formatting are laid out the same way
            $skel = tag_skeleton($t0['raw']);
            $same = array_filter($targets, fn($t) => tag_skeleton($t['raw']) === $skel);
            $odd  = count(real_pages($targets)) - count(real_pages($same));
            $spots = array_values(array_map(fn($t) => ['kind' => 'text', 'page' => $t['page'], 'n' => $t['n'], 'from' => $t['raw'], 'to' => build_text($t['raw'], $body)], $same));
            rewrite_pages($spots);
            $pageCount = count(real_pages($same));
            store_update('changes', function (array &$d) use ($t0, $spots, $pageCount, $new) {
                array_unshift($d, [
                    'id' => bin2hex(random_bytes(6)), 'time' => time(), 'kind' => 'text',
                    'page' => $pageCount > 1 ? "$pageCount pages" : $t0['page'],
                    'section' => $t0['section'], 'targets' => $spots,
                    'before' => mb_strimwidth($t0['plain'], 0, 300, '…'), 'after' => mb_strimwidth(clean_text($new), 0, 300, '…'), 'reverted' => false,
                ]);
                $d = array_slice($d, 0, 300);
            });
            $msg = $pageCount > 1 ? "Text saved on $pageCount pages. It is live now." : 'Text saved. It is live now.';
            if ($odd > 0) $msg .= " $odd page" . ($odd === 1 ? ' has' : 's have') . ' this text with different links or formatting and ' . ($odd === 1 ? 'was' : 'were') . ' left alone; edit ' . ($odd === 1 ? 'it' : 'them') . ' from ' . ($odd === 1 ? 'its' : 'their') . ' own page.';
            flash('ok', $msg, text_focus($spots, $back));
            redirect($back, true);
        }

        if ($action === 'layout') {
            if (!in_array($back, site_pages(), true) || !str_ends_with($back, 'index.html')) throw new UserError('That page no longer exists. Reload the page.');
            $op = (string)($_POST['op'] ?? '');
            $step = ['up' => -1, 'down' => 1][$op] ?? 0; // the ↑ / ↓ buttons
            if ($step) $op = 'move';
            $id = bin2hex(random_bytes(6));
            $what = ''; $focus = 0; $inv = [];
            $res = edit_files([$back], function (string $pg, string $html) use ($op, $step, $id, &$what, &$focus, &$inv) {
                if (!hash_equals(sha1($html), (string)($_POST['h'] ?? ''))) throw new UserError('This page was changed since this screen was loaded. Reload and try again.');
                $lay = page_layout($html) ?? throw new UserError('The sections of this page could not be read, so nothing was changed.');
                $bi = (int)($_POST['b'] ?? -1);
                $blk = $lay['blocks'][$bi] ?? throw new UserError('That section no longer exists. Reload the page.');
                $ck = $blk['container'];
                $mine = array_values(array_filter($lay['blocks'], fn($b) => $b['container'] === $ck));
                $list = array_column($mine, 'html');
                $pos = array_search($bi, array_column($mine, 'i'), true);
                $name = '“' . $blk['label'] . '”';
                $inv = ['op' => $op, 'c' => array_search($ck, array_keys($lay['containers']), true), 'from' => $pos];
                if ($op === 'move') {
                    $to = max(0, min(count($list) - 1, $step ? $pos + $step : (int)($_POST['to'] ?? $pos)));
                    if ($to === $pos) throw new UserError('That section is already there.');
                    array_splice($list, $to, 0, array_splice($list, $pos, 1));
                    $inv += ['to' => $to, 'block' => $blk['html']];
                    $what = "Moved $name " . ($to < $pos ? 'up' : 'down');
                    $focus = $mine[0]['i'] + $to; // a container's blocks are numbered in a row
                } elseif ($op === 'dup') {
                    if (!$blk['copyable']) throw new UserError('This section has its own script, so a copy would not work. It cannot be copied.');
                    array_splice($list, $pos + 1, 0, [preg_replace('~\sid="[^"]*"~i', '', $blk['html'])]);
                    $inv += ['to' => $pos + 1, 'block' => $list[$pos + 1]];
                    $what = "Copied $name";
                    $focus = $bi + 1;
                } elseif ($op === 'del') {
                    if (count($lay['blocks']) < 2) throw new UserError('A page needs at least one section, so the last one cannot be deleted.');
                    array_splice($list, $pos, 1);
                    $inv += ['to' => $pos, 'block' => $blk['html']];
                    $what = "Deleted $name";
                    $focus = max(0, $bi - 1);
                } elseif ($op === 'add') {
                    $type = (string)($_POST['type'] ?? '');
                    $href = $type === 'cta' ? (safe_href((string)($_POST['link'] ?? '')) ?? throw new UserError('Choose a page of this website or type a full web address starting with https:// for the button.')) : '';
                    $new = block_template($type, $href) ?? throw new UserError('Unknown kind of section.');
                    $indent = preg_match('~\n([ \t]*)[^\n]*$~', substr($html, 0, $blk['start']), $im) ? $im[1] : '';
                    array_splice($list, $pos + 1, 0, [str_replace("\n", "\n" . $indent, $new)]);
                    $inv += ['to' => $pos + 1, 'block' => $list[$pos + 1]];
                    $what = 'Added “' . BLOCK_TYPES[$type] . "” after $name";
                    $focus = $bi + 1;
                } else {
                    throw new UserError('Unknown section change.');
                }
                $out = rebuild_layout($html, $lay, $ck, $list);
                if ($op === 'add' && !str_contains($out, '/css/blocks.css')) {
                    $out = preg_replace('~</head>~i', "<link rel=\"stylesheet\" href=\"/css/blocks.css\">\n</head>", $out, 1);
                }
                if (!page_layout($out)) throw new UserError('That change would break the page layout, so nothing was changed.');
                snap_write($id, [$pg => $html]);
                return $out;
            });
            store_update('changes', function (array &$d) use ($id, $back, $what, $res, $inv) {
                array_unshift($d, [
                    'id' => $id, 'time' => time(), 'kind' => 'layout', 'page' => $back, 'section' => 'Sections',
                    'what' => $what, 'after' => [$back => sha1($res[$back][1])], 'undo' => $inv, 'targets' => [], 'reverted' => false,
                ]);
                $d = array_slice($d, 0, 300);
            });
            $msg = ['move' => 'Section moved.', 'dup' => 'Section copied.', 'del' => 'Section deleted. You can bring it back from Changes.', 'add' => 'Section added. Click its words and photo on the page to make it yours.'][$op];
            flash('ok', $msg . ($op === 'del' ? '' : ' It is live now.'), 'blk:' . $focus);
            redirect($back);
        }

        if ($action === 'menu') {
            $refHtml = (string)@file_get_contents(SITE_ROOT . '/index.html');
            $ref = page_menus($refHtml);
            if (!hash_equals(menus_hash($ref), (string)($_POST['h'] ?? ''))) throw new UserError('The menu was changed since this screen was loaded. Reload and try again.');
            $want = json_decode((string)($_POST['lists'] ?? ''), true);
            if (!is_array($want)) throw new UserError('Nothing to save.');
            $lists = [];
            foreach ($ref as $n => $r) {
                $refItems = menu_items($r['in'][0]);
                $rows = $want[$n] ?? null;
                if (!is_array($rows) || count($rows) > 30) throw new UserError('The menu could not be read. Reload and try again.');
                $used = []; $items = [];
                foreach ($rows as $row) {
                    $text = clean_text(is_string($row['text'] ?? null) ? $row['text'] : '');
                    $label = MENU_LISTS[$n];
                    if ($text === '' || mb_strlen($text) > 40) throw new UserError("$label: every link needs a name of 1 to 40 characters.");
                    $refN = $row['ref'] ?? null;
                    $base = null;
                    if ($refN !== null) {
                        if (!is_int($refN) || !isset($refItems[$refN]) || isset($used[$refN])) throw new UserError('The menu could not be read. Reload and try again.');
                        $used[$refN] = true; $base = $refItems[$refN];
                    }
                    $href = safe_href(is_string($row['href'] ?? null) ? $row['href'] : '');
                    if ($href === null) throw new UserError("$label: “{$text}” needs a page of this website, or a full web address starting with https://.");
                    if (($base['special'] ?? null) === 'phone' && !str_starts_with($href, 'tel:')) throw new UserError('The phone number link must stay a phone number (tel:…).');
                    $ext = str_starts_with($href, 'http');
                    $items[] = ['li' => $base['li'] ?? '', 'a' => $base['a'] ?? ($ext ? ' target="_blank" rel="noopener noreferrer"' : ''), 'href' => $href, 'text' => $text];
                }
                foreach ($refItems as $k => $it) if ($it['special'] && !isset($used[$k])) throw new UserError('The phone number and the tour button cannot be deleted from the menu.');
                $lists[$n] = $items;
            }
            $targets = []; $missing = 0;
            foreach (site_pages() as $pg) {
                $html = (string)@file_get_contents(SITE_ROOT . '/' . $pg);
                $menus = page_menus($html);
                if (count(array_intersect_key($menus, $lists)) < count($lists)) $missing++;
                foreach ($lists as $n => $items) {
                    if (!isset($menus[$n])) continue;
                    $to = menu_html($menus[$n]['in'][0], $items, $n !== 3);
                    if ($to !== $menus[$n]['in'][0]) $targets[] = ['kind' => 'menu', 'page' => $pg, 'n' => $n, 'from' => $menus[$n]['in'][0], 'to' => $to];
                }
            }
            if (!$targets) { flash('ok', 'No changes to save.'); redirect('@menu'); }
            rewrite_pages($targets);
            $pageCount = count(array_unique(array_column($targets, 'page')));
            store_update('changes', function (array &$d) use ($targets, $pageCount) {
                array_unshift($d, [
                    'id' => bin2hex(random_bytes(6)), 'time' => time(), 'kind' => 'menu', 'page' => "$pageCount pages",
                    'section' => 'Menu & footer', 'what' => 'Menu and footer links changed', 'targets' => $targets, 'reverted' => false,
                ]);
                $d = array_slice($d, 0, 300);
            });
            flash('ok', "Menu and footer saved on $pageCount pages. It is live now." . ($missing ? " $missing file" . ($missing === 1 ? ' does' : 's do') . ' not have every list and kept what it has.' : ''));
            redirect('@menu');
        }

        if ($action === 'revert') {
            $id = (string)($_POST['change'] ?? '');
            $entry = null;
            foreach (store_read('changes') as $c) if ($c['id'] === $id) $entry = $c;
            if (!$entry || $entry['reverted']) throw new UserError('That change was already undone.');
            if (($entry['kind'] ?? '') === 'layout') {
                $snap = snap_read($entry['id']);
                edit_files(array_keys($entry['after']), function (string $pg, string $html) use ($entry, $snap) {
                    if ($snap && sha1($html) === $entry['after'][$pg]) return $snap[$pg]; // untouched since: exactly as before
                    return undo_layout($html, $entry['undo'] ?? throw new UserError('This change is too old to undo.'));
                });
                store_update('changes', function (array &$d) use ($id) {
                    foreach ($d as &$c) if ($c['id'] === $id) $c['reverted'] = true;
                });
                flash('ok', 'Change undone. The page is back the way it was.');
                redirect($back);
            }
            try {
                rewrite_pages(array_map(fn($t) => ['kind' => $t['kind'] ?? 'img', 'page' => $t['page'], 'n' => $t['n'], 'from' => $t['to'] ?? $entry['to'], 'to' => $t['from'] ?? $entry['from']], $entry['targets']));
            } catch (UserError $e) {
                throw str_contains($e->getMessage(), 'was changed since')
                    ? new UserError('This spot was changed again later. Undo the newer change first.') : $e;
            }
            store_update('changes', function (array &$d) use ($id) {
                foreach ($d as &$c) if ($c['id'] === $id) $c['reverted'] = true;
            });
            if (($entry['kind'] ?? '') === 'menu') {
                flash('ok', 'Change undone. The previous menu and footer links are back.');
                redirect($back);
            }
            if (($entry['kind'] ?? 'img') === 'text') {
                flash('ok', 'Change undone. The previous text is back.', text_focus($entry['targets'], $back));
                redirect($back, $textMode);
            }
            flash('ok', 'Change undone. The previous photo is back.', web_path($entry['oldFile']));
            redirect($back, $textMode);
        }
        throw new UserError('Unknown action.');
    } catch (UserError $e) {
        flash('err', $e->getMessage());
    } catch (Throwable $e) {
        error_log('[photo admin] ' . $e);
        flash('err', 'The server hit an unexpected error, so nothing was changed. Try once more; if it happens again, check the PHP error log in cPanel.');
    }
    redirect($back, $textMode);
}

/* ---------- view data ---------- */
$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

if ($authed) {
    $idx = site_index();
    $p   = $_GET['p'] ?? '';
    $cur = is_string($p) && ($p === '@shared' || $p === '@menu' || isset($idx[$p])) ? $p : (array_key_first($idx) ?? '');
    // files used on more than one page (logos, reused photos)
    $shared = [];
    foreach ($idx as $pg) foreach ($pg['slots'] as $s) if ($s['file'] && !str_starts_with($s['file'], 'img/blocks/')) $shared[$s['file']][] = $s;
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
    $textMode = false; // the builder shows photos and text together (old ?m=text links still land here)
    // builder: what each section holds (site-wide copies collapse into one)
    $inBlock = [];
    foreach (['slots' => 'photos', 'texts' => 'texts'] as $from => $to) {
        foreach ($idx[$cur][$from] ?? [] as $s) {
            $key = $s['blk'] !== null ? 'b' . $s['blk'] : $s['sec'];
            $inBlock[$key][$to][$s['id']] = $s;
        }
    }
    // pages a link can point to: the site's own names first
    $linkPages = [];
    foreach ($idx as $rel => $pg) if (str_ends_with($rel, 'index.html')) $linkPages[page_url($rel)] = short_name($rel, $pg['title'], $menuNames);
    if ($cur === '@menu') {
        $refMenus = page_menus((string)@file_get_contents(SITE_ROOT . '/index.html'));
        $menuLists = array_map(fn($m) => menu_items($m['in'][0]), $refMenus);
        $sig = fn($items) => json_encode(array_map(fn($i) => [$i['text'], rtrim($i['href'], '/')], $items));
        $menuOdd = 0; // pages whose menu differs from the home page's (e.g. Thank-You): a save makes them match
        foreach (array_keys($idx) as $rel) {
            if (!str_ends_with($rel, 'index.html')) continue;
            $mm = page_menus((string)@file_get_contents(SITE_ROOT . '/' . $rel));
            foreach ($menuLists as $n => $items) if (isset($mm[$n]) && $sig(menu_items($mm[$n]['in'][0])) !== $sig($items)) { $menuOdd++; break; }
        }
    }
    $tgroups = [];
    foreach ($idx[$cur]['texts'] ?? [] as $s) {
        $tgroups[$s['sec']]['label'] = $s['section'];
        $tgroups[$s['sec']]['slots'][$s['id']] = $s;
    }
    $changes = store_read('changes');
    $live    = array_values(array_filter($changes, fn($c) => !$c['reverted']));
    $changedPages = []; $newFiles = [];
    foreach ($live as $c) {
        foreach ([...array_column($c['targets'], 'page'), ...($c['kind'] ?? '') === 'layout' ? array_keys($c['after']) : []] as $pg) $changedPages[$pg] = true;
        if (isset($c['newFile'])) $newFiles[$c['newFile']] = true;
    }
    $canUpload = extension_loaded('gd') && class_exists('finfo');
}
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Website editor · Palm Grove</title>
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
.app{min-height:calc(100vh - var(--top))}
.side{background:var(--white);padding:16px 16px 32px;position:fixed;z-index:20;top:0;left:0;bottom:0;width:min(360px,100vw);overflow:auto;box-shadow:20px 0 60px -30px rgba(45,45,66,.5);transform:translateX(-105%);visibility:hidden;transition:transform .28s var(--ease),visibility 0s .28s}
.side.open{transform:none;visibility:visible;transition:transform .28s var(--ease)}
.side-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin:0 0 12px}
.side-head h2{font-size:1.15rem;font-weight:800}
.side-scrim{position:fixed;inset:0;z-index:19;background:rgba(45,45,66,.45);animation:fade-in .2s ease both}
.side-wide{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 0}
.side .side-wide a{display:inline-flex;align-items:center;min-height:44px;padding:0 14px;border-radius:999px;border:1px solid var(--border);font-weight:700;color:var(--dark)}
.side .side-wide a::before{content:none}
.side .side-wide a[aria-current]{background:var(--amber-light);border-color:var(--amber)}
.side-out{display:none;margin:20px 0 0}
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
.change-text{grid-template-columns:1fr auto}
.change .diff{display:grid;gap:4px;margin:6px 0 0;font-size:.88rem}
.change del{color:var(--muted);text-decoration:line-through 1px rgba(106,106,122,.6)}
.change ins{text-decoration:none;color:var(--dark);font-weight:700}

/* edit text dialog */
#edittext{max-width:min(720px,calc(100vw - 32px))}
#edittext form{display:flex;flex-direction:column;max-height:inherit}
.ed-tools{display:flex;gap:6px;margin:0 0 8px}
.ed-tools button{min-width:44px;padding:0 12px;background:var(--white);border-color:var(--border);color:var(--dark)}
.ed-tools .b{font-weight:900}.ed-tools .i{font-style:italic;font-family:Georgia,serif}
.editor{min-height:120px;max-height:50vh;overflow:auto;padding:14px 16px;border:2px solid var(--border);border-radius:var(--r);background:var(--white);color:var(--dark);font-size:1.05rem;line-height:1.6;white-space:pre-wrap;overflow-wrap:anywhere;transition:border-color .15s}
.editor:focus{border-color:var(--amber);outline:none;box-shadow:0 0 0 3px var(--amber-light)}
.editor.one{min-height:0;font-weight:800;font-size:1.25rem}
.editor a{color:var(--amber-deep);text-decoration:underline 2px var(--amber);text-underline-offset:3px;cursor:text}
.ed-meta{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:4px 12px;margin:8px 0 0;font-size:.85rem;color:var(--muted)}
.ed-meta .btn-link{font-size:.85rem}
.ed-orig{margin:12px 0 0;font-size:.88rem}
.ed-orig summary{cursor:pointer;font-weight:700;color:var(--dark);min-height:44px;display:flex;align-items:center;gap:8px;list-style:none}
.ed-orig summary::-webkit-details-marker{display:none}
.ed-orig summary::before{content:'';width:7px;height:7px;border:solid var(--dark);border-width:0 2px 2px 0;transform:rotate(-45deg);transition:transform .2s var(--ease)}
.ed-orig[open] summary::before{transform:rotate(45deg)}
.ed-orig p{margin:4px 0 0;padding:10px 14px;border-radius:10px;background:var(--bg);overflow-wrap:anywhere}
.ed-note{margin:12px 0 0;font-size:.88rem;color:var(--dark);background:var(--amber-light);border-radius:10px;padding:10px 14px}
#edittext .dlg-foot{position:sticky;bottom:0;background:var(--white)}
#edittext .foot-sum{font-weight:600;color:var(--muted);font-size:.85rem}
#viewer.editing .dlg-body{background:var(--amber-light)}


/* top bar: page picker + site-wide screens */
.top .side-toggle{display:inline-flex;gap:8px;min-width:0;max-width:340px;background:var(--bg);color:var(--text);border-color:var(--border);border-radius:var(--r);padding:0 14px;font-weight:600}
.side-toggle .lbl{color:var(--muted)}
.side-toggle b{color:var(--dark);font-weight:800;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.side-toggle .chev{width:8px;height:8px;flex:none;border:solid var(--amber-deep);border-width:0 2px 2px 0;transform:translateY(-2px) rotate(45deg)}
.top h1{margin-right:0}
.top-links{display:flex;gap:4px;margin-right:auto}
.top-links a{display:inline-flex;align-items:center;min-height:44px;padding:0 14px;border-radius:999px;font-weight:700;text-decoration:none;color:var(--text)}
.top-links a[aria-current]{background:var(--dark);color:var(--white)}
@keyframes fade-in{from{opacity:0}}
.note-info{background:var(--amber-light);color:var(--dark)}

/* builder: sections on the left, the real page on the right */
.b-head{display:flex;flex-wrap:wrap;align-items:flex-end;gap:12px;margin:0 0 16px}
.b-head>div{margin-right:auto;min-width:0}
.b-head h2{font-size:clamp(1.35rem,1rem + 1.2vw,1.85rem);font-weight:900;letter-spacing:-.01em;overflow-wrap:anywhere}
.b-head p{margin:4px 0 0}
.b-head p a{font-weight:700;text-underline-offset:3px}
.pv-open{display:none}
.builder{display:grid;grid-template-columns:minmax(320px,400px) minmax(0,1fr);gap:24px;align-items:start}
.b-hint{font-size:.95rem;font-weight:700;color:var(--dark);line-height:1.45;margin:0 0 14px;padding:12px 16px;border-radius:var(--r);background:var(--amber-light)}
.blocks{list-style:none;margin:0;padding:0}
.blk{background:var(--white);border:1px solid var(--border);border-radius:14px;scroll-margin:calc(var(--top) + 16px);transition:border-color .15s,box-shadow .2s,opacity .2s}
.blk.fixed{background:transparent;border-style:dashed}
.blk.fixed + .add-row,.blk.fixed{margin-bottom:8px}
.blk.on{border-color:var(--amber);box-shadow:0 0 0 3px var(--amber-light)}
.blk.just{animation:ring 1.8s var(--ease) .15s 1 both}
.blk.dragging{opacity:.45}
.blk.drop-before{box-shadow:0 -4px 0 -1px var(--amber)}
.blk.drop-after{box-shadow:0 4px 0 -1px var(--amber)}
.blk-row{display:flex;flex-wrap:wrap;align-items:center;gap:2px 6px;padding:10px 8px 6px 12px}
.blk-name{flex:1 1 calc(100% - 30px);min-width:0;display:grid}
.blk.fixed .blk-name{flex-basis:0}
.blk-name b{color:var(--dark);font-weight:800;line-height:1.3;overflow-wrap:anywhere;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.blk-name small{color:var(--muted);font-size:.8rem;font-weight:600}
.grip{flex:none;width:14px;height:22px;margin-right:2px;background:radial-gradient(circle,#c9bdae 1.6px,transparent 2px) 0 0/7px 7px;cursor:grab;display:none}
.blk-tools{display:flex;align-items:center;gap:2px;margin-left:auto}
button.icon{min-width:44px;padding:0;background:none;color:var(--dark);border-radius:10px}
button.icon svg{width:22px;height:22px;fill:none;stroke:currentColor;stroke-width:2.4;stroke-linecap:round;stroke-linejoin:round}
button.icon:disabled{opacity:.25;cursor:default;transform:none}
.sm{min-height:36px;padding:0 12px;font-size:.88rem}
.btn-ghost.sm:disabled{opacity:.4;cursor:not-allowed;transform:none}
.danger{color:var(--err)}
.inside{border-top:1px solid var(--border);font-size:.9rem}
.inside summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:8px;min-height:44px;padding:0 14px;font-weight:700;color:var(--dark)}
.inside summary::-webkit-details-marker{display:none}
.inside summary::before{content:'';width:7px;height:7px;border:solid var(--dark);border-width:0 2px 2px 0;transform:rotate(-45deg);transition:transform .2s var(--ease)}
.inside[open] summary::before{transform:rotate(45deg)}
.inside summary .n{color:var(--muted);font-weight:600;font-size:.82rem}
.inside ul{list-style:none;margin:0;padding:0 8px 8px 14px;display:grid;gap:2px;max-height:420px;overflow:auto}
.inside li{display:flex;align-items:center;gap:10px;min-height:44px;scroll-margin:80px}
.inside li.just{animation:ring 1.8s var(--ease) .15s 1 both;border-radius:8px}
.in-photo img,.noimg{width:48px;height:36px;object-fit:cover;border-radius:6px;background:var(--bg);flex:none;display:grid;place-items:center;color:var(--muted)}
.in-name,.in-words{flex:1;min-width:0;overflow-wrap:anywhere}
.in-name{font-weight:700;color:var(--dark);font-size:.85rem}
.in-words{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;color:var(--dark)}
.in-words small{display:block;color:var(--muted);font-size:.75rem;font-weight:700}
.in-text.is-h .in-words{font-weight:800}
.add-row{display:flex;justify-content:center;padding:2px 0}
.add-btn{min-height:36px;padding:0 14px;background:none;border:2px dashed transparent;color:var(--muted);font-size:.85rem;font-weight:800;width:100%;border-radius:10px}
.add-btn:focus-visible{border-color:var(--amber);color:var(--dark)}
.pv{position:sticky;top:calc(var(--top) + 16px);background:var(--white);border:1px solid var(--border);border-radius:16px;overflow:hidden}
.pv-bar{display:flex;align-items:center;gap:12px;padding:8px 8px 8px 16px;border-bottom:1px solid var(--border);min-height:52px}
.pv-bar p{margin:0 auto 0 0;font-size:.88rem;font-weight:700;color:var(--dark)}
.pv-close{display:none}
.pv-frame{height:calc(100vh - var(--top) - 90px);overflow:hidden}
.pv iframe{display:block;width:100%;height:100%;border:0;background:var(--bg);transform-origin:0 0}

/* add a section */
#addblock{max-width:min(640px,calc(100vw - 32px))}
.a-where{margin:0 0 12px;color:var(--muted);font-weight:600}
.kinds{border:0;margin:0;padding:0;display:grid;gap:8px}
.kinds legend{font-weight:800;color:var(--dark);padding:0;margin:0 0 8px}
.kind{display:flex!important;align-items:center;gap:14px;margin:0;padding:10px 14px;border:2px solid var(--border);border-radius:14px;cursor:pointer;font-weight:600;transition:border-color .15s,background-color .15s}
.kind input{position:absolute;opacity:0;pointer-events:none}
.kind:has(input:checked){border-color:var(--dark);background:var(--amber-light)}
.kind:has(input:focus-visible){outline:3px solid var(--dark);outline-offset:2px}
.kind-txt{display:grid}
.kind-txt b{color:var(--dark)}
.kind-txt small{color:var(--muted);font-size:.85rem}
.mini{flex:none;width:72px;height:50px;border-radius:8px;background:var(--white);border:1px solid var(--border);display:grid;gap:4px;padding:8px;align-content:center}
.mini i{display:block;height:5px;border-radius:3px;background:#e4dacd}
.mini i:first-child{height:7px;width:70%;background:var(--dark)}
.mini-photo{grid-template-columns:26px 1fr;column-gap:6px}
.mini-photo i:first-child{grid-row:span 3;height:100%;width:auto;background:#f6c77d}
.mini-cta{justify-items:center;background:var(--amber-light)}
.mini-cta i:last-child{width:40%;height:9px;background:var(--amber);border-radius:999px}
.mini-quote i:first-child{width:90%;height:5px;background:#e4dacd}
.mini-quote::before{content:'“';font:900 22px/0.5 Georgia,serif;color:var(--amber)}
.mini-faq i{background:#e4dacd;height:8px;border-radius:3px}
.mini-faq i:first-child{background:#e4dacd;width:auto;height:8px}
.a-link{margin:14px 0 0;display:grid;gap:8px}
.a-link label{margin:0}
select{font:inherit;min-height:44px;padding:8px 12px;border:2px solid var(--border);border-radius:var(--r);background:var(--white);color:var(--dark);max-width:100%}
select:focus{border-color:var(--amber);outline:none}

/* menu & footer */
.menus{display:grid;gap:20px;max-width:880px}
.mlist{background:var(--white);border:1px solid var(--border);border-radius:16px;padding:16px 18px}
.mlist h3{font-size:1.1rem;font-weight:800;margin:0 0 10px;display:flex;gap:10px;align-items:baseline}
.mlist h3 .n{font-size:.85rem;color:var(--muted);font-weight:700}
.mrows{list-style:none;margin:0 0 10px;padding:0;display:grid;gap:8px}
.mrow{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px;padding:8px 8px 8px 10px;border:1px solid var(--border);border-radius:12px;background:var(--bg);transition:box-shadow .2s,opacity .2s}
.mrow.dragging{opacity:.45}
.mrow.drop-before{box-shadow:0 -4px 0 -1px var(--amber)}
.mrow.drop-after{box-shadow:0 4px 0 -1px var(--amber)}
.mrow.new{animation:drop .3s var(--ease)}
.m-fields{flex:1 1 380px;display:flex;flex-wrap:wrap;gap:8px;min-width:0}
.m-fields label{margin:0;font-size:.78rem;color:var(--muted);display:grid;gap:2px;flex:1 1 160px;min-width:0}
.m-fields input,.m-fields select{width:100%;font-size:.95rem}
.m-url{flex-basis:100%}
.badge{font-size:.75rem;font-weight:800;padding:2px 10px;border-radius:999px;background:var(--dark);color:var(--white)}
.m-tools{display:flex;align-items:center;gap:2px;margin-left:auto}
.m-tools .btn-link:disabled{opacity:.35;cursor:not-allowed;text-decoration:none}
.m-bar{position:sticky;bottom:0;display:flex;justify-content:flex-end;align-items:center;gap:12px;padding:12px 16px;background:var(--white);border:1px solid var(--border);border-radius:16px;box-shadow:0 -10px 30px -20px rgba(45,45,66,.4)}

/* hover effects only where a pointer can hover */
@media (hover:hover){
  .btn-primary:hover:not(:disabled){background:var(--amber-hover)}
  .btn-ghost:hover{border-color:var(--amber);background:var(--white)}
  .btn-link:hover{text-decoration-color:var(--amber)}
  .side a:hover::before{transform:scaleY(.6)}
  .side a:hover{background:var(--bg)}
  .drop:hover{border-color:var(--amber)}
  .size:hover:not(:has(input:checked)){border-color:var(--amber)}
  .drop:hover .drop-icon{transform:translateY(-3px)}
  .photo:hover .frame{box-shadow:0 18px 32px -20px rgba(45,45,66,.45)}
  .photo:hover .frame img.in{transform:scale(1.04)}
  .photo:hover .name span{background-size:100% 2px}
  .ed-tools button:hover{border-color:var(--amber)}
  .top-links a:not([aria-current]):hover{background:var(--bg)}
  .blk:not(.fixed):hover{border-color:#e3c48f}
  .add-btn:hover{border-color:var(--border);color:var(--dark)}
  button.icon:hover:not(:disabled){background:var(--bg)}
  .side-toggle:hover{border-color:var(--amber)}
}
/* drag to reorder: mouse and trackpad only (touch uses the arrow buttons) */
@media (hover:hover) and (pointer:fine){.grip{display:block}}
/* narrow screens: the list fills the screen, the page preview opens over it */
@media (max-width:960px){
  .builder{grid-template-columns:minmax(0,1fr)}
  .pv-open{display:inline-flex}
  .pv{display:none;position:fixed;inset:0;z-index:15;border-radius:0;border:0}
  .pv-open-on .pv{display:block}
  .pv-open-on .app{position:relative;z-index:7} /* main is its own stacking layer: lift it over the sticky top bar */
  .pv-close{display:inline-flex}
  .pv-frame{height:calc(100dvh - 53px)}
  .pv iframe{width:100%!important;height:100%!important;transform:none!important}
  .top-links{display:none}
  .top .side-toggle{margin-right:auto}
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

#r-mix{touch-action:pan-y}
@media (hover:none){.side .find kbd{display:none}}
@media (pointer:coarse){
  .side .side-note a,.uses a,.page-head p a,.b-head p a{display:inline-block;padding:12px 8px;margin:-12px -8px}
  .sm,.add-btn{min-height:44px} /* touch: full-size tap targets for Copy/Delete/Add and the menu rows */
}
@media (max-width:1024px){main{padding:24px 20px 48px}}
@media (max-width:700px){
  main{padding:20px 16px 48px}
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
  .change-text{grid-template-columns:1fr}
  .change form{grid-column:1/-1}
  #edittext{max-width:100vw}
  #edittext form{height:100%}
  #edittext .dlg-body{flex:1;overflow:auto}
  .editor{max-height:none}
}
@media (max-width:640px){.top .out{display:none}.side-out{display:block}.top .side-toggle{flex:1;max-width:none}.top .btn-ghost{padding:0 14px}.top h1{display:none}.top img{height:32px}.side-toggle .lbl{display:none}.top{gap:8px}.b-head .btn-ghost{display:none}}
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
  <h1>Website editor</h1>
  <button class="side-toggle" type="button" aria-expanded="false" aria-controls="side"><span class="lbl">Page</span> <b><?= h($cur === '@shared' ? 'Shared images' : ($cur === '@menu' ? 'Menu & footer' : short_name($cur, $idx[$cur]['title'] ?? '', $menuNames))) ?></b><span class="chev" aria-hidden="true"></span></button>
  <nav class="top-links" aria-label="Site-wide">
    <a href="?p=@menu" <?= $cur === '@menu' ? 'aria-current="page"' : '' ?>>Menu &amp; footer</a>
    <a href="?p=@shared" <?= $cur === '@shared' ? 'aria-current="page"' : '' ?>>Shared images</a>
  </nav>
  <button class="btn-ghost" type="button" data-open="changes">Changes <span class="count<?= $flash && $flash[0] === 'ok' ? ' bump' : '' ?>"><?= count($live) ?></span></button>
  <form method="post" class="out">
    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
    <input type="hidden" name="action" value="logout">
    <button class="btn-link" type="submit">Sign out</button>
  </form>
</header>

<div class="app">
  <nav class="side" id="side" aria-label="Website pages">
    <div class="side-head"><h2>Choose a page</h2><button class="btn-ghost" type="button" id="side-close">Close</button></div>
    <div class="find"><label for="filter">Find a page</label><kbd title="Press / to search">/</kbd></div>
    <input type="search" id="filter" placeholder="Page or menu name" aria-keyshortcuts="/">
    <p class="side-wide"><a href="?p=@menu" <?= $cur === '@menu' ? 'aria-current="page"' : '' ?>>Menu &amp; footer links</a><a href="?p=@shared" <?= $cur === '@shared' ? 'aria-current="page"' : '' ?>>Shared images</a></p>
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
        $extra = false;
        if ($extra) $hidden++;
        $group = $isArticle($rel) ? 'Resource articles' : 'Main pages';
        if ($group !== $lastGroup): $lastGroup = $group; ?>
        <li class="group"><?= h($group) ?></li>
    <?php endif;
        $short = short_name($rel, $p['title'], $menuNames);
        $names = implode(' · ', array_keys($menuNames[$rel] ?? [])); ?>
      <li data-row data-names="<?= h($names) ?>"><a href="?p=<?= h(rawurlencode($rel)) ?>" <?= $rel === $cur ? 'aria-current="page"' : '' ?> title="<?= h($p['title'] . ($names !== '' ? "\nMenu name: $names" : '')) ?>"><span><?= h($short) ?></span><small><?= $p['blocks'] !== null ? count($p['blocks']) . ' sections' : '' ?></small></a></li>
    <?php endforeach; ?>
    </ol>
    <p class="none" id="no-match" role="status" hidden>No page matches.</p>
    <form method="post" class="side-out">
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
      <input type="hidden" name="action" value="logout">
      <button class="btn-ghost" type="submit">Sign out</button>
    </form>
  </nav>
  <div class="side-scrim" id="side-scrim" hidden></div>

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
    <?php elseif ($cur === '@menu'): ?>
    <div class="b-head">
      <div>
        <h2>Menu &amp; footer</h2>
        <p>These links are on every page. Saving changes them on all pages at once.</p>
      </div>
    </div>
    <?php if (!$refMenus): ?><p class="empty">The menu could not be found on the home page.</p><?php else: ?>
    <?php if ($menuOdd): ?><p class="note note-info"><?= $menuOdd ?> page<?= $menuOdd === 1 ? ' shows' : 's show' ?> a slightly different menu right now. Saving makes every page match this one.</p><?php endif; ?>
    <?php
    $mrow = function (?int $ref, array $it) use ($linkPages): void {
        $href = $it['href']; $isPage = isset($linkPages[$href]); $special = $it['special'] ?? null; ?>
        <li class="mrow" data-ref="<?= $ref ?? '' ?>">
          <span class="grip" aria-hidden="true" title="Drag to move"></span>
          <div class="m-fields">
            <label class="m-name">Name <input type="text" class="m-text" value="<?= h($it['text']) ?>" maxlength="40" required></label>
            <label class="m-goes">Goes to
              <select class="m-to">
                <optgroup label="Pages of this website">
                <?php foreach ($linkPages as $u => $name): ?><option value="<?= h($u) ?>" <?= $u === $href ? 'selected' : '' ?>><?= h($name) ?></option><?php endforeach; ?>
                </optgroup>
                <optgroup label="Somewhere else">
                <?php if (!$isPage && $href !== ''): ?><option value="<?= h($href) ?>" selected><?= h(str_starts_with($href, 'tel:') ? 'Phone: ' . substr($href, 4) : (str_starts_with($href, 'mailto:') ? 'Email: ' . substr($href, 7) : preg_replace('~^https?://(www\.)?~', '', $href))) ?></option><?php endif; ?>
                  <option value="@other">Other web address, phone or email…</option>
                </optgroup>
              </select>
            </label>
            <input type="text" class="m-url" value="" placeholder="https://…  or  tel:+1…  or  mailto:…" aria-label="Web address, phone or email" hidden>
          </div>
          <?php if ($special): ?><span class="badge"><?= $special === 'phone' ? 'Phone' : 'Button' ?></span><?php endif; ?>
          <div class="m-tools">
            <button type="button" class="icon" data-mv="-1" aria-label="Move up"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 15l6-6 6 6"/></svg></button>
            <button type="button" class="icon" data-mv="1" aria-label="Move down"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button>
            <button type="button" class="btn-link danger" data-del <?= $special ? 'disabled title="The phone number and the tour button always stay in the menu"' : '' ?>>Delete</button>
          </div>
        </li>
    <?php }; ?>
    <form method="post" id="m-form" class="menus">
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
      <input type="hidden" name="action" value="menu">
      <input type="hidden" name="p" value="@menu">
      <input type="hidden" name="h" value="<?= h(menus_hash($refMenus)) ?>">
      <input type="hidden" name="lists" id="m-lists">
      <?php foreach ($menuLists as $n => $items): ?>
      <section class="mlist">
        <h3><?= h(MENU_LISTS[$n]) ?> <span class="n"><?= count($items) ?> links</span></h3>
        <ol class="mrows" data-list="<?= $n ?>">
          <?php foreach ($items as $i => $it) $mrow($i, $it); ?>
        </ol>
        <button type="button" class="btn-ghost add-link" data-list="<?= $n ?>">+ Add a link</button>
      </section>
      <?php endforeach; ?>
      <div class="m-bar"><span class="foot-sum" id="m-sum" aria-live="polite">No changes yet</span><button class="btn-primary" type="submit" id="m-go" disabled>Save on all pages</button></div>
    </form>
    <template id="m-row-tpl"><?php $mrow(null, ['text' => '', 'href' => array_key_first($linkPages) ?? '/']); ?></template>
    <script type="application/json" id="menu-data"><?= json_encode(array_map(fn($items) => array_map(fn($i) => ['text' => $i['text'], 'href' => $i['href'], 'special' => $i['special']], $items), $menuLists), JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?></script>
    <?php endif; ?>

    <?php else: ?>
    <?php
    $kinds = ['p' => 'Paragraph', 'li' => 'List item', 'a' => 'Link or button', 'button' => 'Button', 'span' => 'Short text', 'label' => 'Label', 'figcaption' => 'Caption', 'blockquote' => 'Quote', 'td' => 'Table cell', 'th' => 'Table heading', 'dt' => 'Term', 'dd' => 'Description'];
    $blocks = $page['blocks'] ?? [];
    $photoData = [];
    // one section card's contents: its photos (Replace) and words (Edit)
    $inside = function (string $key) use ($inBlock, $kinds, $canUpload, &$photoData): void {
        $photos = $inBlock[$key]['photos'] ?? []; $words = $inBlock[$key]['texts'] ?? [];
        if (!$photos && !$words) return; ?>
        <details class="inside">
          <summary>What's inside <span class="n"><?= $photos ? count($photos) . ' photo' . (count($photos) === 1 ? '' : 's') : '' ?><?= $photos && $words ? ' · ' : '' ?><?= $words ? count($words) . ' text' . (count($words) === 1 ? '' : 's') : '' ?></span></summary>
          <ul>
          <?php foreach ($photos as $s):
              $file = $s['file']; $dims = $file ? @getimagesize(SITE_ROOT . '/' . $file) : false; $size = $file ? (int)filesize(SITE_ROOT . '/' . $file) : 0;
              $plain = html_entity_decode($s['src'], ENT_QUOTES | ENT_HTML5, 'UTF-8');
              $d = ['replace' => $s['id'], 'current' => $file ? web_path($file) : '', 'name' => basename($plain), 'section' => $s['section'], 'site' => $s['site'] ? '1' : '', 'w' => $dims ? (string)$dims[0] : '', 'h' => $dims ? (string)$dims[1] : '', 'kb' => (string)round($size / 1024), 'src' => $plain, 'k' => $s['k'], 'ok' => $file && $canUpload];
              $photoData[$s['id']] = $d; ?>
            <li class="in-photo" id="slot-<?= h($s['id']) ?>">
              <?php if ($file): ?><img src="<?= h(web_path($file)) ?>" alt="" loading="lazy"><?php else: ?><span class="noimg">?</span><?php endif; ?>
              <span class="in-name"><?= h(basename($plain)) ?></span>
              <?php if ($d['ok']): ?><button class="btn-link" type="button" data-photo="<?= h($s['id']) ?>">Replace</button><?php endif; ?>
            </li>
          <?php endforeach; ?>
          <?php foreach ($words as $s): $isH = $s['tag'][0] === 'h'; ?>
            <li class="in-text<?= $isH ? ' is-h' : '' ?>" id="txt-<?= (int)$s['n'] ?>">
              <span class="in-words"><small><?= $isH ? 'Heading' : h($kinds[$s['tag']] ?? 'Text') ?></small><?= h(mb_strimwidth($s['plain'], 0, 140, '…')) ?></span>
              <button class="btn-link" type="button" data-edit="<?= h($s['id']) ?>" aria-label="Edit: <?= h(mb_strimwidth($s['plain'], 0, 60, '…')) ?>">Edit</button>
            </li>
          <?php endforeach; ?>
          </ul>
        </details>
    <?php };
    $chromeCard = function (string $key, string $title) use ($inside): void { ?>
        <li class="blk fixed" data-chrome="<?= $key === 'chrome-header' ? 'header' : 'footer' ?>">
          <div class="blk-row">
            <div class="blk-name"><b><?= h($title) ?></b><small>Same on every page</small></div>
            <a class="btn btn-ghost sm" href="?p=@menu">Edit links</a>
          </div>
          <?php $inside($key); ?>
        </li>
    <?php }; ?>
    <div class="b-head">
      <div>
        <h2><?= h($page['title']) ?></h2>
        <p><a href="<?= h(page_url($cur)) ?>" target="_blank" rel="noopener"><?= h(preg_replace('/[^A-Za-z0-9.:-]/', '', $_SERVER['HTTP_HOST'] ?? '') . page_url($cur)) ?></a> · <?= count($blocks) ?> section<?= count($blocks) === 1 ? '' : 's' ?></p>
      </div>
      <button class="btn btn-primary pv-open" type="button" id="pv-open">See the page</button>
      <a class="btn btn-ghost" href="<?= h(page_url($cur)) ?>" target="_blank" rel="noopener">Open live page</a>
    </div>
    <?php if (!empty($page['textErr'])): ?><div class="note note-err" role="alert">This page could not be read for text editing (the server's text matcher gave up on it). Photos still work. The PHP error log in cPanel has the details.</div><?php endif; ?>
    <div class="builder">
      <section class="b-list" aria-labelledby="b-list-h">
        <h3 id="b-list-h" class="b-hint"><span class="pointer-word">Click</span> any words or photo on the page to change them. Use this list to move, copy or remove whole sections.</h3>
        <?php if ($page['blocks'] === null): ?><p class="note note-err">The sections of this page could not be read, so they cannot be moved here. Words and photos can still be changed on the page.</p><?php endif; ?>
        <ol class="blocks" id="blocks">
          <?php $chromeCard('chrome-header', 'Site header & menu'); ?>
          <?php
          $posIn = []; $lastIn = [];
          foreach ($blocks as $b) { $posIn[$b['i']] = $lastIn[$b['container']] = ($lastIn[$b['container']] ?? -1) + 1; }
          foreach ($blocks as $b):
            $first = $posIn[$b['i']] === 0; $last = $posIn[$b['i']] === $lastIn[$b['container']];
            $nameAttr = h('“' . $b['label'] . '”'); ?>
          <li class="blk" id="blk-<?= $b['i'] ?>" data-blk="<?= $b['i'] ?>" data-container="<?= h($b['container']) ?>" data-pos="<?= $posIn[$b['i']] ?>">
            <div class="blk-row">
              <span class="grip" aria-hidden="true" title="Drag to move"></span>
              <div class="blk-name"><b><?= h($b['label']) ?></b><?php if ($b['container'] !== 'body'): ?><small>Inside the page's main column</small><?php endif; ?></div>
              <form method="post" class="blk-tools">
                <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
                <input type="hidden" name="action" value="layout">
                <input type="hidden" name="p" value="<?= h($cur) ?>">
                <input type="hidden" name="h" value="<?= h($page['hash']) ?>">
                <input type="hidden" name="b" value="<?= $b['i'] ?>">
                <button class="icon" type="submit" name="op" value="up" aria-label="Move <?= $nameAttr ?> up" <?= $first ? 'disabled' : '' ?>><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 15l6-6 6 6"/></svg></button>
                <button class="icon" type="submit" name="op" value="down" aria-label="Move <?= $nameAttr ?> down" <?= $last ? 'disabled' : '' ?>><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button>
                <button class="btn-ghost sm" type="submit" name="op" value="dup" aria-label="Copy <?= $nameAttr ?>" <?= $b['copyable'] ? '' : 'disabled title="This section has its own script, so a copy would not work"' ?>>Copy</button>
                <button class="btn-ghost sm danger" type="submit" name="op" value="del" aria-label="Delete <?= $nameAttr ?>" data-confirm="Delete <?= $nameAttr ?>? You can bring it back from Changes." <?= count($blocks) < 2 ? 'disabled' : '' ?>>Delete</button>
              </form>
            </div>
            <?php $inside('b' . $b['i']); ?>
          </li>
          <li class="add-row"><button class="add-btn" type="button" data-add="<?= $b['i'] ?>" data-after="<?= h($b['label']) ?>">+ Add a section here</button></li>
          <?php endforeach; ?>
          <?php if (isset($inBlock['body'])): ?>
          <li class="blk fixed"><div class="blk-row"><div class="blk-name"><b>Other parts of this page</b></div></div><?php $inside('body'); ?></li>
          <?php endif; ?>
          <?php $chromeCard('chrome-footer', 'Site footer'); ?>
        </ol>
      </section>
      <section class="pv" id="pv-wrap" aria-label="Page preview">
        <div class="pv-bar"><p id="pv-note" role="status">Loading the page…</p><button class="btn-ghost pv-close" type="button" id="pv-close">Back to sections</button></div>
        <div class="pv-frame"><iframe id="pv" title="Preview of this page" sandbox="allow-same-origin" src="<?= h(page_url($cur) . '?v=' . substr($page['hash'], 0, 10)) ?>"></iframe></div>
      </section>
    </div>
    <script type="application/json" id="text-data"><?= json_encode(array_column(array_map(fn($s) => ['id' => $s['id'], 'tag' => $s['tag'], 'raw' => $s['raw'], 'plain' => $s['plain'], 'k' => $s['k'], 'site' => $s['site'], 'ld' => $s['ld'], 'section' => $s['section'], 'n' => $s['n']], $page['texts'] ?? []), null, 'id'), JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?></script>
    <script type="application/json" id="photo-data"><?= json_encode($photoData ?: new stdClass, JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?></script>
    <script type="application/json" id="block-data"><?= json_encode(array_map(fn($b) => ['i' => $b['i'], 'tag' => $b['tag'], 'container' => $b['container']], $blocks), JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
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

<dialog id="edittext" aria-labelledby="e-title">
  <form method="post" id="e-form">
    <div class="dlg-head">
      <h3 id="e-title">Edit text</h3>
      <button class="btn-ghost" type="button" data-close>Cancel</button>
    </div>
    <div class="dlg-body">
      <p class="site-flag" id="e-site" hidden>This text is on every page (menu or footer). Saving changes it everywhere.</p>
      <div class="ed-tools" id="e-tools" role="toolbar" aria-label="Formatting">
        <button type="button" class="b" data-fmt="bold" title="Bold (Ctrl+B)" aria-label="Bold">B</button>
        <button type="button" class="i" data-fmt="italic" title="Italic (Ctrl+I)" aria-label="Italic">I</button>
      </div>
      <div class="editor" id="e-box" contenteditable="true" role="textbox" aria-labelledby="e-title" spellcheck="true"></div>
      <div class="ed-meta"><span id="e-hint"></span><span><span id="e-count">0</span> characters · <button class="btn-link" type="button" id="e-reset">Reset</button></span></div>
      <details class="ed-orig"><summary>Original text</summary><p id="e-orig"></p></details>
      <p class="ed-note" id="e-ld" hidden>Google also reads this from the page's business details (opening hours, phone, address). If you change a fact here, ask your web developer to update those details too.</p>
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
      <input type="hidden" name="action" value="text">
      <input type="hidden" name="p" value="<?= h($cur) ?>">
      <input type="hidden" name="m" value="text">
      <input type="hidden" name="slot" id="e-slot">
      <input type="hidden" name="body" id="e-body">
    </div>
    <div class="dlg-foot"><span class="foot-sum" id="e-sum" aria-live="polite">No changes yet</span><button class="btn-primary" type="submit" id="e-go" disabled>Save text</button></div>
  </form>
</dialog>

<?php if ($authed && isset($idx[$cur])): ?>
<dialog id="addblock" aria-labelledby="a-title">
  <form method="post" id="a-form">
    <div class="dlg-head"><h3 id="a-title">Add a section</h3><button class="btn-ghost" type="button" data-close>Cancel</button></div>
    <div class="dlg-body">
      <p class="a-where" id="a-where"></p>
      <fieldset class="kinds">
        <legend>What kind of section?</legend>
        <?php $desc = ['text' => 'A title with a few sentences under it.', 'photo' => 'A photo next to a title and a few sentences.', 'cta' => 'A short invitation with one big button.', 'quote' => 'Words from a parent, with their name.', 'faq' => 'Three questions that open to show the answer.'];
        foreach (BLOCK_TYPES as $t => $name): ?>
        <label class="kind">
          <input type="radio" name="type" value="<?= $t ?>" required <?= $t === 'text' ? 'checked' : '' ?>>
          <span class="mini mini-<?= $t ?>" aria-hidden="true"><i></i><i></i><i></i></span>
          <span class="kind-txt"><b><?= h($name) ?></b><small><?= h($desc[$t]) ?></small></span>
        </label>
        <?php endforeach; ?>
      </fieldset>
      <div class="a-link" id="a-link" hidden>
        <label for="a-page">The button goes to</label>
        <select id="a-page">
          <?php foreach ($linkPages as $u => $name): ?><option value="<?= h($u) ?>" <?= $u === '/Schedule-Tour/' ? 'selected' : '' ?>><?= h($name) ?></option><?php endforeach; ?>
          <option value="">Other web address…</option>
        </select>
        <input type="text" id="a-url" name="link" value="/Schedule-Tour/" placeholder="https://…" aria-label="Web address for the button" hidden>
      </div>
      <p class="hint">After adding it, click its words and photo on the page to make it yours.</p>
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
      <input type="hidden" name="action" value="layout">
      <input type="hidden" name="op" value="add">
      <input type="hidden" name="p" value="<?= h($cur) ?>">
      <input type="hidden" name="h" value="<?= h($idx[$cur]['hash']) ?>">
      <input type="hidden" name="b" id="a-b">
    </div>
    <div class="dlg-foot"><button class="btn-primary" type="submit" id="a-go">Add section</button></div>
  </form>
</dialog>
<?php endif; ?>

<dialog id="changes" aria-labelledby="c-title">
  <div class="dlg-head"><h3 id="c-title">Changes made here</h3><button class="btn-ghost" type="button" data-close>Close</button></div>
  <div class="dlg-body">
    <?php if (!$changes): ?>
      <p class="empty">Nothing has been changed yet.</p>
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
      <?php $kind = $c['kind'] ?? 'img'; $isText = $kind !== 'img'; ?>
      <div class="change<?= $isText ? ' change-text' : '' ?>">
        <?php if (isset($c['what'])): ?>
        <div>
          <p><strong><?= h($c['what']) ?></strong> · <?= h($c['page']) ?><br><span class="when"><?= h(date('M j, Y g:i a', $c['time'])) ?><?= $c['reverted'] ? ' · undone' : '' ?></span></p>
        </div>
        <?php elseif ($kind === 'text'): ?>
        <div>
          <p><strong>Text · <?= h($c['section']) ?></strong> · <?= h($c['page']) ?><br><span class="when"><?= h(date('M j, Y g:i a', $c['time'])) ?><?= $c['reverted'] ? ' · undone' : '' ?></span></p>
          <p class="diff"><del><?= h($c['before']) ?></del><ins><?= h($c['after']) ?></ins></p>
        </div>
        <?php else: ?>
        <img src="<?= h(web_path($c['oldFile'])) ?>" alt="Before">
        <img src="<?= h(web_path($c['newFile'])) ?>" alt="After">
        <p><strong><?= h($c['section']) ?></strong> · <?= h($c['page']) ?><br><span class="when"><?= h(date('M j, Y g:i a', $c['time'])) ?><?= $c['reverted'] ? ' · undone' : '' ?></span></p>
        <?php endif; ?>
        <?php if (!$c['reverted']): ?>
        <form method="post">
          <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
          <input type="hidden" name="action" value="revert">
          <input type="hidden" name="p" value="<?= h($cur) ?>">
          <?php if ($textMode): ?><input type="hidden" name="m" value="text"><?php endif; ?>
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
    const t = e.target.closest('[data-close],[data-open],[data-show],[data-replace],[data-edit],[data-photo],[data-add]');
    if (!t) return;
    if (t.dataset.close !== undefined) {
      const dlg = t.closest('dialog');
      if (dlg.id === 'edittext' && dirty() && !confirm('Discard your changes to this text?')) return;
      dlg.close();
    }
    else if (t.dataset.open) $(t.dataset.open).showModal();
    else if (t.dataset.show) showOnPage(t.dataset.show, t.dataset.src, +t.dataset.k, t.dataset.title);
    else if (t.dataset.edit) openEdit(t.dataset.edit);
    else if (t.dataset.photo) openReplace(PHOTOS[t.dataset.photo]);
    else if (t.dataset.add) openAdd(t.dataset.add, t.dataset.after);
    else openReplace(t.dataset);
  });

  // photos "develop" once they have actually loaded (cached ones show at once)
  document.querySelectorAll('.frame img').forEach(img => {
    const done = () => img.classList.add('in');
    if (img.complete) done(); else { img.addEventListener('load', done, { once: true }); img.addEventListener('error', done, { once: true }); }
  });

  // after a save or undo: ring what just changed in the list (the preview scrolls to it once loaded)
  const just = document.querySelector('main')?.dataset.just || '';
  const smooth = matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
  if (just) {
    const hits = just.startsWith('blk:') ? [$('blk-' + just.slice(4))]
      : just.startsWith('text:') ? [$('txt-' + just.slice(5))]
      : [...document.querySelectorAll('.photo .frame img, .in-photo img')].filter(i => i.getAttribute('src') === just).map(i => i.closest('.photo, li'));
    hits.filter(Boolean).forEach(f => { f.classList.add('just'); const d = f.closest('details'); if (d) d.open = true; });
    hits[0]?.scrollIntoView({ block: 'center', behavior: smooth });
    let op = ''; try { op = sessionStorage.getItem('pg-op') || ''; sessionStorage.removeItem('pg-op'); } catch {}
    if (just.startsWith('blk:') && /^(up|down)$/.test(op)) {
      const t = hits[0]?.querySelector(`button[value=${op}]:not(:disabled)`) || hits[0]?.querySelector('.blk-tools button:not(:disabled)');
      t?.focus({ preventScroll: true });
    }
  }

  // page list: a drawer at every screen size
  const filter = $('filter');
  filter.addEventListener('input', () => filterPages(filter.value.trim().toLowerCase()));
  const side = $('side'), sideBtn = document.querySelector('.side-toggle'), scrim = $('side-scrim');
  const openSide = on => {
    side.classList.toggle('open', on); sideBtn.setAttribute('aria-expanded', on); scrim.hidden = !on;
    if (on) { (side.querySelector('#pages [aria-current]') || filter).scrollIntoView({ block: 'center' }); if (matchMedia('(pointer:fine)').matches) filter.focus(); }
    else sideBtn.focus({ preventScroll: true });
  };
  sideBtn.addEventListener('click', () => openSide(!side.classList.contains('open')));
  $('side-close').addEventListener('click', () => openSide(false));
  scrim.addEventListener('click', () => openSide(false));
  side.addEventListener('keydown', e => {
    if (e.key !== 'Escape') return;
    if (filter.value) { filter.value = ''; filterPages(''); } else openSide(false);
  });
  document.addEventListener('keydown', e => {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || document.querySelector('dialog[open]') || e.target.closest('input,textarea,select,[contenteditable]')) return;
    e.preventDefault(); openSide(true); filter.focus(); filter.select();
  });
  function filterPages(q) {
    let shown = 0;
    document.querySelectorAll('#pages li[data-row]').forEach(li => {
      const span = li.querySelector('span'), name = span.dataset.t ??= span.textContent;
      const hay = (name + ' ' + li.querySelector('a').title + ' ' + (li.dataset.names || '')).toLowerCase();
      li.hidden = q ? !hay.includes(q) : false;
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
    $('viewer').classList.remove('editing');
    $('viewer').showModal();
  }

  /* ---------- text ---------- */
  const TEXTS = JSON.parse($('text-data')?.textContent || '{}');
  const norm = s => s.replace(/[\s ]+/g, ' ').trim();
  const ONE_LINE = /^(h[1-6]|a|button|span|label|th|dt)$/; // Enter saves instead of starting a new line
  // the page's own scripts are off in the preview: show what they would reveal (fade-ins, FAQ answers)
  // (the floating chat button would sit on top of text; smooth scrolling would make "Show on page" land late)
  const REVEAL = '.fade-in{opacity:1!important;transform:none!important}[class*="faq"] [class*="answer"]{max-height:none!important;opacity:1!important}*{transition:none!important;animation:none!important}html{scroll-behavior:auto!important}.chat-fab{display:none!important}';
  const EDIT_CSS = '[data-pg-edit]{cursor:text;outline:2px dashed rgba(240,160,48,.6);outline-offset:3px;border-radius:2px}[data-pg-edit]:hover{outline:3px solid #f0a030;background-color:rgba(253,243,224,.7)}';
  // like the server: a link/span that is only part of a bigger text block (a phone link inside a paragraph) is not its own spot
  const INLINE = /^(A|SPAN|STRONG|B|EM|I|U|S|SMALL|SUP|SUB|MARK|ABBR|TIME|CODE|Q|CITE|BR|WBR)$/;
  const TEXT_SEL = 'p,li,h1,h2,h3,h4,h5,h6,figcaption,blockquote,dt,dd,td,th,button,label,a,span';
  const ownSpot = el => {
    for (let p = el.parentElement?.closest(TEXT_SEL); p; p = p.parentElement?.closest(TEXT_SEL)) {
      if ([...p.querySelectorAll('*')].every(c => INLINE.test(c.tagName)) && norm(p.textContent) !== norm(el.textContent)) return false;
    }
    return true;
  };
  const findText = (d, s) => [...d.querySelectorAll(s.tag)].filter(el => norm(el.textContent) === s.plain && ownSpot(el))[s.k];
  function reveal(el, w) {
    for (let p = el; p && p !== p.ownerDocument.body; p = p.parentElement) {
      const cs = w.getComputedStyle(p);
      if (cs.opacity === '0') p.style.opacity = '1';
      if (cs.visibility === 'hidden') p.style.visibility = 'visible';
      if (cs.maxHeight === '0px') p.style.maxHeight = 'none';
    }
  }
  const PHOTOS = JSON.parse($('photo-data')?.textContent || '{}');
  const BLOCKS = JSON.parse($('block-data')?.textContent || '[]');
  const PHOTO_CSS = '[data-pg-photo]{cursor:pointer;outline:2px dashed rgba(240,160,48,.6);outline-offset:-2px}[data-pg-photo]:hover{outline:4px solid #f0a030}.pg-blk-on{outline:4px solid #f0a030!important;outline-offset:-4px}';
  // the same top-level sections the server sees: between the site header (nav) and the footer; a <main> with 2+ children opens up
  function pageBlocks(d) {
    const skip = /^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE|LINK|svg)$/;
    const kids = el => [...el.children].filter(c => !skip.test(c.tagName));
    const isHead = e => e.tagName === 'NAV' || (e.tagName === 'HEADER' && e.querySelector('nav'));
    const top = kids(d.body);
    let i = top.findIndex(isHead);
    if (i < 0) return [];
    while (i < top.length && isHead(top[i])) i++;
    const f = top.findIndex((e, j) => j >= i && e.tagName === 'FOOTER');
    const out = [];
    for (const e of top.slice(i, f < 0 ? top.length : f)) { const k = kids(e); if (e.tagName === 'MAIN' && k.length > 1) out.push(...k); else out.push(e); }
    return out;
  }
  const pv = $('pv'), pvNote = $('pv-note');
  let pvBlocks = [];
  const cardOf = i => $('blk-' + i);
  const blockOn = (i, scroll) => {
    pvBlocks.forEach(b => b.classList.remove('pg-blk-on'));
    const el = pvBlocks[i];
    if (!el) return;
    el.classList.add('pg-blk-on');
    if (scroll) { // just under the page's own sticky menu bar
      const w = pv.contentWindow, bar = pv.contentDocument.querySelector('nav')?.getBoundingClientRect().height || 0;
      w.scrollTo(0, el.getBoundingClientRect().top + w.scrollY - bar - 8);
    }
  };
  function pvShow(el) { // scroll the preview to an element and flash an outline on it
    if (!el) return;
    reveal(el, pv.contentWindow);
    el.scrollIntoView({ block: 'center' });
    el.style.outline = '4px solid #f0a030'; el.style.outlineOffset = '4px';
    setTimeout(() => { el.style.outline = ''; el.style.outlineOffset = ''; }, 2400);
  }
  if (pv) {
    const verb = matchMedia('(pointer:coarse)').matches ? 'Tap' : 'Click';
    document.querySelectorAll('.pointer-word').forEach(w => { w.textContent = verb; });
    pv.addEventListener('load', () => {
      try {
        const d = pv.contentDocument, st = d.createElement('style');
        st.textContent = REVEAL + EDIT_CSS + PHOTO_CSS;
        d.head.append(st);
        for (const s of Object.values(TEXTS)) { const el = findText(d, s); if (el) el.dataset.pgEdit = s.id; }
        for (const p of Object.values(PHOTOS)) {
          if (!p.ok) continue;
          const img = [...d.querySelectorAll('img')].filter(i => i.getAttribute('src') === p.src)[p.k];
          if (img) img.dataset.pgPhoto = p.replace;
        }
        const found = pageBlocks(d);
        pvBlocks = found.length === BLOCKS.length ? found : []; // a mismatch only turns off section highlighting
        pvBlocks.forEach((b, i) => { b.dataset.pgBlk = i; });
        // links and buttons on the page must not navigate while editing
        d.addEventListener('click', e => {
          e.preventDefault(); e.stopPropagation();
          const t = e.target.closest('[data-pg-edit]'), ph = e.target.closest('[data-pg-photo]'), b = e.target.closest('[data-pg-blk]');
          if (t) openEdit(t.dataset.pgEdit);
          else if (ph) openReplace(PHOTOS[ph.dataset.pgPhoto]);
          else if (b) { const c = cardOf(b.dataset.pgBlk); blockOn(+b.dataset.pgBlk); c?.scrollIntoView({ block: 'center', behavior: smooth }); c?.classList.remove('just'); void c?.offsetWidth; c?.classList.add('just'); }
        }, true);
        d.addEventListener('submit', e => e.preventDefault(), true);
        pvNote.textContent = `${verb} any words or photo with an orange outline to change them.`;
        // land on what just changed
        if (just.startsWith('blk:')) blockOn(+just.slice(4), true);
        else if (just.startsWith('text:')) { const s = Object.values(TEXTS).find(s => s.n === +just.slice(5)); pvShow(s && findText(d, s)); }
        else if (just) pvShow([...d.querySelectorAll('img')].find(i => i.getAttribute('src') === just));
      } catch { pvNote.textContent = 'The preview is not available for this page. Use the list to change words and photos.'; }
    });
    // the page as a desktop visitor sees it, scaled down to fit (phones show it at their own size)
    const DESK = 1280, fit = () => {
      const box = pv.parentElement, k = Math.min(1, box.clientWidth / DESK);
      Object.assign(pv.style, k < 1 && box.clientWidth >= 560 ? { width: DESK + 'px', height: box.clientHeight / k + 'px', transform: `scale(${k})` } : { width: '', height: '', transform: '' });
    };
    new ResizeObserver(fit).observe(pv.parentElement);
    if (pv.contentDocument?.readyState === 'complete' && pv.contentDocument.URL !== 'about:blank') pv.dispatchEvent(new Event('load'));
    // section cards <-> the page
    const list = $('blocks');
    list.addEventListener('mouseover', e => { const c = e.target.closest('.blk[data-blk]'); if (c) blockOn(+c.dataset.blk); });
    list.addEventListener('mouseleave', () => blockOn(-1));
    list.addEventListener('focusin', e => { const c = e.target.closest('.blk[data-blk]'); if (c) blockOn(+c.dataset.blk, true); });
    list.addEventListener('click', e => {
      const c = e.target.closest('.blk[data-blk]');
      if (c && !e.target.closest('button,a,summary,form,input')) blockOn(+c.dataset.blk, true);
    });
    // phones: the preview opens over the list
    const pvOpen = on => { document.body.classList.toggle('pv-open-on', on); (on ? $('pv-close') : $('pv-open')).focus({ preventScroll: true }); };
    $('pv-open').addEventListener('click', () => pvOpen(true));
    $('pv-close').addEventListener('click', () => pvOpen(false));
    // Delete asks first; every change button: one click only
    document.querySelectorAll('.blk-tools').forEach(f => f.addEventListener('submit', e => {
      const b = e.submitter;
      if (b?.dataset.confirm && !confirm(b.dataset.confirm)) { e.preventDefault(); return; }
      try { sessionStorage.setItem('pg-op', b?.value || ''); } catch {} // keyboard users land back on the same button
      setTimeout(() => f.querySelectorAll('button').forEach(x => { x.disabled = true; }));
    }));
    // drag a section card by its handle (same column only: the page's styles expect it there)
    dragSort(list, '.blk[data-blk]', (a, b) => a.dataset.container === b.dataset.container, (drag, over, before) => {
      const from = +drag.dataset.pos, at = +over.dataset.pos;
      let to = before ? at : at + 1;
      if (from < to) to--;
      if (to === from) return;
      const f = drag.querySelector('form');
      for (const [k, v] of [['op', 'move'], ['to', to]]) { const i = document.createElement('input'); i.type = 'hidden'; i.name = k; i.value = v; f.append(i); }
      f.requestSubmit();
    });
  }

  // drag to reorder by the dotted handle (mouse/trackpad); touch and keyboard use the arrow buttons
  function dragSort(root, sel, same, onDrop) {
    let drag = null;
    const clear = () => root.querySelectorAll('.drop-before,.drop-after').forEach(x => x.classList.remove('drop-before', 'drop-after'));
    root.addEventListener('pointerdown', e => { root.querySelectorAll(sel).forEach(x => { x.draggable = false; }); const g = e.target.closest('.grip'); if (g) g.closest(sel).draggable = true; });
    root.addEventListener('dragstart', e => { drag = e.target.closest?.(sel); if (!drag) return; drag.classList.add('dragging'); e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', ''); });
    root.addEventListener('dragover', e => {
      const over = e.target.closest?.(sel);
      if (!drag || !over || over === drag || !same(drag, over)) return;
      e.preventDefault(); clear();
      const r = over.getBoundingClientRect();
      over.classList.add(e.clientY < r.top + r.height / 2 ? 'drop-before' : 'drop-after');
    });
    root.addEventListener('drop', e => { const over = root.querySelector('.drop-before,.drop-after'); if (!drag || !over) return; e.preventDefault(); onDrop(drag, over, over.classList.contains('drop-before')); });
    root.addEventListener('dragend', () => { drag?.classList.remove('dragging'); if (drag) drag.draggable = false; drag = null; clear(); });
  }

  // Add a section
  function openAdd(after, label) {
    $('a-b').value = after;
    $('a-where').textContent = 'It goes right after “' + label + '”.';
    $('a-form').reset();
    syncAdd();
    $('addblock').showModal();
  }
  const syncAdd = () => {
    const f = $('a-form'); if (!f) return;
    const cta = f.elements.type.value === 'cta', sel = $('a-page'), url = $('a-url');
    $('a-link').hidden = !cta;
    url.hidden = sel.value !== '';
    url.required = cta && sel.value === '';
    if (sel.value !== '') url.value = sel.value;
  };
  $('a-form')?.addEventListener('change', e => {
    if (e.target === $('a-page') && $('a-page').value === '') { $('a-url').value = ''; syncAdd(); $('a-url').focus(); return; }
    syncAdd();
  });
  $('a-form')?.addEventListener('submit', () => { $('a-go').textContent = 'Adding…'; setTimeout(() => { $('a-go').disabled = true; }); });

  // Menu & footer: rows move, get added and removed here; one Save writes every page
  const mForm = $('m-form');
  if (mForm) {
    const collect = () => {
      const out = {};
      mForm.querySelectorAll('.mrows').forEach(ol => {
        out[ol.dataset.list] = [...ol.children].map(li => {
          const sel = li.querySelector('.m-to');
          return { ref: li.dataset.ref === '' ? null : +li.dataset.ref, text: li.querySelector('.m-text').value, href: sel.value === '@other' ? li.querySelector('.m-url').value.trim() : sel.value };
        });
      });
      return JSON.stringify(out);
    };
    let startM = collect();
    const updM = () => {
      const d = collect() !== startM;
      $('m-go').disabled = !d;
      $('m-sum').textContent = d ? 'Unsaved changes' : 'No changes yet';
      mForm.querySelectorAll('.mrows').forEach(ol => { const n = ol.closest('.mlist').querySelector('h3 .n'); n.textContent = ol.children.length + ' links'; });
    };
    mForm.addEventListener('input', updM);
    mForm.addEventListener('change', e => {
      if (e.target.matches('.m-to')) {
        const u = e.target.closest('.mrow').querySelector('.m-url');
        u.hidden = e.target.value !== '@other'; u.required = !u.hidden;
        if (!u.hidden) u.focus();
      }
      updM();
    });
    mForm.addEventListener('click', e => {
      const b = e.target.closest('[data-mv],[data-del],.add-link');
      if (!b) return;
      if (b.matches('.add-link')) {
        const li = $('m-row-tpl').content.firstElementChild.cloneNode(true);
        li.classList.add('new');
        mForm.querySelector(`.mrows[data-list="${b.dataset.list}"]`).append(li);
        li.querySelector('.m-text').focus();
        updM(); return;
      }
      const li = b.closest('.mrow');
      if (b.dataset.del !== undefined) {
        const next = li.nextElementSibling || li.previousElementSibling;
        li.remove();
        (next?.querySelector('[data-del]:not(:disabled)') || next?.querySelector('.m-text'))?.focus();
        updM(); return;
      }
      const sib = +b.dataset.mv < 0 ? li.previousElementSibling : li.nextElementSibling;
      if (!sib) return;
      +b.dataset.mv < 0 ? sib.before(li) : sib.after(li);
      b.focus(); updM();
    });
    dragSort(mForm, '.mrow', (a, b) => a.parentElement === b.parentElement, (drag, over, before) => { before ? over.before(drag) : over.after(drag); updM(); });
    mForm.addEventListener('submit', e => {
      const now = collect();
      if (now === startM) { e.preventDefault(); return; }
      $('m-lists').value = now; startM = now;
      $('m-go').textContent = 'Saving…';
      setTimeout(() => { $('m-go').disabled = true; });
    });
    addEventListener('beforeunload', e => { if (collect() !== startM) e.preventDefault(); });
  }

  const box = $('e-box'), eGo = $('e-go'), eSum = $('e-sum'), eDlg = $('edittext');
  let start = '';
  // editor contents -> the only markup the server accepts: text, <strong>, <em>, <br>, <kN> (keep original tag N)
  function serialize(node, top = true) {
    let out = '';
    for (const c of node.childNodes) {
      if (c.nodeType === 3) { out += c.data.replace(/\n/g, '<br>'); continue; } // pre-wrap: Chrome's new line is a "\n"
      if (c.nodeType !== 1) continue;
      if (c.tagName === 'BR') { out += '<br>'; continue; }
      let inner = serialize(c, false);
      if (/^(DIV|P)$/.test(c.tagName)) { out += (out && !out.endsWith('<br>') ? '<br>' : '') + inner; continue; } // a browser "new line"
      const fw = c.style.fontWeight, bold = /^(B|STRONG)$/.test(c.tagName) || fw === 'bold' || +fw >= 600;
      const ital = /^(I|EM)$/.test(c.tagName) || c.style.fontStyle === 'italic';
      if (c.dataset.k !== undefined) inner = `<k${c.dataset.k}>${inner}</k${c.dataset.k}>`;
      else { if (ital) inner = `<em>${inner}</em>`; if (bold) inner = `<strong>${inner}</strong>`; }
      out += inner;
    }
    return top ? out.replace(/^(\s|<br>)+|(\s|<br>)+$/g, '') : out;
  }
  function fill(raw) {
    const tpl = document.createElement('template');
    tpl.innerHTML = raw;
    let i = 0; // number the original inline tags in source order, like the server does
    tpl.content.querySelectorAll('*').forEach(el => { if (!/^(BR|WBR)$/.test(el.tagName)) el.dataset.k = i++; });
    const walk = document.createTreeWalker(tpl.content, NodeFilter.SHOW_TEXT); // source line breaks/indent are not part of the text
    for (let t; (t = walk.nextNode());) t.data = t.data.replace(/[ \t\r\n]+/g, ' ');
    box.replaceChildren(tpl.content);
    start = serialize(box);
    update();
  }
  const dirty = () => serialize(box) !== start;
  function update() {
    $('e-count').textContent = norm(box.textContent).length;
    const d = dirty();
    eGo.disabled = !d;
    eSum.textContent = d ? 'Unsaved changes' : 'No changes yet';
  }
  function openEdit(id) {
    const s = TEXTS[id];
    if (!s) return;
    const one = ONE_LINE.test(s.tag);
    $('e-slot').value = id;
    $('e-title').textContent = 'Edit text · ' + s.section;
    $('e-site').hidden = !s.site;
    $('e-ld').hidden = !s.ld;
    $('e-tools').hidden = one;
    $('e-orig').textContent = s.plain;
    $('e-hint').textContent = matchMedia('(pointer:coarse)').matches ? 'Tap Save text when you are done.'
      : one ? 'Press Enter to save.' : 'Enter starts a new line. Ctrl+Enter saves.';
    box.classList.toggle('one', one);
    box.dataset.one = one ? '1' : '';
    box.dataset.raw = s.raw;
    fill(s.raw);
    eDlg.showModal();
    box.focus();
    const r = document.createRange(); r.selectNodeContents(box); r.collapse(false);
    getSelection().removeAllRanges(); getSelection().addRange(r);
  }
  box.addEventListener('input', update);
  box.addEventListener('keydown', e => {
    if (e.key !== 'Enter' || e.isComposing) return;
    e.preventDefault();
    if (box.dataset.one || e.ctrlKey || e.metaKey) { if (!eGo.disabled) $('e-form').requestSubmit(); }
    else document.execCommand('insertLineBreak');
  });
  box.addEventListener('paste', e => { // plain words only: no fonts, colors or hidden markup from Word/web pages
    e.preventDefault();
    const lines = (e.clipboardData.getData('text/plain') || '').replace(/\r/g, '').split('\n');
    lines.forEach((l, i) => {
      if (i) document.execCommand(box.dataset.one ? 'insertText' : 'insertLineBreak', false, ' ');
      if (l) document.execCommand('insertText', false, l);
    });
  });
  box.addEventListener('drop', e => e.preventDefault());
  document.querySelectorAll('[data-fmt]').forEach(b => {
    b.addEventListener('mousedown', e => e.preventDefault()); // keep the selected words selected
    b.addEventListener('click', () => { box.focus(); document.execCommand(b.dataset.fmt); update(); });
  });
  $('e-reset').addEventListener('click', () => { fill(box.dataset.raw); box.focus(); });
  eDlg.addEventListener('cancel', e => { if (dirty() && !confirm('Discard your changes to this text?')) e.preventDefault(); });
  $('e-form').addEventListener('submit', e => {
    if (!dirty()) { e.preventDefault(); return; }
    $('e-body').value = serialize(box);
    eGo.textContent = 'Saving…';
    setTimeout(() => { eGo.disabled = true; }); // after the submit has started, so it isn't cancelled
  });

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
