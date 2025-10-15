<?php
// _ctf_common.php — PHP 5/7 compatible helpers for CTF memory seeding/churn
// Show errors while wiring up (disable in prod)
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
error_reporting(E_ALL);

// Keep PHP under Docker cap (e.g., 40 MB box -> 32 MB PHP limit)
@ini_set('memory_limit', '32M');

// Allow pages to opt into HTML headers by defining CTF_HTML before including this file.
if (!defined('CTF_HTML')) {
    header('Connection: keep-alive');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('Content-Type: text/plain; charset=utf-8');
} else {
    header('Connection: keep-alive');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
}

// Global pool to keep buffers reachable until request finishes
if (!isset($GLOBALS['__CTF_POOL'])) {
    $GLOBALS['__CTF_POOL'] = array();
}

// Polyfills / compatibility

if (!function_exists('random_bytes')) {
    function random_bytes($length) {
        // Fallback for PHP < 7; requires OpenSSL
        return openssl_random_pseudo_bytes($length);
    }
}
if (!function_exists('random_int')) {
    function random_int($min, $max) {
        // Fallback using mt_rand for PHP 5
        return mt_rand($min, $max);
    }
}

function bytes_from_shorthand($val) {
    $val = trim((string)$val);
    if ($val === '' || $val === '-1') return (1<<30); // treat -1 as "big"
    $last = strtolower(substr($val, -1));
    $num  = floatval($val);
    if ($last === 'g') return (int)($num * 1024*1024*1024);
    if ($last === 'm') return (int)($num * 1024*1024);
    if ($last === 'k') return (int)($num * 1024);
    return (int)$val;
}

function safe_budget_bytes($fraction = 0.45, $hard_cap = 18000000) {
    $lim = bytes_from_shorthand(ini_get('memory_limit'));
    $budget = (int)max(256*1024, min($hard_cap, $lim * $fraction));
    return $budget;
}

function ascii_noise($n) {
    // lightweight ASCII pad (cheaper than huge random_bytes everywhere)
    static $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_/=+;:, .';
    $out = '';
    $len = strlen($alphabet);
    for ($i = 0; $i < $n; $i++) $out .= $alphabet[($i*1315423911) % $len];
    return $out;
}

function bin_noise($n) {
    if ($n <= 0) return '';
    $chunk = 4096;
    $buf = '';
    while ($n > 0) {
        $c = ($n < $chunk) ? $n : $chunk;
        $buf .= random_bytes($c);
        $n -= $c;
    }
    return $buf;
}

function ctf_flag() {
    $flag = getenv('CTF_FLAG');
    if ($flag === false || $flag === '') $flag = 'FLAG{DEMO_PLACEHOLDER_CHANGE_ME}';
    return "###FLAG_START###".$flag."###FLAG_END###";
}

function keep(&$x) {
    $GLOBALS['__CTF_POOL'][] = $x;
}

function print_header($what) {
    echo "== ".$what." ==\n";
    echo "memory_limit: " . ini_get('memory_limit') . "\n";
    echo "safe_budget : " . number_format(safe_budget_bytes()) . " bytes\n";
    echo "usage_start : " . number_format(memory_get_usage(true)) . " bytes\n";
    echo "time_start  : " . date('c') . "\n\n";
    @ob_flush(); @flush();
}

function print_footer() {
    echo "\nusage_end   : " . number_format(memory_get_usage(true)) . " bytes\n";
    echo "pool_alive  : " . count($GLOBALS['__CTF_POOL']) . " items\n";
    echo "time_end    : " . date('c') . "\n";
    echo "status      : OK\n";
    @ob_flush(); @flush();
}
