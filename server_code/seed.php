<?php
require_once __DIR__ . '/_ctf_common.php';
print_header('seed.php');

// Params (kept small; we’ll clamp to budget anyway)
$copies = isset($_GET['copies']) ? (int)$_GET['copies'] : 128;
$copies = max(1, $copies);
$padKB  = isset($_GET['pad_kb']) ? (int)$_GET['pad_kb'] : 64;
$padKB  = max(1, $padKB);

$marker = ctf_flag();
$marker_len = strlen($marker);

$budget = safe_budget_bytes();                   // total bytes we’ll try to use
$target_per = max(1024, (int)($budget / $copies));
$pad_bytes  = max(512, min($padKB * 1024, $target_per - $marker_len - 64));

// Build & keep within budget
$total = 0; $made = 0;
for ($i = 0; $i < $copies; $i++) {
    if ($total >= $budget) break;

    // Mix ASCII + binary pad to create varied content
    $pre  = bin_noise(16);
    $post = bin_noise(16);
    $a = ascii_noise((int)($pad_bytes * 0.6));
    $b = bin_noise((int)($pad_bytes * 0.4));

    if (($i & 1) === 1) {
        $blob = $pre . $a . $marker . $b . $post;
    } else {
        $blob = $pre . $b . $marker . $a . $post;
    }

    keep($blob);
    $total += strlen($blob);
    $made++;
}

echo "requested_copies: ".$copies."\n";
echo "actual_copies   : ".$made."\n";
echo "pad_per_copy    : ".$padKB." KB (clamped to ~".(int)($pad_bytes/1024)." KB)\n";
echo "approx_total    : ".number_format($total)." bytes\n";
echo "marker_preview  : ".substr($marker, 0, min(64, strlen($marker)))."...\n";

print_footer();
