<?php
require_once __DIR__ . '/_ctf_common.php';
print_header('randomize.php');

$steps  = isset($_GET['steps']) ? (int)$_GET['steps'] : 1200;
$steps  = max(10, $steps);
$budget = safe_budget_bytes();
$marker = ctf_flag();

$total = 0; $done = 0; $seeded = 0; $churned = 0;

for ($i = 1; $i <= $steps; $i++) {
    if ($total >= $budget) break;

    $r = random_int(1, 3);
    if ($r === 1) {
        // small flag seeds
        $padKB = random_int(8, 48);
        $pad = $padKB * 1024;
        $pre = bin_noise(8);
        $post= bin_noise(8);
        $blob = $pre . ascii_noise((int)($pad*0.6)) . $marker . bin_noise((int)($pad*0.4)) . $post;
        keep($blob);
        $total += strlen($blob);
        $seeded++;
    } elseif ($r === 2) {
        // ascii-ish churn
        $sz = random_int(8*1024, 128*1024);
        $blob = ascii_noise($sz);
        keep($blob);
        $total += strlen($blob);
        $churned++;
    } else {
        // binary churn
        $sz = random_int(16*1024, 256*1024);
        $blob = bin_noise($sz);
        keep($blob);
        $total += strlen($blob);
        $churned++;
    }
    $done++;

    // occasional frees
    if (($i % 50) === 0 && !empty($GLOBALS['__CTF_POOL'])) {
        $n = count($GLOBALS['__CTF_POOL']);
        for ($j = 1; $j < $n; $j += 4) unset($GLOBALS['__CTF_POOL'][$j]);
        $GLOBALS['__CTF_POOL'] = array_values($GLOBALS['__CTF_POOL']);
    }
}

echo "steps_requested : ".$steps."\n";
echo "steps_effective : ".$done."\n";
echo "seeded_blocks   : ".$seeded."\n";
echo "churn_blocks    : ".$churned."\n";
echo "bytes_total     : ".number_format($total)."\n";
echo "marker_preview  : ".substr($marker, 0, min(64, strlen($marker)))."...\n";

print_footer();
