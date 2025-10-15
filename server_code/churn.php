<?php
require_once __DIR__ . '/_ctf_common.php';
print_header('churn.php');

$kb    = isset($_GET['kb']) ? (int)$_GET['kb'] : 256;        // base size KB
$kb    = max(1, $kb);
$iters = isset($_GET['iters']) ? (int)$_GET['iters'] : 800;
$iters = max(1, $iters);
$mix   = isset($_GET['mix']) ? (int)$_GET['mix'] : 1;

$budget = safe_budget_bytes();
$total = 0; $kept = 0; $freed = 0;

for ($i = 1; $i <= $iters; $i++) {
    if ($total >= $budget) break;

    $size = $kb * 1024;
    if ($mix) {
        // jitter ~0.5x..1.5x to vary allocator bins
        $size = (int)max(1024, $size * (0.5 + (random_int(0, 1000) / 2000.0)));
    }

    // alternate ascii/binary patterns
    if (($i % 3) === 0) {
        $buf = ascii_noise($size);
    } else {
        $buf = bin_noise($size);
    }

    keep($buf);
    $total += strlen($buf);
    $kept++;

    // periodic frees to force reuse
    if (($i % 40) === 0 && !empty($GLOBALS['__CTF_POOL'])) {
        $n = count($GLOBALS['__CTF_POOL']);
        for ($j = 0; $j < $n; $j += 3) {
            unset($GLOBALS['__CTF_POOL'][$j]);
            $freed++;
        }
        $GLOBALS['__CTF_POOL'] = array_values($GLOBALS['__CTF_POOL']);
    }
}

echo "iters_requested : ".$iters."\n";
echo "iters_effective : ".$kept."\n";
echo "base_kb         : ".$kb."\n";
echo "mix             : ".$mix."\n";
echo "bytes_total     : ".number_format($total)."\n";
echo "freed_count     : ".$freed."\n";

print_footer();
