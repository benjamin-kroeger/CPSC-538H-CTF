<?php
// Opt-in to HTML response *before* including common helpers
define('CTF_HTML', true);
require_once __DIR__ . '/_ctf_common.php';
header('Content-Type: text/html; charset=utf-8');
?>
<!doctype html>
<html lang="en"><meta charset="utf-8">
<title>CTF Memory Seeder</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font:16px system-ui,Segoe UI,Roboto,Ubuntu,Arial,sans-serif;margin:2rem;line-height:1.4}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}
a.btn{display:block;padding:12px 14px;border:1px solid #ccc;border-radius:12px;text-decoration:none;color:#111}
small{color:#666}
pre{background:#f6f6f6;padding:10px;border-radius:10px;overflow:auto}
</style>
<h1>CTF Memory Seeder</h1>
<p>Click a preset or tweak query params to prime memory with short-lived buffers. Endpoints respond with plaintext summaries.</p>
<div class="grid">
  <a class="btn" href="seed.php?copies=96&pad_kb=32">Seed (96 × 32KB)</a>
  <a class="btn" href="seed.php?copies=256&pad_kb=16">Seed (256 × 16KB)</a>
  <a class="btn" href="churn.php?kb=64&iters=600&mix=1">Churn small</a>
  <a class="btn" href="churn.php?kb=256&iters=400&mix=1">Churn medium</a>
  <a class="btn" href="randomize.php?steps=900">Randomize (900)</a>
  <a class="btn" href="ping.php">Ping</a>
</div>
<p><small>PHP memory_limit: <b><?php echo ini_get('memory_limit');?></b>. Safe budget per request ≈ <b><?php echo number_format(safe_budget_bytes()); ?></b> bytes.</small></p>
<pre>Examples:
seed.php?copies=128&amp;pad_kb=64
churn.php?kb=128&amp;iters=1000&amp;mix=1
randomize.php?steps=1500
</pre>
</html>
