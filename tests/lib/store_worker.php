<?php
// Helper process for the StoreTest atomicity check:  store_worker.php <repo> <dir> <keys> <increments>
declare(strict_types=1);
define('AB_GATE_NO_RUN', 1);
require $argv[1] . '/__ab/lib/bootstrap.php';
$st = new PowFileStore($argv[2], 8, 64);
$won = [];
for ($i = 0; $i < (int)$argv[3]; $i++) {
    if ($st->add('jti:' . $i, getmypid(), 600)) {
        $won[] = $i;
    }
}
for ($i = 0; $i < (int)$argv[4]; $i++) {
    $st->incr('counter', 600);
}
echo json_encode(['won' => $won]);
