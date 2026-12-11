<?php
// Small deliberately vulnerable app for the WAF lab.
// Routes: /name (quoted string), anything else (numeric id).
// Accepts GET, POST form and POST JSON.
mysqli_report(MYSQLI_REPORT_OFF);
header('Content-Type: application/json');
$m = @new mysqli('127.0.0.1', 'root', '', 'bench', 3307);
if ($m->connect_errno) {
    echo json_encode([['error' => $m->connect_error]]);
    exit;
}
$p = $_GET;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $raw = file_get_contents('php://input');
    $ct = $_SERVER['CONTENT_TYPE'] ?? '';
    if (stripos($ct, 'application/json') !== false) {
        $p = json_decode($raw, true) ?: [];
    } else {
        parse_str($raw, $p);
    }
}
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/name') {
    $v = $p['name'] ?? 'luther';
    $sql = "SELECT id,name,email FROM users WHERE name='$v'";
} else {
    $v = $p['id'] ?? '1';
    $sql = "SELECT id,name,email FROM users WHERE id=$v";
}
$rows = [];
$r = $m->query($sql);
if ($r) {
    while ($row = $r->fetch_assoc()) { $rows[] = $row; }
} else {
    $rows[] = ['error' => $m->error];
}
echo json_encode($rows);
