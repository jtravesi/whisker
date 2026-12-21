<?php
// ruleid: php-sqli-request
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET['id']);
// ruleid: php-sqli-request
$rows = $pdo->query("SELECT * FROM users WHERE name = '{$_POST['name']}'");
// ok: php-sqli-request
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$_GET['id']]);
// ok: php-sqli-request
$all = $pdo->query("SELECT * FROM users");
