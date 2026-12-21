<?php
// ruleid: php-cmdi-request
system("ping -c 1 " . $_GET['host']);
// ruleid: php-cmdi-request
$out = shell_exec("nslookup " . $_POST['domain']);
// ok: php-cmdi-request
system("ping -c 1 " . escapeshellarg($_GET['host']));
// ok: php-cmdi-request
system("uptime");
