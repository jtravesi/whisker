<?php
// ruleid: php-unsafe-unserialize
$prefs = unserialize($_COOKIE['prefs']);
// ruleid: php-unsafe-unserialize
$obj = unserialize(base64_decode($_POST['data']));
// ok: php-unsafe-unserialize
$prefs = unserialize($_COOKIE['prefs'], ['allowed_classes' => false]);
// ok: php-unsafe-unserialize
$prefs = json_decode($_COOKIE['prefs'], true);
