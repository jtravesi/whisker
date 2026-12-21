<?php
// ruleid: php-path-traversal-request
include $_GET['page'] . '.php';
// ruleid: php-path-traversal-request
echo file_get_contents('/var/www/files/' . $_GET['name']);
// ok: php-path-traversal-request
echo file_get_contents('/var/www/files/' . basename($_GET['name']));
// ok: php-path-traversal-request
include 'header.php';
