<?php
// ruleid: php-code-injection-eval
eval('$result = ' . $_POST['expr'] . ';');
// ruleid: php-code-injection-eval
eval($code);
// ok: php-code-injection-eval
eval('return 1;');
// ok: php-code-injection-eval
assert($count === 3);
