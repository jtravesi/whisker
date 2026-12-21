function handler(req) {
  // ruleid: js-code-injection-eval
  eval(req.body.expr);
  // ruleid: js-code-injection-eval
  const f = new Function("a", req.query.body);
  // ruleid: js-code-injection-eval
  setTimeout("run(" + req.query.n + ")", 10);
  // ok: js-code-injection-eval
  eval("1 + 1");
  // ok: js-code-injection-eval
  setTimeout(() => run(req.query.n), 10);
  // ok: js-code-injection-eval
  setTimeout(tick, 10);
  // ok: js-code-injection-eval
  JSON.parse(req.body.data);
}
