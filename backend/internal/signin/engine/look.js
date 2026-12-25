// Looks for the fields of a login in a page, and for what it says. It returns
// elements, which WebDriver turns into references. The page can lie to it: all
// that comes from here is a text to show, or a place to type in.
const roots = [document];
for (let i = 0; i < roots.length && roots.length < 200; i++)
  for (const e of roots[i].querySelectorAll("*")) if (e.shadowRoot) roots.push(e.shadowRoot);
const all = (selector) => roots.flatMap((r) => [...r.querySelectorAll(selector)]);
const visible = (e) => {
  const box = e.getBoundingClientRect(), style = getComputedStyle(e);
  return box.width > 1 && box.height > 1 && style.visibility !== "hidden" && style.display !== "none" && Number(style.opacity) > 0.05;
};
const label = (e) =>
  [e.name, e.id, e.autocomplete, e.placeholder, e.getAttribute("aria-label"), ...[...(e.labels || [])].map((l) => l.textContent)].join(" ").toLowerCase();
const inputs = all("input").filter((e) => visible(e) && !e.disabled && !e.readOnly);
const codeRE = /\bt?otp|_otp|one.?time|2fa|mfa|two.?factor|verif|authenticator|passcode|token|c[oó]digo|\bpin\b|(^|[^a-z])code/;
const caption = (e) => (e.value || e.textContent || e.getAttribute("aria-label") || "").trim();
// Who has signed in may have fields for other codes, such as that of a project.
const inside = all("a, button, input[type=submit]").some((e) => visible(e) && /^(log|sign)[ -]?(out|off)$|^cerrar sesi[oó]n$/i.test(caption(e)));
const sureRE = /\botp|one.?time|2fa|mfa|two.?factor|verif|authenticator|passcode/;
const forCode = (e) =>
  e.autocomplete === "one-time-code" || ((inside ? sureRE : codeRE).test(label(e)) && !/zip|post|promo|coupon|country|area|passw|contrase/.test(label(e)));
// Some hide the one-time code as it is typed. Before the password is sent, a
// field like that is the password if there is no other; after it, only if it is
// the same field.
const used = arguments[0];
const secrets = inputs.filter((e) => e.type === "password" && !/otp|one.?time/.test(label(e)));
const password = secrets.find((e) => !forCode(e)) || secrets.find((e) => !used || label(e) === used) || null;
const typed = inputs.filter((e) => ["text", "email", "tel", "number", "password", "search"].includes(e.type) && e !== password);
const codes = typed.filter(forCode);
// Some have a box for each digit.
const boxes = typed.filter((e) => e.maxLength === 1);
const texts = typed.filter((e) => e.type !== "password" && !codes.includes(e) && !boxes.includes(e));
let user = null;
if (password) {
  const near = texts.filter((e) => e.form === password.form && e.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING);
  user = near.find((e) => /user|mail|login/.test(label(e))) || near.at(-1) || null;
}
if (!user && !codes.length && !boxes.length)
  user = texts.find((e) => (e.type === "email" || /user|login|e-?mail|correo|usuario|account|identi/.test(label(e))) && !/search|buscar|newsletter|subscri|coupon|promo/.test(label(e))) || null;
const field = password || codes[0] || boxes[0] || user;
const buttons = all("button, input[type=submit], input[type=button], input[type=image], [role=button]").filter((e) => visible(e) && !e.disabled && e.getAttribute("aria-disabled") !== "true");
const wordRE = /^(log|sign) ?-?(in|on)$|^(next|continue|submit|verify|confirm|send|ok|yes|enter|entrar|acceder|siguiente|continuar|iniciar sesi[oó]n|enviar|verificar|aceptar|s[ií])$/i;
let submit = null;
if (field) {
  const own = field.form ? buttons.filter((e) => e.form === field.form) : [];
  submit = own.find((e) => e.type === "submit" && wordRE.test(caption(e))) || own.find((e) => e.type === "submit") || null;
  if (!submit) submit = buttons.find((e) => wordRE.test(caption(e))) || null;
} else submit = buttons.find((e) => wordRE.test(caption(e))) || null;
const messages = all("[role=alert], [aria-live=assertive], [class*=error i], [class*=alert i], [class*=invalid i], [id*=error i], [class*=snack i], [class*=toast i]")
  .filter(visible).map((e) => (e.innerText || e.textContent || "").trim()).filter((t) => t && t.length < 500).sort((a, b) => a.length - b.length).slice(0, 20);
return {
  user, password, codes: boxes.length >= 4 ? boxes : codes.slice(0, 1), submit,
  captcha: all("iframe, div, input, textarea").some((e) => /recaptcha\/(api2|enterprise)\/(anchor|bframe)|hcaptcha|h-captcha|turnstile|captcha/i.test(`${e.src || ""} ${typeof e.className === "string" ? e.className : ""} ${e.name || ""} ${e.id || ""}`) && visible(e)),
  messages, label: password ? label(password) : "", ready: document.readyState === "complete",
};
