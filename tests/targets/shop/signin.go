package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// Every way to sign in that whisker knows, for the tests of F-008. Any user
// name works, always with the same password, so that each test has its own.
// Nothing here is secret: see ../README.md.
const (
	password     = `Cor&rect "h0rse" +1%`
	clientSecret = "s3cret/of+the=client"
	apiKey       = "key-4f9a0c7be1"
	totpSeed     = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	// The first value of a cookie that changes each time.
	onceCookie = "once-4b1f77"
)

// accounts keeps the sessions, and the codes that were used.
type accounts struct {
	life time.Duration
	// sso is where the sign-in host is.
	sso string

	mu       sync.Mutex
	sessions map[string]session
	// opened counts the sessions of each user.
	opened map[string]int
	codes  map[string]bool
	nonces map[string]bool
	ntlm   map[string]*ntlmState
	once   string
}

type session struct {
	user string
	ends time.Time
	// half: the one-time code is missing.
	half bool
}

// Some users have shorter sessions: all those of "short-…", whose cookie says
// it, and the first three of "brief-…", where nothing does.
const (
	short = 8 * time.Second
	brief = 15 * time.Second
)

func (a *accounts) open(user string, half bool) string {
	id := rand.Text()
	a.mu.Lock()
	defer a.mu.Unlock()
	life := a.life
	a.opened[user]++
	switch {
	case strings.HasPrefix(user, "short-"):
		life = short
	case strings.HasPrefix(user, "brief-") && a.opened[user] <= 3:
		life = brief
	}
	a.sessions[id] = session{user: user, ends: time.Now().Add(life), half: half}
	// So that a test can look for it where it should not be.
	log.Printf("session %q %s", user, id)
	return id
}

func (a *accounts) find(id string) (session, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[id]
	return s, ok && time.Now().Before(s.ends)
}

// user returns who has signed in, with the form or in the single-page
// application.
func (a *accounts) user(r *http.Request) (string, bool) {
	c, err := r.Cookie("session")
	if err != nil {
		c, err = r.Cookie("token")
	}
	if err != nil {
		return "", false
	}
	s, ok := a.find(c.Value)
	return s.user, ok && !s.half
}

// try checks a password. The log has a line for each attempt, so that a test
// can count them.
func (a *accounts) try(user, got string) bool {
	ok := user != "" && got == password
	log.Printf("attempt %s %v", url.QueryEscape(user), ok)
	return ok
}

// code checks a one-time code, which is good only once.
func (a *accounts) code(user, got string) bool {
	key, _ := base32.StdEncoding.DecodeString(totpSeed)
	now := time.Now().Unix() / 30
	for _, n := range []int64{now, now - 1} {
		mac := hmac.New(sha1.New, key)
		_ = binary.Write(mac, binary.BigEndian, n)
		sum := mac.Sum(nil)
		v := binary.BigEndian.Uint32(sum[sum[19]&0xf:]) & 0x7fffffff % 1_000_000
		if fmt.Sprintf("%06d", v) == got {
			a.mu.Lock()
			defer a.mu.Unlock()
			k := user + got
			ok := !a.codes[k]
			a.codes[k] = true
			log.Printf("code %s %v", url.QueryEscape(user), ok)
			return ok
		}
	}
	log.Printf("code %s false", url.QueryEscape(user))
	return false
}

func (a *accounts) cookie(w http.ResponseWriter, id string) {
	c := &http.Cookie{Name: "session", Value: id, Path: "/", HttpOnly: true, MaxAge: int(a.life.Seconds())}
	if s, _ := a.find(id); strings.HasPrefix(s.user, "short-") {
		c.MaxAge = int(short.Seconds())
	} else if strings.HasPrefix(s.user, "brief-") {
		c.MaxAge = 0
	}
	http.SetCookie(w, c)
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

const wrong = `<p role="alert">Invalid user name or password.</p>`

func (a *accounts) routes(mux *http.ServeMux) {
	// A form with a hidden field that has to come back.
	form := func(w http.ResponseWriter, message string) {
		csrf := rand.Text()
		http.SetCookie(w, &http.Cookie{Name: "form", Value: csrf, Path: "/", HttpOnly: true})
		page(w, `%s<form method="post" action="/login"><input type="hidden" name="csrf" value="%s">
<label>Email <input name="email"></label><label>Password <input name="password" type="password"></label>
<button>Sign in</button></form><form action="/search"><input name="q" placeholder="Search"></form>`, message, csrf)
	}
	csrf := func(r *http.Request) bool {
		c, err := r.Cookie("form")
		return err == nil && r.PostFormValue("csrf") == c.Value
	}
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { form(w, "") })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		user := r.PostFormValue("email")
		if !csrf(r) {
			w.WriteHeader(http.StatusForbidden)
			page(w, "<p>The form has expired</p>")
			return
		}
		if !a.try(user, r.PostFormValue("password")) {
			form(w, wrong)
			return
		}
		if strings.HasPrefix(user, "code-") {
			a.cookie(w, a.open(user, true))
			http.Redirect(w, r, "/login/code", http.StatusSeeOther)
			return
		}
		a.cookie(w, a.open(user, false))
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	// Without a session it answers 401, and with the same form.
	mux.HandleFunc("GET /gate", func(w http.ResponseWriter, _ *http.Request) {
		csrf := rand.Text()
		http.SetCookie(w, &http.Cookie{Name: "form", Value: csrf, Path: "/", HttpOnly: true})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, `<form method="post" action="/login"><input type="hidden" name="csrf" value="%s"><input name="email"><input name="password" type="password"></form>`, csrf)
	})
	codeForm := `%s<form method="post"><label>Verification code <input name="otp" autocomplete="one-time-code"></label><button>Verify</button></form>`
	mux.HandleFunc("GET /login/code", func(w http.ResponseWriter, r *http.Request) {
		// Some hide the code as if it were a password.
		if c, err := r.Cookie("session"); err == nil {
			if s, _ := a.find(c.Value); strings.HasPrefix(s.user, "code-masked") {
				page(w, `<form method="post"><label>Verification code <input type="password" name="otp"></label><button>Verify</button></form>`)
				return
			}
		}
		if c, err := r.Cookie("session"); err == nil {
			if s, _ := a.find(c.Value); strings.HasPrefix(s.user, "code-auto") {
				page(w, codeForm, `<script>addEventListener("input", (e) => e.target.value.length === 6 && e.target.form.submit())</script>`)
				return
			}
		}
		page(w, codeForm, "")
	})
	mux.HandleFunc("POST /login/code", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		s, ok := a.find(c.Value)
		if !ok || !a.code(s.user, r.PostFormValue("otp")) {
			page(w, codeForm, `<p role="alert">That code is not valid.</p>`)
			return
		}
		a.cookie(w, a.open(s.user, false))
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		user, ok := a.user(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page(w, `<h1>Account of %s</h1><label>Project code <input name="project_code"></label><a href="/logout">Sign out</a>`, html.EscapeString(user))
	})

	// Pages that only who has signed in can see, with a flaw. The log says who
	// asked for each one.
	member := func(next func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			user, ok := a.user(r)
			log.Printf("member %q %s %s %q", user, r.Method, r.Host, r.URL.RequestURI())
			if !ok {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("GET /members/{$}", member(func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<h1>Members</h1><a href="/members/orders/1">Order</a> <a href="/members/find?q=mug">Find</a> <a href="/sso">Staff</a>
<a href="/login">Change user</a> <a href="/logout">Sign out</a><form action="/members/note" method="post"><input name="text" value="nice"><input type="submit"></form>`)
	}))
	mux.HandleFunc("GET /members/orders/{id}", member(func(w http.ResponseWriter, r *http.Request) {
		// An internal address, which a passive scan finds.
		page(w, "<p>Order %s</p><p>Served by 10.20.30.40</p>", html.EscapeString(r.PathValue("id")))
	}))
	mux.HandleFunc("GET /members/find", member(func(w http.ResponseWriter, r *http.Request) {
		page(w, "<p>Found %s</p>", r.URL.Query().Get("q"))
	}))
	mux.HandleFunc("POST /members/note", member(func(w http.ResponseWriter, _ *http.Request) { page(w, "<p>Thanks</p>") }))
	mux.HandleFunc("GET /spa/orders", func(w http.ResponseWriter, _ *http.Request) { page(w, `<p>Orders</p><a href="/members/">Members</a>`) })

	// The user name first, and the password on another page. Its button only
	// works with JavaScript.
	mux.HandleFunc("GET /two", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<input id="identifier" type="email" placeholder="Your email"><button type="button" onclick="location='/two/'+encodeURIComponent(document.getElementById('identifier').value)">Next</button>`)
	})
	mux.HandleFunc("GET /two/{user}", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<form method="post"><p>%s</p><input type="password" name="password"><input type="submit" value="Log in"></form>`, html.EscapeString(r.PathValue("user")))
	})
	mux.HandleFunc("POST /two/{user}", func(w http.ResponseWriter, r *http.Request) {
		if !a.try(r.PathValue("user"), r.PostFormValue("password")) {
			page(w, "%s", wrong)
			return
		}
		a.cookie(w, a.open(r.PathValue("user"), false))
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})

	// Another one that only has its token in memory, with a dialog after the
	// login, an icon that looks like an alert, and a request that never ends.
	mux.HandleFunc("GET /memory", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, memory)
	})
	mux.HandleFunc("GET /news", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})

	// Another one that takes its time, has a notice that is always there, turns
	// its buttons on when there is something typed, and asks for nothing after
	// signing in.
	mux.HandleFunc("GET /late", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, late)
	})

	// A single-page application: a token that only its JavaScript has, in a
	// component with a shadow root.
	mux.HandleFunc("GET /spa", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, spa)
	})
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ User, Password, Code string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || !a.try(in.User, in.Password) {
			reply(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"message": "Invalid email or password"}})
			return
		}
		if strings.HasPrefix(in.User, "code-") && !a.code(in.User, in.Code) {
			reply(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"message": "Invalid one-time code"}})
			return
		}
		reply(w, http.StatusOK, map[string]any{"data": map[string]string{"token": a.open(in.User, false)}})
	})
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		s, ok := a.find(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if !ok {
			reply(w, http.StatusUnauthorized, map[string]string{"error": "sign in first"})
			return
		}
		reply(w, http.StatusOK, map[string]string{"user": s.user})
	})
	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		id, secret, basic := r.BasicAuth()
		if basic {
			id, _ = url.QueryUnescape(id)
			secret, _ = url.QueryUnescape(secret)
		} else {
			id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
		}
		if secret != clientSecret {
			log.Printf("attempt %s false", url.QueryEscape(id))
			reply(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
			return
		}
		user := id
		if r.PostFormValue("grant_type") == "password" {
			if user = r.PostFormValue("username"); !a.try(user, r.PostFormValue("password")) {
				reply(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "Wrong user or password"})
				return
			}
		}
		reply(w, http.StatusOK, map[string]any{"access_token": a.open(user, false), "token_type": "Bearer", "expires_in": int(a.life.Seconds())})
	})

	// Single sign-on: the form is on another host.
	mux.HandleFunc("GET /sso", func(w http.ResponseWriter, r *http.Request) {
		back := "http://" + r.Host + "/sso/back"
		http.Redirect(w, r, a.sso+"/authorize?redirect_uri="+url.QueryEscape(back), http.StatusFound)
	})
	mux.HandleFunc("GET /sso/back", func(w http.ResponseWriter, r *http.Request) {
		s, ok := a.find(r.URL.Query().Get("code"))
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		a.cookie(w, a.open(s.user, false))
		http.Redirect(w, r, "/account", http.StatusFound)
	})

	// Logins that need a person.
	mux.HandleFunc("GET /captcha", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<form method="post"><input name="user"><input name="password" type="password"><div class="h-captcha" style="width:300px;height:70px">I am not a robot</div><button>Log in</button></form>`)
	})
	mux.HandleFunc("POST /captcha", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/captcha", http.StatusSeeOther) })
	mux.HandleFunc("GET /sms", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<form method="post"><input name="user"><input name="password" type="password"><button>Log in</button></form>`)
	})
	mux.HandleFunc("POST /sms", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<p role="alert">We sent a code to your phone by SMS.</p><form><input name="code" maxlength="6"><button>Verify</button></form>`)
	})
	// A login that works, and no page that shows it.
	mux.HandleFunc("GET /quiet", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<form method="post"><input name="user"><input name="password" type="password"><button>Log in</button></form>`)
	})
	mux.HandleFunc("POST /quiet", func(w http.ResponseWriter, r *http.Request) {
		if a.try(r.PostFormValue("user"), r.PostFormValue("password")) {
			http.SetCookie(w, &http.Cookie{Name: "quiet", Value: rand.Text(), Path: "/"})
		}
		http.Redirect(w, r, "/offers", http.StatusSeeOther)
	})
	// A field that is not where it is expected.
	mux.HandleFunc("GET /odd", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<div onclick="this.nextElementSibling.style.display='block'">Staff only</div><form method="post" action="/odd" style="display:none"><input name="who" id="who"><input name="pin" id="secret"><input name="shop" id="shop"><button id="go">Go</button></form>`)
	})
	mux.HandleFunc("POST /odd", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("shop") != "shop number 7" || !a.try(r.PostFormValue("who"), r.PostFormValue("pin")) {
			page(w, "%s", wrong)
			return
		}
		a.cookie(w, a.open(r.PostFormValue("who"), false))
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})

	mux.HandleFunc("GET /framed", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<p>Welcome</p><iframe src="/login" width="600" height="300"></iframe>`)
	})
	// It writes the password that was wrong in a frame of a frame.
	mux.HandleFunc("GET /nested", func(w http.ResponseWriter, r *http.Request) {
		if text := r.FormValue("t"); text != "" {
			page(w, "<p>%s</p>", html.EscapeString(text))
			return
		}
		if text := r.FormValue("in"); text != "" {
			page(w, `<iframe src="/nested?t=%s"></iframe>`, url.QueryEscape(text))
			return
		}
		page(w, `<form method="post"><input name="user"><input name="password" type="password"><button>Log in</button></form>`)
	})
	mux.HandleFunc("POST /nested", func(w http.ResponseWriter, r *http.Request) {
		a.try(r.PostFormValue("user"), r.PostFormValue("password"))
		page(w, `%s<form method="post"><input name="password" type="password"></form><iframe src="/nested?in=%s"></iframe>`, wrong, url.QueryEscape(r.PostFormValue("password")))
	})
	// It writes the password that was wrong, as text.
	echo := `%s<form method="post"><input name="user"><input name="password" type="password"><input id="old" value="%s"><input id="file" type="file"><button>Log in</button></form>`
	mux.HandleFunc("GET /echo", func(w http.ResponseWriter, _ *http.Request) { page(w, echo, "", "") })
	mux.HandleFunc("POST /echo", func(w http.ResponseWriter, r *http.Request) {
		if !a.try(r.PostFormValue("user"), r.PostFormValue("password")) {
			page(w, echo, wrong, html.EscapeString(r.PostFormValue("password")))
			return
		}
		a.cookie(w, a.open(r.PostFormValue("user"), false))
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})

	private := func(w http.ResponseWriter, _ *http.Request) { page(w, `<p>Private</p><a href="/logout">Sign out</a>`) }
	mux.HandleFunc("GET /key/{$}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != apiKey {
			reply(w, http.StatusUnauthorized, map[string]string{"error": "a key is needed"})
			return
		}
		private(w, r)
	})
	// Each value of the cookie is good once.
	mux.HandleFunc("GET /once/{$}", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if c, err := r.Cookie("once"); err != nil || c.Value != a.once {
			reply(w, http.StatusUnauthorized, map[string]string{"error": "sign in first"})
			return
		}
		a.once = rand.Text()
		http.SetCookie(w, &http.Cookie{Name: "once", Value: a.once, Path: "/once/", HttpOnly: true})
		private(w, r)
	})
	mux.HandleFunc("GET /basic/{$}", func(w http.ResponseWriter, r *http.Request) {
		user, got, ok := r.BasicAuth()
		if !ok || !a.try(user, got) {
			w.Header().Set("WWW-Authenticate", `Basic realm="shop"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		private(w, r)
	})
	mux.HandleFunc("GET /digest/{$}", func(w http.ResponseWriter, r *http.Request) {
		if !a.digest(r) {
			nonce := rand.Text()
			a.mu.Lock()
			a.nonces[nonce] = true
			a.mu.Unlock()
			w.Header().Set("WWW-Authenticate", `Digest realm="shop, the", qop="auth", algorithm=MD5, nonce="`+nonce+`", opaque="x"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		private(w, r)
	})
	mux.HandleFunc("GET /ntlm/{$}", func(w http.ResponseWriter, r *http.Request) {
		if a.negotiate(w, r) {
			private(w, r)
		}
	})
}

const memory = `<!doctype html><html><body><svg class="icon-alert" width="20" height="20"><circle r="9"/></svg><div id="app">
<input id="user"><input id="pass" type="password"><button id="go">Log in</button></div><script>
new EventSource("/news");
document.getElementById("go").onclick = async () => {
  const value = (id) => document.getElementById(id).value;
  const a = await (await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user: value("user"), password: value("pass") }) })).json();
  await fetch("/api/me", { headers: { Authorization: "Bearer " + a.data.token } });
  document.getElementById("app").innerHTML = '<button id="close" onclick="this.remove()">Close</button>';
};
</script></body></html>`

const late = `<!doctype html><html><body><div class="alert">Maintenance on Sunday</div><div id="app"></div><script>
const app = document.getElementById("app"), later = (ms) => new Promise((done) => setTimeout(done, ms));
const ask = (type, label, next) => {
  app.innerHTML = '<input type="' + type + '" aria-label="' + label + '"><button type="button" disabled>Continue</button>';
  const input = app.querySelector("input"), button = app.querySelector("button");
  input.oninput = () => setTimeout(() => (button.disabled = !input.value), 200);
  button.onclick = () => next(input.value);
};
const token = localStorage.getItem("late");
if (token) fetch("/api/me", { headers: { Authorization: "Bearer " + token } }).then((r) => r.json()).then((a) => (app.textContent = "Hello, " + a.user));
else ask("text", "User name", async (user) => {
  await later(400);
  ask("password", "Password", async (password) => {
    await later(400);
    const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user, password }) });
    localStorage.setItem("late", (await r.json()).data.token);
    app.textContent = "Welcome";
  });
});
</script></body></html>`

const spa = `<!doctype html><html><body><shop-login></shop-login><script>
customElements.define("shop-login", class extends HTMLElement {
  connectedCallback() {
    const root = this.attachShadow({ mode: "open" }), token = localStorage.getItem("token");
    if (token) return this.home(root, token);
    root.innerHTML = '<input id="mail" aria-label="E-mail"><input id="pass" type="password"><p role="alert"></p><button type="button">Log in</button>';
    root.querySelector("button").onclick = async () => {
      const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user: root.querySelector("#mail").value, password: root.querySelector("#pass").value }) });
      const a = await r.json();
      if (!r.ok) return (root.querySelector("p").textContent = a.error.message);
      localStorage.setItem("token", a.data.token);
      document.cookie = "token=" + a.data.token + "; path=/; max-age=28800";
      await this.home(root, a.data.token);
      document.cookie = "seen=" + Date.now() + "; path=/; max-age=31536000";
    };
  }
  async home(root, token) {
    const r = await fetch("/api/me", { headers: { Authorization: "Bearer " + token } });
    root.textContent = "Hello, " + (await r.json()).user;
    // Only who has signed in, and in a browser, gets to this one.
    if (r.ok) document.body.append(Object.assign(document.createElement("a"), { href: ["", "spa", "or" + "ders"].join("/"), textContent: "Orders" }));
  }
});
</script></body></html>`

// signInHost is the other host, with the login of the single sign-on.
func (a *accounts) signInHost() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<form method="post"><input name="username"><input name="password" type="password"><button>Sign in</button></form>`)
	})
	mux.HandleFunc("POST /authorize", func(w http.ResponseWriter, r *http.Request) {
		if !a.try(r.PostFormValue("username"), r.PostFormValue("password")) {
			page(w, "%s", wrong)
			return
		}
		// "Stay signed in?"
		page(w, `<p>Stay signed in?</p><form action="/go"><input type="hidden" name="to" value="%s"><button>Yes</button></form>`,
			html.EscapeString(r.URL.Query().Get("redirect_uri")+"?code="+a.open(r.PostFormValue("username"), false)))
	})
	mux.HandleFunc("GET /go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	})
	return mux
}

func (a *accounts) digest(r *http.Request) bool {
	v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Digest ")
	if !ok {
		return false
	}
	p := map[string]string{}
	for part := range strings.SplitSeq(strings.ReplaceAll(v, `realm="shop, the"`, "realm=x"), ", ") {
		k, v, _ := strings.Cut(part, "=")
		p[k] = strings.Trim(v, `"`)
	}
	a.mu.Lock()
	known := a.nonces[p["nonce"]]
	a.mu.Unlock()
	sum := func(s ...string) string {
		h := md5.Sum([]byte(strings.Join(s, ":")))
		return hex.EncodeToString(h[:])
	}
	want := sum(sum(p["username"], "shop, the", password), p["nonce"], p["nc"], p["cnonce"], "auth", sum(r.Method, r.URL.RequestURI()))
	good := known && p["response"] == want
	log.Printf("attempt %s %v", url.QueryEscape(p["username"]), good)
	return good
}

type ntlmState struct {
	challenge []byte
	user      string
}

// negotiate signs in a connection with NTLMv2, as IIS does: the ones that
// come after on the same connection do not ask again.
func (a *accounts) negotiate(w http.ResponseWriter, r *http.Request) bool {
	deny := func(v string) bool {
		w.Header().Set("WWW-Authenticate", strings.TrimSpace("NTLM "+v))
		w.WriteHeader(http.StatusUnauthorized)
		// IIS sends a page too.
		_, _ = fmt.Fprint(w, "<h1>401 - Unauthorized</h1>")
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.ntlm[r.RemoteAddr]
	if st != nil && st.user != "" {
		return true
	}
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "NTLM ")
	m, err := base64.StdEncoding.DecodeString(raw)
	if !ok || err != nil || len(m) < 12 {
		return deny("")
	}
	if m[8] == 1 {
		st = &ntlmState{challenge: []byte(rand.Text())[:8]}
		a.ntlm[r.RemoteAddr] = st
		return deny(base64.StdEncoding.EncodeToString(challenge(st.challenge)))
	}
	if st == nil || len(m) < 64 {
		return deny("")
	}
	part := func(at int) []byte {
		n, from := int(binary.LittleEndian.Uint16(m[at:])), int(binary.LittleEndian.Uint32(m[at+4:]))
		if from+n > len(m) {
			return nil
		}
		return m[from : from+n]
	}
	answer, domain, user := part(20), part(28), wide(part(36))
	if len(answer) < 16 {
		return deny("")
	}
	mac := func(key []byte, parts ...[]byte) []byte {
		h := hmac.New(md5.New, key)
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	key := mac(ntHash(password), utf16le(strings.ToUpper(user)), domain)
	good := hmac.Equal(answer[:16], mac(key, st.challenge, answer[16:]))
	log.Printf("attempt %s %v", url.QueryEscape(wide(domain)+`\`+user), good)
	if !good {
		delete(a.ntlm, r.RemoteAddr)
		return deny("")
	}
	st.user = user
	return true
}

// challenge is the second message of NTLM, with only what a client needs.
func challenge(nonce []byte) []byte {
	name := utf16le("SHOP")
	info := slices.Concat([]byte{2, 0, byte(len(name)), 0}, name, []byte{0, 0, 0, 0})
	m := append([]byte("NTLMSSP\x00"), 2, 0, 0, 0)
	field := func(n, at int) {
		m = binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(m, uint16(n)), uint16(n))
		m = binary.LittleEndian.AppendUint32(m, uint32(at))
	}
	field(len(name), 56)
	m = binary.LittleEndian.AppendUint32(m, 0xa2898205)
	m = append(append(m, nonce...), make([]byte, 8)...)
	field(len(info), 56+len(name))
	m = append(m, 10, 0, 0, 0, 0, 0, 0, 15)
	return slices.Concat(m, name, info)
}

func utf16le(s string) []byte {
	var out []byte
	for _, c := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	return out
}

func wide(b []byte) string {
	var out []uint16
	for i := 0; i+1 < len(b); i += 2 {
		out = append(out, binary.LittleEndian.Uint16(b[i:]))
	}
	return string(utf16.Decode(out))
}

// ntHash is the MD4 of the password, which Go's library does not have.
func ntHash(s string) []byte {
	msg := utf16le(s)
	n := len(msg)
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0)
	}
	msg = binary.LittleEndian.AppendUint64(msg, uint64(n)*8)
	h := [4]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}
	rounds := []struct {
		f     func(x, y, z uint32) uint32
		add   uint32
		order []int
		shift [4]int
	}{
		{func(x, y, z uint32) uint32 { return x&y | ^x&z }, 0, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, [4]int{3, 7, 11, 19}},
		{func(x, y, z uint32) uint32 { return x&y | x&z | y&z }, 0x5a827999, []int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}, [4]int{3, 5, 9, 13}},
		{func(x, y, z uint32) uint32 { return x ^ y ^ z }, 0x6ed9eba1, []int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}, [4]int{3, 9, 11, 15}},
	}
	for ; len(msg) > 0; msg = msg[64:] {
		s := h
		for _, r := range rounds {
			for i, k := range r.order {
				v := s[0] + r.f(s[1], s[2], s[3]) + binary.LittleEndian.Uint32(msg[4*k:]) + r.add
				by := r.shift[i%4]
				s = [4]uint32{s[3], v<<by | v>>(32-by), s[1], s[2]}
			}
		}
		for i := range h {
			h[i] += s[i]
		}
	}
	var out []byte
	for _, v := range h {
		out = binary.LittleEndian.AppendUint32(out, v)
	}
	return out
}

// forget ends the NTLM session of a connection with it.
func (a *accounts) forget(c net.Conn, s http.ConnState) {
	if s == http.StateClosed {
		a.mu.Lock()
		defer a.mu.Unlock()
		delete(a.ntlm, c.RemoteAddr().String())
	}
}

// mutual asks for a client certificate, issued to "customer" by anyone.
func mutual(cert tls.Certificate) *http.Server {
	return &http.Server{
		Addr: env("SHOP_MTLS_ADDR", ":8444"), ReadHeaderTimeout: 5 * time.Second,
		// What it refuses is part of the tests.
		ErrorLog: log.New(os.Stderr, "mutual TLS: ", 0),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAnyClientCert,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				c, err := x509.ParseCertificate(raw[0])
				if err != nil || c.Subject.CommonName != "customer" {
					return errors.New("unknown client")
				}
				return nil
			},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { page(w, "<p>Hello, customer</p>") }),
	}
}
