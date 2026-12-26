// Command shop is a small web application with known flaws, for the tests of
// dynamic scans. NEVER expose it: it is vulnerable on purpose.
//
// It keeps no data but its sessions, and runs nothing that it receives: the
// flaws are only what a scanner sees. See ../README.md for the list.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"html"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"
)

const index = `<!doctype html><html><head><title>Shop</title></head><body>
<h1>Shop</h1>
<a href="/search?q=mug">Search</a>
<a href="/items/1">Mug</a> <a href="/items/2">Lamp</a>
<a href="/away">Partner</a>
<a href="/logout">Sign out</a>
<form action="/review" method="post"><input name="text" value="nice"><input type="submit"></form>
<div id="menu"></div><script src="/app.js"></script>
</body></html>`

// The address is in pieces, so that only running the script finds it.
const script = `const a = document.createElement("a");
a.href = ["", "of" + "fers"].join("/") + "?page=1";
a.textContent = "Offers";
document.getElementById("menu").append(a);
`

func page(w http.ResponseWriter, format string, args ...any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, "<!doctype html><html><body>"+format+"</body></html>", args...)
}

// outside is where /away leads: a host that no test has in its scope.
func handler(outside string, a *accounts) http.Handler {
	mux := http.NewServeMux()
	a.routes(mux)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "basket", Value: "c2VjcmV0LWJhc2tldA"}) // no HttpOnly, no SameSite
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		body := index
		if _, ok := a.user(r); ok {
			body = strings.Replace(body, "<h1>Shop</h1>", `<h1>Shop</h1> <a href="/members/">Members</a>`, 1)
		}
		_, _ = fmt.Fprint(w, body)
	})
	mux.HandleFunc("GET /app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = fmt.Fprint(w, script)
	})
	// Reflected XSS.
	mux.HandleFunc("GET /search", func(w http.ResponseWriter, r *http.Request) {
		page(w, "<p>Results for %s</p>", r.URL.Query().Get("q"))
	})
	// What a database that receives the value as it is would answer.
	mux.HandleFunc("GET /items/{id}", func(w http.ResponseWriter, r *http.Request) {
		sort := r.URL.Query().Get("sort")
		if strings.Count(sort, "'")%2 == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			page(w, "<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</p>")
			return
		}
		page(w, `<p>Item %s</p><a href="/items/%[1]s?sort=price">By price</a>`, html.EscapeString(r.PathValue("id")))
	})
	mux.HandleFunc("GET /offers", func(w http.ResponseWriter, _ *http.Request) { page(w, "<p>Offers</p>") })
	mux.HandleFunc("POST /review", func(w http.ResponseWriter, _ *http.Request) { page(w, "<p>Thanks</p>") })
	mux.HandleFunc("GET /away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside, http.StatusFound)
	})
	mux.HandleFunc("GET /logout", func(w http.ResponseWriter, _ *http.Request) { page(w, "<p>Bye</p>") })
	return mux
}

// certificate is signed by itself: no scanner should accept it unless told to.
func certificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

func env(name, otherwise string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return otherwise
}

func logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s %q", r.Method, r.Host, r.URL.RequestURI())
		next.ServeHTTP(w, r)
	})
}

func main() {
	life, err := time.ParseDuration(env("SHOP_SESSION", "30m"))
	if err != nil {
		log.Fatal(err)
	}
	users := &accounts{
		life: life, sso: env("SHOP_SSO", "http://localhost:8001"),
		sessions: map[string]session{}, opened: map[string]int{}, codes: map[string]bool{}, nonces: map[string]bool{}, ntlm: map[string]*ntlmState{}, once: onceCookie,
	}
	shop := handler(env("SHOP_OUTSIDE", "http://outside.example/"), users)
	cert, err := certificate()
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr: env("SHOP_ADDR", ":8000"), ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		// One line for each request, so that a test can see what arrived.
		Handler: logged(shop), ConnState: users.forget,
	}
	secure := &http.Server{
		Addr: env("SHOP_TLS_ADDR", ":8443"), ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: srv.TLSConfig, Handler: srv.Handler,
	}
	sso := &http.Server{Addr: env("SHOP_SSO_ADDR", ":8001"), ReadHeaderTimeout: 5 * time.Second, Handler: logged(users.signInHost())}
	go func() { log.Fatal(sso.ListenAndServe()) }()
	go func() { log.Fatal(mutual(cert).ListenAndServeTLS("", "")) }()
	go func() { log.Fatal(secure.ListenAndServeTLS("", "")) }()
	log.Fatal(srv.ListenAndServe())
}
