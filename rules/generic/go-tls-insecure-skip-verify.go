package main

import (
	"crypto/tls"
	"net/http"
)

func client() *http.Client {
	// ruleid: go-tls-insecure-skip-verify
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	other := &tls.Config{}
	// ruleid: go-tls-insecure-skip-verify
	other.InsecureSkipVerify = true
	// ok: go-tls-insecure-skip-verify
	safe := &tls.Config{MinVersion: tls.VersionTLS12}
	_, _ = other, safe
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}
