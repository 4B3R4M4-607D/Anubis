package webui

import (
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPasswordDerivationVector(t *testing.T) {
	got := hex.EncodeToString(derivePassword("password", []byte("salt"), 1))
	if got != "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b" {
		t.Fatalf("PBKDF2-SHA256 vector mismatch: %s", got)
	}
}

func TestRemoteLoginRequiresConfiguredCredentialsAndTLS(t *testing.T) {
	home := t.TempDir()
	if _, err := authenticatedHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), home); err == nil {
		t.Fatal("remote UI started without credentials")
	}
	if err := SetCredentials(home, "anubis", "anubis"); err == nil {
		t.Fatal("weak default accepted")
	}
	if err := SetCredentials(home, "operator", "a-long-private-password"); err != nil {
		t.Fatal(err)
	}
	h, err := authenticatedHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), home)
	if err != nil {
		t.Fatal(err)
	}
	plain := httptest.NewRequest("GET", "http://example.test/", nil)
	if w := httptest.NewRecorder(); true {
		h.ServeHTTP(w, plain)
		if w.Code != 403 {
			t.Fatalf("HTTP status %d", w.Code)
		}
	}
	req := httptest.NewRequest("GET", "https://example.test/", nil)
	req.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 303 {
		t.Fatalf("unauthenticated status %d", w.Code)
	}
	form := url.Values{"username": {"operator"}, "password": {"a-long-private-password"}}
	login := httptest.NewRequest("POST", "https://example.test/login", strings.NewReader(form.Encode()))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	login.Header.Set("Origin", "https://example.test")
	login.TLS = &tls.ConnectionState{}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, login)
	if w.Code != 303 || len(w.Result().Cookies()) == 0 {
		t.Fatalf("login status %d", w.Code)
	}
	req.AddCookie(w.Result().Cookies()[0])
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatalf("authenticated status %d", w.Code)
	}
}
