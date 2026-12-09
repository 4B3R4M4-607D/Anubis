package webui

import (
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPasswordDerivationVector(t *testing.T) {
	got := hex.EncodeToString(derivePassword("password", []byte("salt"), 1))
	if got != "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b" {
		t.Fatalf("PBKDF2-SHA256 vector mismatch: %s", got)
	}
}

func TestCredentialRotationRevokesSessionsWithoutRestart(t *testing.T) {
	home := t.TempDir()
	if err := SetCredentials(home, "operator", "original-fixture-password"); err != nil {
		t.Fatal(err)
	}
	h, err := authenticatedHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), home)
	if err != nil {
		t.Fatal(err)
	}
	login := func(password string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://example.test/login", strings.NewReader(url.Values{"username": {"operator"}, "password": {password}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	first := login("original-fixture-password")
	if first.Code != 303 || len(first.Result().Cookies()) != 1 {
		t.Fatal("initial login failed")
	}
	r := httptest.NewRequest("GET", "https://example.test/", nil)
	r.AddCookie(first.Result().Cookies()[0])
	if err := SetCredentials(home, "operator", "replacement-fixture-password"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 303 || login("original-fixture-password").Code != 401 || login("replacement-fixture-password").Code != 303 {
		t.Fatal("rotation did not revoke access and switch passwords")
	}
	if err := os.WriteFile(filepath.Join(home, "ui", "auth.json"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 {
		t.Fatalf("unreadable credentials should fail closed, got %d", w.Code)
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
	at := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	h, err := authenticatedHandlerWithClock(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(204)
	}), home, func() time.Time { return at })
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
	cookie := w.Result().Cookies()[0]
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatalf("authenticated status %d", w.Code)
	}
	logout := func(method, origin string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "https://example.test/logout", nil)
		request.Header.Set("Origin", origin)
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		h.ServeHTTP(response, request)
		return response
	}
	if got := logout("GET", "https://example.test").Code; got != 405 {
		t.Fatalf("GET logout: %d", got)
	}
	if got := logout("POST", "https://other.example").Code; got != 403 {
		t.Fatalf("cross-origin logout: %d", got)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatalf("cross-origin request revoked a session: %d", w.Code)
	}
	w = logout("POST", "https://example.test")
	if cookies := w.Result().Cookies(); w.Code != 303 || len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatalf("logout status or deletion cookie invalid: %d %v", w.Code, cookies)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 303 {
		t.Fatalf("revoked cookie still works: %d", w.Code)
	}

	login = httptest.NewRequest("POST", "https://example.test/login", strings.NewReader(form.Encode()))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, login)
	if w.Code != 303 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("second login: %d", w.Code)
	}
	req = httptest.NewRequest("GET", "https://example.test/", nil)
	req.AddCookie(w.Result().Cookies()[0])
	at = at.Add(sessionLifetime)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 303 {
		t.Fatalf("expired cookie still works: %d", w.Code)
	}
}
