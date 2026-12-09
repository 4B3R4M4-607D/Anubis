package webui

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	passwordIterations = 400000
	loginAttemptWindow = time.Minute
	sessionLifetime    = 12 * time.Hour
	sessionCookieName  = "anubis_session"
)

type credentials struct {
	Username   string `json:"username"`
	Salt       string `json:"salt"`
	Hash       string `json:"hash"`
	Iterations int    `json:"iterations"`
}

func SetCredentials(home, username, password string) error {
	username = strings.TrimSpace(username)
	if username == "" || len(username) > 64 || strings.ContainsAny(username, "\r\n\x00") {
		return errors.New("username must be 1–64 plain characters")
	}
	if len(password) < 12 || len(password) > 1024 || password == "anubis" {
		return errors.New("password must contain at least 12 characters and cannot be the published default")
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return err
	}
	hash := derivePassword(password, salt[:], passwordIterations)
	data, err := json.Marshal(credentials{username, hex.EncodeToString(salt[:]), hex.EncodeToString(hash), passwordIterations})
	if err != nil {
		return err
	}
	dir := filepath.Join(home, "ui")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".auth-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, "auth.json"))
}

func loadCredentials(home string) (credentials, error) {
	file := filepath.Join(home, "ui", "auth.json")
	f, err := os.Open(file)
	if err != nil {
		return credentials{}, fmt.Errorf("set UI credentials first: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return credentials{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 || info.Mode().Perm()&0077 != 0 {
		return credentials{}, errors.New("UI credentials file must be private (0600)")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return credentials{}, err
	}
	var c credentials
	if err = json.Unmarshal(data, &c); err != nil {
		return c, err
	}
	salt, saltErr := hex.DecodeString(c.Salt)
	hash, hashErr := hex.DecodeString(c.Hash)
	if c.Iterations != passwordIterations || c.Username == "" || saltErr != nil || hashErr != nil || len(salt) != 16 || len(hash) != sha256.Size {
		return c, errors.New("invalid UI credentials")
	}
	return c, nil
}

func authenticatedHandler(inner http.Handler, home string) (http.Handler, error) {
	return authenticatedHandlerWithClock(inner, home, time.Now)
}

func authenticatedHandlerWithClock(inner http.Handler, home string, now func() time.Time) (http.Handler, error) {
	creds, err := loadCredentials(home)
	if err != nil {
		return nil, err
	}
	type attempt struct {
		count int
		since time.Time
	}
	var mu sync.Mutex
	sessions := map[string]time.Time{}
	attempts := map[string]attempt{}
	var nextCleanup time.Time
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.TLS == nil {
			http.Error(w, "HTTPS required", http.StatusForbidden)
			return
		}
		at := now()
		mu.Lock()
		currentCredentials, credentialsErr := loadCredentials(home)
		if credentialsErr != nil || currentCredentials != creds {
			clear(sessions)
		}
		if credentialsErr != nil {
			mu.Unlock()
			setSessionCookie(w, "", -1)
			http.Error(w, "credentials unavailable", http.StatusServiceUnavailable)
			return
		}
		creds = currentCredentials
		if !at.Before(nextCleanup) {
			for token, expiry := range sessions {
				if !at.Before(expiry) {
					delete(sessions, token)
				}
			}
			for ip, activity := range attempts {
				if at.Sub(activity.since) >= loginAttemptWindow {
					delete(attempts, ip)
				}
			}
			nextCleanup = at.Add(loginAttemptWindow)
		}
		mu.Unlock()

		if r.URL.Path == "/logout" {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				http.Error(w, "cross-origin request denied", http.StatusForbidden)
				return
			}
			if cookie, err := r.Cookie(sessionCookieName); err == nil {
				mu.Lock()
				delete(sessions, cookie.Value)
				mu.Unlock()
			}
			setSessionCookie(w, "", -1)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.URL.Path == "/login" {
			if r.Method == http.MethodGet {
				loginPage(w, "")
				return
			}
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", 405)
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+r.Host {
				http.Error(w, "cross-origin request denied", 403)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "invalid form", 400)
				return
			}
			ip, _, splitErr := net.SplitHostPort(r.RemoteAddr)
			if splitErr != nil {
				ip = r.RemoteAddr
			}
			mu.Lock()
			current := attempts[ip]
			if at.Sub(current.since) >= loginAttemptWindow {
				current = attempt{since: at}
			}
			current.count++
			attempts[ip] = current
			blocked := current.count > 5
			mu.Unlock()
			if blocked {
				http.Error(w, "too many login attempts", http.StatusTooManyRequests)
				return
			}
			salt, saltErr := hex.DecodeString(currentCredentials.Salt)
			want, hashErr := hex.DecodeString(currentCredentials.Hash)
			if saltErr != nil || hashErr != nil {
				http.Error(w, "credentials unavailable", 500)
				return
			}
			got := derivePassword(r.PostForm.Get("password"), salt, currentCredentials.Iterations)
			if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("username")), []byte(currentCredentials.Username)) != 1 || subtle.ConstantTimeCompare(got, want) != 1 {
				w.WriteHeader(http.StatusUnauthorized)
				loginPage(w, "Invalid credentials")
				return
			}
			var token [32]byte
			if _, err := rand.Read(token[:]); err != nil {
				http.Error(w, "session unavailable", 500)
				return
			}
			value := hex.EncodeToString(token[:])
			mu.Lock()
			latest, err := loadCredentials(home)
			if err != nil || latest != currentCredentials {
				clear(sessions)
				mu.Unlock()
				http.Error(w, "credentials changed; sign in again", http.StatusConflict)
				return
			}
			sessions[value] = now().Add(sessionLifetime)
			delete(attempts, ip)
			mu.Unlock()
			setSessionCookie(w, value, int(sessionLifetime/time.Second))
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		mu.Lock()
		expiry, exists := sessions[cookie.Value]
		active := exists && at.Before(expiry)
		if exists && !active {
			delete(sessions, cookie.Value)
		}
		mu.Unlock()
		if !active {
			setSessionCookie(w, "", -1)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		inner.ServeHTTP(w, r)
	}), nil
}

func setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func loginPage(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Anubis · Sign in</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#14191a;color:#e7e2d7;font:14px Arial,sans-serif}main{width:min(90vw,360px);padding:32px;border:1px solid #354143;background:#1b2223}h1{font:normal 30px Georgia,serif;color:#d5af71}label{display:block;margin:18px 0 6px}input{width:100%;box-sizing:border-box;padding:10px;background:#151c1d;border:1px solid #354143;color:#fff}button{margin-top:24px;width:100%;padding:10px;background:#d5af71;border:0;color:#211c15;font-weight:bold}.error{color:#e5a7a1}</style><main><h1>Anubis</h1><p>Sign in to your workspace.</p><p class="error">`+html.EscapeString(message)+`</p><form method="post" action="/login"><label for="username">Username</label><input id="username" name="username" autocomplete="username" required><label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required><button>Sign in</button></form></main></html>`)
}

func derivePassword(password string, salt []byte, iterations int) []byte {
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], 1)
	mac := hmac.New(sha256.New, []byte(password))
	_, _ = mac.Write(salt)
	_, _ = mac.Write(counter[:])
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < iterations; i++ {
		mac.Reset()
		_, _ = mac.Write(u)
		u = mac.Sum(nil)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}
