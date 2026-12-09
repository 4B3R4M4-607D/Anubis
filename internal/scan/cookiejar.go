package scan

import (
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// SessionCookies is an imported snapshot. No Set-Cookie rotation or disk writes.
type SessionCookies struct {
	jar    *cookiejar.Jar
	values []string
}

func (s *SessionCookies) Cookies(u *url.URL) []*http.Cookie { return s.jar.Cookies(u) }

func ParseCookies(data []byte) (*SessionCookies, error) {
	if len(data) > 64<<20 {
		return nil, fmt.Errorf("cookie file exceeds 64 MiB")
	}
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	result := &SessionCookies{jar: jar}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		httpOnly := strings.HasPrefix(line, "#HttpOnly_")
		if httpOnly {
			line = strings.TrimPrefix(line, "#HttpOnly_")
		}
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		bad := func() (*SessionCookies, error) { return nil, fmt.Errorf("invalid Netscape cookie at line %d", i+1) }
		if len(f) != 7 {
			return bad()
		}
		if (f[1] != "TRUE" && f[1] != "FALSE") || (f[3] != "TRUE" && f[3] != "FALSE") {
			return bad()
		}
		host := strings.ToLower(strings.TrimPrefix(f[0], "."))
		if host == "" || strings.ContainsAny(host, "/: @\r\n\t") || !strings.HasPrefix(f[2], "/") {
			return bad()
		}
		suffix, _ := publicsuffix.PublicSuffix(host)
		if suffix == host && host != "localhost" && net.ParseIP(host) == nil {
			return bad()
		}
		if f[4] == "" {
			f[4] = "0"
		} // MozillaCookieJar represents session expiry as an empty field.
		expires, err := strconv.ParseInt(f[4], 10, 64)
		if err != nil || expires < 0 {
			return bad()
		}
		c := &http.Cookie{Name: f[5], Value: f[6], Path: f[2], Secure: f[3] == "TRUE", HttpOnly: httpOnly}
		if f[1] == "TRUE" {
			c.Domain = host
		}
		if expires > 0 {
			c.Expires = time.Unix(expires, 0)
		}
		if c.Valid() != nil {
			return bad()
		}
		if expires > 0 && !c.Expires.After(time.Now()) {
			continue
		}
		u := &url.URL{Scheme: "https", Host: host, Path: "/"}
		jar.SetCookies(u, []*http.Cookie{c})
		result.values = append(result.values, c.Value)
	}
	return result, nil
}
