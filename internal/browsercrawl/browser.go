package browsercrawl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/websocket"
)

// Options keeps browser execution behind Anubis's scoped, metered HTTP gateway.
// Chromium is optional and never obtains direct target credentials.
type Options struct {
	Binary, Proxy, Scratch string
	Seeds                  []string
	Allow                  func(string) bool
	MaxPages, MaxDepth     int
}

type Result struct {
	URLs     []string
	Visited  int
	Rejected int
	Version  string
}

func FindBinary() (string, error) {
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome"} {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}
	return "", errors.New("Chromium not found; install it or omit --browser-crawl")
}

func Crawl(ctx context.Context, opts Options) (Result, error) {
	if opts.Binary == "" || opts.Proxy == "" || opts.Scratch == "" || opts.Allow == nil || opts.MaxPages < 1 || opts.MaxPages > 100 || opts.MaxDepth < 1 || opts.MaxDepth > 10 {
		return Result{}, errors.New("invalid bounded browser crawl configuration")
	}
	proxy, err := url.Parse(opts.Proxy)
	if err != nil || proxy.Scheme != "http" || proxy.Hostname() != "127.0.0.1" || proxy.Port() == "" {
		return Result{}, errors.New("browser requires an Anubis loopback HTTP gateway")
	}
	profile, err := os.MkdirTemp(opts.Scratch, ".browser-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(profile)
	version := "system-chromium"
	if raw, versionErr := exec.CommandContext(ctx, opts.Binary, "--version").Output(); versionErr == nil {
		version = strings.TrimSpace(string(raw))
	}
	args := []string{
		"--headless=new", "--disable-gpu", "--disable-dev-shm-usage",
		"--disable-background-networking", "--disable-component-update", "--disable-default-apps",
		"--disable-extensions", "--disable-sync", "--disable-domain-reliability",
		"--disable-client-side-phishing-detection", "--disable-variations",
		"--disable-search-engine-choice-screen", "--safebrowsing-disable-auto-update",
		"--metrics-recording-only", "--no-pings", "--no-first-run", "--no-default-browser-check",
		"--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--user-data-dir=" + profile, "--remote-debugging-address=127.0.0.1",
		"--remote-debugging-port=0", "--remote-allow-origins=http://127.0.0.1",
		"--proxy-server=" + opts.Proxy, "--proxy-bypass-list=<-loopback>",
		"--ignore-certificate-errors", "about:blank",
	}
	cmd := exec.CommandContext(ctx, opts.Binary, args...)
	// Keep the creating thread alive until the subprocess has been reaped.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return Result{}, err
	}
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	}()
	port, err := devToolsPort(ctx, profile)
	if err != nil {
		return Result{}, err
	}
	conn, err := pageConnection(ctx, port)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()
	if err := conn.call(ctx, "Page.enable", nil, nil); err != nil {
		return Result{}, err
	}
	type entry struct {
		URL   string
		Depth int
	}
	queue := make([]entry, 0, len(opts.Seeds))
	seen := map[string]bool{}
	result := Result{Version: version}
	add := func(raw string, depth int) {
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.Fragment != "" || !opts.Allow(raw) {
			result.Rejected++
			return
		}
		parsed.Fragment = ""
		if parsed.Path == "" {
			parsed.Path = "/"
		}
		clean := parsed.String()
		if !seen[clean] {
			seen[clean] = true
			result.URLs = append(result.URLs, clean)
			if depth <= opts.MaxDepth {
				queue = append(queue, entry{URL: clean, Depth: depth})
			}
		}
	}
	for _, seed := range opts.Seeds {
		add(seed, 0)
	}
	for len(queue) > 0 && result.Visited < opts.MaxPages && ctx.Err() == nil {
		current := queue[0]
		queue = queue[1:]
		baseline := conn.events["Page.loadEventFired"]
		var navigated struct {
			ErrorText string `json:"errorText"`
		}
		if err := conn.call(ctx, "Page.navigate", map[string]any{"url": current.URL}, &navigated); err != nil {
			return result, err
		}
		if navigated.ErrorText != "" {
			result.Rejected++
			continue
		}
		_ = conn.waitEvent(ctx, "Page.loadEventFired", baseline, 15*time.Second)
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-time.After(350 * time.Millisecond):
		}
		var evaluated struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
		}
		const script = `JSON.stringify({url:location.href,links:Array.from(document.querySelectorAll('a[href]')).slice(0,500).map(a=>a.href)})`
		if err := conn.call(ctx, "Runtime.evaluate", map[string]any{"expression": script, "returnByValue": true}, &evaluated); err != nil {
			return result, err
		}
		var dom struct {
			URL   string   `json:"url"`
			Links []string `json:"links"`
		}
		if err := json.Unmarshal([]byte(evaluated.Result.Value), &dom); err != nil {
			return result, fmt.Errorf("browser DOM discovery failed: %w", err)
		}
		result.Visited++
		if dom.URL != current.URL {
			add(dom.URL, current.Depth)
		}
		if current.Depth < opts.MaxDepth {
			for _, link := range dom.Links {
				add(link, current.Depth+1)
			}
		}
	}
	sort.Strings(result.URLs)
	return result, ctx.Err()
}

func devToolsPort(ctx context.Context, profile string) (int, error) {
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	for {
		data, err := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
		if err == nil {
			line, _, _ := strings.Cut(string(data), "\n")
			port, parseErr := strconv.Atoi(line)
			if parseErr == nil && port > 0 && port < 65536 {
				return port, nil
			}
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-deadline.C:
			return 0, errors.New("Chromium did not open its local DevTools endpoint")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

type cdp struct {
	ws     *websocket.Conn
	nextID int
	events map[string]int
}

func pageConnection(ctx context.Context, port int) (*cdp, error) {
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	endpoint := fmt.Sprintf("http://127.0.0.1:%d/json/list", port)
	for attempt := 0; attempt < 40; attempt++ {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		res, err := client.Do(request)
		if err == nil {
			var targets []struct {
				Type, WebSocketDebuggerURL string
			}
			decodeErr := json.NewDecoder(res.Body).Decode(&targets)
			res.Body.Close()
			if decodeErr == nil {
				for _, target := range targets {
					if target.Type == "page" && target.WebSocketDebuggerURL != "" {
						config, err := websocket.NewConfig(target.WebSocketDebuggerURL, "http://127.0.0.1")
						if err != nil {
							return nil, err
						}
						ws, err := websocket.DialConfig(config)
						if err == nil {
							return &cdp{ws: ws, events: map[string]int{}}, nil
						}
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, errors.New("Chromium page debugging endpoint unavailable")
}

func (c *cdp) Close() error { return c.ws.Close() }

func (c *cdp) receive(ctx context.Context, timeout time.Duration) (struct {
	ID     int             `json:"id"`
	Method string          `json:"method"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}, error) {
	var message struct {
		ID     int             `json:"id"`
		Method string          `json:"method"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = c.ws.SetReadDeadline(deadline)
	if err := websocket.JSON.Receive(c.ws, &message); err != nil {
		return message, err
	}
	if message.Method != "" {
		c.events[message.Method]++
	}
	return message, nil
}

func (c *cdp) call(ctx context.Context, method string, params any, result any) error {
	c.nextID++
	id := c.nextID
	if err := websocket.JSON.Send(c.ws, map[string]any{"id": id, "method": method, "params": params}); err != nil {
		return err
	}
	for {
		message, err := c.receive(ctx, 20*time.Second)
		if err != nil {
			return err
		}
		if message.ID != id {
			continue
		}
		if message.Error != nil {
			return errors.New(message.Error.Message)
		}
		if result != nil {
			return json.Unmarshal(message.Result, result)
		}
		return nil
	}
}

func (c *cdp) waitEvent(ctx context.Context, method string, baseline int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for c.events[method] <= baseline {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return context.DeadlineExceeded
		}
		if _, err := c.receive(ctx, remaining); err != nil {
			return err
		}
	}
	return nil
}
