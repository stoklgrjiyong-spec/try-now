package roblox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

var cookiesJSONRe = regexp.MustCompile(`COOKIES_JSON=(".*")`)

// ParsePXCookies parses either a raw cookie header ("k=v; k2=v2") or JSON object string.
func ParsePXCookies(spec string) map[string]string {
	out := make(map[string]string)
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return out
	}

	if strings.HasPrefix(trimmed, "{") {
		var m map[string]string
		if err := json.Unmarshal([]byte(trimmed), &m); err == nil {
			for k, v := range m {
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				if k != "" && v != "" {
					out[k] = v
				}
			}
			return out
		}
	}

	for _, part := range strings.Split(trimmed, ";") {
		if !strings.Contains(part, "=") {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		if k != "" {
			out[k] = v
		}
	}
	return out
}

func findNodeBinary() string {
	for _, envVar := range []string{"ROBLOX_NODE_BIN", "CAPCUT_NODE_BIN"} {
		if env := strings.TrimSpace(os.Getenv(envVar)); env != "" {
			if _, err := os.Stat(env); err == nil {
				return env
			}
		}
	}
	if p, err := exec.LookPath("node"); err == nil && p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if matches, gErr := filepath.Glob(filepath.Join(home, ".nvm/versions/node/*/bin/node")); gErr == nil {
			for i := len(matches) - 1; i >= 0; i-- {
				if _, err := os.Stat(matches[i]); err == nil {
					return matches[i]
				}
			}
		}
	}
	for _, p := range []string{"/usr/local/bin/node", "/usr/bin/node"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// PXSensorParams passes block-payload parameters returned by POST /v2/captcha into px_sensor.cjs.
type PXSensorParams struct {
	UUID        string
	VID         string
	HostURL     string
	JSClientSrc string
}

func findPXSensorAssets() (scriptPath, binPath, nodePathEnv string, err error) {
	cwd, _ := os.Getwd()
	exePath, _ := os.Executable()
	exeDir := filepath.Dir(exePath)

	candidateRoots := []string{
		filepath.Join(cwd, "backend/internal/roblox/px"),
		filepath.Join(cwd, "internal/roblox/px"),
		filepath.Join(exeDir, "internal/roblox/px"),
		filepath.Join(exeDir, "../internal/roblox/px"),
		filepath.Join(exeDir, "px"),
		filepath.Join(cwd, "px"),
		filepath.Join(cwd, "goroblox", "px"),
	}

	for _, dir := range candidateRoots {
		sp := filepath.Join(dir, "px_sensor.cjs")
		bpMain := filepath.Join(dir, "px-main.min.js")
		bpHar := filepath.Join(dir, "px-main-har.min.js")
		bp := ""
		if _, bErr := os.Stat(bpMain); bErr == nil {
			bp = bpMain
		} else if _, bErr := os.Stat(bpHar); bErr == nil {
			bp = bpHar
		}
		if _, sErr := os.Stat(sp); sErr == nil && bp != "" {
			var nodePaths []string
			cur := dir
			for i := 0; i < 6; i++ {
				nm := filepath.Join(cur, "node_modules")
				if info, nErr := os.Stat(nm); nErr == nil && info.IsDir() {
					nodePaths = append(nodePaths, nm)
				}
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
			}
			return sp, bp, strings.Join(nodePaths, string(os.PathListSeparator)), nil
		}
	}

	return "", "", "", fmt.Errorf("px_sensor.cjs / px-main-har.min.js not found in internal/roblox/px")
}

// startPXBridge spins up an ephemeral loopback HTTP bridge forwarding JSDOM PX collector
// requests over a standalone net/http client bound to the same sticky proxy IP as c.session
// (matching Python jsdom ResourceLoader({ proxy }), isolated from Chrome TLS & Roblox cookie jar).
func (c *Client) startPXBridge() (bridgeURL string, collectedCookies map[string]string, shutdown func()) {
	var ckMu sync.Mutex
	collected := make(map[string]string)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", collected, func() {}
	}
	bridgeCtx, bridgeCancel := context.WithCancel(context.Background())

	tr := &http.Transport{}
	if c.proxy != "" {
		if pu, pErr := url.Parse(c.proxy); pErr == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	bridgeClient := &http.Client{
		Transport: tr,
		Timeout:   25 * time.Second,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/proxy", func(w http.ResponseWriter, r *http.Request) {
		var reqSpec struct {
			Method  string            `json:"method"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
			Body    string            `json:"body"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&reqSpec); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		// Restrict forwarding strictly to PerimeterX/HUMAN hosts
		lowerURL := strings.ToLower(reqSpec.URL)
		if !strings.Contains(lowerURL, "px-cloud.net") &&
			!strings.Contains(lowerURL, "px-cdn.net") &&
			!strings.Contains(lowerURL, "pxchk.net") &&
			!strings.Contains(lowerURL, "perimeterx.net") {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		var bodyReader io.Reader
		if reqSpec.Body != "" {
			bodyReader = strings.NewReader(reqSpec.Body)
		}
		fReq, err := http.NewRequestWithContext(bridgeCtx, reqSpec.Method, reqSpec.URL, bodyReader)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fReq.Header.Set("Accept", "*/*")
		fReq.Header.Set("Accept-Language", "en-US,en;q=0.6")
		if !strings.EqualFold(reqSpec.Method, "GET") {
			fReq.Header.Set("Origin", baseURL)
		}
		fReq.Header.Set("Referer", baseURL+"/")
		for k, v := range reqSpec.Headers {
			lk := strings.ToLower(k)
			if lk == "content-length" || lk == "host" {
				continue
			}
			fReq.Header.Set(k, v)
		}

		resp, err := bridgeClient.Do(fReq)
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 0, "body": ""})
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()

		log.Debug().
			Str("method", reqSpec.Method).
			Str("url", truncate(reqSpec.URL, 90)).
			Int("status", resp.StatusCode).
			Int("resp_len", len(raw)).
			Msg("[Roblox-PX] Bridge collector call")

		respHeaders := make(map[string]string)
		for k, vals := range resp.Header {
			if len(vals) > 0 {
				respHeaders[strings.ToLower(k)] = vals[0]
			}
			if strings.EqualFold(k, "set-cookie") {
				for _, sc := range vals {
					if idx := strings.Index(sc, ";"); idx > 0 {
						sc = sc[:idx]
					}
					if eq := strings.Index(sc, "="); eq > 0 {
						ckMu.Lock()
						collected[strings.TrimSpace(sc[:eq])] = strings.TrimSpace(sc[eq+1:])
						ckMu.Unlock()
					}
				}
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":  resp.StatusCode,
			"headers": respHeaders,
			"body":    string(raw),
		})
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()

	return "http://" + ln.Addr().String(), collected, func() {
		bridgeCancel()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		tr.CloseIdleConnections()
	}
}

func runPXSensorOnce(timeout time.Duration, bridgeURL string, params *PXSensorParams) (map[string]string, error) {
	nodeBin := findNodeBinary()
	if nodeBin == "" {
		return nil, fmt.Errorf("node binary not found for PerimeterX sensor")
	}
	sensorJS, sensorBin, nodePathEnv, err := findPXSensorAssets()
	if err != nil {
		return nil, err
	}

	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, nodeBin, sensorJS, sensorBin)
	env := append([]string{}, os.Environ()...)
	if nodePathEnv != "" {
		env = append(env, "NODE_PATH="+nodePathEnv)
	}
	if bridgeURL != "" {
		env = append(env, "PX_BRIDGE_URL="+bridgeURL)
	}
	if params != nil {
		if params.UUID != "" {
			env = append(env, "PX_UUID="+params.UUID)
		}
		if params.VID != "" {
			env = append(env, "PX_VID="+params.VID)
		}
		if params.HostURL != "" {
			env = append(env, "PX_HOST_URL="+params.HostURL)
		}
		if params.JSClientSrc != "" {
			env = append(env, "PX_JS_CLIENT_SRC="+params.JSClientSrc)
		}
	}
	cmd.Env = env

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		errOut := strings.TrimSpace(stderr.String())
		if len(errOut) > 300 {
			errOut = errOut[len(errOut)-300:]
		}
		return nil, fmt.Errorf("px_sensor failed (%w): %s", err, errOut)
	}

	m := cookiesJSONRe.FindStringSubmatch(stdout.String())
	if len(m) < 2 {
		return nil, fmt.Errorf("px sensor produced no cookies: %s", strings.TrimSpace(stderr.String()))
	}

	var spec string
	if err := json.Unmarshal([]byte(m[1]), &spec); err != nil {
		spec = m[1]
	}
	return ParsePXCookies(spec), nil
}

// ObtainPXSensorCookies runs px_sensor.cjs matching upstream roblox_flow.py (avoid_px3=true):
// retries up to `attempts` until a cookie set without `_px3` is produced, then strips `_px3`,
// keeping `_pxvid` and `pxcts`.
func ObtainPXSensorCookies(timeout time.Duration, bridgeURL string, params *PXSensorParams, attempts int) (map[string]string, error) {
	if attempts < 1 {
		attempts = 1
	}
	var best map[string]string
	var lastErr error
	for i := 0; i < attempts; i++ {
		res, err := runPXSensorOnce(timeout, bridgeURL, params)
		if err != nil {
			lastErr = err
			continue
		}
		_, hasVid := res["_pxvid"]
		_, hasCts := res["pxcts"]
		_, hasPX3 := res["_px3"]
		if len(res) > len(best) {
			best = res
		}
		if hasVid && hasCts && !hasPX3 {
			best = res
			break
		}
		if i+1 < attempts {
			log.Debug().Int("attempt", i+1).Int("cookie_count", len(res)).Bool("has_px3", hasPX3).Msg("[Roblox-PX] Sensor incomplete or returned _px3, retrying")
		}
	}
	if len(best) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("failed to obtain PX sensor cookies (timeout waiting for collector)")
	}
	delete(best, "_px3")
	keys := make([]string, 0, len(best))
	for k := range best {
		keys = append(keys, k)
	}
	log.Info().Strs("cookies", keys).Msg("[Roblox-PX] Sensor cookies obtained")
	return best, nil
}
