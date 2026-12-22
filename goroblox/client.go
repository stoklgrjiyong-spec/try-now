package roblox

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

const (
	baseURL  = "https://www.roblox.com"
	authURL  = "https://auth.roblox.com"
	apisURL  = "https://apis.roblox.com"
	usersURL = "https://users.roblox.com"
	locale   = "en_us"

	signupURL           = authURL + "/v2/signup?urlLocale=" + locale
	captchaURL          = apisURL + "/v2/captcha?urlLocale=" + locale
	challengeContinue   = apisURL + "/challenge/v1/continue?urlLocale=" + locale
	nonceURL            = apisURL + "/hba-service/v1/getServerNonce?urlLocale=" + locale
	powPuzzleURL        = apisURL + "/proof-of-work-service/v1/pow-puzzle"
	agreementsURL       = apisURL + "/user-agreements/v1/agreements-resolution-signup/web?urlLocale=" + locale
	registerClientURL   = apisURL + "/rotating-client-service/v1/register"
	metricsFallbackURL  = apisURL + "/account-security-service/v1/metrics/record"
	validateUsernameURL = authURL + "/v1/validators/username?urlLocale=" + locale
	validatePasswordURL = authURL + "/v2/passwords/validate?urlLocale=" + locale

	chromeUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
	secChUA  = `"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"`
)

// AuditContent mirrors the exact signup audit-content payload from roblox_flow.py.
var AuditContent = map[string]any{
	"capturedAuditContent": map[string]any{
		"Authentication.SignUp.Label.Birthday": map[string]any{
			"translationKey":         "Label.Birthday",
			"translationNamespace":   "Authentication.SignUp",
			"translatedSourceString": "Birthday",
		},
		"Authentication.SignUp.Label.Username": map[string]any{
			"translationKey":         "Label.Username",
			"translationNamespace":   "Authentication.SignUp",
			"translatedSourceString": "Username",
		},
		"Authentication.SignUp.Label.Password": map[string]any{
			"translationKey":         "Label.Password",
			"translationNamespace":   "Authentication.SignUp",
			"translatedSourceString": "Password",
		},
		"Authentication.SignUp.Label.OptionalGender": map[string]any{
			"translationKey":         "Label.OptionalGender",
			"translationNamespace":   "Authentication.SignUp",
			"translatedSourceString": "Gender (optional)",
		},
		"Authentication.SignUp.Description.SignUpAgreement.FullCopy": map[string]any{
			"translationKey":       "Description.SignUpAgreement.FullCopy",
			"translationNamespace": "Authentication.SignUp",
			"translatedSourceString": "By clicking Sign Up, you are agreeing to our {termsOfUseLink} " +
				"(including arbitration) and acknowledge our {privacyPolicyLink}. " +
				"If you are under 18, you agree that your parent/guardian permits " +
				"you to create this account and agrees to our Terms of Use.",
			"parameters": map[string]any{
				"termsOfUseLink":    `<a target="_blank" href="https://www.roblox.com/info/terms">Terms of Use</a>`,
				"privacyPolicyLink": `<a target="_blank" href="https://www.roblox.com/info/privacy">Privacy Policy</a>`,
			},
		},
	},
	"additionalAuditContent": map[string]any{},
}

// PXBlockedError indicates PerimeterX/HUMAN blocked /v2/captcha despite sensor cookies.
type PXBlockedError struct {
	AppID string
	UUID  string
	VID   string
}

func (e *PXBlockedError) Error() string {
	return fmt.Sprintf("PerimeterX/HUMAN block on POST /v2/captcha (appId=%s uuid=%s)", e.AppID, e.UUID)
}

// Client is a pure-HTTP TLS-spoofed Roblox web client ported from roblox_flow.py.
type Client struct {
	session tls_client.HttpClient
	proxy   string
	csrf    string
	autoPX  bool
	mu      sync.Mutex
}

// EnsureStickyProxy pins one exit IP per run on DataImpulse proxies (__sessid-<hex>).
// Matches roblox_flow.py ensure_sticky_proxy: the gateway port is left as configured
// (823 in config.json); only the username gets the __sessid-<hex> suffix.
func EnsureStickyProxy(proxy string) string {
	pStr := strings.TrimSpace(proxy)
	if pStr == "" {
		return ""
	}
	if !strings.Contains(pStr, "://") {
		pStr = "http://" + pStr
	}
	u, err := url.Parse(pStr)
	if err != nil {
		return proxy
	}
	host := u.Hostname()
	if !strings.Contains(strings.ToLower(host), "dataimpulse") {
		return pStr
	}

	user := ""
	pass := ""
	hasPass := false
	if u.User != nil {
		user = u.User.Username()
		pass, hasPass = u.User.Password()
	}
	if strings.Contains(user, "sessid") {
		return u.String()
	}
	buf := make([]byte, 4)
	_, _ = rand.Read(buf)
	user2 := user + "__sessid-" + hex.EncodeToString(buf)
	if hasPass {
		u.User = url.UserPassword(user2, pass)
	} else {
		u.User = url.User(user2)
	}
	return u.String()
}

// rotateStickyProxy returns a proxy URL with a brand-new __sessid-<hex> so each
// retry attempt exits through a fresh DataImpulse IP. Non-DataImpulse proxies are
// returned unchanged (there is no sticky session to rotate).
func proxyUserOnly(proxy string) string {
	u, err := url.Parse(proxy)
	if err != nil || u.User == nil {
		return ""
	}
	return u.User.Username()
}

func rotateStickyProxy(proxy string) string {
	pStr := strings.TrimSpace(proxy)
	if pStr == "" {
		return ""
	}
	if !strings.Contains(pStr, "://") {
		pStr = "http://" + pStr
	}
	u, err := url.Parse(pStr)
	if err != nil {
		return proxy
	}
	if !strings.Contains(strings.ToLower(u.Hostname()), "dataimpulse") {
		return pStr
	}
	user, pass, hasPass := "", "", false
	if u.User != nil {
		user = u.User.Username()
		pass, hasPass = u.User.Password()
	}
	if i := strings.Index(user, "__sessid-"); i >= 0 {
		user = user[:i]
	}
	buf := make([]byte, 4)
	_, _ = rand.Read(buf)
	user2 := user + "__sessid-" + hex.EncodeToString(buf)
	if hasPass {
		u.User = url.UserPassword(user2, pass)
	} else {
		u.User = url.User(user2)
	}
	return u.String()
}

// New creates a Roblox client with Chrome TLS impersonation and optional PX cookies.
func New(proxy string, pxCookies map[string]string, autoPX bool) *Client {
	sticky := EnsureStickyProxy(proxy)

	opts := []tls_client.HttpClientOption{
		tls_client.WithTimeoutSeconds(40),
		tls_client.WithClientProfile(profiles.Chrome_146),
		tls_client.WithCookieJar(tls_client.NewCookieJar()),
	}
	if sticky != "" {
		opts = append(opts, tls_client.WithProxyUrl(sticky))
	}

	sess, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), opts...)
	if err != nil {
		log.Error().Err(err).Msg("[Roblox] Failed to create TLS client, falling back")
		sess, _ = tls_client.NewHttpClient(tls_client.NewNoopLogger(),
			tls_client.WithTimeoutSeconds(40),
			tls_client.WithClientProfile(profiles.Chrome_131),
			tls_client.WithCookieJar(tls_client.NewCookieJar()),
		)
	}

	c := &Client{
		session: sess,
		proxy:   sticky,
		autoPX:  autoPX,
	}
	if len(pxCookies) > 0 {
		c.SetPXCookies(pxCookies)
	}
	return c
}

// SetPXCookies injects PX cookies (_pxvid, pxcts, optional _px3) as domain cookies for *.roblox.com.
func (c *Client) SetPXCookies(cookies map[string]string) {
	if len(cookies) == 0 {
		return
	}
	u, err := url.Parse("https://www.roblox.com/")
	if err != nil {
		return
	}
	list := make([]*fhttp.Cookie, 0, len(cookies))
	for k, v := range cookies {
		list = append(list, &fhttp.Cookie{
			Name:   k,
			Value:  v,
			Domain: "roblox.com",
			Path:   "/",
		})
	}
	c.session.GetCookieJar().SetCookies(u, list)
}

// HasPXCookies reports whether the cookie jar already contains PX cookies.
func (c *Client) HasPXCookies() bool {
	u, err := url.Parse("https://www.roblox.com/")
	if err != nil {
		return false
	}
	for _, ck := range c.session.GetCookieJar().Cookies(u) {
		if ck.Name == "_pxvid" || ck.Name == "_pxcts" || ck.Name == "pxcts" || ck.Name == "_px3" {
			return true
		}
	}
	return false
}

// RefreshPXSensor runs node/jsdom PX sensor through the client's sticky proxy bridge.
func (c *Client) RefreshPXSensor(params *PXSensorParams) (map[string]string, error) {
	bridgeURL, setCookies, shutdown := c.startPXBridge()
	defer shutdown()

	ck, err := ObtainPXSensorCookies(45*time.Second, bridgeURL, params, 4)
	if err != nil {
		return nil, err
	}
	for k, v := range setCookies {
		if k == "_px3" {
			continue
		}
		if _, exists := ck[k]; !exists {
			ck[k] = v
		}
	}
	c.SetPXCookies(ck)
	return ck, nil
}

// clearPXCookies removes previously injected sensor cookies (_pxvid, pxcts, _px3)
// while keeping Roblox/enforcer cookies such as _pxhd.
func (c *Client) clearPXCookies() {
	c.stripPXCookies(map[string]bool{
		"_pxvid": true,
		"pxcts":  true,
		"_pxcts": true,
		"_px3":   true,
	})
}

func (c *Client) stripPXCookie(name string) {
	c.stripPXCookies(map[string]bool{name: true})
}

// stripPXCookies removes specified cookie names from the session cookie jar while preserving other cookies.
func (c *Client) stripPXCookies(names map[string]bool) {
	newJar := tls_client.NewCookieJar()
	for _, rawU := range []string{"https://www.roblox.com/", "https://apis.roblox.com/", "https://auth.roblox.com/"} {
		u, err := url.Parse(rawU)
		if err != nil {
			continue
		}
		existing := c.session.GetCookieJar().Cookies(u)
		var keep []*fhttp.Cookie
		for _, ck := range existing {
			if names[ck.Name] {
				continue
			}
			cp := *ck
			if cp.Domain == "" {
				cp.Domain = "roblox.com"
			}
			keep = append(keep, &cp)
		}
		if len(keep) > 0 {
			newJar.SetCookies(u, keep)
		}
	}
	c.session.SetCookieJar(newJar)
}

func newTraceparent() string {
	b1 := make([]byte, 16)
	b2 := make([]byte, 8)
	_, _ = rand.Read(b1)
	_, _ = rand.Read(b2)
	return fmt.Sprintf("00-%s-%s-00", hex.EncodeToString(b1), hex.EncodeToString(b2))
}

func (c *Client) applyHeaders(req *fhttp.Request, extra map[string]string, jsonBody bool) {
	req.Header.Set("User-Agent", chromeUA)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.6")
	req.Header.Set("sec-ch-ua", secChUA)
	req.Header.Set("sec-ch-ua-mobile", "?0")
	req.Header.Set("sec-ch-ua-platform", `"Linux"`)
	req.Header.Set("sec-gpc", "1")
	req.Header.Set("traceparent", newTraceparent())
	req.Header.Set("Origin", baseURL)
	req.Header.Set("Referer", baseURL+"/")
	req.Header.Set("sec-fetch-dest", "empty")
	req.Header.Set("sec-fetch-mode", "cors")
	req.Header.Set("sec-fetch-site", "same-site")
	if jsonBody {
		req.Header.Set("Content-Type", "application/json;charset=UTF-8")
	}
	if c.csrf != "" {
		req.Header.Set("x-csrf-token", c.csrf)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
}

func isTransientErr(err error) bool {
	if err == nil {
		return false
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "connect tunnel failed") ||
		strings.Contains(m, "timed out") ||
		strings.Contains(m, "timeout") ||
		strings.Contains(m, "closed abruptly") ||
		strings.Contains(m, "connection reset") ||
		strings.Contains(m, "eof")
}

func (c *Client) doRequest(req *fhttp.Request) (*fhttp.Response, error) {
	var bodyBytes []byte
	if req.Body != nil {
		bodyBytes, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	var lastErr error
	xsrfRetried := false
	for attempt := 0; attempt < 3; attempt++ {
		if bodyBytes != nil {
			req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			req.ContentLength = int64(len(bodyBytes))
		}
		resp, err := c.session.Do(req)
		if err != nil {
			lastErr = err
			if attempt < 2 && isTransientErr(err) {
				time.Sleep(time.Duration(1500*(attempt+1)) * time.Millisecond)
				continue
			}
			return nil, err
		}

		if tok := resp.Header.Get("x-csrf-token"); tok != "" {
			c.csrf = tok
		}

		// Retry once on 403 XSRF rotation when Roblox returns a fresh x-csrf-token and no challenge.
		if !xsrfRetried && req.Method != "GET" && resp.StatusCode == 403 && resp.Header.Get("rblx-challenge-id") == "" {
			if newTok := resp.Header.Get("x-csrf-token"); newTok != "" {
				rb, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				bodyStr := string(rb)
				if strings.Contains(bodyStr, "XSRF") || strings.Contains(bodyStr, "Token Validation Failed") {
					xsrfRetried = true
					req.Header.Set("x-csrf-token", newTok)
					attempt--
					continue
				}
				resp.Body = io.NopCloser(bytes.NewReader(rb))
			}
		}

		return resp, nil
	}
	return nil, lastErr
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// --- Flow methods ---

func (c *Client) bootstrap() (int, error) {
	req, _ := fhttp.NewRequest("GET", baseURL+"/?nu=true", nil)
	req.Header.Set("User-Agent", chromeUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.6")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Upgrade-Insecure-Requests", "1")

	resp, err := c.doRequest(req)
	if err != nil {
		return 0, fmt.Errorf("bootstrap www.roblox.com: %w", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

// getXSRF matches roblox_flow.py get_xsrf: rotating-client-service register, falling
// back to the account-security metrics probe, and returns the fresh x-csrf-token.
func (c *Client) getXSRF() (string, error) {
	regPayload, err := GenerateClientRegisterPayload()
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(regPayload)

	req, _ := fhttp.NewRequest("POST", registerClientURL, strings.NewReader(string(b)))
	c.applyHeaders(req, map[string]string{
		"Content-Type": "application/json-patch+json",
		"x-csrf-token": "",
	}, false)

	resp, err := c.doRequest(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if tok := resp.Header.Get("x-csrf-token"); tok != "" {
			c.csrf = tok
			return tok, nil
		}
	}

	// Fallback probe matching roblox_flow.py
	fbBody := `{"name":"event_generic","value":1}`
	req2, _ := fhttp.NewRequest("POST", metricsFallbackURL, strings.NewReader(fbBody))
	c.applyHeaders(req2, map[string]string{
		"Content-Type": "application/json",
		"x-csrf-token": "",
	}, false)
	resp2, err2 := c.doRequest(req2)
	if err2 != nil {
		return "", fmt.Errorf("xsrf probe failed: %w", err2)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()
	if c.csrf == "" {
		return "", fmt.Errorf("could not obtain x-csrf-token from Roblox")
	}
	return c.csrf, nil
}

func (c *Client) resolveUsername(username, birthday string) (string, error) {
	candidate := username
	for i := 0; i < 8; i++ {
		b, _ := json.Marshal(map[string]string{
			"Username": candidate,
			"Birthday": birthday,
		})
		req, _ := fhttp.NewRequest("POST", validateUsernameURL, strings.NewReader(string(b)))
		c.applyHeaders(req, nil, true)

		resp, err := c.doRequest(req)
		if err != nil {
			return "", fmt.Errorf("validate username: %w", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		var parsed struct {
			Code                    int      `json:"code"`
			Message                 string   `json:"message"`
			DidGenerateNewUsername  bool     `json:"didGenerateNewUsername"`
			SuggestedUsernames      []string `json:"suggestedUsernames"`
		}
		_ = json.Unmarshal(raw, &parsed)
		if !parsed.DidGenerateNewUsername {
			return candidate, nil
		}
		if len(parsed.SuggestedUsernames) > 0 && parsed.SuggestedUsernames[0] != "" {
			candidate = parsed.SuggestedUsernames[0]
		} else {
			buf := make([]byte, 1)
			_, _ = rand.Read(buf)
			candidate = fmt.Sprintf("%s%02d", candidate, int(buf[0])%90+10)
		}
		time.Sleep(400 * time.Millisecond)
	}
	return candidate, nil
}

func (c *Client) validatePassword(username, password string) error {
	b, _ := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	req, _ := fhttp.NewRequest("POST", validatePasswordURL, strings.NewReader(string(b)))
	c.applyHeaders(req, nil, true)

	resp, err := c.doRequest(req)
	if err != nil {
		return fmt.Errorf("validate password: %w", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var parsed struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &parsed) == nil && parsed.Code != nil && *parsed.Code != 0 {
		return fmt.Errorf("password rejected (code=%d): %s", *parsed.Code, parsed.Message)
	}
	return nil
}

func (c *Client) getAgreements() ([]string, error) {
	req, _ := fhttp.NewRequest("GET", agreementsURL, nil)
	c.applyHeaders(req, nil, false)
	resp, err := c.doRequest(req)
	if err != nil {
		return nil, fmt.Errorf("get agreements: %w", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("agreements HTTP %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}
	var items []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("parse agreements: %w", err)
	}
	ids := make([]string, 0, len(items))
	for _, it := range items {
		if it.ID != "" {
			ids = append(ids, it.ID)
		}
	}
	return ids, nil
}

func (c *Client) getNonce() (string, error) {
	req, _ := fhttp.NewRequest("GET", nonceURL, nil)
	c.applyHeaders(req, nil, false)
	resp, err := c.doRequest(req)
	if err != nil {
		return "", fmt.Errorf("get server nonce: %w", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("nonce HTTP %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}
	var nonce string
	if err := json.Unmarshal(raw, &nonce); err != nil || nonce == "" {
		return "", fmt.Errorf("invalid nonce response: %s", truncate(string(raw), 200))
	}
	return nonce, nil
}

type challengeHeaderInfo struct {
	ID       string
	Type     string
	MetaB64  string
	Metadata map[string]any
}

func parseChallengeHeaders(resp *fhttp.Response) *challengeHeaderInfo {
	cid := resp.Header.Get("rblx-challenge-id")
	if cid == "" {
		return nil
	}
	ctype := resp.Header.Get("rblx-challenge-type")
	metaB64 := resp.Header.Get("rblx-challenge-metadata")
	var meta map[string]any
	if metaB64 != "" {
		if decoded, err := base64.StdEncoding.DecodeString(metaB64); err == nil {
			_ = json.Unmarshal(decoded, &meta)
		}
	}
	return &challengeHeaderInfo{
		ID:       cid,
		Type:     ctype,
		MetaB64:  metaB64,
		Metadata: meta,
	}
}

func (c *Client) solvePoW(sessionID string) (string, error) {
	req, _ := fhttp.NewRequest("GET", powPuzzleURL+"?sessionID="+url.QueryEscape(sessionID), nil)
	c.applyHeaders(req, nil, false)
	resp, err := c.doRequest(req)
	if err != nil {
		return "", fmt.Errorf("get pow-puzzle: %w", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("pow-puzzle HTTP %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}

	var pz struct {
		Artifacts string `json:"artifacts"`
	}
	if err := json.Unmarshal(raw, &pz); err != nil {
		return "", fmt.Errorf("parse pow-puzzle: %w", err)
	}
	var art struct {
		N string `json:"N"`
		A string `json:"A"`
		T int    `json:"T"`
	}
	if err := json.Unmarshal([]byte(pz.Artifacts), &art); err != nil {
		return "", fmt.Errorf("parse pow artifacts: %w", err)
	}

	t0 := time.Now()
	solution, err := SolvePowMod(art.A, art.N, art.T)
	if err != nil {
		return "", err
	}
	log.Debug().Int("T", art.T).Dur("elapsed", time.Since(t0)).Msg("[Roblox] Solved PoW puzzle")

	solBody, _ := json.Marshal(map[string]string{
		"sessionID": sessionID,
		"solution":  solution,
	})
	req2, _ := fhttp.NewRequest("POST", powPuzzleURL, strings.NewReader(string(solBody)))
	c.applyHeaders(req2, nil, true)
	resp2, err := c.doRequest(req2)
	if err != nil {
		return "", fmt.Errorf("submit pow solution: %w", err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != 200 {
		return "", fmt.Errorf("pow solution rejected HTTP %d: %s", resp2.StatusCode, truncate(string(raw2), 200))
	}

	var res struct {
		AnswerCorrect   bool   `json:"answerCorrect"`
		RedemptionToken string `json:"redemptionToken"`
	}
	_ = json.Unmarshal(raw2, &res)
	if !res.AnswerCorrect {
		return "", fmt.Errorf("pow answerCorrect=false: %s", truncate(string(raw2), 200))
	}
	return res.RedemptionToken, nil
}

func (c *Client) recordCaptchaInitializedMetric() {
	b := `{"name":"event_captcha_v2","value":1,"labelValues":{"event_type":"CaptchaV2_ChallengeInitialized","application_type":"unknown","action_type":"ACTION_TYPE_WEB_SIGNUP"}}`
	req, _ := fhttp.NewRequest("POST", metricsFallbackURL+"?urlLocale="+locale, strings.NewReader(b))
	c.applyHeaders(req, nil, true)
	if resp, err := c.doRequest(req); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func (c *Client) captchaOnce(challengeID string) (int, map[string]any, string, error) {
	u, _ := url.Parse(captchaURL)
	var pxNames []string
	for _, ck := range c.session.GetCookieJar().Cookies(u) {
		if strings.Contains(ck.Name, "px") {
			pxNames = append(pxNames, ck.Name)
		}
	}
	log.Debug().Strs("px_cookies_sent", pxNames).Str("challenge_id", challengeID).Msg("[Roblox] Calling /v2/captcha")

	b, _ := json.Marshal(map[string]string{"challenge_id": challengeID})
	req, _ := fhttp.NewRequest("POST", captchaURL, strings.NewReader(string(b)))
	c.applyHeaders(req, map[string]string{"Accept": "application/json"}, true)

	resp, err := c.doRequest(req)
	if err != nil {
		return 0, nil, "", err
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var data map[string]any
	_ = json.Unmarshal(raw, &data)
	return resp.StatusCode, data, string(raw), nil
}

func extractPXBlockParams(data map[string]any) *PXSensorParams {
	if len(data) == 0 {
		return nil
	}
	str := func(k string) string {
		v, _ := data[k].(string)
		return strings.TrimSpace(v)
	}
	return &PXSensorParams{
		UUID:        str("uuid"),
		VID:         str("vid"),
		HostURL:     str("hostUrl"),
		JSClientSrc: str("jsClientSrc"),
	}
}

func (c *Client) captcha(challengeID string) (string, error) {
	st, data, text, err := c.captchaOnce(challengeID)
	if err != nil {
		return "", fmt.Errorf("captcha request: %w", err)
	}
	if tok, ok := data["redemption_token"].(string); ok && tok != "" {
		return tok, nil
	}

	_, hasBlock := data["blockScript"]
	_, hasApp := data["appId"]

	// PX scores the egress IP, not the cookie: retrying the sensor on the same
	// IP almost never helps (measured ~0 gain; 4 sensor runs just waste time).
	// Do ONE fresh sensor run with the block payload parameters, then either
	// succeed or return PXBlockedError so Register rotates to a new IP.
	if hasBlock && hasApp && c.autoPX {
		c.clearPXCookies()
		if _, pxErr := c.RefreshPXSensor(extractPXBlockParams(data)); pxErr != nil {
			log.Warn().Err(pxErr).Msg("[Roblox] PX sensor refresh failed")
		} else {
			time.Sleep(800 * time.Millisecond)
			st, data, text, err = c.captchaOnce(challengeID)
			if err != nil {
				return "", fmt.Errorf("captcha retry request: %w", err)
			}
			if tok, ok := data["redemption_token"].(string); ok && tok != "" {
				return tok, nil
			}
			_, hasBlock = data["blockScript"]
			_, hasApp = data["appId"]
		}
	}

	if hasBlock && hasApp {
		appID, _ := data["appId"].(string)
		uID, _ := data["uuid"].(string)
		vid, _ := data["vid"].(string)
		return "", &PXBlockedError{AppID: appID, UUID: uID, VID: vid}
	}
	return "", fmt.Errorf("captcha failed (HTTP %d): %s", st, truncate(text, 300))
}

func (c *Client) continueChallenge(challengeID, challengeType string, metadata map[string]any) (string, map[string]any, error) {
	metaCompact, _ := json.Marshal(metadata)
	body, _ := json.Marshal(map[string]string{
		"challengeId":       challengeID,
		"challengeType":     challengeType,
		"challengeMetadata": string(metaCompact),
	})
	req, _ := fhttp.NewRequest("POST", challengeContinue, strings.NewReader(string(body)))
	c.applyHeaders(req, nil, true)

	resp, err := c.doRequest(req)
	if err != nil {
		return "", nil, fmt.Errorf("challenge continue: %w", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != 200 {
		return "", nil, fmt.Errorf("challenge continue HTTP %d: %s", resp.StatusCode, truncate(string(raw), 300))
	}

	var parsed struct {
		ChallengeType     string `json:"challengeType"`
		ChallengeMetadata string `json:"challengeMetadata"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", nil, fmt.Errorf("parse continue response: %w", err)
	}
	var nextMeta map[string]any
	if parsed.ChallengeMetadata != "" {
		_ = json.Unmarshal([]byte(parsed.ChallengeMetadata), &nextMeta)
	}
	return parsed.ChallengeType, nextMeta, nil
}

func (c *Client) completeChallenges(originalID, firstType string, firstMeta map[string]any, redemptionToken string) (string, map[string]any, error) {
	ctype := firstType
	meta := firstMeta
	var lastType string
	var lastMeta map[string]any

	for depth := 0; depth <= 3; depth++ {
		if ctype == "" {
			break
		}
		var payload map[string]any
		switch ctype {
		case "proofofwork":
			sid, _ := meta["sessionId"].(string)
			if sid == "" {
				return "", nil, fmt.Errorf("proofofwork challenge missing sessionId")
			}
			redTok, err := c.solvePoW(sid)
			if err != nil {
				return "", nil, err
			}
			payload = map[string]any{
				"redemptionToken": redTok,
				"sessionId":       sid,
			}
		case "captchav2":
			redTok := strings.TrimSpace(redemptionToken)
			if redTok == "" {
				var err error
				redTok, err = c.captcha(originalID)
				if err != nil {
					return "", nil, err
				}
			}
			payload = map[string]any{
				"redemptionToken": redTok,
			}
		default:
			return "", nil, fmt.Errorf("unsupported challenge type %q", ctype)
		}

		lastType = ctype
		lastMeta = payload

		nextType, nextMeta, err := c.continueChallenge(originalID, ctype, payload)
		if err != nil {
			return "", nil, err
		}
		if nextType == "" {
			return lastType, lastMeta, nil
		}
		ctype = nextType
		meta = nextMeta
	}
	return lastType, lastMeta, nil
}

func (c *Client) signup(payload map[string]any, challengeID, challengeType, challengeMetaB64 string) (*fhttp.Response, []byte, error) {
	b, _ := json.Marshal(payload)
	req, _ := fhttp.NewRequest("POST", signupURL, strings.NewReader(string(b)))
	extra := map[string]string{}
	if challengeID != "" {
		if challengeType == "" {
			challengeType = "captchav2"
		}
		extra["rblx-challenge-id"] = challengeID
		extra["rblx-challenge-type"] = challengeType
		extra["rblx-challenge-metadata"] = challengeMetaB64
		extra["x-retry-attempt"] = "1"
	}
	c.applyHeaders(req, extra, true)

	resp, err := c.doRequest(req)
	if err != nil {
		return nil, nil, fmt.Errorf("signup request: %w", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, raw, nil
}

func (c *Client) whoami() (map[string]any, int, error) {
	req, _ := fhttp.NewRequest("GET", usersURL+"/v1/users/authenticated", nil)
	c.applyHeaders(req, nil, false)
	resp, err := c.doRequest(req)
	if err != nil {
		return nil, 0, err
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var data map[string]any
	_ = json.Unmarshal(raw, &data)
	return data, resp.StatusCode, nil
}

// ExtractRoblosecurity returns the `.ROBLOSECURITY` session cookie from the cookie jar.
func (c *Client) ExtractRoblosecurity() string {
	for _, rawDomain := range []string{"https://www.roblox.com/", "https://auth.roblox.com/", "https://apis.roblox.com/"} {
		u, err := url.Parse(rawDomain)
		if err != nil {
			continue
		}
		for _, ck := range c.session.GetCookieJar().Cookies(u) {
			if ck.Name == ".ROBLOSECURITY" && ck.Value != "" {
				return ck.Value
			}
		}
	}
	return ""
}

// Unused uuid guard
var _ = uuid.New
