package roblox

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// RegisterOptions configures automated Roblox account registration.
type RegisterOptions struct {
	Username        string
	Password        string
	Birthday        string
	PXCookies       string
	RedemptionToken string
	AutoPX          bool
}

// AccountResult holds the created Roblox account details and session cookie.
type AccountResult struct {
	UserID   int64  `json:"user_id,omitempty"`
	Username string `json:"username"`
	Password string `json:"password"`
	Birthday string `json:"birthday"`
	Cookie   string `json:"cookie,omitempty"`
	Status   string `json:"status"`
}

func generateUsername() string {
	buf := make([]byte, 3)
	_, _ = rand.Read(buf)
	return "kuru" + hex.EncodeToString(buf)
}

func generatePassword() string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_!@#"
	b := make([]byte, 14)
	for i := range b {
		b[i] = chars[mrand.Intn(len(chars))]
	}
	b[0] = 'K'
	b[1] = 'u'
	b[2] = '9'
	b[3] = '_'
	return string(b)
}

// NormalizeBirthday accepts "YYYY-MM-DD" or ISO-8601 and returns Roblox's ISO format.
func NormalizeBirthday(b string) string {
	s := strings.TrimSpace(b)
	if s == "" {
		return "1997-07-01T00:00:00.000Z"
	}
	if strings.Contains(s, "T") {
		return s
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Format("2006-01-02") + "T00:00:00.000Z"
	}
	return "1997-07-01T00:00:00.000Z"
}

func isRetryableSessionErr(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := err.(*PXBlockedError); ok {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "captcha failed (HTTP 404)") ||
		strings.Contains(msg, "challenge continue HTTP 404")
}

// Register executes the pure-HTTP Roblox signup flow with up to 6 session/IP rotations.
//
// Each attempt runs the PX sensor once BEFORE bootstrap() (the cookies are
// session-bound; a sensor run after bootstrap() gets blocked every time), then
// one /v2/captcha call. On PXBlocked / 404 the attempt is abandoned and Register
// rotates to a fresh sticky proxy IP. Direct connections retry the same IP with
// a fresh session (rarely helps, harmless).
//
// PX passes roughly 50% of residential IPs per attempt, so a single 6-attempt
// run still fails ~1-2% of the time; the outer loop (maxRounds) gives a second
// full round of fresh IPs before giving up. On rate-limit (429) it stops early.
func Register(proxy string, opts RegisterOptions) (*AccountResult, error) {
	maxAttempts := 6
	if !opts.AutoPX || strings.TrimSpace(opts.PXCookies) != "" || strings.TrimSpace(opts.RedemptionToken) != "" {
		maxAttempts = 1
	}
	maxRounds := 2
	if maxAttempts == 1 {
		maxRounds = 1
	}

	var lastErr error
	for round := 1; round <= maxRounds; round++ {
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			attemptProxy := rotateStickyProxy(proxy)
			if attemptProxy != "" {
				log.Debug().Str("proxy_user", proxyUserOnly(attemptProxy)).Msg("[Roblox] Attempt using proxy session")
			}
			res, err := registerOnce(attemptProxy, opts)
			if err == nil {
				if round > 1 || attempt > 1 {
					log.Info().Int("round", round).Int("attempt", attempt).Int("max", maxAttempts).Str("username", res.Username).Msg("[Roblox] Register succeeded after IP rotation")
				}
				return res, nil
			}
			lastErr = err
			if !isRetryableSessionErr(err) || (round == maxRounds && attempt == maxAttempts) {
				// Non-retryable (e.g. 429 rate limit, validation error): stop now.
				if !isRetryableSessionErr(err) {
					return nil, err
				}
				break
			}
			log.Warn().Err(err).Int("round", round).Int("attempt", attempt).Int("max", maxAttempts).Msg("[Roblox] Exit IP blocked by PerimeterX, rotating to fresh IP")
		}
		if maxRounds > 1 && round < maxRounds {
			log.Info().Int("round", round).Int("max_rounds", maxRounds).Msg("[Roblox] All attempts in round blocked, starting next round with fresh IPs")
		}
	}
	return nil, lastErr
}

func registerOnce(proxy string, opts RegisterOptions) (*AccountResult, error) {
	pxMap := ParsePXCookies(opts.PXCookies)
	client := New(proxy, pxMap, opts.AutoPX)

	username := strings.TrimSpace(opts.Username)
	if username == "" {
		username = generateUsername()
	}
	password := strings.TrimSpace(opts.Password)
	if password == "" {
		password = generatePassword()
	}
	birthday := NormalizeBirthday(opts.Birthday)

	// Pre-warm the PX sensor BEFORE bootstrap(), exactly like roblox_flow.py main().
	// Measured: sensor cookies established before bootstrap() pass /v2/captcha
	// (4/4 -> 2/4 in one run), while a sensor run after bootstrap()/signup gets
	// 403 every time (0/4) because the _pxvid/pxcts are bound to the session.
	if opts.AutoPX && !client.HasPXCookies() && strings.TrimSpace(opts.RedemptionToken) == "" {
		if _, pxErr := client.RefreshPXSensor(nil); pxErr != nil {
			log.Warn().Err(pxErr).Msg("[Roblox] Initial PX sensor pre-warm failed")
		}
	}
	if _, err := client.bootstrap(); err != nil {
		return nil, err
	}
	if _, err := client.getXSRF(); err != nil {
		return nil, err
	}

	resolvedUser, err := client.resolveUsername(username, birthday)
	if err != nil {
		return nil, err
	}
	username = resolvedUser

	if err := client.validatePassword(username, password); err != nil {
		return nil, err
	}

	agreements, err := client.getAgreements()
	if err != nil {
		return nil, err
	}
	nonce, err := client.getNonce()
	if err != nil {
		return nil, err
	}
	sai, err := BuildSAI(nonce, time.Now().UTC())
	if err != nil {
		return nil, err
	}

	payload := map[string]any{
		"username":                   username,
		"password":                   password,
		"birthday":                   birthday,
		"gender":                     3,
		"isTosAgreementBoxChecked":   true,
		"agreementIds":               agreements,
		"auditSystemContent":         AuditContent,
		"secureAuthenticationIntent": sai,
	}

	resp, raw, err := client.signup(payload, "", "", "")
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != 200 {
		ch := parseChallengeHeaders(resp)
		if ch == nil {
			return nil, fmt.Errorf("signup failed (HTTP %d): %s", resp.StatusCode, truncate(string(raw), 300))
		}

		finalType, finalMeta, err := client.completeChallenges(ch.ID, ch.Type, ch.Metadata, opts.RedemptionToken)
		if err != nil {
			return nil, err
		}
		metaBytes, _ := json.Marshal(finalMeta)
		metaB64 := base64.StdEncoding.EncodeToString(metaBytes)

		resp, raw, err = client.signup(payload, ch.ID, finalType, metaB64)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("signup failed after challenge (HTTP %d): %s", resp.StatusCode, truncate(string(raw), 300))
		}
	}

	var signupRes struct {
		UserID int64 `json:"userId"`
	}
	_ = json.Unmarshal(raw, &signupRes)

	who, whoStatus, _ := client.whoami()
	if signupRes.UserID == 0 && who != nil {
		if idFloat, ok := who["id"].(float64); ok {
			signupRes.UserID = int64(idFloat)
		}
	}
	cookie := client.ExtractRoblosecurity()

	log.Info().
		Int64("user_id", signupRes.UserID).
		Str("username", username).
		Int("whoami_status", whoStatus).
		Bool("has_cookie", cookie != "").
		Msg("[Roblox] Register succeeded")

	return &AccountResult{
		UserID:   signupRes.UserID,
		Username: username,
		Password: password,
		Birthday: birthday,
		Cookie:   cookie,
		Status:   "SUCCESS",
	}, nil
}
