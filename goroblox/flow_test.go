package roblox

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
)

func TestBuildSAIVerifiesECDSA(t *testing.T) {
	now := time.Unix(1797600000, 0).UTC()
	sai, err := BuildSAI("test-nonce-xyz", now)
	if err != nil {
		t.Fatalf("BuildSAI failed: %v", err)
	}

	der, err := base64.StdEncoding.DecodeString(sai.ClientPublicKey)
	if err != nil {
		t.Fatalf("decode spki: %v", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatalf("parse PKIX public key: %v", err)
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PublicKey, got %T", pubAny)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(sai.SAISignature)
	if err != nil || len(sigBytes) != 64 {
		t.Fatalf("expected 64-byte raw signature, got len=%d err=%v", len(sigBytes), err)
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])

	msg := fmt.Sprintf("%s|%d|%s", sai.ClientPublicKey, sai.ClientEpochTimestamp, sai.ServerNonce)
	digest := sha256.Sum256([]byte(msg))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatal("ECDSA signature failed verification")
	}
}

func TestSolvePowMod(t *testing.T) {
	cases := []struct {
		a, n string
		t    int
	}{
		{"7", "101", 0},
		{"7", "101", 1},
		{"7", "101", 5},
		{"1234567890123456789", "999999999999999989", 16},
	}

	for _, tc := range cases {
		got, err := SolvePowMod(tc.a, tc.n, tc.t)
		if err != nil {
			t.Fatalf("SolvePowMod(%v): %v", tc, err)
		}

		a, _ := new(big.Int).SetString(tc.a, 10)
		n, _ := new(big.Int).SetString(tc.n, 10)
		exp := new(big.Int).Lsh(big.NewInt(1), uint(tc.t))
		want := new(big.Int).Exp(a, exp, n).String()
		if got != want {
			t.Fatalf("T=%d mismatch: got %s, want %s", tc.t, got, want)
		}
	}
}

func TestParsePXCookiesAndNormalizeBirthday(t *testing.T) {
	ck := ParsePXCookies("_pxvid=abc123; pxcts=def456; _px3=zzz")
	if ck["_pxvid"] != "abc123" || ck["pxcts"] != "def456" || ck["_px3"] != "zzz" {
		t.Fatalf("unexpected cookies map: %+v", ck)
	}
	ckJSON := ParsePXCookies(`{"_pxvid":"v1","pxcts":"c1"}`)
	if ckJSON["_pxvid"] != "v1" || ckJSON["pxcts"] != "c1" {
		t.Fatalf("unexpected json cookies map: %+v", ckJSON)
	}
	if got := NormalizeBirthday("1999-03-14"); got != "1999-03-14T00:00:00.000Z" {
		t.Fatalf("unexpected birthday: %q", got)
	}
}

func TestSetPXCookiesNoDuplicatesAndStripPX3(t *testing.T) {
	c := New("", map[string]string{"_pxvid": "vid1", "pxcts": "cts1", "_px3": "tok3", "_pxhd": "hd1"}, true)
	if !c.HasPXCookies() {
		t.Fatal("expected HasPXCookies=true")
	}
	apisURL, _ := url.Parse("https://apis.roblox.com/v2/captcha")
	cks := c.session.GetCookieJar().Cookies(apisURL)
	seen := map[string]int{}
	for _, ck := range cks {
		seen[ck.Name]++
	}
	if seen["_pxvid"] != 1 || seen["pxcts"] != 1 || seen["_px3"] != 1 || seen["_pxhd"] != 1 {
		t.Fatalf("expected 1 cookie per name on apis.roblox.com, got %+v", seen)
	}
	for _, host := range []string{"https://www.roblox.com/", "https://auth.roblox.com/v2/signup"} {
		hu, _ := url.Parse(host)
		if len(c.session.GetCookieJar().Cookies(hu)) != 4 {
			t.Fatalf("expected 4 PX cookies sent to %s, got %d", host, len(c.session.GetCookieJar().Cookies(hu)))
		}
	}
	c.clearPXCookies()
	cksAfter := c.session.GetCookieJar().Cookies(apisURL)
	keptHD := false
	for _, ck := range cksAfter {
		if ck.Name == "_pxhd" && ck.Value == "hd1" {
			keptHD = true
		}
		if (ck.Name == "_px3" || ck.Name == "_pxvid" || ck.Name == "pxcts") && ck.Value != "" {
			t.Fatalf("expected sensor cookie %s cleared, still present: %+v", ck.Name, ck)
		}
	}
	if !keptHD {
		t.Fatal("expected _pxhd preserved by clearPXCookies")
	}
}

func TestEnsureStickyProxyInjectsSessidKeepsPort(t *testing.T) {
	got := EnsureStickyProxy("http://user__cr.id:pass@gw.dataimpulse.com:823")
	if !strings.Contains(got, "user__cr.id__sessid-") {
		t.Fatalf("expected __sessid- injected, got %q", got)
	}
	if !strings.HasSuffix(got, "@gw.dataimpulse.com:823") {
		t.Fatalf("expected port 823 preserved (matches roblox_flow.py), got %q", got)
	}

	gotKeep := EnsureStickyProxy("http://user__cr.id__sessid-abcd:pass@gw.dataimpulse.com:823")
	if !strings.Contains(gotKeep, "__sessid-abcd") {
		t.Fatalf("expected existing sessid preserved, got %q", gotKeep)
	}
}

func TestRotateStickyProxyReplacesSessid(t *testing.T) {
	base := "http://user__cr.id__sessid-aaaa:pass@gw.dataimpulse.com:823"
	got := rotateStickyProxy(base)
	if got == base {
		t.Fatalf("expected a fresh sessid, got unchanged %q", got)
	}
	if !strings.Contains(got, "user__cr.id__sessid-") || strings.Contains(got, "sessid-aaaa") {
		t.Fatalf("expected sessid replaced, got %q", got)
	}
	if !strings.HasSuffix(got, "@gw.dataimpulse.com:823") {
		t.Fatalf("expected port preserved, got %q", got)
	}
	plain := "http://user:pass@proxy.example.com:8080"
	if rotateStickyProxy(plain) != plain {
		t.Fatalf("non-dataimpulse proxy must be unchanged")
	}
}

func TestDoRequestRetriesXSRFRotation(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("x-csrf-token", "fresh-tok-999")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":[{"code":0,"message":"XSRF token invalid"}]}`))
			return
		}
		if r.Header.Get("x-csrf-token") != "fresh-tok-999" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"redemption_token":"ok-tok"}`))
	}))
	defer srv.Close()

	c := New("", nil, false)
	c.csrf = "stale-tok"
	req, _ := fhttp.NewRequest("POST", srv.URL, strings.NewReader(`{"challenge_id":"c1"}`))
	c.applyHeaders(req, nil, true)

	resp, err := c.doRequest(req)
	if err != nil {
		t.Fatalf("doRequest: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "ok-tok") {
		t.Fatalf("expected 200 ok-tok after XSRF retry, got %d %s", resp.StatusCode, string(body))
	}
	if calls != 2 || c.csrf != "fresh-tok-999" {
		t.Fatalf("expected 2 calls and updated csrf, got calls=%d csrf=%q", calls, c.csrf)
	}
}
