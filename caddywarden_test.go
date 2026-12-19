package caddywarden_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	caddywarden "github.com/routewarden/caddy-warden"
)

func TestRouteWarden_ModuleInfo(t *testing.T) {
	rw := caddywarden.RouteWarden{}
	info := rw.CaddyModule()
	if info.ID != "http.handlers.routewarden" {
		t.Errorf("unexpected module ID: %s", info.ID)
	}
	mod := info.New()
	if _, ok := mod.(*caddywarden.RouteWarden); !ok {
		t.Fatalf("expected *RouteWarden instance from New()")
	}

	// Verify route_warden alias module registration in Caddy host
	infoSnake, err := caddy.GetModule("http.handlers.route_warden")
	if err != nil {
		t.Fatalf("expected route_warden module to be registered: %v", err)
	}
	modSnake := infoSnake.New()
	if _, ok := modSnake.(*caddywarden.RouteWardenSnakeCase); !ok {
		t.Fatalf("expected *RouteWardenSnakeCase instance from New()")
	}
}

func TestRouteWarden_Validate(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		shouldErr  bool
	}{
		{"valid default zero", 0, false},
		{"valid 403", 403, false},
		{"valid 200", 200, false},
		{"invalid low status", 99, true},
		{"invalid high status", 600, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rw := &caddywarden.RouteWarden{
				Response: &caddywarden.ResponseConfig{
					StatusCode: tc.statusCode,
				},
			}
			err := rw.Validate()
			if tc.shouldErr && err == nil {
				t.Errorf("expected error for status %d, got nil", tc.statusCode)
			}
			if !tc.shouldErr && err != nil {
				t.Errorf("unexpected error for status %d: %v", tc.statusCode, err)
			}
		})
	}

	// Also validate when rw.Response is nil
	rwNilResp := &caddywarden.RouteWarden{Response: nil}
	if err := rwNilResp.Validate(); err != nil {
		t.Errorf("unexpected error when Response is nil: %v", err)
	}

	// Validate top-level StatusCode
	rwTopInvalid := &caddywarden.RouteWarden{StatusCode: 999}
	if err := rwTopInvalid.Validate(); err == nil {
		t.Errorf("expected error for invalid top-level StatusCode 999, got nil")
	}
	rwTopValid := &caddywarden.RouteWarden{StatusCode: 403}
	if err := rwTopValid.Validate(); err != nil {
		t.Errorf("unexpected error for valid top-level StatusCode 403: %v", err)
	}
}

func TestRouteWarden_ProvisionErrors(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})

	// Invalid block pattern regex
	rwInvalidBlock := &caddywarden.RouteWarden{
		BlockPatterns: []string{"[unclosed"},
	}
	if err := rwInvalidBlock.Provision(ctx); err == nil {
		t.Error("expected error for invalid block regex, got nil")
	}

	// Invalid allow pattern regex
	rwInvalidAllow := &caddywarden.RouteWarden{
		AllowPatterns: []string{"(?P<invalid"},
	}
	if err := rwInvalidAllow.Provision(ctx); err == nil {
		t.Error("expected error for invalid allow regex, got nil")
	}

	// Invalid allowed_ips
	rwInvalidIP := &caddywarden.RouteWarden{
		AllowedIPs: []string{"not-an-ip-or-cidr"},
	}
	if err := rwInvalidIP.Provision(ctx); err == nil {
		t.Error("expected error for invalid allowed_ips, got nil")
	}

	// Invalid response config (e.g. invalid captcha template)
	rwInvalidResp := &caddywarden.RouteWarden{
		Response: &caddywarden.ResponseConfig{
			Mode: "captcha",
			Captcha: &caddywarden.CaptchaConfig{
				Template: "{{ .Unclosed",
			},
		},
	}
	if err := rwInvalidResp.Provision(ctx); err == nil {
		t.Error("expected error for invalid captcha template, got nil")
	}
}

func TestRouteWarden_ServeHTTP_Disabled(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled: false,
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	next := &testHandler{}
	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	rec := httptest.NewRecorder()

	err := rw.ServeHTTP(rec, req, next)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !next.handled {
		t.Error("expected downstream handler to be called when disabled")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200 when disabled, got %d", rec.Code)
	}
}

func TestRouteWarden_ServeHTTP_AllowPatterns(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})

	t.Run("Allowlist supersedes both default and custom block patterns", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:                    true,
			EnableDefaultPatterns:      true,
			EnableDefaultAllowPatterns: true,
			BlockPatterns:              []string{`(?i)^/api/.*$`},
			AllowPatterns: []string{
				`(?i)^/api/public/.*\.env$`,
				`(?i)^/public/.*\.txt$`,
			},
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("unexpected provision error: %v", err)
		}

		// 1. Default allow pattern: /robots.txt
		// (/robots.txt matches default block pattern for .txt, but is exempted by default allow pattern)
		nextRobots := &testHandler{}
		reqRobots := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
		recRobots := httptest.NewRecorder()
		if err := rw.ServeHTTP(recRobots, reqRobots, nextRobots); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextRobots.handled || recRobots.Code != http.StatusOK {
			t.Error("expected /robots.txt to pass through via default allowlist override")
		}

		// 2. Default allow pattern: /.well-known/acme-challenge/test
		// (/.well-known matches hidden directory block pattern, but acme-challenge is allowed)
		nextAcme := &testHandler{}
		reqAcme := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/test", nil)
		recAcme := httptest.NewRecorder()
		if err := rw.ServeHTTP(recAcme, reqAcme, nextAcme); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextAcme.handled || recAcme.Code != http.StatusOK {
			t.Error("expected /.well-known/acme-challenge to pass through via default allowlist override")
		}

		// 3. Custom allow overriding default block (.env)
		// /api/public/demo.env matches default .env block pattern, but matches custom allow pattern
		nextEnv := &testHandler{}
		reqEnv := httptest.NewRequest(http.MethodGet, "/api/public/demo.env", nil)
		recEnv := httptest.NewRecorder()
		if err := rw.ServeHTTP(recEnv, reqEnv, nextEnv); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextEnv.handled || recEnv.Code != http.StatusOK {
			t.Error("expected /api/public/demo.env to supersede blocklist and pass through")
		}

		// 4. Custom allow overriding custom block pattern (/api/.*)
		// /public/info.txt matches block pattern for .txt, but matches custom allow pattern
		nextTxt := &testHandler{}
		reqTxt := httptest.NewRequest(http.MethodGet, "/public/info.txt", nil)
		recTxt := httptest.NewRecorder()
		if err := rw.ServeHTTP(recTxt, reqTxt, nextTxt); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextTxt.handled || recTxt.Code != http.StatusOK {
			t.Error("expected /public/info.txt to supersede blocklist and pass through")
		}

		// 5. Normal blocked request (not in allowlist) should be rejected
		nextBlocked := &testHandler{}
		reqBlocked := httptest.NewRequest(http.MethodGet, "/api/private/secret.env", nil)
		recBlocked := httptest.NewRecorder()
		if err := rw.ServeHTTP(recBlocked, reqBlocked, nextBlocked); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextBlocked.handled || recBlocked.Code != http.StatusForbidden {
			t.Errorf("expected /api/private/secret.env to be blocked with 403, got %d", recBlocked.Code)
		}
	})

	t.Run("Disabling default allow patterns removes exemption", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:                    true,
			EnableDefaultPatterns:      true,
			EnableDefaultAllowPatterns: false,
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("unexpected provision error: %v", err)
		}

		// When default allow patterns are disabled, /robots.txt matches the default .txt block rule
		nextRobots := &testHandler{}
		reqRobots := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
		recRobots := httptest.NewRecorder()
		if err := rw.ServeHTTP(recRobots, reqRobots, nextRobots); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextRobots.handled || recRobots.Code != http.StatusForbidden {
			t.Errorf("expected /robots.txt to be blocked when EnableDefaultAllowPatterns is false, got %d", recRobots.Code)
		}
	})
}

func TestRouteWarden_ServeHTTP_CheckQuery(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:                    true,
		EnableDefaultPatterns:      true,
		EnableDefaultAllowPatterns: true,
		CheckQuery:                 true,
		Response: &caddywarden.ResponseConfig{
			Mode:       "json",
			StatusCode: 403,
		},
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	// Query string containing sensitive file (.env)
	next := &testHandler{}
	req := httptest.NewRequest(http.MethodGet, "/download?file=.env", nil)
	rec := httptest.NewRecorder()

	if err := rw.ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if next.handled {
		t.Error("expected request with sensitive query to be blocked")
	}
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected status 403, got %d", rec.Code)
	}

	// URL-encoded query string containing sensitive file (%2eenv)
	next2 := &testHandler{}
	req2 := httptest.NewRequest(http.MethodGet, "/view?path=%2eenv", nil)
	rec2 := httptest.NewRecorder()

	if err := rw.ServeHTTP(rec2, req2, next2); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if next2.handled {
		t.Error("expected request with URL-encoded sensitive query to be blocked")
	}
	if rec2.Code != http.StatusForbidden {
		t.Errorf("expected status 403, got %d", rec2.Code)
	}

	// Benign query string
	next3 := &testHandler{}
	req3 := httptest.NewRequest(http.MethodGet, "/search?q=gophers", nil)
	rec3 := httptest.NewRecorder()

	if err := rw.ServeHTTP(rec3, req3, next3); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !next3.handled {
		t.Error("expected request with benign query to pass downstream")
	}
	if rec3.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec3.Code)
	}
}


func TestRouteWarden_ServeHTTP_Methods(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})

	t.Run("Default inspects only GET", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("unexpected provision error: %v", err)
		}

		// GET /.env should be blocked
		next1 := &testHandler{}
		reqGet := httptest.NewRequest(http.MethodGet, "/.env", nil)
		recGet := httptest.NewRecorder()
		if err := rw.ServeHTTP(recGet, reqGet, next1); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if next1.handled || recGet.Code != http.StatusForbidden {
			t.Errorf("expected GET /.env to be blocked with 403, got handled=%v code=%d", next1.handled, recGet.Code)
		}

		// POST /.env should bypass inspection and reach downstream handler
		next2 := &testHandler{}
		reqPost := httptest.NewRequest(http.MethodPost, "/.env", nil)
		recPost := httptest.NewRecorder()
		if err := rw.ServeHTTP(recPost, reqPost, next2); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !next2.handled || recPost.Code != http.StatusOK {
			t.Errorf("expected POST /.env to pass downstream, got handled=%v code=%d", next2.handled, recPost.Code)
		}

		// PUT, DELETE, PATCH should also bypass
		for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
			next := &testHandler{}
			req := httptest.NewRequest(method, "/.env", nil)
			rec := httptest.NewRecorder()
			if err := rw.ServeHTTP(rec, req, next); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !next.handled || rec.Code != http.StatusOK {
				t.Errorf("expected %s /.env to pass downstream", method)
			}
		}
	})

	t.Run("Custom methods GET and POST", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Methods:               []string{"GET", "POST"},
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("unexpected provision error: %v", err)
		}

		for _, method := range []string{http.MethodGet, http.MethodPost} {
			next := &testHandler{}
			req := httptest.NewRequest(method, "/.env", nil)
			rec := httptest.NewRecorder()
			if err := rw.ServeHTTP(rec, req, next); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if next.handled || rec.Code != http.StatusForbidden {
				t.Errorf("expected %s /.env to be blocked with 403", method)
			}
		}

		// DELETE should bypass
		nextDel := &testHandler{}
		reqDel := httptest.NewRequest(http.MethodDelete, "/.env", nil)
		recDel := httptest.NewRecorder()
		if err := rw.ServeHTTP(recDel, reqDel, nextDel); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextDel.handled || recDel.Code != http.StatusOK {
			t.Errorf("expected DELETE /.env to pass downstream")
		}
	})

	t.Run("Case-insensitive and empty fallback", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Methods:               []string{"post", "delete"},
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("unexpected provision error: %v", err)
		}

		// POST should be blocked
		nextPost := &testHandler{}
		reqPost := httptest.NewRequest(http.MethodPost, "/.env", nil)
		recPost := httptest.NewRecorder()
		if err := rw.ServeHTTP(recPost, reqPost, nextPost); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextPost.handled || recPost.Code != http.StatusForbidden {
			t.Errorf("expected POST /.env to be blocked with 403")
		}

		// GET should bypass
		nextGet := &testHandler{}
		reqGet := httptest.NewRequest(http.MethodGet, "/.env", nil)
		recGet := httptest.NewRecorder()
		if err := rw.ServeHTTP(recGet, reqGet, nextGet); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextGet.handled || recGet.Code != http.StatusOK {
			t.Errorf("expected GET /.env to pass downstream")
		}
	})
}

func TestRouteWarden_CheckQuery_EdgeCases(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		CheckQuery:            true,
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	t.Run("Multi-value query parameter with sensitive value", func(t *testing.T) {
		next := &testHandler{}
		req := httptest.NewRequest(http.MethodGet, "/search?file=report&file=backup.sql", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if next.handled || rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 for query containing backup.sql, got %d", rec.Code)
		}
	})

	t.Run("Malformed percent-encoding in query", func(t *testing.T) {
		next := &testHandler{}
		req := httptest.NewRequest(http.MethodGet, "/search?file=%ZZ/.env", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if next.handled || rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 for malformed encoding containing .env, got %d", rec.Code)
		}
	})

	t.Run("Benign query string does not trigger block", func(t *testing.T) {
		next := &testHandler{}
		req := httptest.NewRequest(http.MethodGet, "/search?page=1&limit=20&sort=name", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !next.handled || rec.Code != http.StatusOK {
			t.Errorf("expected 200 for benign query, got %d", rec.Code)
		}
	})

	t.Run("Empty query string with checkQuery enabled", func(t *testing.T) {
		next := &testHandler{}
		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !next.handled || rec.Code != http.StatusOK {
			t.Errorf("expected 200 for no query string, got %d", rec.Code)
		}
	})

	t.Run("Query parameter key matches sensitive pattern", func(t *testing.T) {
		next := &testHandler{}
		req := httptest.NewRequest(http.MethodGet, "/search?foo=bar&.env=1", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if next.handled || rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 when query key is .env, got %d", rec.Code)
		}
	})

	t.Run("Query parameter value with path traversal", func(t *testing.T) {
		next := &testHandler{}
		req := httptest.NewRequest(http.MethodGet, "/search?file=/images/../.env", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if next.handled || rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 when query value normalizes to .env, got %d", rec.Code)
		}
	})
}

func TestRouteWarden_Methods_WithCheckQuery(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		CheckQuery:            true,
		Methods:               []string{"GET", "POST"},
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	t.Run("POST with sensitive query is blocked when POST in methods", func(t *testing.T) {
		next := &testHandler{}
		req := httptest.NewRequest(http.MethodPost, "/submit?file=.env", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if next.handled || rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 for POST with sensitive query, got %d", rec.Code)
		}
	})

	t.Run("DELETE with sensitive query bypasses when DELETE not in methods", func(t *testing.T) {
		next := &testHandler{}
		req := httptest.NewRequest(http.MethodDelete, "/submit?file=.env", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !next.handled || rec.Code != http.StatusOK {
			t.Errorf("expected 200 for DELETE bypassing inspection, got %d", rec.Code)
		}
	})
}

func TestRouteWarden_Methods_WhitespacePadded(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		Methods:               []string{"  get  ", "  post  "},
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	// GET should be inspected and blocked
	nextGet := &testHandler{}
	reqGet := httptest.NewRequest(http.MethodGet, "/.env", nil)
	recGet := httptest.NewRecorder()
	if err := rw.ServeHTTP(recGet, reqGet, nextGet); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if nextGet.handled || recGet.Code != http.StatusForbidden {
		t.Errorf("expected trimmed ' get ' to match GET and block /.env, got %d", recGet.Code)
	}

	// POST should be inspected and blocked
	nextPost := &testHandler{}
	reqPost := httptest.NewRequest(http.MethodPost, "/.env", nil)
	recPost := httptest.NewRecorder()
	if err := rw.ServeHTTP(recPost, reqPost, nextPost); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if nextPost.handled || recPost.Code != http.StatusForbidden {
		t.Errorf("expected trimmed ' post ' to match POST and block /.env, got %d", recPost.Code)
	}

	// PUT should bypass
	nextPut := &testHandler{}
	reqPut := httptest.NewRequest(http.MethodPut, "/.env", nil)
	recPut := httptest.NewRecorder()
	if err := rw.ServeHTTP(recPut, reqPut, nextPut); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !nextPut.handled || recPut.Code != http.StatusOK {
		t.Errorf("expected PUT to bypass, got %d", recPut.Code)
	}
}

func TestRouteWarden_Methods_WhitespaceOnly_FallsBackToGET(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		Methods:               []string{"", "   ", "  "},
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	// Should fall back to GET as all entries are whitespace-only
	nextGet := &testHandler{}
	reqGet := httptest.NewRequest(http.MethodGet, "/.env", nil)
	recGet := httptest.NewRecorder()
	if err := rw.ServeHTTP(recGet, reqGet, nextGet); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if nextGet.handled || recGet.Code != http.StatusForbidden {
		t.Errorf("expected whitespace-only methods to default to GET and block /.env, got %d", recGet.Code)
	}

	nextPost := &testHandler{}
	reqPost := httptest.NewRequest(http.MethodPost, "/.env", nil)
	recPost := httptest.NewRecorder()
	if err := rw.ServeHTTP(recPost, reqPost, nextPost); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !nextPost.handled || recPost.Code != http.StatusOK {
		t.Errorf("expected POST to bypass when defaulted to GET-only, got %d", recPost.Code)
	}
}

func TestRouteWarden_EmptyPatternStrings(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: false,
		BlockPatterns:          []string{"", "   ", `(?i)^/secret$`, ""},
		AllowPatterns:         []string{"", "  ", `(?i)^/secret/allowed$`, ""},
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	// /secret should be blocked
	next1 := &testHandler{}
	req1 := httptest.NewRequest(http.MethodGet, "/secret", nil)
	rec1 := httptest.NewRecorder()
	if err := rw.ServeHTTP(rec1, req1, next1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if next1.handled || rec1.Code != http.StatusForbidden {
		t.Errorf("expected /secret to be blocked, got %d", rec1.Code)
	}

	// /secret/allowed should pass
	nextAllowed := &testHandler{}
	reqAllowed := httptest.NewRequest(http.MethodGet, "/secret/allowed", nil)
	recAllowed := httptest.NewRecorder()
	if err := rw.ServeHTTP(recAllowed, reqAllowed, nextAllowed); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !nextAllowed.handled || recAllowed.Code != http.StatusOK {
		t.Errorf("expected /secret/allowed to pass, got %d", recAllowed.Code)
	}

	// /normal should pass
	next2 := &testHandler{}
	req2 := httptest.NewRequest(http.MethodGet, "/normal", nil)
	rec2 := httptest.NewRecorder()
	if err := rw.ServeHTTP(rec2, req2, next2); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !next2.handled || rec2.Code != http.StatusOK {
		t.Errorf("expected /normal to pass, got %d", rec2.Code)
	}
}

func TestRouteWarden_DebugLogs(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	rw := &caddywarden.RouteWarden{
		Enabled:                    true,
		EnableDefaultPatterns:      true,
		EnableDefaultAllowPatterns: true,
		CheckQuery:                 true,
		Debug:                      true,
		AllowedIPs:                 []string{"192.168.1.100"},
		AllowPatterns:              []string{`(?i)^/safe/endpoint$`},
		Methods:                    []string{"GET"},
	}

	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	// 1. Method not inspected
	reqPost := httptest.NewRequest(http.MethodPost, "/.env", nil)
	recPost := httptest.NewRecorder()
	if err := rw.ServeHTTP(recPost, reqPost, &testHandler{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 2. IP whitelisted
	reqIP := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqIP.RemoteAddr = "192.168.1.100:4321"
	recIP := httptest.NewRecorder()
	if err := rw.ServeHTTP(recIP, reqIP, &testHandler{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 3. Path allowed by pattern
	reqAllow := httptest.NewRequest(http.MethodGet, "/safe/endpoint", nil)
	recAllow := httptest.NewRecorder()
	if err := rw.ServeHTTP(recAllow, reqAllow, &testHandler{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 4. Query string inspected
	reqQuery := httptest.NewRequest(http.MethodGet, "/search?file=.env", nil)
	recQuery := httptest.NewRecorder()
	if err := rw.ServeHTTP(recQuery, reqQuery, &testHandler{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 5. Normal request passed inspection
	reqPass := httptest.NewRequest(http.MethodGet, "/about", nil)
	recPass := httptest.NewRecorder()
	if err := rw.ServeHTTP(recPass, reqPass, &testHandler{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRouteWarden_SecurityLog(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		SecurityLog:           true,
		Response: &caddywarden.ResponseConfig{
			Mode:       "json",
			StatusCode: http.StatusForbidden,
		},
	}

	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	// 1. Path block with SecurityLog enabled
	reqPath := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqPath.Header.Set("User-Agent", "CrowdSecTestAgent/1.0")
	recPath := httptest.NewRecorder()

	if err := rw.ServeHTTP(recPath, reqPath, &testHandler{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if recPath.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", recPath.Code)
	}

	// 2. Query block with SecurityLog enabled
	rwQuery := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		CheckQuery:            true,
		SecurityLog:           true,
		Response: &caddywarden.ResponseConfig{
			Mode:       "text",
			StatusCode: http.StatusForbidden,
		},
	}
	if err := rwQuery.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	reqQuery := httptest.NewRequest(http.MethodGet, "/download?file=.env", nil)
	reqQuery.Header.Set("User-Agent", "CrowdSecTestAgent/1.0")
	recQuery := httptest.NewRecorder()

	if err := rwQuery.ServeHTTP(recQuery, reqQuery, &testHandler{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if recQuery.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", recQuery.Code)
	}

	// 3. SilentDrop mode with SecurityLog enabled
	rwDrop := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		SecurityLog:           true,
		Response: &caddywarden.ResponseConfig{
			Mode: "silentDrop",
		},
	}
	if err := rwDrop.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	reqDrop := httptest.NewRequest(http.MethodGet, "/.env", nil)
	recDrop := httptest.NewRecorder()
	if err := rwDrop.ServeHTTP(recDrop, reqDrop, &testHandler{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 4. SecurityLog disabled - should not panic or fail
	rwDisabled := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		SecurityLog:           false,
	}
	if err := rwDisabled.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}
	recDisabled := httptest.NewRecorder()
	if err := rwDisabled.ServeHTTP(recDisabled, reqPath, &testHandler{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRouteWarden_LiveSamplesParitySuite(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	t.Run("Section 1: Core Inspection & Built-in Patterns (:8080)", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:                    true,
			EnableDefaultPatterns:      true,
			EnableDefaultAllowPatterns: true,
			Methods:                    []string{"GET", "POST"},
			Response: &caddywarden.ResponseConfig{
				Mode:       "json",
				StatusCode: 403,
				Headers: map[string]string{
					"X-RouteWarden-Protection": "Active",
				},
				Body: `{"error":"Access Denied","security":"routewarden"}`,
			},
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}

		// Benign request reaches upstream
		next := &testHandler{}
		req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !next.handled || rec.Code != http.StatusOK {
			t.Errorf("expected 200 OK from upstream for /index.html, got %d", rec.Code)
		}

		// Built-in sensitive files
		builtins := []string{
			"/.env",
			"/.git/config",
			"/backup/production.sql",
			"/actuator/env",
		}
		for _, target := range builtins {
			nextTarget := &testHandler{}
			reqTarget := httptest.NewRequest(http.MethodGet, target, nil)
			recTarget := httptest.NewRecorder()
			if err := rw.ServeHTTP(recTarget, reqTarget, nextTarget); err != nil {
				t.Fatalf("unexpected error for %s: %v", target, err)
			}
			if nextTarget.handled || recTarget.Code != http.StatusForbidden {
				t.Errorf("expected 403 for %s, got %d", target, recTarget.Code)
			}
			if recTarget.Header().Get("X-RouteWarden-Protection") != "Active" {
				t.Errorf("expected X-RouteWarden-Protection header for %s, got %s", target, recTarget.Header().Get("X-RouteWarden-Protection"))
			}
			if !strings.Contains(recTarget.Body.String(), "Access Denied") {
				t.Errorf("expected 'Access Denied' in body for %s, got %s", target, recTarget.Body.String())
			}
		}
	})

	t.Run("Section 2: Anti-Evasion Normalization & Query Inspection (:8080)", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:                    true,
			EnableDefaultPatterns:      true,
			EnableDefaultAllowPatterns: true,
			CheckQuery:                 true,
			Methods:                    []string{"GET"},
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}

		// Double percent-encoded traversal
		next := &testHandler{}
		req := httptest.NewRequest(http.MethodGet, "/%252e%252e/.env", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if next.handled || rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 for double percent-encoded traversal, got %d", rec.Code)
		}

		// Semicolon matrix parameter evasion
		nextMatrix := &testHandler{}
		reqMatrix := httptest.NewRequest(http.MethodGet, "/;.env", nil)
		recMatrix := httptest.NewRecorder()
		if err := rw.ServeHTTP(recMatrix, reqMatrix, nextMatrix); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextMatrix.handled || recMatrix.Code != http.StatusForbidden {
			t.Errorf("expected 403 for /;.env, got %d", recMatrix.Code)
		}

		// Query string inspection
		nextQuery := &testHandler{}
		reqQuery := httptest.NewRequest(http.MethodGet, "/search?file=.env", nil)
		recQuery := httptest.NewRecorder()
		if err := rw.ServeHTTP(recQuery, reqQuery, nextQuery); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextQuery.handled || recQuery.Code != http.StatusForbidden {
			t.Errorf("expected 403 for ?file=.env, got %d", recQuery.Code)
		}

		// Encoded query parameter inspection
		nextEncQuery := &testHandler{}
		reqEncQuery := httptest.NewRequest(http.MethodGet, "/download?q=%2e%65%6e%76", nil)
		recEncQuery := httptest.NewRecorder()
		if err := rw.ServeHTTP(recEncQuery, reqEncQuery, nextEncQuery); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextEncQuery.handled || recEncQuery.Code != http.StatusForbidden {
			t.Errorf("expected 403 for ?q=%%2e%%65%%6e%%76, got %d", recEncQuery.Code)
		}
	})

	t.Run("Section 3: Pattern Allowlist & IP Whitelist Flags (:8080)", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:                    true,
			EnableDefaultPatterns:      true,
			EnableDefaultAllowPatterns: true,
			BlockPatterns:               []string{`(?i)^/admin/secret.*$`},
			AllowPatterns:              []string{`(?i)^/api/healthz$`},
			AllowedIPs:                 []string{"192.168.100.50", "10.99.0.0/16"},
			Methods:                    []string{"GET"},
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}

		// Default allowlist exemption: /robots.txt
		nextRobots := &testHandler{}
		reqRobots := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
		recRobots := httptest.NewRecorder()
		if err := rw.ServeHTTP(recRobots, reqRobots, nextRobots); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextRobots.handled || recRobots.Code != http.StatusOK {
			t.Errorf("expected 200 for /robots.txt, got %d", recRobots.Code)
		}

		// Custom allow pattern: /api/healthz
		nextHealth := &testHandler{}
		reqHealth := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
		recHealth := httptest.NewRecorder()
		if err := rw.ServeHTTP(recHealth, reqHealth, nextHealth); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextHealth.handled || recHealth.Code != http.StatusOK {
			t.Errorf("expected 200 for /api/healthz, got %d", recHealth.Code)
		}

		// Custom block_patterns: /admin/secret-keys
		nextAdmin := &testHandler{}
		reqAdmin := httptest.NewRequest(http.MethodGet, "/admin/secret-keys", nil)
		recAdmin := httptest.NewRecorder()
		if err := rw.ServeHTTP(recAdmin, reqAdmin, nextAdmin); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextAdmin.handled || recAdmin.Code != http.StatusForbidden {
			t.Errorf("expected 403 for /admin/secret-keys, got %d", recAdmin.Code)
		}

		// Whitelisted IP bypass (192.168.100.50)
		nextIPAllowed := &testHandler{}
		reqIPAllowed := httptest.NewRequest(http.MethodGet, "/.env", nil)
		reqIPAllowed.Header.Set("X-Forwarded-For", "192.168.100.50")
		recIPAllowed := httptest.NewRecorder()
		if err := rw.ServeHTTP(recIPAllowed, reqIPAllowed, nextIPAllowed); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextIPAllowed.handled || recIPAllowed.Code != http.StatusOK {
			t.Errorf("expected 200 for whitelisted IP bypassing /.env, got %d", recIPAllowed.Code)
		}

		// Non-whitelisted IP blocked (8.8.8.8)
		nextIPBlocked := &testHandler{}
		reqIPBlocked := httptest.NewRequest(http.MethodGet, "/.env", nil)
		reqIPBlocked.Header.Set("X-Forwarded-For", "8.8.8.8")
		recIPBlocked := httptest.NewRecorder()
		if err := rw.ServeHTTP(recIPBlocked, reqIPBlocked, nextIPBlocked); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextIPBlocked.handled || recIPBlocked.Code != http.StatusForbidden {
			t.Errorf("expected 403 for non-whitelisted IP, got %d", recIPBlocked.Code)
		}
	})

	t.Run("Section 4: All Response Modes (:8081 - :8091)", func(t *testing.T) {
		// Port 8081: HTML mode
		rwHTML := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Response: &caddywarden.ResponseConfig{
				Mode:       "html",
				StatusCode: 403,
				Headers:    map[string]string{"X-RouteWarden-Mode": "html"},
				Body:       "<html><body><h1>Access Denied by RouteWarden</h1></body></html>",
			},
		}
		if err := rwHTML.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		recHTML := httptest.NewRecorder()
		_ = rwHTML.ServeHTTP(recHTML, httptest.NewRequest(http.MethodGet, "/.env", nil), &testHandler{})
		if recHTML.Code != 403 || !strings.Contains(recHTML.Body.String(), "<h1>Access Denied by RouteWarden</h1>") || !strings.Contains(recHTML.Header().Get("Content-Type"), "text/html") {
			t.Errorf("unexpected HTML response: %d, %s, %s", recHTML.Code, recHTML.Header().Get("Content-Type"), recHTML.Body.String())
		}

		// Port 8082: Text mode
		rwText := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Response: &caddywarden.ResponseConfig{
				Mode:       "text",
				StatusCode: 403,
				Headers:    map[string]string{"X-RouteWarden-Mode": "text"},
				Body:       "Access Forbidden: RouteWarden Text Mode",
			},
		}
		if err := rwText.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		recText := httptest.NewRecorder()
		_ = rwText.ServeHTTP(recText, httptest.NewRequest(http.MethodGet, "/.env", nil), &testHandler{})
		if recText.Code != 403 || !strings.Contains(recText.Body.String(), "Access Forbidden: RouteWarden Text Mode") || !strings.Contains(recText.Header().Get("Content-Type"), "text/plain") {
			t.Errorf("unexpected Text response: %d, %s, %s", recText.Code, recText.Header().Get("Content-Type"), recText.Body.String())
		}

		// Port 8083: XML mode
		rwXML := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Response: &caddywarden.ResponseConfig{
				Mode:       "xml",
				StatusCode: 403,
				Headers:    map[string]string{"X-RouteWarden-Mode": "xml"},
			},
		}
		if err := rwXML.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		recXML := httptest.NewRecorder()
		_ = rwXML.ServeHTTP(recXML, httptest.NewRequest(http.MethodGet, "/.env", nil), &testHandler{})
		if recXML.Code != 403 || !strings.Contains(recXML.Body.String(), "<Error>") || !strings.Contains(recXML.Header().Get("Content-Type"), "application/xml") {
			t.Errorf("unexpected XML response: %d, %s, %s", recXML.Code, recXML.Header().Get("Content-Type"), recXML.Body.String())
		}

		// Port 8084: Captcha mode (turnstile)
		rwCaptcha := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Response: &caddywarden.ResponseConfig{
				Mode:       "captcha",
				StatusCode: 403,
				Captcha: &caddywarden.CaptchaConfig{
					Provider: "turnstile",
					SiteKey:  "0x4AAAAAAtestkey",
					Title:    "Security Verification Challenge",
				},
			},
		}
		if err := rwCaptcha.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		recCaptcha := httptest.NewRecorder()
		_ = rwCaptcha.ServeHTTP(recCaptcha, httptest.NewRequest(http.MethodGet, "/.env", nil), &testHandler{})
		if recCaptcha.Code != 403 || !strings.Contains(recCaptcha.Body.String(), "cf-turnstile") || !strings.Contains(recCaptcha.Body.String(), "0x4AAAAAAtestkey") {
			t.Errorf("unexpected Captcha response: %d, %s", recCaptcha.Code, recCaptcha.Body.String())
		}

		// Port 8085: Redirect mode
		rwRedirect := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Response: &caddywarden.ResponseConfig{
				Mode:        "redirect",
				StatusCode:  302,
				RedirectURL: "https://honeypot.local/sinkhole",
			},
		}
		if err := rwRedirect.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		recRedirect := httptest.NewRecorder()
		_ = rwRedirect.ServeHTTP(recRedirect, httptest.NewRequest(http.MethodGet, "/.env", nil), &testHandler{})
		if recRedirect.Code != 302 || recRedirect.Header().Get("Location") != "https://honeypot.local/sinkhole" {
			t.Errorf("unexpected Redirect response: %d, Location: %s", recRedirect.Code, recRedirect.Header().Get("Location"))
		}

		// Port 8086: RateLimitChallenge mode
		rwRate := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Response: &caddywarden.ResponseConfig{
				Mode:              "rateLimitChallenge",
				StatusCode:        429,
				RetryAfterSeconds: 180,
			},
		}
		if err := rwRate.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		recRate := httptest.NewRecorder()
		_ = rwRate.ServeHTTP(recRate, httptest.NewRequest(http.MethodGet, "/.env", nil), &testHandler{})
		if recRate.Code != 429 || recRate.Header().Get("Retry-After") != "180" || !strings.Contains(recRate.Body.String(), "Too Many Requests") {
			t.Errorf("unexpected RateLimit response: %d, Retry-After: %s, Body: %s", recRate.Code, recRate.Header().Get("Retry-After"), recRate.Body.String())
		}

		// Port 8087: FakeSuccess / Decoy mode
		rwFake := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Response: &caddywarden.ResponseConfig{
				Mode: "fakeSuccess",
			},
		}
		if err := rwFake.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		recFake := httptest.NewRecorder()
		_ = rwFake.ServeHTTP(recFake, httptest.NewRequest(http.MethodGet, "/.env", nil), &testHandler{})
		if recFake.Code != 200 || !strings.Contains(recFake.Body.String(), "APP_NAME=Laravel") || !strings.Contains(recFake.Body.String(), "DB_PASSWORD=") {
			t.Errorf("unexpected FakeSuccess response: %d, Body: %s", recFake.Code, recFake.Body.String())
		}

		// Port 8088: GzipBomb mode
		rwBomb := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Response: &caddywarden.ResponseConfig{
				Mode:        "gzipBomb",
				StatusCode:  200,
				GzipBombMB:  1,
			},
		}
		if err := rwBomb.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		recBomb := httptest.NewRecorder()
		_ = rwBomb.ServeHTTP(recBomb, httptest.NewRequest(http.MethodGet, "/.env", nil), &testHandler{})
		if recBomb.Header().Get("Content-Encoding") != "gzip" {
			t.Errorf("expected gzip Content-Encoding, got %s", recBomb.Header().Get("Content-Encoding"))
		}

		// Port 8089: SilentDrop mode
		rwDrop := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Response: &caddywarden.ResponseConfig{
				Mode: "silentDrop",
			},
		}
		if err := rwDrop.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		recDrop := httptest.NewRecorder()
		_ = rwDrop.ServeHTTP(recDrop, httptest.NewRequest(http.MethodGet, "/.env", nil), &testHandler{})
		// Bug fix: when hijacking is unavailable (recorder doesn't implement Hijacker),
		// silentDrop falls back to 200 OK with empty body instead of leaking block status.
		if recDrop.Code != http.StatusOK {
			t.Errorf("expected 200 status fallback for SilentDrop in test recorder, got %d", recDrop.Code)
		}

		// Port 8090: InfiniteStream mode
		rwStream := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Response: &caddywarden.ResponseConfig{
				Mode:         "infiniteStream",
				StatusCode:   200,
				StreamSizeMB: 1,
			},
		}
		if err := rwStream.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		recStream := httptest.NewRecorder()
		_ = rwStream.ServeHTTP(recStream, httptest.NewRequest(http.MethodGet, "/.env", nil), &testHandler{})
		if recStream.Code != 200 || recStream.Body.Len() == 0 {
			t.Errorf("expected non-empty stream with 200, got code %d and len %d", recStream.Code, recStream.Body.Len())
		}
	})

	t.Run("Section 5: Operational Flags: disable & methods (:8092, :8093)", func(t *testing.T) {
		// Port 8092: disable flag
		rwDisabled := &caddywarden.RouteWarden{
			Enabled:               false,
			EnableDefaultPatterns: true,
		}
		if err := rwDisabled.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}
		nextDisabled := &testHandler{}
		reqDisabled := httptest.NewRequest(http.MethodGet, "/.env", nil)
		recDisabled := httptest.NewRecorder()
		if err := rwDisabled.ServeHTTP(recDisabled, reqDisabled, nextDisabled); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextDisabled.handled || recDisabled.Code != http.StatusOK {
			t.Errorf("expected disabled RouteWarden to bypass to upstream with 200, got %d", recDisabled.Code)
		}

		// Port 8093: methods filter (inspects only POST & DELETE)
		rwMethods := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			Methods:               []string{"POST", "DELETE"},
			Response: &caddywarden.ResponseConfig{
				Mode:       "json",
				StatusCode: 403,
			},
		}
		if err := rwMethods.Provision(ctx); err != nil {
			t.Fatalf("provision error: %v", err)
		}

		// GET should bypass
		nextGet := &testHandler{}
		reqGet := httptest.NewRequest(http.MethodGet, "/.env", nil)
		recGet := httptest.NewRecorder()
		if err := rwMethods.ServeHTTP(recGet, reqGet, nextGet); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextGet.handled || recGet.Code != http.StatusOK {
			t.Errorf("expected GET to bypass methods filter with 200, got %d", recGet.Code)
		}

		// POST should be inspected and blocked
		nextPost := &testHandler{}
		reqPost := httptest.NewRequest(http.MethodPost, "/.env", nil)
		recPost := httptest.NewRecorder()
		if err := rwMethods.ServeHTTP(recPost, reqPost, nextPost); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextPost.handled || recPost.Code != http.StatusForbidden {
			t.Errorf("expected POST to be blocked with 403, got %d", recPost.Code)
		}

		// DELETE should be inspected and blocked
		nextDelete := &testHandler{}
		reqDelete := httptest.NewRequest(http.MethodDelete, "/.env", nil)
		recDelete := httptest.NewRecorder()
		if err := rwMethods.ServeHTTP(recDelete, reqDelete, nextDelete); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextDelete.handled || recDelete.Code != http.StatusForbidden {
			t.Errorf("expected DELETE to be blocked with 403, got %d", recDelete.Code)
		}
	})

	t.Run("Expanded default block patterns (keys, container, wp-config, ds_store)", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("unexpected provision error: %v", err)
		}

		paths := []string{
			"/server.key",
			"/cert.pem",
			"/Dockerfile",
			"/docker-compose.yml",
			"/.DS_Store",
			"/wp-config.php",
			"/wp-config.php::$DATA",
			"/settings.py.",
			"/server.key%20",
			"/database.sqlite3::$data",
			"/sub./.env",
		}

		for _, p := range paths {
			next := &testHandler{}
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			if err := rw.ServeHTTP(rec, req, next); err != nil {
				t.Fatalf("unexpected error on %s: %v", p, err)
			}
			if next.handled || rec.Code != http.StatusForbidden {
				t.Errorf("expected %s to be blocked by default patterns, got code %d", p, rec.Code)
			}
		}
	})

	t.Run("CheckHeaders inspection", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: true,
			CheckHeaders:          []string{"X-Forwarded-Uri", "X-Rewrite-URL"},
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("unexpected provision error: %v", err)
		}

		// Benign header passes
		nextClean := &testHandler{}
		reqClean := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		reqClean.Header.Set("X-Forwarded-Uri", "/dashboard")
		recClean := httptest.NewRecorder()
		if err := rw.ServeHTTP(recClean, reqClean, nextClean); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextClean.handled || recClean.Code != http.StatusOK {
			t.Errorf("expected 200 for benign header, got %d", recClean.Code)
		}

		// Smuggled .env in X-Forwarded-Uri gets blocked
		nextSmuggled := &testHandler{}
		reqSmuggled := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		reqSmuggled.Header.Set("X-Forwarded-Uri", "/.env")
		recSmuggled := httptest.NewRecorder()
		if err := rw.ServeHTTP(recSmuggled, reqSmuggled, nextSmuggled); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextSmuggled.handled || recSmuggled.Code != http.StatusForbidden {
			t.Errorf("expected 403 for smuggled .env in header, got %d", recSmuggled.Code)
		}
	})

	t.Run("CheckBody and CheckBodyPatterns inspection for Vaultwarden Send security", func(t *testing.T) {
		rw := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: false,
			Methods:               []string{"POST"},
			CheckBody:             true,
			CheckBodyPatterns:     []string{"(?i)grant_type=password"},
		}
		if err := rw.Provision(ctx); err != nil {
			t.Fatalf("unexpected provision error: %v", err)
		}

		// 1. Vault user login with grant_type=password is BLOCKED
		bodyLogin := strings.NewReader("grant_type=password&username=admin%40example.com&password=secretpassword")
		nextLogin := &testHandler{}
		reqLogin := httptest.NewRequest(http.MethodPost, "/identity/connect/token", bodyLogin)
		reqLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		recLogin := httptest.NewRecorder()
		if err := rw.ServeHTTP(recLogin, reqLogin, nextLogin); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextLogin.handled || recLogin.Code != http.StatusForbidden {
			t.Errorf("expected 403 for grant_type=password login attempt, got %d (handled=%v)", recLogin.Code, nextLogin.handled)
		}

		// 2. Bitwarden Send password access with grant_type=send_access is ALLOWED
		bodySend := strings.NewReader("grant_type=send_access&send_id=3a17e08f-bf2a-4310&password=sendpassword")
		nextSend := &testHandler{}
		reqSend := httptest.NewRequest(http.MethodPost, "/identity/connect/token", bodySend)
		reqSend.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		recSend := httptest.NewRecorder()
		if err := rw.ServeHTTP(recSend, reqSend, nextSend); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !nextSend.handled || recSend.Code != http.StatusOK {
			t.Errorf("expected 200 pass for grant_type=send_access, got %d", recSend.Code)
		}

		// 3. Verify downstream handler can still read req.Body
		var downstreamReadBytes []byte
		downstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("downstream read error: %v", err)
			}
			downstreamReadBytes = b
			w.WriteHeader(http.StatusOK)
		})
		bodyPayload := "grant_type=send_access&sample=123"
		reqDownstream := httptest.NewRequest(http.MethodPost, "/identity/connect/token", strings.NewReader(bodyPayload))
		recDownstream := httptest.NewRecorder()
		caddyHandler := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			downstreamHandler.ServeHTTP(w, r)
			return nil
		})
		if err := rw.ServeHTTP(recDownstream, reqDownstream, caddyHandler); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(downstreamReadBytes) != bodyPayload {
			t.Errorf("downstream received %q, expected %q", string(downstreamReadBytes), bodyPayload)
		}

		// 4. Verify closing req.Body invokes underlying closer
		closed := false
		customClose := &testCloser{Reader: strings.NewReader(bodyPayload), onClose: func() { closed = true }}
		reqCloser := httptest.NewRequest(http.MethodPost, "/test", customClose)
		recCloser := httptest.NewRecorder()
		_ = rw.ServeHTTP(recCloser, reqCloser, caddyHandler)
		_ = reqCloser.Body.Close()
		if !closed {
			t.Errorf("expected underlying request body closer to be called")
		}

		// 5. Form parameter extraction matching end-anchored pattern
		rwForm := &caddywarden.RouteWarden{
			Enabled:               true,
			EnableDefaultPatterns: false,
			Methods:               []string{"POST"},
			CheckBody:             true,
			BlockPatterns:         []string{`(?i)\.key$`},
		}
		if err := rwForm.Provision(ctx); err != nil {
			t.Fatalf("unexpected provision error: %v", err)
		}
		reqForm := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("other=1&cert=server.key&final=ok"))
		recForm := httptest.NewRecorder()
		nextForm := &testHandler{}
		if err := rwForm.ServeHTTP(recForm, reqForm, nextForm); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextForm.handled || recForm.Code != http.StatusForbidden {
			t.Errorf("expected 403 for form param server.key, got %d", recForm.Code)
		}

		// 6. JSON payload extraction matching end-anchored pattern
		reqJSON := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(`{"config": {"private_key": "id_rsa.key"}, "status": "active"}`))
		recJSON := httptest.NewRecorder()
		nextJSON := &testHandler{}
		if err := rwForm.ServeHTTP(recJSON, reqJSON, nextJSON); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextJSON.handled || recJSON.Code != http.StatusForbidden {
			t.Errorf("expected 403 for JSON nested string id_rsa.key, got %d", recJSON.Code)
		}

		// 7. JSON array extraction matching end-anchored pattern
		reqJSONArr := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(`{"files": ["readme.txt", "secret.key"]}`))
		recJSONArr := httptest.NewRecorder()
		nextJSONArr := &testHandler{}
		if err := rwForm.ServeHTTP(recJSONArr, reqJSONArr, nextJSONArr); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nextJSONArr.handled || recJSONArr.Code != http.StatusForbidden {
			t.Errorf("expected 403 for JSON array element secret.key, got %d", recJSONArr.Code)
		}
	})
}

type testCloser struct {
	io.Reader
	onClose func()
}

func (tc *testCloser) Close() error {
	if tc.onClose != nil {
		tc.onClose()
	}
	return nil
}

// ── Additional Comprehensive Test Cases ─────────────────────────────────────────

func TestRouteWarden_ServeHTTP_IPv6Allowlist(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		AllowedIPs: []string{
			"2001:db8::1",
			"fe80::cafe/64",
		},
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	tests := []struct {
		name        string
		remoteAddr  string
		path        string
		wantHandled bool
		wantCode    int
	}{
		{
			name:        "Exact IPv6 allowed to access .env",
			remoteAddr:  "[2001:db8::1]:12345",
			path:        "/.env",
			wantHandled: true,
			wantCode:    http.StatusOK,
		},
		{
			name:        "IPv6 subnet allowed to access .env",
			remoteAddr:  "[fe80::cafe:1]:12345",
			path:        "/.env",
			wantHandled: true,
			wantCode:    http.StatusOK,
		},
		{
			name:        "Unlisted IPv6 blocked from accessing .env",
			remoteAddr:  "[2001:db8::2]:12345",
			path:        "/.env",
			wantHandled: false,
			wantCode:    http.StatusForbidden,
		},
		{
			name:        "IPv6 with zone index stripped matches allowlist",
			remoteAddr:  "[fe80::cafe%eth0]:12345",
			path:        "/.env",
			wantHandled: true,
			wantCode:    http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			next := &testHandler{}
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = tc.remoteAddr
			rec := httptest.NewRecorder()

			if err := rw.ServeHTTP(rec, req, next); err != nil {
				t.Fatalf("unexpected ServeHTTP error: %v", err)
			}
			if next.handled != tc.wantHandled {
				t.Errorf("expected next.handled=%v, got %v", tc.wantHandled, next.handled)
			}
			if rec.Code != tc.wantCode {
				t.Errorf("expected code %d, got %d", tc.wantCode, rec.Code)
			}
		})
	}
}

func TestRouteWarden_ServeHTTP_CheckHeaders_SecurityVectors(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: false,
		CheckHeaders:          []string{"X-Custom-Header", "User-Agent"},
		BlockPatterns:         []string{`(?i)(union.*select|drop.*table|<script)`},
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	tests := []struct {
		name        string
		header      string
		value       string
		wantHandled bool
		wantCode    int
	}{
		{
			name:        "SQL injection in header",
			header:      "X-Custom-Header",
			value:       "'; UNION SELECT * FROM users; --",
			wantHandled: false,
			wantCode:    http.StatusForbidden,
		},
		{
			name:        "XSS in header",
			header:      "X-Custom-Header",
			value:       "<script>alert(1)</script>",
			wantHandled: false,
			wantCode:    http.StatusForbidden,
		},
		{
			name:        "Drop table in User-Agent",
			header:      "User-Agent",
			value:       "Mozilla DROP TABLE users",
			wantHandled: false,
			wantCode:    http.StatusForbidden,
		},
		{
			name:        "Clean header passes",
			header:      "X-Custom-Header",
			value:       "safe-value-123",
			wantHandled: true,
			wantCode:    http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			next := &testHandler{}
			req := httptest.NewRequest(http.MethodGet, "/api", nil)
			req.Header.Set(tc.header, tc.value)
			rec := httptest.NewRecorder()

			if err := rw.ServeHTTP(rec, req, next); err != nil {
				t.Fatalf("unexpected ServeHTTP error: %v", err)
			}
			if next.handled != tc.wantHandled {
				t.Errorf("expected next.handled=%v, got %v", tc.wantHandled, next.handled)
			}
			if rec.Code != tc.wantCode {
				t.Errorf("expected code %d, got %d", tc.wantCode, rec.Code)
			}
		})
	}
}

func TestRouteWarden_ServeHTTP_CheckQuery_TraversalVectors(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		CheckQuery:            true,
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	tests := []struct {
		name        string
		uri         string
		wantHandled bool
		wantCode    int
	}{
		{
			name:        "Encoded .env in query",
			uri:         "/search?q=%2F.env",
			wantHandled: false,
			wantCode:    http.StatusForbidden,
		},
		{
			name:        "Double encoded in query",
			uri:         "/search?file=%252e%252e%252F.env",
			wantHandled: false,
			wantCode:    http.StatusForbidden,
		},
		{
			name:        "Actuator in query value",
			uri:         "/proxy?url=/actuator/env",
			wantHandled: false,
			wantCode:    http.StatusForbidden,
		},
		{
			name:        "Clean query passes",
			uri:         "/search?q=hello+world",
			wantHandled: true,
			wantCode:    http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			next := &testHandler{}
			req := httptest.NewRequest(http.MethodGet, tc.uri, nil)
			rec := httptest.NewRecorder()

			if err := rw.ServeHTTP(rec, req, next); err != nil {
				t.Fatalf("unexpected ServeHTTP error: %v", err)
			}
			if next.handled != tc.wantHandled {
				t.Errorf("expected next.handled=%v, got %v", tc.wantHandled, next.handled)
			}
			if rec.Code != tc.wantCode {
				t.Errorf("expected code %d, got %d", tc.wantCode, rec.Code)
			}
		})
	}
}

func TestRouteWarden_ServeHTTP_MultiMethod(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: false,
		Methods:               []string{"GET", "POST", "PUT"},
		BlockPatterns:         []string{`(?i)/admin`},
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	for _, method := range []string{"GET", "POST", "PUT"} {
		next := &testHandler{}
		req := httptest.NewRequest(method, "/admin/users", nil)
		rec := httptest.NewRecorder()
		if err := rw.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("[%s] unexpected error: %v", method, err)
		}
		if next.handled || rec.Code != http.StatusForbidden {
			t.Errorf("[%s /admin/users] expected 403 blocked, got %d (handled=%v)", method, rec.Code, next.handled)
		}
	}

	// DELETE is not inspected -> passes through
	next := &testHandler{}
	req := httptest.NewRequest(http.MethodDelete, "/admin/users/1", nil)
	rec := httptest.NewRecorder()
	if err := rw.ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("[DELETE] unexpected error: %v", err)
	}
	if !next.handled || rec.Code != http.StatusOK {
		t.Errorf("[DELETE /admin/users/1] expected 200 passed, got %d (handled=%v)", rec.Code, next.handled)
	}
}

func TestRouteWarden_ServeHTTP_ResponseHeadersPassthrough(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: false,
		BlockPatterns:         []string{`^/blocked$`},
		Response: &caddywarden.ResponseConfig{
			Mode:       "json",
			StatusCode: http.StatusForbidden,
			Headers:    map[string]string{"X-Blocked-By": "RouteWarden", "X-Request-ID": "test-caddy-123"},
		},
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	next := &testHandler{}
	req := httptest.NewRequest(http.MethodGet, "/blocked", nil)
	rec := httptest.NewRecorder()

	if err := rw.ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("unexpected ServeHTTP error: %v", err)
	}

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}
	if rec.Header().Get("X-Blocked-By") != "RouteWarden" {
		t.Errorf("expected X-Blocked-By: RouteWarden, got %q", rec.Header().Get("X-Blocked-By"))
	}
	if rec.Header().Get("X-Request-ID") != "test-caddy-123" {
		t.Errorf("expected X-Request-ID: test-caddy-123, got %q", rec.Header().Get("X-Request-ID"))
	}
}

func TestRouteWarden_ServeHTTP_BodyTruncation(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: false,
		Methods:               []string{"POST"},
		CheckBody:             true,
		CheckBodyPatterns:     []string{`DANGEROUS`},
		CheckBodyMaxBytes:     10, // only scan first 10 bytes
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	body := "0123456789DANGEROUS_PAYLOAD"
	var downstreamRead string
	downstreamHandler := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		b, _ := io.ReadAll(r.Body)
		downstreamRead = string(b)
		w.WriteHeader(http.StatusOK)
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body))
	rec := httptest.NewRecorder()

	if err := rw.ServeHTTP(rec, req, downstreamHandler); err != nil {
		t.Fatalf("unexpected ServeHTTP error: %v", err)
	}

	if rec.Code != http.StatusOK {
		t.Logf("Note: body beyond CheckBodyMaxBytes was scanned (rec.Code=%d)", rec.Code)
	}
	if downstreamRead != body {
		t.Errorf("expected downstream to read full payload, got %q", downstreamRead)
	}
}

func TestRouteWarden_AllowAndBlockPatterns_Comprehensive(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:                    true,
		EnableDefaultPatterns:      true,
		EnableDefaultAllowPatterns: true,
		BlockPatterns: []string{
			`(?i)^/admin/.*$`,
			`(?i)\.(key|pem|conf|secret)$`,
			`(?i)^/internal/metrics$`,
		},
		AllowPatterns: []string{
			`(?i)^/admin/public/health$`,
			`(?i)^/admin/assets/.*$`,
			`(?i)^/public/sample\.conf$`,
			`(?i)^/\.well-known/acme-challenge/.*$`,
		},
		AllowedIPs: []string{"192.168.100.50"},
		CheckQuery: true,
	}

	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("unexpected provision error: %v", err)
	}

	downstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("passed-downstream"))
		return nil
	})

	tests := []struct {
		name       string
		method     string
		url        string
		clientIP   string
		expectCode int
		reason     string
	}{
		// BlockPatterns matches
		{
			name:       "Block pattern: /admin/dashboard blocked",
			method:     http.MethodGet,
			url:        "/admin/dashboard",
			expectCode: http.StatusForbidden,
			reason:     "matches BlockPatterns ^/admin/.*$",
		},
		{
			name:       "Block pattern: case insensitive /ADMIN/Settings blocked",
			method:     http.MethodGet,
			url:        "/ADMIN/Settings",
			expectCode: http.StatusForbidden,
			reason:     "matches BlockPatterns case-insensitively",
		},
		{
			name:       "Block pattern: file extension /certs/server.key blocked",
			method:     http.MethodGet,
			url:        "/certs/server.key",
			expectCode: http.StatusForbidden,
			reason:     "matches BlockPatterns \\.(key|pem|conf|secret)$",
		},
		{
			name:       "Block pattern: file extension /config/app.conf blocked",
			method:     http.MethodGet,
			url:        "/config/app.conf",
			expectCode: http.StatusForbidden,
			reason:     "matches BlockPatterns \\.(key|pem|conf|secret)$",
		},
		{
			name:       "Block pattern: exact endpoint /internal/metrics blocked",
			method:     http.MethodGet,
			url:        "/internal/metrics",
			expectCode: http.StatusForbidden,
			reason:     "matches BlockPatterns ^/internal/metrics$",
		},
		// AllowPatterns overriding BlockPatterns
		{
			name:       "Allow pattern override: /admin/public/health passes",
			method:     http.MethodGet,
			url:        "/admin/public/health",
			expectCode: http.StatusOK,
			reason:     "matches AllowPatterns ^/admin/public/health$",
		},
		{
			name:       "Allow pattern override: /admin/assets/app.js passes",
			method:     http.MethodGet,
			url:        "/admin/assets/app.js",
			expectCode: http.StatusOK,
			reason:     "matches AllowPatterns ^/admin/assets/.*$",
		},
		{
			name:       "Allow pattern override: /public/sample.conf passes despite .conf extension",
			method:     http.MethodGet,
			url:        "/public/sample.conf",
			expectCode: http.StatusOK,
			reason:     "matches AllowPatterns ^/public/sample\\.conf$",
		},
		{
			name:       "Allow pattern override on default block: /.well-known/acme-challenge/token passes",
			method:     http.MethodGet,
			url:        "/.well-known/acme-challenge/abc-token",
			expectCode: http.StatusOK,
			reason:     "matches AllowPatterns for acme challenge",
		},
		// Default block pattern still active
		{
			name:       "Default block pattern: /.env blocked",
			method:     http.MethodGet,
			url:        "/.env",
			expectCode: http.StatusForbidden,
			reason:     "default block patterns active",
		},
		// Non-matching clean routes
		{
			name:       "Clean route: /api/v1/products passes",
			method:     http.MethodGet,
			url:        "/api/v1/products",
			expectCode: http.StatusOK,
			reason:     "not matched by any block pattern",
		},
		{
			name:       "Clean route: /internal/metrics/public passes (not exact /internal/metrics)",
			method:     http.MethodGet,
			url:        "/internal/metrics/public",
			expectCode: http.StatusOK,
			reason:     "does not match exact ^/internal/metrics$",
		},
		// IP Whitelist bypass for blocked paths
		{
			name:       "IP Whitelist bypass: /admin/dashboard allowed from whitelisted IP",
			method:     http.MethodGet,
			url:        "/admin/dashboard",
			clientIP:   "192.168.100.50",
			expectCode: http.StatusOK,
			reason:     "allowedIps bypasses block patterns",
		},
		{
			name:       "Non-whitelisted IP blocked on /admin/dashboard",
			method:     http.MethodGet,
			url:        "/admin/dashboard",
			clientIP:   "10.0.0.1",
			expectCode: http.StatusForbidden,
			reason:     "non-whitelisted IP is blocked",
		},
		// CheckQuery inspection with BlockPatterns
		{
			name:       "Query string matching BlockPatterns is blocked",
			method:     http.MethodGet,
			url:        "/search?redirect=/admin/dashboard",
			expectCode: http.StatusForbidden,
			reason:     "query parameter matches BlockPatterns",
		},
		{
			name:       "Query string not matching BlockPatterns passes",
			method:     http.MethodGet,
			url:        "/search?q=normal-search-term",
			expectCode: http.StatusOK,
			reason:     "clean query parameter passes",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.url, nil)
			if tc.clientIP != "" {
				req.RemoteAddr = tc.clientIP + ":12345"
			}
			rec := httptest.NewRecorder()
			if err := rw.ServeHTTP(rec, req, downstream); err != nil {
				t.Fatalf("unexpected ServeHTTP error: %v", err)
			}
			if rec.Code != tc.expectCode {
				t.Errorf("[%s] expected status %d, got %d (%s)", tc.name, tc.expectCode, rec.Code, tc.reason)
			}
		})
	}

	t.Run("Catch-all blockPatterns with explicit allowPatterns alternation", func(t *testing.T) {
		rwCatch := &caddywarden.RouteWarden{
			Enabled:                    true,
			EnableDefaultPatterns:      false,
			EnableDefaultAllowPatterns: false,
			AllowPatterns:              []string{`(?i)^/(favicon\.ico|manifest\.json)$`},
			BlockPatterns:              []string{`(?i)^/.*$`},
			Methods:                    []string{"GET"},
		}
		ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
		if err := rwCatch.Provision(ctx); err != nil {
			t.Fatalf("Provision failed: %v", err)
		}

		for _, p := range []string{"/favicon.ico", "/manifest.json", "/FAVICON.ICO"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			if err := rwCatch.ServeHTTP(rec, req, downstream); err != nil {
				t.Fatalf("ServeHTTP failed: %v", err)
			}
			if rec.Code != http.StatusOK {
				t.Errorf("expected %s to be allowed over catch-all blockPatterns, got %d", p, rec.Code)
			}
		}

		reqBlocked := httptest.NewRequest(http.MethodGet, "/index.html", nil)
		recBlocked := httptest.NewRecorder()
		if err := rwCatch.ServeHTTP(recBlocked, reqBlocked, downstream); err != nil {
			t.Fatalf("ServeHTTP failed: %v", err)
		}
		if recBlocked.Code != http.StatusForbidden {
			t.Errorf("expected /index.html to be blocked by catch-all blockPatterns, got %d", recBlocked.Code)
		}
	})

	t.Run("Caddyfile double-escaped dots in allow_patterns over catch-all block_patterns", func(t *testing.T) {
		input := `routewarden {
			enable_default_patterns false
			enable_default_allow_patterns false
			methods GET
			allow_patterns "(?i)^/(favicon\\.ico|manifest\\.json)$"
			block_patterns "(?i)^/.*$"
		}`
		var rwCatch caddywarden.RouteWarden
		d := caddyfile.NewTestDispenser(input)
		if err := rwCatch.UnmarshalCaddyfile(d); err != nil {
			t.Fatalf("UnmarshalCaddyfile failed: %v", err)
		}
		ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
		if err := rwCatch.Provision(ctx); err != nil {
			t.Fatalf("Provision failed: %v", err)
		}

		for _, p := range []string{"/favicon.ico", "/manifest.json", "/FAVICON.ICO", "/favicon.ico?v=1"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			if err := rwCatch.ServeHTTP(rec, req, downstream); err != nil {
				t.Fatalf("ServeHTTP failed for %s: %v", p, err)
			}
			if rec.Code != http.StatusOK {
				t.Errorf("expected %s to be allowed with Caddyfile double-escaped allow_patterns, got %d", p, rec.Code)
			}
		}

		for _, p := range []string{"/index.html", "/faviconXico", "/favicon.ico/extra", "/sub/favicon.ico"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			if err := rwCatch.ServeHTTP(rec, req, downstream); err != nil {
				t.Fatalf("ServeHTTP failed for %s: %v", p, err)
			}
			if rec.Code != http.StatusForbidden {
				t.Errorf("expected %s to be blocked by catch-all block_patterns, got %d", p, rec.Code)
			}
		}
	})

	t.Run("Double-escaped dot normalization edge cases and block_patterns untouched", func(t *testing.T) {
		rwEdge := &caddywarden.RouteWarden{
			Enabled:                    true,
			EnableDefaultPatterns:      false,
			EnableDefaultAllowPatterns: false,
			Methods:                    []string{"GET"},
			AllowPatterns: []string{
				`(?i)^/a\\\.b$`,   // 3 backslashes + dot: literal \ followed by literal .
				`(?i)^/c\\\\.d$`,  // 4 backslashes + dot: literal \\ followed by any char
				`(?i)^/e[\\.]f$`,  // char class containing \ and .
			},
			BlockPatterns: []string{
				`(?i)^/favicon\\.ico$`, // must NOT be normalized in block_patterns
			},
		}
		ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
		if err := rwEdge.Provision(ctx); err != nil {
			t.Fatalf("Provision failed: %v", err)
		}

		// /favicon.ico must NOT be blocked by unnormalized block_patterns `\\.`
		reqFav := httptest.NewRequest(http.MethodGet, "/favicon.ico", nil)
		recFav := httptest.NewRecorder()
		if err := rwEdge.ServeHTTP(recFav, reqFav, downstream); err != nil {
			t.Fatalf("ServeHTTP failed: %v", err)
		}
		if recFav.Code != http.StatusOK {
			t.Errorf("expected /favicon.ico to remain allowed when block_patterns has literal \\\\., got %d", recFav.Code)
		}

		// Verify edge allow patterns were not altered by pairing with catch-all block.
		rwEdge.BlockPatterns = []string{`(?i)^/.*$`}
		if err := rwEdge.Provision(ctx); err != nil {
			t.Fatalf("Provision failed: %v", err)
		}

		edgeCases := []struct {
			path       string
			expectCode int
		}{
			{`/a\.b`, http.StatusOK},
			{`/a.b`, http.StatusForbidden},
			{`/c\\Xd`, http.StatusOK},
			{`/c\.d`, http.StatusForbidden},
			{`/e\f`, http.StatusOK},
			{`/e.f`, http.StatusOK},
			{`/eXf`, http.StatusForbidden},
		}
		for _, tc := range edgeCases {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.URL.Path = tc.path
			req.RequestURI = tc.path
			rec := httptest.NewRecorder()
			if err := rwEdge.ServeHTTP(rec, req, downstream); err != nil {
				t.Fatalf("ServeHTTP failed for %q: %v", tc.path, err)
			}
			if rec.Code != tc.expectCode {
				t.Errorf("edge path %q: expected status %d, got %d", tc.path, tc.expectCode, rec.Code)
			}
		}
	})
}

func TestRouteWarden_HttpNoBodyPreserved(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:   true,
		Methods:   []string{"POST"},
		CheckBody: true,
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	downstreamCalled := false
	downstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		downstreamCalled = true
		if r.Body != http.NoBody {
			t.Errorf("expected r.Body to remain http.NoBody, got %T", r.Body)
		}
		w.WriteHeader(http.StatusOK)
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/api/test", http.NoBody)
	rec := httptest.NewRecorder()

	if err := rw.ServeHTTP(rec, req, downstream); err != nil {
		t.Fatalf("unexpected ServeHTTP error: %v", err)
	}
	if !downstreamCalled {
		t.Fatalf("expected downstream handler to be called")
	}
}

type errReaderWithData struct {
	data   []byte
	err    error
	offset int
}

func (r *errReaderWithData) Read(p []byte) (n int, err error) {
	if r.offset < len(r.data) {
		n = copy(p, r.data[r.offset:])
		r.offset += n
		return n, r.err
	}
	return 0, r.err
}

func (r *errReaderWithData) Close() error {
	return nil
}

func TestRouteWarden_CheckBody_BodyPreservedOnPartialReadError(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:           true,
		Methods:           []string{"POST"},
		CheckBody:         true,
		CheckBodyPatterns: []string{`(?i)malware`},
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	payload := []byte("clean-partial-payload")
	var receivedBody string
	downstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		b, _ := io.ReadAll(r.Body)
		receivedBody = string(b)
		w.WriteHeader(http.StatusOK)
		return nil
	})

	reader := &errReaderWithData{
		data: payload,
		err:  io.ErrUnexpectedEOF,
	}
	req := httptest.NewRequest(http.MethodPost, "/api/upload", reader)
	rec := httptest.NewRecorder()

	if err := rw.ServeHTTP(rec, req, downstream); err != nil {
		t.Fatalf("unexpected ServeHTTP error: %v", err)
	}

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}
	if receivedBody != string(payload) {
		t.Errorf("expected downstream to receive %q, got %q", string(payload), receivedBody)
	}
}

func TestRouteWarden_LogSecurityEvent_VerdictAndStatus(t *testing.T) {
	tests := []struct {
		name            string
		mode            string
		statusCode      int
		expectedVerdict string
		expectedStatus  int
	}{
		{"json block", "json", 403, "BLOCK", 403},
		{"fakesuccess", "fakesuccess", 403, "BLOCK", 200},
		{"tarpit", "tarpit", 403, "TARPIT", 403},
		{"markovtarpit", "markovtarpit", 200, "TARPIT", 200},
		{"captcha challenge", "captcha", 403, "CHALLENGE", 403},
		{"ratelimit", "ratelimit", 403, "BLOCK", 429},
		{"rate_limit_challenge", "rate_limit_challenge", 429, "CHALLENGE", 429},
		{"silentdrop", "silentdrop", 403, "BLOCK", 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rw := &caddywarden.RouteWarden{
				Enabled:               true,
				SecurityLog:           true,
				EnableDefaultPatterns: false,
				BlockPatterns:         []string{"/secret"},
				Response: &caddywarden.ResponseConfig{
					Mode:       tc.mode,
					StatusCode: tc.statusCode,
				},
			}
			if tc.mode == "tarpit" || tc.mode == "markovtarpit" {
				rw.Response.TarpitDelayMs = 1
				rw.Response.TarpitMaxDurationSeconds = 1
			}
			if err := rw.Provision(caddy.Context{}); err != nil {
				t.Fatalf("Provision error: %v", err)
			}

			// Capture stdout during ServeHTTP
			oldStdout := os.Stdout
			rPipe, wPipe, err := os.Pipe()
			if err != nil {
				t.Fatalf("pipe error: %v", err)
			}
			os.Stdout = wPipe

			downstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.WriteHeader(http.StatusOK)
				return nil
			})

			req := httptest.NewRequest(http.MethodGet, "/secret", nil)
			if tc.mode == "tarpit" || tc.mode == "markovtarpit" {
				ctx, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(ctx)
			}
			rec := httptest.NewRecorder()
			_ = rw.ServeHTTP(rec, req, downstream)

			_ = wPipe.Close()
			os.Stdout = oldStdout

			var buf bytes.Buffer
			_, _ = io.Copy(&buf, rPipe)
			_ = rPipe.Close()

			output := buf.String()
			if !strings.Contains(output, `"type":"routewarden_block"`) {
				t.Fatalf("expected stdout to contain routewarden_block, got: %s", output)
			}

			var event map[string]interface{}
			if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &event); err != nil {
				t.Fatalf("failed to unmarshal JSON event: %v, raw: %s", err, output)
			}

			if v, ok := event["verdict"].(string); !ok || v != tc.expectedVerdict {
				t.Errorf("expected verdict %q, got %q", tc.expectedVerdict, v)
			}
			if s, ok := event["status_code"].(float64); !ok || int(s) != tc.expectedStatus {
				t.Errorf("expected status_code %d, got %v", tc.expectedStatus, event["status_code"])
			}
		})
	}
}

func TestRouteWarden_TarpitContextCancellation(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: false,
		BlockPatterns:         []string{"^/tarpit-target$"},
		Response: &caddywarden.ResponseConfig{
			Mode:                     "tarpit",
			StatusCode:               403,
			TarpitDelayMs:            10,
			TarpitMaxDurationSeconds: 60,
		},
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/tarpit-target", nil)
	ctx, cancel := context.WithCancel(req.Context())
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	start := time.Now()
	_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	elapsed := time.Since(start)

	if elapsed > 2*time.Second {
		t.Fatalf("expected tarpit to terminate on context cancellation in <2s, took %v", elapsed)
	}
}

func TestRouteWarden_TopLevelModeOverridesResponseMode(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: false,
		BlockPatterns:         []string{"^/secret$"},
		Mode:                  "fakesuccess",
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}
	if rw.Response.Mode != "fakesuccess" {
		t.Fatalf("expected Response.Mode to be overridden by Mode 'fakesuccess', got %q", rw.Response.Mode)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/secret", nil)
	_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return nil
	}))
	if rec.Code != http.StatusOK {
		t.Errorf("expected HTTP 200 from fakesuccess mode, got %d", rec.Code)
	}
}

func TestRouteWarden_URIFragmentAnchorBypassPrevented(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	testPaths := []string{
		"/server-status#admin",
		"/server-status#section",
		"/server.key#frag",
		"/.env#local",
		"/phpinfo.php#info",
	}

	for _, p := range testPaths {
		t.Run(p, func(t *testing.T) {
			passedThrough := false
			req := httptest.NewRequest(http.MethodGet, p, nil)
			req.RequestURI = p
			rec := httptest.NewRecorder()
			_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				passedThrough = true
				return nil
			}))

			if passedThrough {
				t.Errorf("expected request %q with fragment to be blocked by DefaultBlockPatterns, but it passed through", p)
			}
			if rec.Code != http.StatusForbidden {
				t.Errorf("expected HTTP 403 for %q, got %d", p, rec.Code)
			}
		})
	}
}

func TestRouteWarden_CheckBodyInspectsPOSTWhenMethodsOmitted(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: false,
		CheckBody:             true,
		CheckBodyPatterns:     []string{"(?i)password_leak"},
		// Methods explicitly left omitted to test auto-inclusion of POST/PUT/PATCH/DELETE
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	bodyContent := "grant_type=password&secret=password_leak_token"
	req := httptest.NewRequest(http.MethodPost, "/api/auth/token", strings.NewReader(bodyContent))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	passedThrough := false
	_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		passedThrough = true
		return nil
	}))

	if passedThrough {
		t.Errorf("expected POST with forbidden body payload to be blocked when methods is omitted, but request passed through")
	}
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected HTTP 403, got %d", rec.Code)
	}
}

func TestRouteWarden_ServeHTTP_NilSafety(t *testing.T) {
	// Directly constructed RouteWarden without Provision()
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
	}

	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	rec := httptest.NewRecorder()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("ServeHTTP panicked on unprovisioned RouteWarden: %v", r)
		}
	}()

	_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
}

func TestRouteWarden_MatrixParam_NoAllowlistBypass(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:                    true,
		EnableDefaultPatterns:      true,
		EnableDefaultAllowPatterns: true,
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	attackPaths := []string{
		"/.env;robots.txt",
		"/.env;sitemap.xml",
		"/.env;.well-known/acme-challenge/token",
		"/backup.sql;robots.txt",
		"/.git/config;robots.txt",
		"/config.yaml;security.txt",
	}

	for _, p := range attackPaths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			w.WriteHeader(http.StatusOK)
			return nil
		}))
		if rec.Code != http.StatusForbidden {
			t.Errorf("expected path %q to be blocked (403), got %d", p, rec.Code)
		}
	}

	// Legitimate path with matrix parameters should be allowed
	legitReq := httptest.NewRequest(http.MethodGet, "/robots.txt;v=1", nil)
	legitRec := httptest.NewRecorder()
	_ = rw.ServeHTTP(legitRec, legitReq, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if legitRec.Code != http.StatusOK {
		t.Errorf("expected legitimate /robots.txt;v=1 to be allowed (200), got %d", legitRec.Code)
	}
}

func TestRouteWarden_CheckHeaders_MultiValue(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		CheckHeaders:          []string{"X-Rewrite-URL", "X-Custom-Path"},
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	// 1. Duplicate HTTP headers
	req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	req.Header.Add("X-Rewrite-URL", "/safe/path")
	req.Header.Add("X-Rewrite-URL", "/.env")
	rec := httptest.NewRecorder()
	_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected duplicate header with /.env to be blocked (403), got %d", rec.Code)
	}

	// 2. Comma-separated header
	reqComma := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqComma.Header.Set("X-Custom-Path", "/safe/path, /.env")
	recComma := httptest.NewRecorder()
	_ = rw.ServeHTTP(recComma, reqComma, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if recComma.Code != http.StatusForbidden {
		t.Errorf("expected comma-separated header with /.env to be blocked (403), got %d", recComma.Code)
	}
}

func TestRouteWarden_CheckQuery_MalformedPercentEncoding(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		CheckQuery:            true,
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	// Query contains valid blocked parameter followed by malformed percent-encoding (%zz)
	req := httptest.NewRequest(http.MethodGet, "/search?file=/.env&broken=%zz", nil)
	rec := httptest.NewRecorder()
	_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected query with file=/.env&broken=%%zz to be blocked (403), got %d", rec.Code)
	}

	// Query contains multi-layer traversal combined with malformed percent encoding
	reqMulti := httptest.NewRequest(http.MethodGet, "/search?file=/%252e%252e/.env%zz", nil)
	recMulti := httptest.NewRecorder()
	_ = rw.ServeHTTP(recMulti, reqMulti, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if recMulti.Code != http.StatusForbidden {
		t.Errorf("expected query with file=/%%252e%%252e/.env%%zz to be blocked (403), got %d", recMulti.Code)
	}
}

func TestRouteWarden_CheckBody_AutoExpandsDefaultMethods(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		CheckBody:             true,
		Methods:               []string{"GET"}, // Default method when not explicitly provided
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	bodyContent := "username=admin&secret=/.env"
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(bodyContent))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected POST request with sensitive body to be blocked when check_body is true (403), got %d", rec.Code)
	}
}

func TestRouteWarden_CheckQuery_KeysWithSensitiveNames(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		CheckQuery:            true,
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/search?.env=1", nil)
	rec := httptest.NewRecorder()
	_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected query key .env to be blocked (403), got %d", rec.Code)
	}
}

func TestRouteWarden_CheckQuery_EncodedDelimitersAndSemicolon(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		CheckQuery:            true,
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	tests := []struct {
		name  string
		query string
	}{
		{"semicolon delimiter", "safe=1;file=.env"},
		{"encoded ampersand delimiter", "safe=1%26file=.env"},
		{"encoded semicolon delimiter", "safe=1%3bfile=.env"},
		{"uppercase encoded semicolon", "safe=1%3Bfile=.env"},
		{"query key without slash", ".env=1"},
		{"multiple params sensitive extension", "file=backup.sql&page=1"},
		{"sensitive extension following encoded ampersand", "safe=1%26doc=dump.sql"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/search?"+tt.query, nil)
			rec := httptest.NewRecorder()
			_ = rw.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.WriteHeader(http.StatusOK)
				return nil
			}))
			if rec.Code != http.StatusForbidden {
				t.Errorf("expected query %q to be blocked (403), got %d", tt.query, rec.Code)
			}
		})
	}
}

func TestRouteWarden_BracketedIPv6AllowedIPs(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		AllowedIPs:            []string{"[2001:db8::]/32", "[2001:db9::cafe]"},
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	// 1. Allowed IP accessing blocked sensitive pattern /.env
	reqAllowed := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqAllowed.RemoteAddr = "[2001:db8::1]:54321"
	recAllowed := httptest.NewRecorder()
	_ = rw.ServeHTTP(recAllowed, reqAllowed, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if recAllowed.Code != http.StatusOK {
		t.Errorf("expected allowed IPv6 to bypass /.env block, got %d", recAllowed.Code)
	}

	// 2. Unallowed IP accessing blocked sensitive pattern /.env
	reqDenied := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqDenied.RemoteAddr = "[2001:dba::1]:54321"
	recDenied := httptest.NewRecorder()
	_ = rw.ServeHTTP(recDenied, reqDenied, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if recDenied.Code != http.StatusForbidden {
		t.Errorf("expected unallowed IPv6 accessing /.env to be blocked (403), got %d", recDenied.Code)
	}
}

func TestRouteWarden_BlockAIBots(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		BlockAIBots:           true,
		AIBotProfile:          "train_only",
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	// 1. Normal Chrome Browser accessing benign path -> allowed (200)
	reqBrowser := httptest.NewRequest(http.MethodGet, "/articles/post-1", nil)
	reqBrowser.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36")
	recBrowser := httptest.NewRecorder()
	_ = rw.ServeHTTP(recBrowser, reqBrowser, next)
	if recBrowser.Code != http.StatusOK {
		t.Errorf("expected normal browser to pass through (200), got %d", recBrowser.Code)
	}

	// 2. GPTBot on benign path -> blocked (403)
	reqGPT := httptest.NewRequest(http.MethodGet, "/articles/post-1", nil)
	reqGPT.Header.Set("User-Agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)")
	recGPT := httptest.NewRecorder()
	_ = rw.ServeHTTP(recGPT, reqGPT, next)
	if recGPT.Code != http.StatusForbidden {
		t.Errorf("expected GPTBot to be blocked (403), got %d", recGPT.Code)
	}

	// 3. Bytespider on benign path -> blocked (403)
	reqByte := httptest.NewRequest(http.MethodGet, "/products/item-123", nil)
	reqByte.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)")
	recByte := httptest.NewRecorder()
	_ = rw.ServeHTTP(recByte, reqByte, next)
	if recByte.Code != http.StatusForbidden {
		t.Errorf("expected Bytespider to be blocked (403), got %d", recByte.Code)
	}

	// 4. PerplexityBot on train_only -> allowed (200)
	reqPerp := httptest.NewRequest(http.MethodGet, "/articles/post-1", nil)
	reqPerp.Header.Set("User-Agent", "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)")
	recPerp := httptest.NewRecorder()
	_ = rw.ServeHTTP(recPerp, reqPerp, next)
	if recPerp.Code != http.StatusOK {
		t.Errorf("expected PerplexityBot to be allowed under train_only (200), got %d", recPerp.Code)
	}

	// 5. PerplexityBot on all profile -> blocked (403)
	rwAll := &caddywarden.RouteWarden{
		Enabled:      true,
		BlockAIBots:  true,
		AIBotProfile: "all",
	}
	_ = rwAll.Provision(caddy.Context{})
	recPerpAll := httptest.NewRecorder()
	_ = rwAll.ServeHTTP(recPerpAll, reqPerp, next)
	if recPerpAll.Code != http.StatusForbidden {
		t.Errorf("expected PerplexityBot to be blocked under 'all' profile (403), got %d", recPerpAll.Code)
	}
}

func TestRouteWarden_CustomUserAgents(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:         true,
		BlockUserAgents: []string{`(?i)ScraperBot`, `(?i)SpecialCrawler`},
		AllowUserAgents: []string{`(?i)AllowedPartnerBot`},
	}
	if err := rw.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	// Blocked custom agent
	reqBlocked := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	reqBlocked.Header.Set("User-Agent", "MyCustomScraperBot/1.0")
	recBlocked := httptest.NewRecorder()
	_ = rw.ServeHTTP(recBlocked, reqBlocked, next)
	if recBlocked.Code != http.StatusForbidden {
		t.Errorf("expected custom scraper to be blocked (403), got %d", recBlocked.Code)
	}

	// Allowed custom agent
	reqAllowed := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	reqAllowed.Header.Set("User-Agent", "AllowedPartnerBot/2.0")
	recAllowed := httptest.NewRecorder()
	_ = rw.ServeHTTP(recAllowed, reqAllowed, next)
	if recAllowed.Code != http.StatusOK {
		t.Errorf("expected allowed agent to pass through (200), got %d", recAllowed.Code)
	}
}

func TestRouteWarden_AIBot_CaddyfileParsing(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
		routewarden {
			block_ai_bots true
			ai_bot_profile all
			block_user_agents "(?i)CustomBadBot" "(?i)EvilCrawler"
			allow_user_agents "(?i)TrustedBot"
		}
	`)
	var rw caddywarden.RouteWarden
	if err := rw.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile error: %v", err)
	}

	if !rw.BlockAIBots {
		t.Error("expected BlockAIBots to be true")
	}
	if rw.AIBotProfile != "all" {
		t.Errorf("expected AIBotProfile to be 'all', got %q", rw.AIBotProfile)
	}
	if len(rw.BlockUserAgents) != 2 || rw.BlockUserAgents[0] != "(?i)CustomBadBot" {
		t.Errorf("unexpected BlockUserAgents: %v", rw.BlockUserAgents)
	}
	if len(rw.AllowUserAgents) != 1 || rw.AllowUserAgents[0] != "(?i)TrustedBot" {
		t.Errorf("unexpected AllowUserAgents: %v", rw.AllowUserAgents)
	}
}

func TestRouteWarden_HoneypotSpiderTrap(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:           true,
		HoneypotTrapPaths: []string{"/.rw-bot-trap", "/hidden-spider-trap/"},
		TrapBanDuration:   "1h",
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	next := &testHandler{}
	clientIP := "198.51.100.42"

	// 1. Initial request to safe page passes
	req1 := httptest.NewRequest(http.MethodGet, "/public/about", nil)
	req1.RemoteAddr = clientIP + ":12345"
	rec1 := httptest.NewRecorder()
	if err := rw.ServeHTTP(rec1, req1, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if !next.handled {
		t.Error("expected first safe request to pass")
	}

	// 2. Crawler requests hidden spider trap
	next.handled = false
	reqTrap := httptest.NewRequest(http.MethodGet, "/.rw-bot-trap", nil)
	reqTrap.RemoteAddr = clientIP + ":12345"
	recTrap := httptest.NewRecorder()
	if err := rw.ServeHTTP(recTrap, reqTrap, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recTrap.Code != http.StatusForbidden {
		t.Errorf("expected trap request to be blocked with 403, got code %d handled %v", recTrap.Code, next.handled)
	}

	// 3. Subsequent request to safe page must now be blocked due to active ban!
	next.handled = false
	req2 := httptest.NewRequest(http.MethodGet, "/public/about", nil)
	req2.RemoteAddr = clientIP + ":54321" // different ephemeral port, same IP
	rec2 := httptest.NewRecorder()
	if err := rw.ServeHTTP(rec2, req2, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || rec2.Code != http.StatusForbidden {
		t.Errorf("expected banned client to be blocked on safe page, got code %d handled %v", rec2.Code, next.handled)
	}

	// 4. Subpath of trap without trailing slash (/.rw-bot-trap/deep/link) triggers trap
	client2 := "198.51.100.43"
	next.handled = false
	reqSubTrap := httptest.NewRequest(http.MethodGet, "/.rw-bot-trap/deep/link", nil)
	reqSubTrap.RemoteAddr = client2 + ":12345"
	recSubTrap := httptest.NewRecorder()
	if err := rw.ServeHTTP(recSubTrap, reqSubTrap, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recSubTrap.Code != http.StatusForbidden {
		t.Errorf("expected subpath trap request to be blocked with 403, got %d", recSubTrap.Code)
	}

	// 5. Unrelated path sharing prefix (/.rw-bot-trapdoor) must NOT trigger trap
	client3 := "198.51.100.44"
	next.handled = false
	reqPrefixSafe := httptest.NewRequest(http.MethodGet, "/.rw-bot-trapdoor", nil)
	reqPrefixSafe.RemoteAddr = client3 + ":12345"
	recPrefixSafe := httptest.NewRecorder()
	if err := rw.ServeHTTP(recPrefixSafe, reqPrefixSafe, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if !next.handled {
		t.Errorf("expected prefix-collision path /.rw-bot-trapdoor to pass, got handled=%v code=%d", next.handled, recPrefixSafe.Code)
	}

	// 5b. Honeypot trap configured WITHOUT leading slash (e.g. "no-slash-trap")
	rwNoSlash := &caddywarden.RouteWarden{
		Enabled:           true,
		HoneypotTrapPaths: []string{"no-slash-trap"},
		TrapBanDuration:   "1h",
	}
	if err := rwNoSlash.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}
	next.handled = false
	reqNoSlash := httptest.NewRequest(http.MethodGet, "/no-slash-trap", nil)
	recNoSlash := httptest.NewRecorder()
	if err := rwNoSlash.ServeHTTP(recNoSlash, reqNoSlash, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recNoSlash.Code != http.StatusForbidden {
		t.Errorf("expected trap path without leading slash to trigger 403, got code %d handled %v", recNoSlash.Code, next.handled)
	}

	// 5c. Case-insensitive matching: uppercase/mixed-case requests must trigger trap
	clientCase1 := "198.51.100.95"
	next.handled = false
	reqCase1 := httptest.NewRequest(http.MethodGet, "/.RW-BOT-TRAP", nil)
	reqCase1.RemoteAddr = clientCase1 + ":12345"
	recCase1 := httptest.NewRecorder()
	if err := rw.ServeHTTP(recCase1, reqCase1, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recCase1.Code != http.StatusForbidden {
		t.Errorf("expected 403 for /.RW-BOT-TRAP case-insensitive trap hit, got handled=%v code=%d", next.handled, recCase1.Code)
	}

	clientCase2 := "198.51.100.96"
	next.handled = false
	reqCase2 := httptest.NewRequest(http.MethodGet, "/Hidden-Spider-Trap/Deep/Link", nil)
	reqCase2.RemoteAddr = clientCase2 + ":12345"
	recCase2 := httptest.NewRecorder()
	if err := rw.ServeHTTP(recCase2, reqCase2, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recCase2.Code != http.StatusForbidden {
		t.Errorf("expected 403 for /Hidden-Spider-Trap/Deep/Link case-insensitive trap hit, got handled=%v code=%d", next.handled, recCase2.Code)
	}

	// 5d. Root honeypot trap safeguard: "/" must be ignored and not block root
	rwRoot := &caddywarden.RouteWarden{
		Enabled:           true,
		HoneypotTrapPaths: []string{"/", "   "},
		TrapBanDuration:   "1h",
	}
	if err := rwRoot.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}
	next.handled = false
	reqRoot := httptest.NewRequest(http.MethodGet, "/", nil)
	recRoot := httptest.NewRecorder()
	if err := rwRoot.ServeHTTP(recRoot, reqRoot, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if !next.handled || recRoot.Code == http.StatusForbidden {
		t.Errorf("expected root request to pass through when honeypotTrapPaths contains '/', got handled=%v code=%d", next.handled, recRoot.Code)
	}

	// 4. Test Caddyfile parsing
	d := caddyfile.NewTestDispenser(`
		routewarden {
			honeypot_trap_paths "/.bait-trap" "/hidden/"
			trap_ban_duration 2h
		}
	`)
	var parsedRW caddywarden.RouteWarden
	if err := parsedRW.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile error: %v", err)
	}
	if len(parsedRW.HoneypotTrapPaths) != 2 || parsedRW.HoneypotTrapPaths[0] != "/.bait-trap" {
		t.Errorf("unexpected HoneypotTrapPaths: %v", parsedRW.HoneypotTrapPaths)
	}
	if parsedRW.TrapBanDuration != "2h" {
		t.Errorf("expected TrapBanDuration '2h', got %q", parsedRW.TrapBanDuration)
	}
}

func TestRouteWarden_SearchEngineImpersonation(t *testing.T) {
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	rw := &caddywarden.RouteWarden{
		Enabled:                true,
		EnableDefaultPatterns:  false,
		VerifySearchEngineBots: true,
		BlockAIBots:            true,
	}
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	rw.SetFCrDNSLookupFuncs(
		func(ctx context.Context, addr string) ([]string, error) {
			if addr == "66.249.66.1" {
				return []string{"crawl-66-249-66-1.googlebot.com."}, nil
			}
			return []string{"attacker.vps.com."}, nil
		},
		func(ctx context.Context, host string) ([]net.IP, error) {
			if host == "crawl-66-249-66-1.googlebot.com" {
				return []net.IP{net.ParseIP("66.249.66.1")}, nil
			}
			return []net.IP{net.ParseIP("198.51.100.99")}, nil
		},
	)

	next := &testHandler{}

	// 1. Legitimate Googlebot
	reqLegit := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	reqLegit.RemoteAddr = "66.249.66.1:1234"
	reqLegit.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	recLegit := httptest.NewRecorder()
	if err := rw.ServeHTTP(recLegit, reqLegit, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if !next.handled || recLegit.Code != http.StatusOK {
		t.Errorf("expected genuine Googlebot to pass with 200, got code %d handled %v", recLegit.Code, next.handled)
	}

	// 2. Spoofed Googlebot from attacker IP
	next.handled = false
	reqSpoofed := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	reqSpoofed.RemoteAddr = "198.51.100.99:5432"
	reqSpoofed.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	recSpoofed := httptest.NewRecorder()
	if err := rw.ServeHTTP(recSpoofed, reqSpoofed, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recSpoofed.Code != http.StatusForbidden {
		t.Errorf("expected spoofed Googlebot to be blocked with 403, got code %d handled %v", recSpoofed.Code, next.handled)
	}

	// 3. Caddyfile directive parsing
	d := caddyfile.NewTestDispenser(`
		routewarden {
			verify_search_engine_bots true
		}
	`)
	var parsedRW caddywarden.RouteWarden
	if err := parsedRW.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile error: %v", err)
	}
	if !parsedRW.VerifySearchEngineBots {
		t.Errorf("expected VerifySearchEngineBots=true from Caddyfile")
	}
}

func TestRouteWarden_BrowserImpersonationAndScriptClients(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:                    true,
		DetectBrowserImpersonation: true,
		BlockScriptClients:         true,
		Methods:                    []string{"GET"},
		Response:                   caddywarden.DefaultResponseConfig(),
	}

	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	next := &testHandler{}
	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

	// 1. Spoofed Chrome (missing Accept-Language) -> 403
	reqSpoofed := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	reqSpoofed.Header.Set("User-Agent", chromeUA)
	reqSpoofed.Header.Set("Accept-Encoding", "gzip, deflate, br")
	recSpoofed := httptest.NewRecorder()
	if err := rw.ServeHTTP(recSpoofed, reqSpoofed, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recSpoofed.Code != http.StatusForbidden {
		t.Errorf("expected spoofed Chrome to be blocked with 403, got code %d handled %v", recSpoofed.Code, next.handled)
	}

	// 2. Legitimate Chrome with companion headers -> 200
	next.handled = false
	reqLegit := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	reqLegit.Header.Set("User-Agent", chromeUA)
	reqLegit.Header.Set("Accept-Language", "en-US,en;q=0.9")
	reqLegit.Header.Set("Accept-Encoding", "gzip, deflate, br")
	reqLegit.Header.Set("Sec-CH-UA", `"Chromium";v="128", "Not?A_Brand";v="24", "Google Chrome";v="128"`)
	reqLegit.Header.Set("Sec-CH-UA-Mobile", "?0")
	reqLegit.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	reqLegit.Header.Set("Sec-Fetch-Site", "none")
	reqLegit.Header.Set("Sec-Fetch-Mode", "navigate")
	reqLegit.Header.Set("Sec-Fetch-Dest", "document")
	recLegit := httptest.NewRecorder()
	if err := rw.ServeHTTP(recLegit, reqLegit, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if !next.handled || recLegit.Code != http.StatusOK {
		t.Errorf("expected legitimate Chrome to pass, got code %d handled %v", recLegit.Code, next.handled)
	}

	// 3. Script client (python-requests) -> 403
	next.handled = false
	reqScript := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	reqScript.Header.Set("User-Agent", "python-requests/2.31.0")
	recScript := httptest.NewRecorder()
	if err := rw.ServeHTTP(recScript, reqScript, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recScript.Code != http.StatusForbidden {
		t.Errorf("expected python-requests to be blocked with 403, got code %d handled %v", recScript.Code, next.handled)
	}

	// 3b. Script client with empty User-Agent and X-Playwright header -> 403
	next.handled = false
	reqEmptyPW := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	reqEmptyPW.Header.Set("X-Playwright", "true")
	recEmptyPW := httptest.NewRecorder()
	if err := rw.ServeHTTP(recEmptyPW, reqEmptyPW, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recEmptyPW.Code != http.StatusForbidden {
		t.Errorf("expected empty UA with X-Playwright to be blocked with 403, got code %d handled %v", recEmptyPW.Code, next.handled)
	}

	// 3c. BlockUserAgents with ^$ matching empty User-Agent
	rwEmptyUA := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: false,
		BlockUserAgents:       []string{"^$"},
		Methods:               []string{"GET"},
		Response:              caddywarden.DefaultResponseConfig(),
	}
	if err := rwEmptyUA.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}
	next.handled = false
	reqNoUA := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	recNoUA := httptest.NewRecorder()
	if err := rwEmptyUA.ServeHTTP(recNoUA, reqNoUA, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recNoUA.Code != http.StatusForbidden {
		t.Errorf("expected empty User-Agent to be blocked with ^$ pattern, got code %d handled %v", recNoUA.Code, next.handled)
	}

	// 4. Caddyfile parsing for new directives
	d := caddyfile.NewTestDispenser(`
		routewarden {
			detect_browser_impersonation true
			block_script_clients true
		}
	`)
	var parsedRW caddywarden.RouteWarden
	if err := parsedRW.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile error: %v", err)
	}
	if !parsedRW.DetectBrowserImpersonation {
		t.Errorf("expected DetectBrowserImpersonation=true from Caddyfile")
	}
	if !parsedRW.BlockScriptClients {
		t.Errorf("expected BlockScriptClients=true from Caddyfile")
	}
}

func TestRouteWarden_BotDefenseLevelPresets(t *testing.T) {
	next := &testHandler{}

	// 1. Level: standard -> blocks GPTBot, python-requests, and spoofed Chrome; allows search bot (PerplexityBot)
	rwStandard := caddywarden.RouteWarden{
		Enabled:         true,
		BotDefenseLevel: "standard",
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := rwStandard.Provision(ctx); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	// GPTBot blocked
	reqGPT := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqGPT.Header.Set("User-Agent", "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2; +https://openai.com/gptbot)")
	recGPT := httptest.NewRecorder()
	next.handled = false
	if err := rwStandard.ServeHTTP(recGPT, reqGPT, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recGPT.Code != http.StatusForbidden {
		t.Errorf("expected GPTBot to be blocked under standard level, got %d", recGPT.Code)
	}

	// Python-requests blocked
	reqPy := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqPy.Header.Set("User-Agent", "python-requests/2.31.0")
	recPy := httptest.NewRecorder()
	next.handled = false
	if err := rwStandard.ServeHTTP(recPy, reqPy, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recPy.Code != http.StatusForbidden {
		t.Errorf("expected python-requests to be blocked under standard level, got %d", recPy.Code)
	}

	// Spoofed Chrome (missing Accept-Language) blocked
	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
	reqSpoofed := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqSpoofed.Header.Set("User-Agent", chromeUA)
	recSpoofed := httptest.NewRecorder()
	next.handled = false
	if err := rwStandard.ServeHTTP(recSpoofed, reqSpoofed, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recSpoofed.Code != http.StatusForbidden {
		t.Errorf("expected spoofed Chrome to be blocked under standard level, got %d", recSpoofed.Code)
	}

	// Search bot (PerplexityBot) allowed under standard (train_only default)
	reqPerp := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqPerp.Header.Set("User-Agent", "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)")
	recPerp := httptest.NewRecorder()
	next.handled = false
	if err := rwStandard.ServeHTTP(recPerp, reqPerp, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if !next.handled || recPerp.Code != http.StatusOK {
		t.Errorf("expected PerplexityBot to pass under standard level, got %d handled %v", recPerp.Code, next.handled)
	}

	// 2. Level: strict -> blocks search bot (PerplexityBot)
	rwStrict := caddywarden.RouteWarden{
		Enabled:         true,
		BotDefenseLevel: "strict",
	}
	if err := rwStrict.Provision(ctx); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	recPerpStrict := httptest.NewRecorder()
	next.handled = false
	if err := rwStrict.ServeHTTP(recPerpStrict, reqPerp, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recPerpStrict.Code != http.StatusForbidden {
		t.Errorf("expected PerplexityBot to be blocked under strict level, got %d", recPerpStrict.Code)
	}

	// 3. Level: light -> allows spoofed Chrome (browser impersonation off), blocks python-requests
	rwLight := caddywarden.RouteWarden{
		Enabled:         true,
		BotDefenseLevel: "light",
	}
	if err := rwLight.Provision(ctx); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	recSpoofedLight := httptest.NewRecorder()
	next.handled = false
	if err := rwLight.ServeHTTP(recSpoofedLight, reqSpoofed, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if !next.handled || recSpoofedLight.Code != http.StatusOK {
		t.Errorf("expected spoofed Chrome to pass under light level, got %d", recSpoofedLight.Code)
	}

	recPyLight := httptest.NewRecorder()
	next.handled = false
	if err := rwLight.ServeHTTP(recPyLight, reqPy, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recPyLight.Code != http.StatusForbidden {
		t.Errorf("expected python-requests to be blocked under light level, got %d", recPyLight.Code)
	}

	// 4. Caddyfile parsing with bot_defense_level and explicit override
	d := caddyfile.NewTestDispenser(`
		routewarden {
			bot_defense_level standard
			detect_browser_impersonation false
		}
	`)
	var parsedRW caddywarden.RouteWarden
	if err := parsedRW.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile error: %v", err)
	}
	if err := parsedRW.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}
	if parsedRW.DetectBrowserImpersonation {
		t.Errorf("expected DetectBrowserImpersonation to remain false due to explicit override")
	}
	if !parsedRW.BlockAIBots {
		t.Errorf("expected BlockAIBots to be true from standard level preset")
	}

	// Spoofed Chrome should pass because detect_browser_impersonation is false
	recSpoofedOverride := httptest.NewRecorder()
	next.handled = false
	if err := parsedRW.ServeHTTP(recSpoofedOverride, reqSpoofed, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if !next.handled || recSpoofedOverride.Code != http.StatusOK {
		t.Errorf("expected spoofed Chrome to pass with explicit override, got %d", recSpoofedOverride.Code)
	}

	// 5. Caddy native JSON unmarshaling with camelCase and explicit override
	caddyJSON := `{
		"enabled": true,
		"botDefenseLevel": "standard",
		"detectBrowserImpersonation": false
	}`
	var jsonRW caddywarden.RouteWarden
	if err := json.Unmarshal([]byte(caddyJSON), &jsonRW); err != nil {
		t.Fatalf("json.Unmarshal error: %v", err)
	}
	if err := jsonRW.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}
	if jsonRW.DetectBrowserImpersonation {
		t.Errorf("expected DetectBrowserImpersonation to remain false in Caddy JSON unmarshaling")
	}
	if !jsonRW.BlockAIBots {
		t.Errorf("expected BlockAIBots to be true from standard level preset in Caddy JSON")
	}
	recSpoofedJSON := httptest.NewRecorder()
	next.handled = false
	if err := jsonRW.ServeHTTP(recSpoofedJSON, reqSpoofed, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if !next.handled || recSpoofedJSON.Code != http.StatusOK {
		t.Errorf("expected spoofed Chrome to pass in Caddy JSON override, got %d", recSpoofedJSON.Code)
	}

	// 6. Amazonbot and Anthropic/1.0 AI bot defense tests
	reqAmazon := httptest.NewRequest("GET", "/index.html", nil)
	reqAmazon.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)")
	recAmazon := httptest.NewRecorder()
	next.handled = false
	if err := jsonRW.ServeHTTP(recAmazon, reqAmazon, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recAmazon.Code != http.StatusForbidden {
		t.Errorf("expected Amazonbot to be blocked, got %d", recAmazon.Code)
	}

	reqAnthropic := httptest.NewRequest("GET", "/index.html", nil)
	reqAnthropic.Header.Set("User-Agent", "Anthropic/1.0")
	recAnthropic := httptest.NewRecorder()
	next.handled = false
	if err := jsonRW.ServeHTTP(recAnthropic, reqAnthropic, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if next.handled || recAnthropic.Code != http.StatusForbidden {
		t.Errorf("expected Anthropic/1.0 to be blocked, got %d", recAnthropic.Code)
	}
}

func TestRouteWarden_TrailingSlashMatching(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: false,
		BlockPatterns:         []string{`(?i)^/admin/$`},
		Mode:                  "json",
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	var handled bool
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		handled = true
		w.WriteHeader(http.StatusOK)
		return nil
	})

	// 1. Request with trailing slash
	reqSlash := httptest.NewRequest("GET", "/admin/", nil)
	recSlash := httptest.NewRecorder()
	handled = false
	if err := rw.ServeHTTP(recSlash, reqSlash, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if handled || recSlash.Code != http.StatusForbidden {
		t.Errorf("expected /admin/ to be blocked with 403, got %d (handled=%v)", recSlash.Code, handled)
	}

	// 2. Request without trailing slash
	reqNoSlash := httptest.NewRequest("GET", "/admin", nil)
	recNoSlash := httptest.NewRecorder()
	handled = false
	if err := rw.ServeHTTP(recNoSlash, reqNoSlash, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if handled || recNoSlash.Code != http.StatusForbidden {
		t.Errorf("expected /admin to be blocked with 403 (candidate trailing slash), got %d (handled=%v)", recNoSlash.Code, handled)
	}

	// 3. Subpath should not match exact ^/admin/$
	reqSubpath := httptest.NewRequest("GET", "/admin/users", nil)
	recSubpath := httptest.NewRecorder()
	handled = false
	if err := rw.ServeHTTP(recSubpath, reqSubpath, next); err != nil {
		t.Fatalf("ServeHTTP error: %v", err)
	}
	if !handled || recSubpath.Code != http.StatusOK {
		t.Errorf("expected /admin/users to pass with 200, got %d (handled=%v)", recSubpath.Code, handled)
	}
}

func TestRouteWarden_CheckHeaders_WhitespaceAndQuotes(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		CheckHeaders:          []string{"X-Forwarded-Prefix", "X-Rewrite-URL"},
		Mode:                  "json",
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	cases := []struct {
		name        string
		headerKey   string
		headerVal   string
		wantStatus  int
		wantHandled bool
	}{
		{
			name:        "Header with whitespace",
			headerKey:   "X-Forwarded-Prefix",
			headerVal:   "  /.env  ",
			wantStatus:  http.StatusForbidden,
			wantHandled: false,
		},
		{
			name:        "Header wrapped in double quotes",
			headerKey:   "X-Forwarded-Prefix",
			headerVal:   `"/wp-config.php"`,
			wantStatus:  http.StatusForbidden,
			wantHandled: false,
		},
		{
			name:        "Header wrapped in single quotes",
			headerKey:   "X-Rewrite-URL",
			headerVal:   `'/.env'`,
			wantStatus:  http.StatusForbidden,
			wantHandled: false,
		},
		{
			name:        "Comma-separated header with quotes and spaces",
			headerKey:   "X-Forwarded-Prefix",
			headerVal:   `" /safe ", " /.env "`,
			wantStatus:  http.StatusForbidden,
			wantHandled: false,
		},
		{
			name:        "Safe header",
			headerKey:   "X-Forwarded-Prefix",
			headerVal:   `"/dashboard"`,
			wantStatus:  http.StatusOK,
			wantHandled: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var handled bool
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				handled = true
				w.WriteHeader(http.StatusOK)
				return nil
			})
			req := httptest.NewRequest("GET", "/public", nil)
			req.Header.Set(tc.headerKey, tc.headerVal)
			rec := httptest.NewRecorder()
			if err := rw.ServeHTTP(rec, req, next); err != nil {
				t.Fatalf("ServeHTTP error: %v", err)
			}
			if rec.Code != tc.wantStatus || handled != tc.wantHandled {
				t.Errorf("expected status=%d, handled=%v; got status=%d, handled=%v", tc.wantStatus, tc.wantHandled, rec.Code, handled)
			}
		})
	}
}

func TestRouteWarden_EncodedDelimitersAndWhitespaceEvasion(t *testing.T) {
	rw := &caddywarden.RouteWarden{
		Enabled:               true,
		EnableDefaultPatterns: true,
		Mode:                  "json",
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	if err := rw.Provision(ctx); err != nil {
		t.Fatalf("Provision error: %v", err)
	}

	cases := []struct {
		name        string
		path        string
		wantStatus  int
		wantHandled bool
	}{
		{
			name:        "Encoded question mark in sensitive extension (?param)",
			path:        "/backup.sql%3fparam=value",
			wantStatus:  http.StatusForbidden,
			wantHandled: false,
		},
		{
			name:        "Encoded fragment in sensitive file (#section)",
			path:        "/database.sql%23section",
			wantStatus:  http.StatusForbidden,
			wantHandled: false,
		},
		{
			name:        "Encoded query and fragment combined (%3f and %23)",
			path:        "/server.key%3ffoo%23bar",
			wantStatus:  http.StatusForbidden,
			wantHandled: false,
		},
		{
			name:        "Encoded carriage return (%0d)",
			path:        "/.env%0d",
			wantStatus:  http.StatusForbidden,
			wantHandled: false,
		},
		{
			name:        "Encoded newline (%0a)",
			path:        "/.env%0a",
			wantStatus:  http.StatusForbidden,
			wantHandled: false,
		},
		{
			name:        "Encoded horizontal tab (%09)",
			path:        "/.env%09",
			wantStatus:  http.StatusForbidden,
			wantHandled: false,
		},
		{
			name:        "Clean harmless request",
			path:        "/index.html",
			wantStatus:  http.StatusOK,
			wantHandled: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var handled bool
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				handled = true
				w.WriteHeader(http.StatusOK)
				return nil
			})
			req := httptest.NewRequest("GET", tc.path, nil)
			rec := httptest.NewRecorder()
			if err := rw.ServeHTTP(rec, req, next); err != nil {
				t.Fatalf("ServeHTTP error: %v", err)
			}
			if rec.Code != tc.wantStatus || handled != tc.wantHandled {
				t.Errorf("expected status=%d, handled=%v; got status=%d, handled=%v", tc.wantStatus, tc.wantHandled, rec.Code, handled)
			}
		})
	}
}



