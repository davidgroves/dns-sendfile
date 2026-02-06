package acmeclient

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestChallengeResponder_GET_Success(t *testing.T) {
	c := NewChallengeResponder()
	c.Set("token123", "key-auth-response")

	req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/token123", nil)
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("GET valid token: status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "key-auth-response" {
		t.Errorf("GET valid token: body = %q, want %q", rec.Body.String(), "key-auth-response")
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("GET valid token: Content-Type = %q, want application/octet-stream", ct)
	}
}

func TestChallengeResponder_GET_NotFound_UnknownToken(t *testing.T) {
	c := NewChallengeResponder()
	c.Set("known", "response")

	req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/unknown", nil)
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("GET unknown token: status = %d, want 404", rec.Code)
	}
}

func TestChallengeResponder_MethodNotAllowed(t *testing.T) {
	c := NewChallengeResponder()
	c.Set("t", "r")

	req := httptest.NewRequest(http.MethodPost, "/.well-known/acme-challenge/t", nil)
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: status = %d, want 405", rec.Code)
	}
}

func TestChallengeResponder_NotFound_WrongPath(t *testing.T) {
	c := NewChallengeResponder()
	c.Set("t", "r")

	tests := []struct {
		name string
		path string
	}{
		{"root", "/"},
		{"wrong prefix", "/.well-known/acme-challenge"},
		{"path traversal", "/.well-known/acme-challenge/../other"},
		{"invalid token segment", "/.well-known/acme-challenge/foo!!bar"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			rec := httptest.NewRecorder()
			c.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("GET %q: status = %d, want 404", tt.path, rec.Code)
			}
		})
	}
}

func TestChallengeResponder_ValidTokenChars(t *testing.T) {
	c := NewChallengeResponder()
	c.Set("token_1-2", "ok")

	req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/token_1-2", nil)
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("GET token with hyphen/underscore: status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "ok" {
		t.Errorf("body = %q, want ok", rec.Body.String())
	}
}
