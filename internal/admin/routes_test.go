package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminAccess(t *testing.T) {
	app := New(Options{Password: "test-password"})
	request := httptest.NewRequest("GET", "/api/state", nil)
	response := httptest.NewRecorder()
	app.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status %d", response.Code)
	}
	request = httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"Password":"test-password"}`))
	response = httptest.NewRecorder()
	app.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("login status %d: %s", response.Code, response.Body)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly {
		t.Fatal("missing protected cookie")
	}
	request = httptest.NewRequest("POST", "/api/users", strings.NewReader(`{}`))
	request.AddCookie(cookies[0])
	response = httptest.NewRecorder()
	app.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF status %d", response.Code)
	}
}
