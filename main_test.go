package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	_ "modernc.org/sqlite"
)

func TestMain(m *testing.M) {
	gin.SetMode(gin.TestMode)
	m.Run()
}

// post sends a JSON body and returns the status plus the decoded response.
func post(t *testing.T, r http.Handler, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return do(t, r, req)
}

func do(t *testing.T, r http.Handler, req *http.Request) (int, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	out := map[string]any{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: bad JSON %q: %v", req.Method, req.URL, w.Body.String(), err)
	}
	return w.Code, out
}

func setup(t *testing.T) http.Handler {
	t.Helper()
	d, err := openDB("file:" + t.Name() + "?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	db = d
	t.Cleanup(func() { d.Close() })
	return routes()
}

func str(t *testing.T, body map[string]any, key string) string {
	t.Helper()
	v, ok := body[key].(string)
	if !ok {
		t.Fatalf("missing %q in %v", key, body)
	}
	return v
}

func TestRegisterVerifyLogin(t *testing.T) {
	r := setup(t)

	code, body := post(t, r, "/api/register", `{"email":"A@B.com","password":"password1"}`)
	if code != 200 {
		t.Fatalf("register: %d %v", code, body)
	}
	otp := str(t, body, "otp")

	if code, body := post(t, r, "/api/verify",
		`{"email":"a@b.com","code":"`+otp+`","purpose":"register"}`); code != 200 {
		t.Fatalf("verify: %d %v", code, body)
	}

	// the code is spent, so replaying it must not mint a second session
	if code, _ := post(t, r, "/api/verify",
		`{"email":"a@b.com","code":"`+otp+`","purpose":"register"}`); code != 401 {
		t.Fatalf("replayed code accepted: %d", code)
	}

	// login is case-insensitive on the email and hands back a login-purpose code
	code, body = post(t, r, "/api/login", `{"email":"a@b.COM ","password":"password1"}`)
	if code != 200 {
		t.Fatalf("login: %d %v", code, body)
	}
	if got := str(t, body, "purpose"); got != "login" {
		t.Fatalf("purpose = %q, want login", got)
	}

	code, body = post(t, r, "/api/verify", `{"email":"a@b.com","code":"`+str(t, body, "otp")+`"}`)
	if code != 200 {
		t.Fatalf("login verify: %d %v", code, body)
	}
	token := str(t, body, "token")

	req := httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	code, body = do(t, r, req)
	if code != 200 || body["email"] != "a@b.com" {
		t.Fatalf("me: %d %v", code, body)
	}
}

func TestResendInvalidatesPreviousCode(t *testing.T) {
	r := setup(t)
	_, body := post(t, r, "/api/register", `{"email":"a@b.com","password":"password1"}`)
	first := str(t, body, "otp")

	_, body = post(t, r, "/api/resend", `{"email":"a@b.com","purpose":"register"}`)
	second := str(t, body, "otp")

	if first == second {
		t.Skip("same code drawn twice; nothing to prove")
	}
	if code, _ := post(t, r, "/api/verify",
		`{"email":"a@b.com","code":"`+first+`","purpose":"register"}`); code != 401 {
		t.Fatalf("superseded code accepted: %d", code)
	}
	if code, _ := post(t, r, "/api/verify",
		`{"email":"a@b.com","code":"`+second+`","purpose":"register"}`); code != 200 {
		t.Fatalf("current code rejected: %d", code)
	}
}

func TestRejections(t *testing.T) {
	r := setup(t)
	post(t, r, "/api/register", `{"email":"a@b.com","password":"password1"}`)

	for _, tc := range []struct {
		name, path, body string
		want             int
	}{
		{"duplicate email", "/api/register", `{"email":"a@b.com","password":"password1"}`, 409},
		{"short password", "/api/register", `{"email":"c@d.com","password":"short"}`, 400},
		{"malformed email", "/api/register", `{"email":"nope","password":"password1"}`, 400},
		{"wrong password", "/api/login", `{"email":"a@b.com","password":"wrongpass"}`, 401},
		{"unknown account", "/api/login", `{"email":"zz@b.com","password":"password1"}`, 401},
		{"wrong code", "/api/verify", `{"email":"a@b.com","code":"000000","purpose":"register"}`, 401},
	} {
		if code, body := post(t, r, tc.path, tc.body); code != tc.want {
			t.Errorf("%s: got %d want %d (%v)", tc.name, code, tc.want, body)
		}
	}

	// an unknown email must not confirm itself by answering differently
	if code, _ := post(t, r, "/api/resend", `{"email":"zz@b.com"}`); code != 200 {
		t.Errorf("resend leaked account existence: %d", code)
	}

	if code, _ := do(t, r, httptest.NewRequest("GET", "/api/me", nil)); code != 401 {
		t.Errorf("me without token: %d", code)
	}
}
