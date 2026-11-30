package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func testKimiJWT(subject string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"user_id":%q,"email":"kimi@example.com"}`, subject)))
	return header + "." + claims + ".signature"
}

type fakeKimiAuth struct {
	srv       *httptest.Server
	subject   string
	polls     atomic.Int32
	refreshes atomic.Int32
	terminal  atomic.Bool
}

func newFakeKimiAuth(t *testing.T) *fakeKimiAuth {
	t.Helper()
	f := &fakeKimiAuth{subject: fmt.Sprintf("kimi-user-%d", time.Now().UnixNano())}
	mux := http.NewServeMux()
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") != kimiClientID || r.Header.Get("X-Msh-Platform") != "kimi_cli" || r.Header.Get("X-Msh-Device-Id") == "" {
			t.Errorf("device request: form=%v headers=%v", r.Form, r.Header)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"device_code": "device-code", "user_code": "ABCD-1234",
			"verification_uri": "https://kimi.example/device", "verification_uri_complete": "https://kimi.example/device?code=ABCD-1234", "interval": 1, "expires_in": 60})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") != kimiClientID {
			t.Errorf("client_id = %q", r.Form.Get("client_id"))
		}
		switch r.Form.Get("grant_type") {
		case kimiDeviceGrant:
			if r.Form.Get("device_code") != "device-code" {
				t.Errorf("device_code = %q", r.Form.Get("device_code"))
			}
			n := f.polls.Add(1)
			if n == 1 || n == 2 {
				w.WriteHeader(http.StatusBadRequest)
				code := "authorization_pending"
				if n == 2 {
					code = "slow_down"
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": testKimiJWT(f.subject), "refresh_token": "refresh-1", "expires_in": 3600})
		case "refresh_token":
			f.refreshes.Add(1)
			if f.terminal.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": testKimiJWT(f.subject), "refresh_token": "refresh-r1", "expires_in": 3600})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/models", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			t.Error("model request has no bearer token")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": "kimi-for-coding"}, {"id": "k3", "display_name": "Kimi K3"}}})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func newTestKimiOAuth(t *testing.T, f *fakeKimiAuth) (*kimiOAuth, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, db.SettingKimiDeviceID)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM kimi_accounts WHERE subject=$1`, f.subject)
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, db.SettingKimiDeviceID)
	})
	o := newKimiOAuth(func() *db.DB { return d })
	o.endpoints = kimiEndpoints{Device: f.srv.URL + "/device", Token: f.srv.URL + "/token", Models: f.srv.URL + "/models"}
	o.sleep = func(context.Context, time.Duration) error { return nil }
	return o, d
}

func TestKimiDeviceSigninRefreshModelsAndSignout(t *testing.T) {
	f := newFakeKimiAuth(t)
	o, d := newTestKimiOAuth(t, f)
	flow, err := o.startSignin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if flow.UserCode != "ABCD-1234" || flow.VerificationURL != "https://kimi.example/device?code=ABCD-1234" {
		t.Fatalf("flow: %+v", flow)
	}
	var accountID int64
	for range 100 {
		o.mu.Lock()
		p := o.pending[flow.SessionID]
		status, errText, id := p.status, p.err, p.accountID
		o.mu.Unlock()
		if status == "error" {
			t.Fatal(errText)
		}
		if status == "complete" {
			accountID = id
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if accountID == 0 || f.polls.Load() != 3 {
		t.Fatalf("sign-in did not complete: account=%d polls=%d", accountID, f.polls.Load())
	}
	ts := kimiTokenSource{o: o, accountID: accountID}
	if token, err := ts.AccessToken(context.Background()); err != nil || token == "" {
		t.Fatalf("fresh token: %q %v", token, err)
	}
	o.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, err := ts.AccessToken(context.Background()); err != nil {
		t.Fatal(err)
	}
	a, _ := d.KimiAccountByID(accountID)
	if a.RefreshToken != "refresh-r1" || f.refreshes.Load() != 1 {
		t.Fatalf("refresh: %+v count=%d", a, f.refreshes.Load())
	}
	models, err := o.listModels(context.Background(), accountID)
	if err != nil || len(models) != 2 || models[1]["name"] != "Kimi K3" {
		t.Fatalf("models: %+v %v", models, err)
	}
	if err := o.signOut(accountID); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AccessToken(context.Background()); !errors.Is(err, errKimiSignin) {
		t.Fatalf("after sign-out: %v", err)
	}
}

func TestKimiTerminalRefreshRequiresSignin(t *testing.T) {
	f := newFakeKimiAuth(t)
	o, d := newTestKimiOAuth(t, f)
	a := &db.KimiAccount{Subject: f.subject, AccessToken: testKimiJWT(f.subject), RefreshToken: "old-refresh", AccessExpiresAt: time.Now()}
	id, err := d.UpsertKimiAccount(a)
	if err != nil {
		t.Fatal(err)
	}
	f.terminal.Store(true)
	_, err = (kimiTokenSource{o: o, accountID: id}).AccessToken(context.Background())
	if !errors.Is(err, errKimiSignin) {
		t.Fatalf("terminal refresh: %v", err)
	}
	got, _ := d.KimiAccountByID(id)
	if got.Status != db.KimiStatusNeedsSignin || got.RefreshToken != "" {
		t.Fatalf("account: %+v", got)
	}
}

func TestKimiAccessClaimsRequiresIdentity(t *testing.T) {
	if _, _, err := kimiAccessClaims("not-a-jwt"); err == nil {
		t.Fatal("accepted an access token without an account identity")
	}
}

func TestKimiTokenErrorInOKResponse(t *testing.T) {
	f := newFakeKimiAuth(t)
	o, _ := newTestKimiOAuth(t, f)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
	}))
	defer srv.Close()
	o.endpoints.Token = srv.URL
	_, _, oauthErr, err := o.postToken(context.Background(), nil)
	if err != nil || oauthErr == nil || oauthErr.code != "authorization_pending" {
		t.Fatalf("oauthErr=%v err=%v", oauthErr, err)
	}
}
