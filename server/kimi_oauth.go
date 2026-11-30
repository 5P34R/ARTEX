package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const (
	kimiClientID      = "17e5f671-d194-4dfb-9706-5516cb48c098"
	kimiDeviceGrant   = "urn:ietf:params:oauth:grant-type:device_code"
	kimiRefreshMargin = 5 * time.Minute
	kimiHTTPTimeout   = 30 * time.Second
)

type kimiEndpoints struct {
	Device string
	Token  string
	Models string
}

var defaultKimiEndpoints = kimiEndpoints{
	Device: "https://auth.kimi.com/api/oauth/device_authorization",
	Token:  "https://auth.kimi.com/api/oauth/token",
	Models: agent.KimiCodeBaseURL + "/v1/models",
}

type kimiPending struct {
	id         string
	deviceCode string
	interval   time.Duration
	expiresAt  time.Time
	status     string
	accountID  int64
	err        string
}

type kimiOAuth struct {
	pg        func() *db.DB
	endpoints kimiEndpoints
	client    *http.Client
	now       func() time.Time
	sleep     func(context.Context, time.Duration) error

	mu      sync.Mutex
	pending map[string]*kimiPending

	deviceMu  sync.Mutex
	refreshMu sync.Mutex
	refreshBy map[int64]*sync.Mutex
	onChange  func()
}

func newKimiOAuth(pg func() *db.DB) *kimiOAuth {
	return &kimiOAuth{
		pg: pg, endpoints: defaultKimiEndpoints,
		client: &http.Client{Timeout: kimiHTTPTimeout}, now: time.Now,
		sleep: func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		},
		pending: map[string]*kimiPending{}, refreshBy: map[int64]*sync.Mutex{},
	}
}

func (o *kimiOAuth) deviceID() (string, error) {
	o.deviceMu.Lock()
	defer o.deviceMu.Unlock()
	pg := o.pg()
	if pg == nil {
		return "", errors.New("database unavailable")
	}
	if id, ok, err := pg.GetSetting(db.SettingKimiDeviceID); err != nil {
		return "", err
	} else if ok && id != "" {
		return id, nil
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	if err := pg.SetSetting(db.SettingKimiDeviceID, id); err != nil {
		return "", err
	}
	return id, nil
}

func (o *kimiOAuth) newRequest(ctx context.Context, method, endpoint string, body io.Reader) (*http.Request, error) {
	deviceID, err := o.deviceID()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}
	for k, values := range agent.KimiCommonHeaders(deviceID) {
		req.Header[k] = append([]string(nil), values...)
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

type kimiTokenResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresIn        int64  `json:"expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

type kimiOAuthError struct {
	code        string
	description string
}

func (e *kimiOAuthError) Error() string {
	if e.description != "" {
		return e.code + ": " + e.description
	}
	return e.code
}

func (o *kimiOAuth) postToken(ctx context.Context, form url.Values) (*kimiTokenResponse, int, *kimiOAuthError, error) {
	req, err := o.newRequest(ctx, http.MethodPost, o.endpoints.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var body struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(raw, &body)
		if body.Error != "" {
			return nil, resp.StatusCode, &kimiOAuthError{code: body.Error, description: body.Description}, nil
		}
		return nil, resp.StatusCode, nil, fmt.Errorf("Kimi token endpoint HTTP %d: %s", resp.StatusCode, kimiExcerpt(string(raw), 200))
	}
	var tok kimiTokenResponse
	if err := json.Unmarshal(raw, &tok); err != nil {
		return nil, resp.StatusCode, nil, fmt.Errorf("decode Kimi token response: %w", err)
	}
	if tok.Error != "" {
		return nil, resp.StatusCode, &kimiOAuthError{code: tok.Error, description: tok.ErrorDescription}, nil
	}
	if tok.AccessToken == "" {
		return nil, resp.StatusCode, nil, errors.New("Kimi token response returned no access token")
	}
	if tok.ExpiresIn <= 0 {
		tok.ExpiresIn = 3600
	}
	return &tok, resp.StatusCode, nil, nil
}

type kimiDeviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	Interval                int    `json:"interval"`
	ExpiresIn               int    `json:"expires_in"`
}

type kimiSigninDTO struct {
	SessionID       string `json:"session_id"`
	VerificationURL string `json:"verification_url"`
	UserCode        string `json:"user_code"`
	ExpiresIn       int    `json:"expires_in"`
}

func (o *kimiOAuth) startSignin(parent context.Context) (*kimiSigninDTO, error) {
	req, err := o.newRequest(parent, http.MethodPost, o.endpoints.Device, strings.NewReader(url.Values{"client_id": {kimiClientID}}.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Kimi device authorization HTTP %d: %s", resp.StatusCode, kimiExcerpt(string(raw), 200))
	}
	var device kimiDeviceAuthorization
	if err := json.Unmarshal(raw, &device); err != nil {
		return nil, err
	}
	if device.DeviceCode == "" || device.UserCode == "" || device.VerificationURI == "" {
		return nil, errors.New("Kimi device authorization response is missing required fields")
	}
	if device.ExpiresIn <= 0 {
		device.ExpiresIn = 600
	}
	if device.Interval < 1 {
		device.Interval = 5
	}
	id, err := randomToken(24)
	if err != nil {
		return nil, err
	}
	verification := device.VerificationURIComplete
	if verification == "" {
		verification = device.VerificationURI
	}
	p := &kimiPending{id: id, deviceCode: device.DeviceCode, interval: time.Duration(device.Interval) * time.Second,
		expiresAt: o.now().Add(time.Duration(device.ExpiresIn) * time.Second), status: "pending"}
	o.mu.Lock()
	for key, old := range o.pending {
		if o.now().After(old.expiresAt) {
			delete(o.pending, key)
		}
	}
	o.pending[id] = p
	o.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, time.Duration(device.ExpiresIn)*time.Second)
	go func() {
		defer cancel()
		o.poll(ctx, id)
	}()
	log.Printf("[kimi] device sign-in started")
	return &kimiSigninDTO{SessionID: id, VerificationURL: verification, UserCode: device.UserCode, ExpiresIn: device.ExpiresIn}, nil
}

func (o *kimiOAuth) setPending(id, status string, accountID int64, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	p := o.pending[id]
	p.status, p.accountID = status, accountID
	if err != nil {
		p.err = err.Error()
	}
}

func (o *kimiOAuth) poll(ctx context.Context, id string) {
	o.mu.Lock()
	p := o.pending[id]
	deviceCode, interval, expiresAt := p.deviceCode, p.interval, p.expiresAt
	o.mu.Unlock()
	for {
		tok, _, oauthErr, err := o.postToken(ctx, url.Values{
			"grant_type": {kimiDeviceGrant}, "client_id": {kimiClientID}, "device_code": {deviceCode},
		})
		if err == nil && oauthErr == nil {
			a, err := o.completeSignin(tok)
			if err != nil {
				o.setPending(id, "error", 0, err)
				return
			}
			o.setPending(id, "complete", a.ID, nil)
			o.changed()
			log.Printf("[kimi] signed in account #%d", a.ID)
			return
		}
		if err != nil {
			o.setPending(id, "error", 0, fmt.Errorf("Kimi device token request failed: %w", err))
			return
		}
		switch oauthErr.code {
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		case "expired_token":
			o.setPending(id, "error", 0, errors.New("Kimi device code expired; start sign-in again"))
			return
		case "access_denied":
			o.setPending(id, "error", 0, errors.New("Kimi device authorization was denied"))
			return
		default:
			o.setPending(id, "error", 0, fmt.Errorf("Kimi device authorization failed: %w", oauthErr))
			return
		}
		if !o.now().Before(expiresAt) {
			o.setPending(id, "error", 0, errors.New("Kimi device sign-in timed out; start sign-in again"))
			return
		}
		if err := o.sleep(ctx, interval); err != nil {
			o.setPending(id, "error", 0, errors.New("Kimi device sign-in was cancelled or expired; start sign-in again"))
			return
		}
	}
}

func kimiAccessClaims(access string) (subject, email string, err error) {
	parts := strings.Split(access, ".")
	if len(parts) != 3 {
		return "", "", errors.New("Kimi access token is not a JWT with an account identity")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", errors.New("decode Kimi access token identity")
	}
	var claims struct {
		Subject string `json:"sub"`
		UserID  string `json:"user_id"`
		Email   string `json:"email"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return "", "", errors.New("decode Kimi access token claims")
	}
	subject = claims.UserID
	if subject == "" {
		subject = claims.Subject
	}
	if subject == "" {
		return "", "", errors.New("Kimi access token has no user_id or sub claim")
	}
	return subject, claims.Email, nil
}

func (o *kimiOAuth) completeSignin(tok *kimiTokenResponse) (*db.KimiAccount, error) {
	subject, email, err := kimiAccessClaims(tok.AccessToken)
	if err != nil {
		return nil, err
	}
	a := &db.KimiAccount{Subject: subject, Email: email, AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken,
		AccessExpiresAt: o.now().Add(time.Duration(tok.ExpiresIn) * time.Second), Status: db.KimiStatusActive}
	id, err := o.pg().UpsertKimiAccount(a)
	if err != nil {
		return nil, err
	}
	a.ID = id
	return a, nil
}

func (o *kimiOAuth) changed() {
	if o.onChange != nil {
		o.onChange()
	}
}

func (o *kimiOAuth) accountLock(id int64) *sync.Mutex {
	o.refreshMu.Lock()
	defer o.refreshMu.Unlock()
	mu := o.refreshBy[id]
	if mu == nil {
		mu = &sync.Mutex{}
		o.refreshBy[id] = mu
	}
	return mu
}

var errKimiSignin = errors.New("sign in again in System > LLM")

func (o *kimiOAuth) accessToken(ctx context.Context, id int64) (string, error) {
	pg := o.pg()
	if pg == nil {
		return "", errors.New("database unavailable")
	}
	mu := o.accountLock(id)
	mu.Lock()
	defer mu.Unlock()
	a, err := pg.KimiAccountByID(id)
	if err != nil {
		return "", err
	}
	if a.Status == db.KimiStatusNeedsSignin {
		return "", fmt.Errorf("Kimi account is signed out: %w", errKimiSignin)
	}
	now := o.now()
	if a.AccessToken != "" && a.AccessExpiresAt.After(now.Add(kimiRefreshMargin)) {
		return a.AccessToken, nil
	}
	if a.RefreshToken == "" {
		_ = pg.ClearKimiTokens(id, db.KimiStatusNeedsSignin, "no refresh token")
		return "", fmt.Errorf("Kimi account has no refresh token: %w", errKimiSignin)
	}
	var tok *kimiTokenResponse
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			if err := o.sleep(ctx, time.Duration(attempt)*time.Second); err != nil {
				return "", err
			}
		}
		var oauthErr *kimiOAuthError
		tok, _, oauthErr, err = o.postToken(ctx, url.Values{
			"grant_type": {"refresh_token"}, "client_id": {kimiClientID}, "refresh_token": {a.RefreshToken},
		})
		if oauthErr != nil {
			switch oauthErr.code {
			case "invalid_grant", "invalid_refresh_token", "token_expired", "refresh_token_expired", "refresh_token_invalidated", "refresh_token_reused", "invalid_client":
				_ = pg.ClearKimiTokens(id, db.KimiStatusNeedsSignin, oauthErr.Error())
				o.changed()
				return "", fmt.Errorf("Kimi sign-in expired (%s): %w", oauthErr.code, errKimiSignin)
			}
		}
		if err == nil && oauthErr == nil {
			break
		}
		if oauthErr != nil {
			err = oauthErr
		}
	}
	if err != nil || tok == nil {
		if err == nil {
			err = errors.New("token refresh failed")
		}
		_ = pg.SetKimiAccountError(id, "token refresh failed: "+err.Error())
		if a.AccessToken != "" && a.AccessExpiresAt.After(now) {
			return a.AccessToken, nil
		}
		return "", fmt.Errorf("refresh Kimi access token: %w", err)
	}
	refresh := tok.RefreshToken
	if refresh == "" {
		refresh = a.RefreshToken
	}
	if err := pg.SaveKimiTokens(id, tok.AccessToken, refresh, now.Add(time.Duration(tok.ExpiresIn)*time.Second)); err != nil {
		return "", fmt.Errorf("store refreshed Kimi tokens: %w", err)
	}
	return tok.AccessToken, nil
}

type kimiTokenSource struct {
	o         *kimiOAuth
	accountID int64
}

func (t kimiTokenSource) AccessToken(ctx context.Context) (string, error) {
	return t.o.accessToken(ctx, t.accountID)
}

func (o *kimiOAuth) signOut(id int64) error {
	mu := o.accountLock(id)
	mu.Lock()
	defer mu.Unlock()
	return o.pg().ClearKimiTokens(id, db.KimiStatusNeedsSignin, "signed out")
}

func (o *kimiOAuth) listModels(ctx context.Context, id int64) ([]map[string]string, error) {
	token, err := o.accessToken(ctx, id)
	if err != nil {
		return nil, err
	}
	req, err := o.newRequest(ctx, http.MethodGet, o.endpoints.Models, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("list Kimi models: HTTP %d: %s", resp.StatusCode, kimiExcerpt(string(raw), 200))
	}
	var body struct {
		Data []struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&body); err != nil {
		return nil, err
	}
	out := make([]map[string]string, 0, len(body.Data))
	for _, m := range body.Data {
		if m.ID == "" {
			continue
		}
		name := m.DisplayName
		if name == "" {
			name = m.ID
		}
		out = append(out, map[string]string{"id": m.ID, "name": name})
	}
	return out, nil
}

type kimiAccountDTO struct {
	ID              string    `json:"id"`
	Email           string    `json:"email"`
	Status          string    `json:"status"`
	LastError       string    `json:"last_error,omitempty"`
	AccessExpiresAt time.Time `json:"access_expires_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func kimiAccountToDTO(a *db.KimiAccount) kimiAccountDTO {
	return kimiAccountDTO{ID: strconv.FormatInt(a.ID, 10), Email: a.Email, Status: a.Status,
		LastError: a.LastError, AccessExpiresAt: a.AccessExpiresAt, UpdatedAt: a.UpdatedAt}
}

func (s *Server) kimiListAccounts(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	list, err := pg.ListKimiAccounts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]kimiAccountDTO, 0, len(list))
	for _, a := range list {
		out = append(out, kimiAccountToDTO(a))
	}
	writeJSON(w, 200, map[string]any{"accounts": out})
}

func (s *Server) kimiStartSignin(w http.ResponseWriter, r *http.Request) {
	flow, err := s.kimi.startSignin(s.ctx)
	if err != nil {
		writeErr(w, 500, "start Kimi Code sign-in: "+err.Error())
		return
	}
	writeJSON(w, 200, flow)
}

func (s *Server) kimiSigninStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.kimi.mu.Lock()
	p := s.kimi.pending[id]
	if p == nil {
		s.kimi.mu.Unlock()
		writeErr(w, 404, "Kimi sign-in session not found or expired")
		return
	}
	status, accountID, message := p.status, p.accountID, p.err
	s.kimi.mu.Unlock()
	out := map[string]any{"status": status, "error": message}
	if accountID != 0 {
		if a, err := s.kimi.pg().KimiAccountByID(accountID); err == nil {
			out["account"] = kimiAccountToDTO(a)
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) kimiSignOut(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid account id")
		return
	}
	if err := s.kimi.signOut(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.afterKimiChange()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) kimiDeleteAccount(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid account id")
		return
	}
	if a, err := s.kimi.pg().KimiAccountByID(id); err == nil && a.RefreshToken != "" {
		writeErr(w, 409, "sign the account out first")
		return
	}
	switch err := s.kimi.pg().DeleteKimiAccount(id); {
	case errors.Is(err, db.ErrKimiAccountInUse):
		writeErr(w, 409, err.Error())
	case errors.Is(err, db.ErrKimiAccountNotFound):
		writeErr(w, 404, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		writeJSON(w, 200, map[string]any{"ok": true})
	}
}

func (s *Server) kimiListModels(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid account id")
		return
	}
	models, err := s.kimi.listModels(r.Context(), id)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "models": models})
}

func (s *Server) afterKimiChange() {
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
}

func kimiExcerpt(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}
