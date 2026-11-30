package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func newTestKimiAccount(t *testing.T, d *DB) *KimiAccount {
	t.Helper()
	a := &KimiAccount{Subject: fmt.Sprintf("kimi-user-%d", time.Now().UnixNano()), Email: "kimi@example.com",
		AccessToken: "kimi-plain-access", RefreshToken: "kimi-plain-refresh", AccessExpiresAt: time.Now().Add(time.Hour)}
	id, err := d.UpsertKimiAccount(a)
	if err != nil {
		t.Fatal(err)
	}
	a.ID = id
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM kimi_accounts WHERE id=$1`, id) })
	return a
}

func TestKimiAccountEncryptionRefreshAndProfile(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	a := newTestKimiAccount(t, d)
	var access, refresh string
	if err := d.QueryRow(`SELECT access_token,refresh_token FROM kimi_accounts WHERE id=$1`, a.ID).Scan(&access, &refresh); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(access) || !isEncrypted(refresh) || strings.Contains(access+refresh, "kimi-plain") {
		t.Fatal("Kimi tokens were not encrypted")
	}
	got, err := d.KimiAccountByID(a.ID)
	if err != nil || got.AccessToken != a.AccessToken || got.RefreshToken != a.RefreshToken {
		t.Fatalf("token round trip: %+v %v", got, err)
	}
	list, err := d.ListKimiAccounts()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), "kimi-plain") {
		t.Fatalf("account list leaked tokens: %s", raw)
	}

	expires := time.Now().Add(2 * time.Hour)
	if err := d.SaveKimiTokens(a.ID, "rotated-access", "rotated-refresh", expires); err != nil {
		t.Fatal(err)
	}
	got, _ = d.KimiAccountByID(a.ID)
	if got.AccessToken != "rotated-access" || got.RefreshToken != "rotated-refresh" {
		t.Fatalf("refresh did not rotate: %+v", got)
	}
	if err := d.ClearKimiTokens(a.ID, KimiStatusNeedsSignin, "expired"); err != nil {
		t.Fatal(err)
	}
	got, _ = d.KimiAccountByID(a.ID)
	if got.AccessToken != "" || got.RefreshToken != "" || got.Status != KimiStatusNeedsSignin {
		t.Fatalf("clear: %+v", got)
	}

	if _, err := d.SaveProfile(&LLMProfile{Name: "missing-kimi", Format: FormatKimiCode, Model: "kimi-for-coding"}); !errors.Is(err, ErrKimiProfileNeedsAccount) {
		t.Fatalf("profile without account: %v", err)
	}
	p := &LLMProfile{Name: fmt.Sprintf("kimi-profile-%d", time.Now().UnixNano()), Format: FormatKimiCode,
		Model: "kimi-for-coding", APIKey: "must-not-be-stored", KimiAccountID: a.ID, Streaming: true}
	id, err := d.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTestProfile(t, d, id)
	var format string
	var key *string
	if err := d.QueryRow(`SELECT format,api_key FROM llm_profiles WHERE id=$1`, id).Scan(&format, &key); err != nil {
		t.Fatal(err)
	}
	if format != "anthropic" || key != nil {
		t.Fatalf("stored format=%q key=%v", format, key)
	}
	gotProfile, err := d.ProfileByID(id)
	if err != nil || gotProfile.Format != FormatKimiCode || gotProfile.KimiAccountID != a.ID {
		t.Fatalf("profile: %+v %v", gotProfile, err)
	}
	if err := d.DeleteKimiAccount(a.ID); !errors.Is(err, ErrKimiAccountInUse) {
		t.Fatalf("delete referenced account: %v", err)
	}
}
