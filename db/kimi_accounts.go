package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

const FormatKimiCode = "kimi-code"

const storedFormatKimiCode = "anthropic"

var (
	ErrKimiProfileNeedsAccount = errors.New("a Kimi Code profile needs a signed-in Kimi account")
	ErrKimiAccountInUse        = errors.New("the Kimi account is used by a model profile; change or delete that profile first")
	ErrKimiAccountNotFound     = errors.New("Kimi account not found")
)

const (
	KimiStatusActive      = "active"
	KimiStatusNeedsSignin = "needs_signin"
	SettingKimiDeviceID   = "kimi_device_id"
)

type KimiAccount struct {
	ID              int64     `json:"id"`
	Subject         string    `json:"-"`
	Email           string    `json:"email"`
	AccessToken     string    `json:"-"`
	RefreshToken    string    `json:"-"`
	AccessExpiresAt time.Time `json:"access_expires_at"`
	Status          string    `json:"status"`
	LastError       string    `json:"last_error,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

const kimiAccountCols = `id,subject,email,access_expires_at,status,last_error,created_at,updated_at`

func scanKimiAccount(sc interface{ Scan(...any) error }, a *KimiAccount, tokens bool) error {
	var exp sql.NullTime
	dest := []any{&a.ID, &a.Subject, &a.Email, &exp, &a.Status, &a.LastError, &a.CreatedAt, &a.UpdatedAt}
	if tokens {
		dest = append(dest, &a.AccessToken, &a.RefreshToken)
	}
	if err := sc.Scan(dest...); err != nil {
		return err
	}
	if exp.Valid {
		a.AccessExpiresAt = exp.Time
	}
	if !tokens {
		return nil
	}
	var err error
	if a.AccessToken, err = openSecret(colKimiAccessToken, a.AccessToken); err != nil {
		return err
	}
	a.RefreshToken, err = openSecret(colKimiRefreshToken, a.RefreshToken)
	return err
}

func (d *DB) ListKimiAccounts() ([]*KimiAccount, error) {
	rows, err := d.Query(`SELECT ` + kimiAccountCols + ` FROM kimi_accounts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*KimiAccount
	for rows.Next() {
		var a KimiAccount
		if err := scanKimiAccount(rows, &a, false); err != nil {
			return nil, err
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

func (d *DB) KimiAccountByID(id int64) (*KimiAccount, error) {
	var a KimiAccount
	err := scanKimiAccount(d.QueryRow(`SELECT `+kimiAccountCols+`,access_token,refresh_token FROM kimi_accounts WHERE id=$1`, id), &a, true)
	if err == sql.ErrNoRows {
		return nil, ErrKimiAccountNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (d *DB) UpsertKimiAccount(a *KimiAccount) (int64, error) {
	access, err := sealSecret(colKimiAccessToken, a.AccessToken)
	if err != nil {
		return 0, err
	}
	refresh, err := sealSecret(colKimiRefreshToken, a.RefreshToken)
	if err != nil {
		return 0, err
	}
	status := a.Status
	if status == "" {
		status = KimiStatusActive
	}
	var id int64
	err = d.QueryRow(`INSERT INTO kimi_accounts(subject,email,access_token,refresh_token,access_expires_at,status,last_error)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (subject) DO UPDATE SET email=EXCLUDED.email,access_token=EXCLUDED.access_token,
  refresh_token=EXCLUDED.refresh_token,access_expires_at=EXCLUDED.access_expires_at,
  status=EXCLUDED.status,last_error=EXCLUDED.last_error
RETURNING id`, a.Subject, a.Email, access, refresh, nullTime(a.AccessExpiresAt), status, a.LastError).Scan(&id)
	return id, err
}

func (d *DB) SaveKimiTokens(id int64, access, refresh string, expires time.Time) error {
	accessS, err := sealSecret(colKimiAccessToken, access)
	if err != nil {
		return err
	}
	refreshS, err := sealSecret(colKimiRefreshToken, refresh)
	if err != nil {
		return err
	}
	res, err := d.Exec(`UPDATE kimi_accounts SET access_token=$2,refresh_token=$3,access_expires_at=$4,status='active',last_error='' WHERE id=$1`, id, accessS, refreshS, nullTime(expires))
	if err != nil {
		return err
	}
	return requireOneKimiRow(res)
}

func (d *DB) ClearKimiTokens(id int64, status, lastErr string) error {
	res, err := d.Exec(`UPDATE kimi_accounts SET access_token='',refresh_token='',access_expires_at=NULL,status=$2,last_error=$3 WHERE id=$1`, id, status, lastErr)
	if err != nil {
		return err
	}
	return requireOneKimiRow(res)
}

func (d *DB) SetKimiAccountError(id int64, lastErr string) error {
	_, err := d.Exec(`UPDATE kimi_accounts SET last_error=$2 WHERE id=$1`, id, lastErr)
	return err
}

func (d *DB) DeleteKimiAccount(id int64) error {
	res, err := d.Exec(`DELETE FROM kimi_accounts WHERE id=$1`, id)
	if err != nil {
		if strings.Contains(err.Error(), "violates foreign key constraint") {
			return ErrKimiAccountInUse
		}
		return err
	}
	return requireOneKimiRow(res)
}

func requireOneKimiRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrKimiAccountNotFound
	}
	return nil
}
