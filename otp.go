package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"time"
)

const otpTTL = 5 * time.Minute

// issueOTP replaces any pending code for this user and purpose, and returns the
// new one. ponytail: the caller hands the code straight back to the client
// instead of emailing it — swap this for a mailer before going live.
func issueOTP(userID int64, purpose string) (string, error) {
	code, err := randCode()
	if err != nil {
		return "", err
	}
	if _, err := db.Exec(`INSERT INTO otps (user_id, purpose, code, expires_at) VALUES (?,?,?,?)
		ON CONFLICT(user_id, purpose) DO UPDATE SET code=excluded.code, expires_at=excluded.expires_at`,
		userID, purpose, code, time.Now().UTC().Add(otpTTL)); err != nil {
		return "", err
	}
	log.Printf("OTP for user %d (%s): %s", userID, purpose, code)
	return code, nil
}

// consumeOTP redeems a code exactly once: the delete is both the check and the
// spend, so two concurrent verifies cannot both win.
func consumeOTP(userID int64, purpose, code string) (bool, error) {
	res, err := db.Exec(`DELETE FROM otps WHERE user_id=? AND purpose=? AND code=? AND expires_at > ?`,
		userID, purpose, code, time.Now().UTC())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func newSession(userID int64) (string, error) {
	token, err := randHex(32)
	if err != nil {
		return "", err
	}
	if _, err := db.Exec(`INSERT INTO sessions (token, user_id) VALUES (?, ?)`, token, userID); err != nil {
		return "", err
	}
	return token, nil
}

func sessionEmail(token string) (string, error) {
	var email string
	err := db.QueryRow(`SELECT u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?`,
		token).Scan(&email)
	if err == sql.ErrNoRows {
		return "", err
	}
	return email, err
}

func randCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n), nil
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
