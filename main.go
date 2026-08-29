package main

import (
	"crypto/rand"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"log"
	"math/big"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	_ "modernc.org/sqlite"
	"golang.org/x/crypto/bcrypt"
)

//go:embed index.html
var static embed.FS

var db *sql.DB

const otpTTL = 5 * time.Minute

func main() {
	var err error
	db, err = sql.Open("sqlite", "otp.db")
	if err != nil {
		log.Fatal(err)
	}
	if _, err := db.Exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password TEXT NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS otps (
  user_id INTEGER NOT NULL REFERENCES users(id),
  purpose TEXT NOT NULL,
  code TEXT NOT NULL,
  expires_at DATETIME NOT NULL,
  PRIMARY KEY (user_id, purpose)
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);`); err != nil {
		log.Fatal(err)
	}

	r := gin.Default()
	r.GET("/", func(c *gin.Context) {
		b, _ := static.ReadFile("index.html")
		c.Data(200, "text/html; charset=utf-8", b)
	})
	r.POST("/api/register", register)
	r.POST("/api/login", login)
	r.POST("/api/verify", verify)
	r.POST("/api/resend", resend)
	r.GET("/api/me", me)
	log.Fatal(r.Run(":8080"))
}

type credentials struct {
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required,min=8"`
}

func register(c *gin.Context) {
	var in credentials
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	res, err := db.Exec(`INSERT INTO users (email, password) VALUES (?, ?)`, normalize(in.Email), string(hash))
	if err != nil {
		// ponytail: only realistic constraint here is the unique email
		c.JSON(409, gin.H{"error": "email already registered"})
		return
	}
	id, _ := res.LastInsertId()
	c.JSON(200, gin.H{"message": "OTP sent", "otp": issueOTP(id, "register")})
}

func login(c *gin.Context) {
	var in credentials
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	id, hash, verified, err := findUser(normalize(in.Email))
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil {
		c.JSON(401, gin.H{"error": "invalid email or password"})
		return
	}
	purpose := "login"
	if !verified {
		purpose = "register"
	}
	c.JSON(200, gin.H{"message": "OTP sent", "purpose": purpose, "otp": issueOTP(id, purpose)})
}

func resend(c *gin.Context) {
	var in struct {
		Email   string `json:"email" binding:"required,email"`
		Purpose string `json:"purpose"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	id, _, _, err := findUser(normalize(in.Email))
	if err != nil {
		// don't leak which emails exist
		c.JSON(200, gin.H{"message": "OTP sent"})
		return
	}
	if in.Purpose != "register" {
		in.Purpose = "login"
	}
	c.JSON(200, gin.H{"message": "OTP sent", "otp": issueOTP(id, in.Purpose)})
}

func verify(c *gin.Context) {
	var in struct {
		Email   string `json:"email" binding:"required,email"`
		Code    string `json:"code" binding:"required,len=6"`
		Purpose string `json:"purpose"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	id, _, _, err := findUser(normalize(in.Email))
	if err != nil {
		c.JSON(401, gin.H{"error": "invalid or expired code"})
		return
	}
	if in.Purpose != "register" {
		in.Purpose = "login"
	}
	// single-use: the delete both checks and consumes the code
	res, err := db.Exec(`DELETE FROM otps WHERE user_id=? AND purpose=? AND code=? AND expires_at > ?`,
		id, in.Purpose, in.Code, time.Now().UTC())
	if err != nil {
		c.JSON(500, gin.H{"error": "server error"})
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		c.JSON(401, gin.H{"error": "invalid or expired code"})
		return
	}
	db.Exec(`UPDATE users SET verified=1 WHERE id=?`, id)
	token := randHex(32)
	if _, err := db.Exec(`INSERT INTO sessions (token, user_id) VALUES (?, ?)`, token, id); err != nil {
		c.JSON(500, gin.H{"error": "server error"})
		return
	}
	c.JSON(200, gin.H{"token": token})
}

func me(c *gin.Context) {
	token := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
	var email string
	err := db.QueryRow(`SELECT u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?`, token).Scan(&email)
	if err != nil {
		c.JSON(401, gin.H{"error": "unauthorized"})
		return
	}
	c.JSON(200, gin.H{"email": email})
}

func findUser(email string) (id int64, hash string, verified bool, err error) {
	err = db.QueryRow(`SELECT id, password, verified FROM users WHERE email=?`, email).Scan(&id, &hash, &verified)
	return
}

func normalize(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// issueOTP replaces any pending code for this user+purpose and returns the new one.
// ponytail: returned in the response instead of emailed — swap for a mailer in prod.
func issueOTP(userID int64, purpose string) string {
	code := randCode()
	if _, err := db.Exec(`INSERT INTO otps (user_id, purpose, code, expires_at) VALUES (?,?,?,?)
		ON CONFLICT(user_id, purpose) DO UPDATE SET code=excluded.code, expires_at=excluded.expires_at`,
		userID, purpose, code, time.Now().UTC().Add(otpTTL)); err != nil {
		log.Println("issueOTP:", err)
	}
	log.Printf("OTP for user %d (%s): %s", userID, purpose, code)
	return code
}

func randCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		panic(errors.New("no entropy"))
	}
	return fmt.Sprintf("%06d", n)
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}
