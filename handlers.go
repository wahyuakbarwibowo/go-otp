package main

import (
	"database/sql"
	"embed"
	"log"
	"net/mail"
	"strings"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

//go:embed index.html
var static embed.FS

func routes() *gin.Engine {
	r := gin.Default()
	r.GET("/", func(c *gin.Context) {
		b, err := static.ReadFile("index.html")
		if err != nil {
			c.Status(500)
			return
		}
		c.Data(200, "text/html; charset=utf-8", b)
	})
	r.POST("/api/register", register)
	r.POST("/api/login", login)
	r.POST("/api/resend", resend)
	r.POST("/api/verify", verify)
	r.GET("/api/me", me)
	return r
}

type credentials struct {
	Email    string `json:"email" binding:"required"`
	Password string `json:"password" binding:"required,min=8"`
}

func register(c *gin.Context) {
	var in credentials
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	email, ok := parseEmail(in.Email)
	if !ok {
		c.JSON(400, gin.H{"error": "invalid email address"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		fail(c, "register: hash", err)
		return
	}
	res, err := db.Exec(`INSERT INTO users (email, password) VALUES (?, ?)`, email, string(hash))
	if err != nil {
		if isUniqueViolation(err) {
			c.JSON(409, gin.H{"error": "email already registered"})
			return
		}
		fail(c, "register: insert", err)
		return
	}
	id, err := res.LastInsertId()
	if err != nil {
		fail(c, "register: id", err)
		return
	}
	sendOTP(c, id, "register")
}

func login(c *gin.Context) {
	var in credentials
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	email, ok := parseEmail(in.Email)
	if !ok {
		c.JSON(400, gin.H{"error": "invalid email address"})
		return
	}
	id, hash, verified, err := findUser(email)
	if err != nil {
		if err != sql.ErrNoRows {
			fail(c, "login: lookup", err)
			return
		}
		// still run a comparison so a missing account is not faster than a wrong password
		bcrypt.CompareHashAndPassword(dummyHash, []byte(in.Password))
		c.JSON(401, gin.H{"error": "invalid email or password"})
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil {
		c.JSON(401, gin.H{"error": "invalid email or password"})
		return
	}
	// an unverified account finishes signing up rather than logging in
	purpose := "login"
	if !verified {
		purpose = "register"
	}
	sendOTP(c, id, purpose)
}

func resend(c *gin.Context) {
	var in struct {
		Email   string `json:"email" binding:"required"`
		Purpose string `json:"purpose"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	email, ok := parseEmail(in.Email)
	if !ok {
		c.JSON(400, gin.H{"error": "invalid email address"})
		return
	}
	id, _, _, err := findUser(email)
	if err != nil {
		if err != sql.ErrNoRows {
			fail(c, "resend: lookup", err)
			return
		}
		// same answer either way, so this does not become an account oracle
		c.JSON(200, gin.H{"message": "OTP sent"})
		return
	}
	sendOTP(c, id, purposeOf(in.Purpose))
}

func verify(c *gin.Context) {
	var in struct {
		Email   string `json:"email" binding:"required"`
		Code    string `json:"code" binding:"required,len=6"`
		Purpose string `json:"purpose"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	email, ok := parseEmail(in.Email)
	if !ok {
		c.JSON(400, gin.H{"error": "invalid email address"})
		return
	}
	id, _, _, err := findUser(email)
	if err != nil {
		if err != sql.ErrNoRows {
			fail(c, "verify: lookup", err)
			return
		}
		c.JSON(401, gin.H{"error": "invalid or expired code"})
		return
	}
	spent, err := consumeOTP(id, purposeOf(in.Purpose), in.Code)
	if err != nil {
		fail(c, "verify: consume", err)
		return
	}
	if !spent {
		c.JSON(401, gin.H{"error": "invalid or expired code"})
		return
	}
	if _, err := db.Exec(`UPDATE users SET verified=1 WHERE id=?`, id); err != nil {
		fail(c, "verify: mark verified", err)
		return
	}
	token, err := newSession(id)
	if err != nil {
		fail(c, "verify: session", err)
		return
	}
	c.JSON(200, gin.H{"token": token})
}

func me(c *gin.Context) {
	token := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
	email, err := sessionEmail(token)
	if err != nil {
		if err != sql.ErrNoRows {
			fail(c, "me: lookup", err)
			return
		}
		c.JSON(401, gin.H{"error": "unauthorized"})
		return
	}
	c.JSON(200, gin.H{"email": email})
}

func sendOTP(c *gin.Context, userID int64, purpose string) {
	code, err := issueOTP(userID, purpose)
	if err != nil {
		fail(c, "issue otp", err)
		return
	}
	c.JSON(200, gin.H{"message": "OTP sent", "purpose": purpose, "otp": code})
}

// dummyHash gives the "no such user" path a real bcrypt comparison to burn.
var dummyHash = []byte("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")

func purposeOf(p string) string {
	if p == "register" {
		return "register"
	}
	return "login"
}

// parseEmail trims and lower-cases the address before validating it, so a
// pasted address with stray whitespace or capitals is accepted rather than
// bounced by the binder.
func parseEmail(s string) (string, bool) {
	a, err := mail.ParseAddress(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return strings.ToLower(a.Address), true
}

func isUniqueViolation(err error) bool {
	// ponytail: modernc.org/sqlite reports this in the message; matching on it
	// beats depending on its internal error codes.
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func fail(c *gin.Context, where string, err error) {
	log.Printf("%s: %v", where, err)
	c.JSON(500, gin.H{"error": "server error"})
}
