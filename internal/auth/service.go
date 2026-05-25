package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrEmailTaken         = errors.New("email already registered")
	ErrInvalidToken       = errors.New("invalid or expired token")
)

type Store interface {
	CreateUser(ctx context.Context, email, passwordHash string) (User, error)
	GetUserByEmail(ctx context.Context, email string) (User, error)
	GetUserByID(ctx context.Context, id string) (User, error)
	StoreRefreshToken(ctx context.Context, userID string, tokenHash []byte, expiresAt time.Time) error
	ConsumeRefreshToken(ctx context.Context, tokenHash []byte) (userID string, err error)
	RevokeAllUserRefreshTokens(ctx context.Context, userID string) error
}

type User struct {
	ID           string
	Email        string
	PasswordHash string
}

type Service struct {
	store      Store
	jwtSecret  []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
	now        func() time.Time
}

func NewService(s Store, jwtSecret []byte, accessTTL, refreshTTL time.Duration) *Service {
	return &Service{store: s, jwtSecret: jwtSecret, accessTTL: accessTTL, refreshTTL: refreshTTL, now: time.Now}
}

type TokenPair struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int64
}

func (s *Service) Register(ctx context.Context, email, password string) (User, error) {
	if err := validateCredentials(email, password); err != nil {
		return User{}, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, fmt.Errorf("hash password: %w", err)
	}
	return s.store.CreateUser(ctx, email, string(hash))
}

func (s *Service) Login(ctx context.Context, email, password string) (TokenPair, User, error) {
	u, err := s.store.GetUserByEmail(ctx, email)
	if err != nil {
		// run a dummy compare to keep timing similar between unknown email and bad password
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvali"), []byte(password))
		return TokenPair{}, User{}, ErrInvalidCredentials
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return TokenPair{}, User{}, ErrInvalidCredentials
	}
	pair, err := s.issueTokens(ctx, u.ID)
	if err != nil {
		return TokenPair{}, User{}, err
	}
	return pair, u, nil
}

func (s *Service) Refresh(ctx context.Context, refreshToken string) (TokenPair, error) {
	hash := hashRefresh(refreshToken)
	userID, err := s.store.ConsumeRefreshToken(ctx, hash)
	if err != nil {
		return TokenPair{}, ErrInvalidToken
	}
	return s.issueTokens(ctx, userID)
}

func (s *Service) Logout(ctx context.Context, userID string) error {
	return s.store.RevokeAllUserRefreshTokens(ctx, userID)
}

func (s *Service) ParseAccessToken(token string) (userID string, err error) {
	parsed, err := jwt.ParseWithClaims(token, &jwt.RegisteredClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return s.jwtSecret, nil
	})
	if err != nil || !parsed.Valid {
		return "", ErrInvalidToken
	}
	claims, ok := parsed.Claims.(*jwt.RegisteredClaims)
	if !ok {
		return "", ErrInvalidToken
	}
	return claims.Subject, nil
}

func (s *Service) GetUser(ctx context.Context, id string) (User, error) {
	return s.store.GetUserByID(ctx, id)
}

func (s *Service) issueTokens(ctx context.Context, userID string) (TokenPair, error) {
	now := s.now()
	claims := jwt.RegisteredClaims{
		Subject:   userID,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(s.accessTTL)),
	}
	access, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.jwtSecret)
	if err != nil {
		return TokenPair{}, fmt.Errorf("sign access token: %w", err)
	}

	refresh, err := randomToken(32)
	if err != nil {
		return TokenPair{}, err
	}
	if err := s.store.StoreRefreshToken(ctx, userID, hashRefresh(refresh), now.Add(s.refreshTTL)); err != nil {
		return TokenPair{}, err
	}
	return TokenPair{AccessToken: access, RefreshToken: refresh, ExpiresIn: int64(s.accessTTL.Seconds())}, nil
}

func hashRefresh(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func validateCredentials(email, password string) error {
	if len(email) < 3 || len(email) > 254 {
		return errors.New("invalid email")
	}
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	return nil
}
