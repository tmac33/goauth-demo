package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type memStore struct {
	mu       sync.Mutex
	users    map[string]User
	tokens   map[string]tokenRow
	byEmail  map[string]string
	idSeq    int
}

type tokenRow struct {
	userID    string
	expiresAt time.Time
	revoked   bool
}

func newMem() *memStore {
	return &memStore{users: map[string]User{}, tokens: map[string]tokenRow{}, byEmail: map[string]string{}}
}

func (m *memStore) CreateUser(_ context.Context, email, hash string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.byEmail[email]; ok {
		return User{}, ErrEmailTaken
	}
	m.idSeq++
	id := timeID(m.idSeq)
	u := User{ID: id, Email: email, PasswordHash: hash}
	m.users[id] = u
	m.byEmail[email] = id
	return u, nil
}

func (m *memStore) GetUserByEmail(_ context.Context, email string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byEmail[email]
	if !ok {
		return User{}, errors.New("not found")
	}
	return m.users[id], nil
}

func (m *memStore) GetUserByID(_ context.Context, id string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return User{}, errors.New("not found")
	}
	return u, nil
}

func (m *memStore) StoreRefreshToken(_ context.Context, userID string, tokenHash []byte, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[string(tokenHash)] = tokenRow{userID: userID, expiresAt: expiresAt}
	return nil
}

func (m *memStore) ConsumeRefreshToken(_ context.Context, tokenHash []byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[string(tokenHash)]
	if !ok || t.revoked || time.Now().After(t.expiresAt) {
		return "", errors.New("invalid")
	}
	t.revoked = true
	m.tokens[string(tokenHash)] = t
	return t.userID, nil
}

func (m *memStore) RevokeAllUserRefreshTokens(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, t := range m.tokens {
		if t.userID == userID {
			t.revoked = true
			m.tokens[k] = t
		}
	}
	return nil
}

func timeID(n int) string {
	return time.Now().Format("20060102150405") + "-" + string(rune('a'+n%26))
}

func TestRegisterLoginRefresh(t *testing.T) {
	svc := NewService(newMem(), []byte("0123456789abcdef0123456789abcdef"), time.Minute, time.Hour)
	ctx := context.Background()

	if _, err := svc.Register(ctx, "alice@example.com", "hunter2hunter"); err != nil {
		t.Fatalf("register: %v", err)
	}

	pair, _, err := svc.Login(ctx, "alice@example.com", "hunter2hunter")
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	uid, err := svc.ParseAccessToken(pair.AccessToken)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if uid == "" {
		t.Fatal("empty subject")
	}

	pair2, err := svc.Refresh(ctx, pair.RefreshToken)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if pair2.RefreshToken == pair.RefreshToken {
		t.Fatal("refresh token must rotate")
	}

	// reusing the old refresh token must fail (rotation invariant)
	if _, err := svc.Refresh(ctx, pair.RefreshToken); err == nil {
		t.Fatal("expected reuse to fail")
	}
}

func TestLoginInvalid(t *testing.T) {
	svc := NewService(newMem(), []byte("0123456789abcdef0123456789abcdef"), time.Minute, time.Hour)
	ctx := context.Background()

	_, _ = svc.Register(ctx, "bob@example.com", "hunter2hunter")

	tests := []struct{ email, pw string }{
		{"bob@example.com", "wrongpassword"},
		{"nobody@example.com", "hunter2hunter"},
	}
	for _, tt := range tests {
		if _, _, err := svc.Login(ctx, tt.email, tt.pw); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("login(%s): want ErrInvalidCredentials, got %v", tt.email, err)
		}
	}
}

func TestLogoutRevokesRefreshTokens(t *testing.T) {
	svc := NewService(newMem(), []byte("0123456789abcdef0123456789abcdef"), time.Minute, time.Hour)
	ctx := context.Background()

	u, _ := svc.Register(ctx, "carol@example.com", "hunter2hunter")
	pair, _, _ := svc.Login(ctx, "carol@example.com", "hunter2hunter")

	if err := svc.Logout(ctx, u.ID); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := svc.Refresh(ctx, pair.RefreshToken); err == nil {
		t.Fatal("expected refresh to fail after logout")
	}
}
