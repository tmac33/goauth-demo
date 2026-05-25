package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/time/rate"

	"github.com/tmac33/goauth-demo/internal/auth"
)

type ctxKey int

const ctxUserID ctxKey = 0

func NewRouter(svc *auth.Service, logger *slog.Logger) http.Handler {
	r := chi.NewRouter()
	h := &handlers{svc: svc, logger: logger, loginLimiter: newKeyedLimiter(rate.Every(time.Second), 5)}

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	r.Post("/v1/register", h.register)
	r.Post("/v1/login", h.login)
	r.Post("/v1/refresh", h.refresh)
	r.Group(func(r chi.Router) {
		r.Use(h.requireAuth)
		r.Get("/v1/me", h.me)
		r.Post("/v1/logout", h.logout)
	})
	return r
}

type handlers struct {
	svc          *auth.Service
	logger       *slog.Logger
	loginLimiter *keyedLimiter
}

type credentialsReq struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type tokenResp struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
}

func (h *handlers) register(w http.ResponseWriter, r *http.Request) {
	var req credentialsReq
	if !decode(w, r, &req) {
		return
	}
	u, err := h.svc.Register(r.Context(), req.Email, req.Password)
	if err != nil {
		if errors.Is(err, auth.ErrEmailTaken) {
			writeErr(w, http.StatusConflict, "email_taken")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": u.ID, "email": u.Email})
}

func (h *handlers) login(w http.ResponseWriter, r *http.Request) {
	var req credentialsReq
	if !decode(w, r, &req) {
		return
	}
	if !h.loginLimiter.allow(clientKey(r) + "|" + strings.ToLower(req.Email)) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	pair, _, err := h.svc.Login(r.Context(), req.Email, req.Password)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	writeJSON(w, http.StatusOK, tokenResp{pair.AccessToken, pair.RefreshToken, pair.ExpiresIn, "Bearer"})
}

func (h *handlers) refresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !decode(w, r, &req) {
		return
	}
	pair, err := h.svc.Refresh(r.Context(), req.RefreshToken)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	writeJSON(w, http.StatusOK, tokenResp{pair.AccessToken, pair.RefreshToken, pair.ExpiresIn, "Bearer"})
}

func (h *handlers) me(w http.ResponseWriter, r *http.Request) {
	id := r.Context().Value(ctxUserID).(string)
	u, err := h.svc.GetUser(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user_not_found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": u.ID, "email": u.Email})
}

func (h *handlers) logout(w http.ResponseWriter, r *http.Request) {
	id := r.Context().Value(ctxUserID).(string)
	if err := h.svc.Logout(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "logout_failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(header, "Bearer ")
		if !ok {
			writeErr(w, http.StatusUnauthorized, "missing_token")
			return
		}
		userID, err := h.svc.ParseAccessToken(token)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "invalid_token")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxUserID, userID)))
	})
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeErr(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func clientKey(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		if i := strings.IndexByte(fwd, ','); i >= 0 {
			return strings.TrimSpace(fwd[:i])
		}
		return strings.TrimSpace(fwd)
	}
	return r.RemoteAddr
}

// keyedLimiter is a simple in-memory per-key rate limiter.
// In production this would be backed by Redis; in-memory is fine for the demo.
type keyedLimiter struct {
	mu       sync.Mutex
	limiters map[string]*rate.Limiter
	r        rate.Limit
	b        int
}

func newKeyedLimiter(r rate.Limit, b int) *keyedLimiter {
	return &keyedLimiter{limiters: map[string]*rate.Limiter{}, r: r, b: b}
}

func (k *keyedLimiter) allow(key string) bool {
	k.mu.Lock()
	l, ok := k.limiters[key]
	if !ok {
		l = rate.NewLimiter(k.r, k.b)
		k.limiters[key] = l
	}
	k.mu.Unlock()
	return l.Allow()
}
