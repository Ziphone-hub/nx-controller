// Package adminauth validates administrator credentials and manages console sessions.
package adminauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/netip"
	"sync"
	"time"
)

const (
	secretSize  = 32
	idleExpiry  = 30 * time.Minute
	maxSessions = 256
)

var (
	ErrDenied      = errors.New("authentication denied")
	ErrRateLimited = errors.New("authentication rate limited")
	ErrUnavailable = errors.New("authentication unavailable")
)

type Session struct {
	CSRFToken string
	ExpiresAt time.Time
}

type Authenticator struct {
	loadCredential func(context.Context) (string, error)
	now            func() time.Time
	limit          loginLimiter
	loginSlots     chan struct{}

	mu         sync.Mutex
	credential [sha256.Size]byte
	sessions   map[[sha256.Size]byte]Session
}

// New uses the current persisted credential to check logins and revoke old sessions.
func New(readCredential func(context.Context) (string, error)) *Authenticator {
	return &Authenticator{
		loadCredential: readCredential,
		now:            time.Now,
		limit:          loginLimiter{sources: make(map[netip.Addr]loginWindowState)},
		loginSlots:     make(chan struct{}, maxConcurrentLogins),
		sessions:       make(map[[sha256.Size]byte]Session),
	}
}

func (a *Authenticator) readCredential(ctx context.Context) (string, error) {
	if ctx.Err() != nil || a.loadCredential == nil {
		return "", ErrUnavailable
	}
	credential, err := a.loadCredential(ctx)
	if err != nil || ctx.Err() != nil || credential == "" {
		return "", ErrUnavailable
	}
	return credential, nil
}

// refreshCredential must be called with mu held so concurrent reads cannot
// restore a superseded credential or revoke sessions authenticated after it.
func (a *Authenticator) refreshCredential(ctx context.Context) ([sha256.Size]byte, error) {
	credential, err := a.readCredential(ctx)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	fingerprint := sha256.Sum256([]byte(credential))
	if fingerprint != a.credential {
		clear(a.sessions)
		a.credential = fingerprint
	}
	return fingerprint, nil
}

func (a *Authenticator) Login(ctx context.Context, source netip.Addr, password string) (string, Session, error) {
	if !source.IsValid() {
		return "", Session{}, ErrDenied
	}
	if !a.limit.allow(source, a.now()) {
		return "", Session{}, ErrRateLimited
	}
	if !validPasswordLength(password) {
		return "", Session{}, ErrDenied
	}
	select {
	case a.loginSlots <- struct{}{}:
		defer func() { <-a.loginSlots }()
	default:
		return "", Session{}, ErrRateLimited
	}
	credential, err := a.readCredential(ctx)
	if err != nil {
		return "", Session{}, err
	}
	matched, err := passwordMatches(credential, password)
	if err != nil {
		return "", Session{}, err
	}
	if !matched {
		return "", Session{}, ErrDenied
	}

	var secrets [2 * secretSize]byte
	if _, err := rand.Read(secrets[:]); err != nil {
		return "", Session{}, ErrUnavailable
	}
	defer clear(secrets[:])
	key := sha256.Sum256(secrets[:secretSize])
	a.mu.Lock()
	defer a.mu.Unlock()
	fingerprint, err := a.refreshCredential(ctx)
	if err != nil {
		return "", Session{}, err
	}
	if fingerprint != sha256.Sum256([]byte(credential)) {
		return "", Session{}, ErrDenied
	}
	now := a.now()
	for key, session := range a.sessions {
		if !now.Before(session.ExpiresAt) {
			delete(a.sessions, key)
		}
	}
	if len(a.sessions) >= maxSessions {
		return "", Session{}, ErrRateLimited
	}
	if _, exists := a.sessions[key]; exists {
		return "", Session{}, ErrUnavailable
	}
	session := Session{CSRFToken: encoding.EncodeToString(secrets[secretSize:]), ExpiresAt: now.Add(idleExpiry)}
	a.sessions[key] = session
	return encoding.EncodeToString(secrets[:secretSize]), session, nil
}

func sessionKey(token string) ([sha256.Size]byte, bool) {
	if len(token) != encoding.EncodedLen(secretSize) {
		return [sha256.Size]byte{}, false
	}
	raw, err := encoding.DecodeString(token)
	if err != nil || len(raw) != secretSize {
		return [sha256.Size]byte{}, false
	}
	defer clear(raw)
	return sha256.Sum256(raw), true
}

// Session checks the credential and idle deadline without extending the session.
func (a *Authenticator) Session(ctx context.Context, token string) (Session, error) {
	return a.session(ctx, token, "", false)
}

// Touch extends the idle deadline only after verifying the CSRF token.
func (a *Authenticator) Touch(ctx context.Context, token, csrf string) (Session, error) {
	return a.session(ctx, token, csrf, true)
}

func (a *Authenticator) session(ctx context.Context, token, csrf string, touch bool) (Session, error) {
	key, ok := sessionKey(token)
	if !ok {
		return Session{}, ErrDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	session, ok := a.sessions[key]
	if !ok || !a.now().Before(session.ExpiresAt) {
		delete(a.sessions, key)
		return Session{}, ErrDenied
	}
	if touch && !CheckCSRF(session, csrf) {
		return Session{}, ErrDenied
	}
	if _, err := a.refreshCredential(ctx); err != nil {
		return Session{}, err
	}
	now := a.now()
	if _, exists := a.sessions[key]; !exists || !now.Before(session.ExpiresAt) {
		delete(a.sessions, key)
		return Session{}, ErrDenied
	}
	if touch {
		session.ExpiresAt = now.Add(idleExpiry)
		a.sessions[key] = session
	}
	return session, nil
}

func CheckCSRF(session Session, supplied string) bool {
	size := encoding.EncodedLen(secretSize)
	return len(session.CSRFToken) == size && len(supplied) == size &&
		subtle.ConstantTimeCompare([]byte(session.CSRFToken), []byte(supplied)) == 1
}

func (a *Authenticator) Logout(token string) {
	key, ok := sessionKey(token)
	if !ok {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, key)
}
