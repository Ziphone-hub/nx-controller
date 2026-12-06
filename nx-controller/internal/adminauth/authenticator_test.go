package adminauth

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const testPassword = "  a test password  "

var testSource = netip.MustParseAddr("192.0.2.1")

func hashForTest(t *testing.T, password string) string {
	t.Helper()
	credential, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

func loginForTest(t *testing.T, auth *Authenticator, password string) (string, Session) {
	t.Helper()
	token, session, err := auth.Login(t.Context(), testSource, password)
	if err != nil {
		t.Fatal(err)
	}
	return token, session
}

func TestPasswordCredentialPreservesBytes(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	if _, err := HashPassword(strings.Repeat("é", 129)); err == nil {
		t.Fatal("password byte limit was not enforced")
	}
	credential := hashForTest(t, testPassword)
	if credential == hashForTest(t, testPassword) {
		t.Fatal("password hashing used the same salt twice")
	}
	if !strings.HasPrefix(credential, "pbkdf2-sha256$600000$") {
		t.Fatal("incorrect credential algorithm or work factor")
	}
	auth := New(func(context.Context) (string, error) { return credential, nil })
	if _, _, err := auth.Login(t.Context(), testSource, strings.TrimSpace(testPassword)); !errors.Is(err, ErrDenied) {
		t.Fatalf("trimmed password: got %v, want denial", err)
	}
	loginForTest(t, auth, testPassword)
}

func TestIdleExpiryAndCSRF(t *testing.T) {
	credential := hashForTest(t, testPassword)
	auth := New(func(context.Context) (string, error) { return credential, nil })
	start := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	now := start
	auth.now = func() time.Time { return now }
	passive, initial := loginForTest(t, auth, testPassword)
	active, activeSession := loginForTest(t, auth, testPassword)
	if !initial.ExpiresAt.Equal(start.Add(30*time.Minute)) || passive == active || active == activeSession.CSRFToken {
		t.Fatal("unexpected deadline or reused login secret")
	}
	for _, value := range []string{passive, active, initial.CSRFToken, activeSession.CSRFToken} {
		decoded, err := encoding.DecodeString(value)
		if err != nil || len(decoded) != 32 {
			t.Fatal("login secret must contain 32 base64url-encoded bytes")
		}
	}
	now = start.Add(25 * time.Minute)
	if session, err := auth.Session(t.Context(), passive); err != nil || !session.ExpiresAt.Equal(initial.ExpiresAt) {
		t.Fatalf("passive read changed the deadline, error %v", err)
	}
	if CheckCSRF(activeSession, initial.CSRFToken) || !CheckCSRF(activeSession, activeSession.CSRFToken) {
		t.Fatal("CSRF token was not bound to its session")
	}
	if _, err := auth.Touch(t.Context(), passive, activeSession.CSRFToken); !errors.Is(err, ErrDenied) {
		t.Fatalf("cross-session CSRF: got %v, want denial", err)
	}
	updated, err := auth.Touch(t.Context(), active, activeSession.CSRFToken)
	if err != nil || !updated.ExpiresAt.Equal(now.Add(30*time.Minute)) || updated.CSRFToken != activeSession.CSRFToken {
		t.Fatalf("authenticated activity failed to extend the idle deadline, error %v", err)
	}
	now = start.Add(30 * time.Minute)
	if _, err := auth.Session(t.Context(), passive); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired session: got %v, want denial", err)
	}
	if _, err := auth.Session(t.Context(), active); err != nil {
		t.Fatalf("extended session was lost: %v", err)
	}
	now = updated.ExpiresAt
	if _, err := auth.Touch(t.Context(), active, activeSession.CSRFToken); !errors.Is(err, ErrDenied) {
		t.Fatalf("touch after expiry: got %v, want denial", err)
	}
}

func TestCredentialChangeRevokesAllSessions(t *testing.T) {
	credential := hashForTest(t, testPassword)
	unavailable := false
	auth := New(func(context.Context) (string, error) {
		if unavailable {
			return "", errors.New("test backend outage")
		}
		return credential, nil
	})
	first, _ := loginForTest(t, auth, testPassword)
	second, _ := loginForTest(t, auth, testPassword)
	unavailable = true
	if _, err := auth.Session(t.Context(), first); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("backend outage: got %v, want unavailable", err)
	}
	unavailable = false
	if _, err := auth.Session(t.Context(), first); err != nil {
		t.Fatalf("transient backend outage revoked a session: %v", err)
	}
	const newPassword = "a different test password"
	credential = hashForTest(t, newPassword)
	for _, token := range []string{first, second} {
		if _, err := auth.Session(t.Context(), token); !errors.Is(err, ErrDenied) {
			t.Fatalf("old session after credential change: got %v, want denial", err)
		}
	}
	if len(auth.sessions) != 0 {
		t.Fatal("superseded sessions still occupy the session map")
	}
	token, _ := loginForTest(t, auth, newPassword)
	auth.Logout(token)
	if _, err := auth.Session(t.Context(), token); !errors.Is(err, ErrDenied) {
		t.Fatalf("session after logout: got %v, want denial", err)
	}
}

func TestLoginRechecksCredentialBeforeIssuingSession(t *testing.T) {
	before := hashForTest(t, testPassword)
	after := hashForTest(t, "another test password")
	first := true
	auth := New(func(context.Context) (string, error) {
		if first {
			first = false
			return before, nil
		}
		return after, nil
	})
	if _, _, err := auth.Login(t.Context(), testSource, testPassword); !errors.Is(err, ErrDenied) {
		t.Fatalf("credential changed during login: got %v, want denial", err)
	}
}

func TestLoginRateLimits(t *testing.T) {
	limit := loginLimiter{sources: make(map[netip.Addr]loginWindowState)}
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	for n := 0; n < loginAttemptsPerSource; n++ {
		if !limit.allow(testSource, now) {
			t.Fatal("attempt within the per-source budget was denied")
		}
	}
	if limit.allow(netip.MustParseAddr("::ffff:192.0.2.1"), now) {
		t.Fatal("IPv4-mapped address received a separate budget")
	}
	for n := loginAttemptsPerSource; n < loginAttemptsTotal; n++ {
		if !limit.allow(netip.AddrFrom4([4]byte{198, 51, 100, byte(n)}), now) {
			t.Fatal("attempt within the global budget was denied")
		}
	}
	if limit.allow(netip.MustParseAddr("203.0.113.1"), now) {
		t.Fatal("global budget did not stop attempts from a new source")
	}
	if !limit.allow(testSource, now.Add(time.Minute)) {
		t.Fatal("rate limit did not reset after one minute")
	}
}

func TestConcurrentLoginBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan struct{}, maxConcurrentLogins)
	finished := make(chan struct{}, maxConcurrentLogins)
	auth := New(func(ctx context.Context) (string, error) {
		started <- struct{}{}
		<-ctx.Done()
		return "", ctx.Err()
	})
	for n := 0; n < maxConcurrentLogins; n++ {
		go func() {
			auth.Login(ctx, testSource, testPassword)
			finished <- struct{}{}
		}()
	}
	for n := 0; n < maxConcurrentLogins; n++ {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("concurrent login did not reach the credential reader")
		}
	}
	if _, _, err := auth.Login(ctx, testSource, testPassword); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("login over the concurrency budget: got %v, want rate limit", err)
	}
	cancel()
	for n := 0; n < maxConcurrentLogins; n++ {
		<-finished
	}
}
