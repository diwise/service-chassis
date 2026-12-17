package authn

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/matryer/is"
	"golang.org/x/oauth2"
)

const testEndSessionEndpoint = "https://idp.example/logout"

func logoutWithSession(t *testing.T, s *session) *httptest.ResponseRecorder {
	t.Helper()
	is_ := is.New(t)

	exchange, err := NewPhantomTokenExchange(
		WithAppRoot("https://app.example"),
		WithLogger(slog.New(slog.DiscardHandler)),
	)
	is_.NoErr(err)

	pt := exchange.(*phantomTokens)
	pt.endSessionEndpoint = testEndSessionEndpoint
	if s != nil {
		pt.sessions["session-under-test"] = s
	}

	cookie, err := pt.newCookie(cookieContents{SessionID: "session-under-test"})
	is_.NoErr(err)

	req := httptest.NewRequest(http.MethodGet, "/logout", nil)
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	pt.LogoutHandler()(w, req)

	is_.Equal(w.Code, http.StatusFound)
	_, stillThere := pt.sessions["session-under-test"]
	is_.True(!stillThere) // the local session must always be removed
	return w
}

func TestLogoutWithValidAccessTokenEndsProviderSession(t *testing.T) {
	w := logoutWithSession(t, &session{
		IDToken: "the-id-token",
		Token:   &oauth2.Token{AccessToken: "a", Expiry: time.Now().Add(time.Hour)},
	})

	is.New(t).Equal(w.Header().Get("Location"),
		testEndSessionEndpoint+"?id_token_hint=the-id-token&post_logout_redirect_uri=https%3A%2F%2Fapp.example")
}

func TestLogoutWithExpiredAccessTokenEndsProviderSession(t *testing.T) {
	w := logoutWithSession(t, &session{
		IDToken: "the-id-token",
		Token:   &oauth2.Token{AccessToken: "a", Expiry: time.Now().Add(-time.Hour)},
	})

	is.New(t).Equal(w.Header().Get("Location"),
		testEndSessionEndpoint+"?id_token_hint=the-id-token&post_logout_redirect_uri=https%3A%2F%2Fapp.example")
}

func TestLogoutWithoutSessionRedirectsToRoot(t *testing.T) {
	w := logoutWithSession(t, nil)

	is.New(t).Equal(w.Header().Get("Location"), "/")
}

func TestLogoutWithoutIDTokenRedirectsToRoot(t *testing.T) {
	w := logoutWithSession(t, &session{})

	is.New(t).Equal(w.Header().Get("Location"), "/")
}

func TestCookieValueIsNotLoggedWhenDecryptionFails(t *testing.T) {
	is_ := is.New(t)

	var log bytes.Buffer
	exchange, err := NewPhantomTokenExchange(
		WithLogger(slog.New(slog.NewTextHandler(&log, nil))),
	)
	is_.NoErr(err)
	pt := exchange.(*phantomTokens)

	value := base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 64))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: pt.cookieName, Value: value})
	_, err = pt.getCookie(httptest.NewRecorder(), req)

	is_.Equal(err, http.ErrAbortHandler)
	is_.True(strings.Contains(log.String(), "failed to decrypt and authenticate cookie data"))
	is_.True(!strings.Contains(log.String(), strings.TrimRight(value, "=")))
}
