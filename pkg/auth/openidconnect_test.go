package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/traefik-forward-auth/pkg/utils/testpki"
)

func TestOpenIDConnectOAuth2AuthorizeURLIncludesPKCE(t *testing.T) {
	provider, err := newOpenIDConnectInternal(
		t.Context(),
		"openidconnect",
		ProviderMetadata{Name: "openidconnect"},
		NewOpenIDConnectOptions{
			ClientID:     "cid",
			ClientSecret: "secret",
			PKCEKey:      []byte("01234567890123456789012345678901"),
		},
		// #nosec G101 - No credentials
		OAuth2Endpoints{
			Authorization: "https://idp.example.com/authorize",
			Token:         "https://idp.example.com/token",
			UserInfo:      "https://idp.example.com/userinfo",
		},
	)
	require.NoError(t, err)

	authURL, err := provider.OAuth2AuthorizeURL("state", "https://app.example.com/callback")
	require.NoError(t, err)
	u, err := url.Parse(authURL)
	require.NoError(t, err)
	q := u.Query()
	assert.Equal(t, "S256", q.Get("code_challenge_method"))
	assert.NotEmpty(t, q.Get("code_challenge"))
}

func TestOpenIDConnectExchangeCodeAndRetrieveProfileFromUserInfo(t *testing.T) {
	provider, err := newOpenIDConnectInternal(
		t.Context(),
		"openidconnect",
		ProviderMetadata{Name: "openidconnect"},
		NewOpenIDConnectOptions{
			ClientID:     "cid",
			ClientSecret: "secret",
		},
		// #nosec G101 - No credentials
		OAuth2Endpoints{
			Authorization: "https://idp.example.com/authorize",
			Token:         "https://idp.example.com/token",
			UserInfo:      "https://idp.example.com/userinfo",
		},
	)
	require.NoError(t, err)

	provider.httpClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case "https://idp.example.com/token":
				body, readErr := io.ReadAll(req.Body)
				if readErr != nil {
					return nil, readErr
				}
				vals, parseErr := url.ParseQuery(string(body))
				if parseErr != nil {
					return nil, parseErr
				}
				if vals.Get("code") != "code-1" {
					return nil, assert.AnError
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"access-1","expires_in":3600}`)),
				}, nil
			case "https://idp.example.com/userinfo":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"sub":"user-1","name":"User One","email":"user1@example.com"}`)),
				}, nil
			default:
				return nil, assert.AnError
			}
		}),
	}

	at, err := provider.OAuth2ExchangeCode(t.Context(), "state", "code-1", "https://app.example.com/callback")
	require.NoError(t, err)
	profile, err := provider.OAuth2RetrieveProfile(t.Context(), at)
	require.NoError(t, err)
	assert.Equal(t, "user-1", profile.ID)
}

func TestOpenIDConnectRetrieveProfileFromIDToken(t *testing.T) {
	signer := newTestSigningKey(t)

	provider, err := newOpenIDConnectInternal(t.Context(),
		"openidconnect",
		ProviderMetadata{Name: "openidconnect"},
		// #nosec G101 - No credentials
		NewOpenIDConnectOptions{
			ClientID:     "cid",
			ClientSecret: "secret",
			TokenIssuer:  "https://issuer.example.com",
		},
		// #nosec G101 - No credentials
		OAuth2Endpoints{
			Authorization: "https://idp.example.com/authorize",
			Token:         "https://idp.example.com/token",
			UserInfo:      "https://idp.example.com/userinfo",
			JWKSUri:       "https://idp.example.com/jwks",
		},
	)
	require.NoError(t, err)

	provider.httpClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://idp.example.com/jwks" {
				return signer.serveJWKS(), nil
			}
			return nil, assert.AnError
		}),
	}

	now := time.Now().Unix()
	idToken := signer.SignClaims(t, map[string]any{
		"iss":  "https://issuer.example.com",
		"aud":  "cid",
		"sub":  "sub-1",
		"name": "Name",
		"exp":  now + 600,
		"iat":  now,
	})

	profile, err := provider.OAuth2RetrieveProfile(t.Context(), OAuth2AccessToken{AccessToken: "access", IDToken: idToken})
	require.NoError(t, err)
	assert.Equal(t, "sub-1", profile.ID)
}

// TestOpenIDConnectRejectsUnsignedIDToken verifies an `alg=none` ID token is rejected
func TestOpenIDConnectRejectsUnsignedIDToken(t *testing.T) {
	signer := newTestSigningKey(t)

	// #nosec G101 - No credentials
	provider, err := newOpenIDConnectInternal(t.Context(),
		"openidconnect",
		ProviderMetadata{Name: "openidconnect"},
		NewOpenIDConnectOptions{
			ClientID:     "cid",
			ClientSecret: "secret",
			TokenIssuer:  "https://issuer.example.com",
		},
		OAuth2Endpoints{
			Authorization: "https://idp.example.com/authorize",
			Token:         "https://idp.example.com/token",
			UserInfo:      "https://idp.example.com/userinfo",
			JWKSUri:       "https://idp.example.com/jwks",
		},
	)
	require.NoError(t, err)

	provider.httpClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://idp.example.com/jwks" {
				return signer.serveJWKS(), nil
			}
			return nil, assert.AnError
		}),
	}

	now := time.Now().Unix()
	idToken, err := buildUnsignedJWT(map[string]any{
		"iss": "https://issuer.example.com",
		"aud": "cid",
		"sub": "attacker",
		"exp": now + 600,
		"iat": now,
	})
	require.NoError(t, err)

	_, err = provider.OAuth2RetrieveProfile(t.Context(), OAuth2AccessToken{AccessToken: "access", IDToken: idToken})
	require.Error(t, err, "unsigned (alg=none) ID token must be rejected")
	assert.Contains(t, err.Error(), "ID token")
}

// TestOpenIDConnectRejectsIDTokenSignedWithUnknownKey verifies that an ID token whose signature is valid but signed with a key not present in the IdP's JWKS is rejected
func TestOpenIDConnectRejectsIDTokenSignedWithUnknownKey(t *testing.T) {
	signer := newTestSigningKey(t) // the IdP's published key set
	attackerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	provider, err := newOpenIDConnectInternal(t.Context(),
		"openidconnect",
		ProviderMetadata{Name: "openidconnect"},
		// #nosec G101 - No credentials
		NewOpenIDConnectOptions{
			ClientID:     "cid",
			ClientSecret: "secret",
			TokenIssuer:  "https://issuer.example.com",
		},
		// #nosec G101 - No credentials
		OAuth2Endpoints{
			Authorization: "https://idp.example.com/authorize",
			Token:         "https://idp.example.com/token",
			UserInfo:      "https://idp.example.com/userinfo",
			JWKSUri:       "https://idp.example.com/jwks",
		},
	)
	require.NoError(t, err)

	provider.httpClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://idp.example.com/jwks" {
				return signer.serveJWKS(), nil
			}
			return nil, assert.AnError
		}),
	}

	now := time.Now().Unix()
	forged := signClaimsWithKey(t, attackerKey, map[string]any{
		"iss": "https://issuer.example.com",
		"aud": "cid",
		"sub": "attacker",
		"exp": now + 600,
		"iat": now,
	})

	_, err = provider.OAuth2RetrieveProfile(t.Context(), OAuth2AccessToken{AccessToken: "access", IDToken: forged})
	require.Error(t, err, "ID token signed with a key not in the JWKS must be rejected")
	assert.Contains(t, err.Error(), "ID token")
}

// TestOpenIDConnectAcceptsValidAtHash verifies that a valid at_hash claim passes verification
func TestOpenIDConnectAcceptsValidAtHash(t *testing.T) {
	signer := newTestSigningKey(t)

	provider, err := newOpenIDConnectInternal(t.Context(),
		"openidconnect",
		ProviderMetadata{Name: "openidconnect"},
		// #nosec G101 - No credentials
		NewOpenIDConnectOptions{
			ClientID:     "cid",
			ClientSecret: "secret",
			TokenIssuer:  "https://issuer.example.com",
		},
		// #nosec G101 - No credentials
		OAuth2Endpoints{
			Authorization: "https://idp.example.com/authorize",
			Token:         "https://idp.example.com/token",
			UserInfo:      "https://idp.example.com/userinfo",
			JWKSUri:       "https://idp.example.com/jwks",
		},
	)
	require.NoError(t, err)

	provider.httpClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://idp.example.com/jwks" {
				return signer.serveJWKS(), nil
			}
			return nil, assert.AnError
		}),
	}

	const accessToken = "the-real-access-token"
	now := time.Now().Unix()
	idToken := signer.SignClaims(t, map[string]any{
		"iss":     "https://issuer.example.com",
		"aud":     "cid",
		"sub":     "sub-1",
		"exp":     now + 600,
		"iat":     now,
		"at_hash": computeTestAtHashES256(accessToken),
	})

	profile, err := provider.OAuth2RetrieveProfile(t.Context(), OAuth2AccessToken{
		AccessToken: accessToken,
		IDToken:     idToken,
	})
	require.NoError(t, err)
	assert.Equal(t, "sub-1", profile.ID)
}

// TestOpenIDConnectRejectsAtHashMismatch verifies that an at_hash bound to a DIFFERENT access token is rejected
// This catches an attacker who swaps either the ID token or the access token for one minted under a different exchange
func TestOpenIDConnectRejectsAtHashMismatch(t *testing.T) {
	signer := newTestSigningKey(t)

	provider, err := newOpenIDConnectInternal(t.Context(),
		"openidconnect",
		ProviderMetadata{Name: "openidconnect"},
		// #nosec G101 - No credentials
		NewOpenIDConnectOptions{
			ClientID:     "cid",
			ClientSecret: "secret",
			TokenIssuer:  "https://issuer.example.com",
		},
		// #nosec G101 - No credentials
		OAuth2Endpoints{
			Authorization: "https://idp.example.com/authorize",
			Token:         "https://idp.example.com/token",
			UserInfo:      "https://idp.example.com/userinfo",
			JWKSUri:       "https://idp.example.com/jwks",
		},
	)
	require.NoError(t, err)

	provider.httpClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://idp.example.com/jwks" {
				return signer.serveJWKS(), nil
			}
			return nil, assert.AnError
		}),
	}

	now := time.Now().Unix()
	// at_hash is bound to "the-victim-access-token", but we present "attacker-supplied-token"
	idToken := signer.SignClaims(t, map[string]any{
		"iss":     "https://issuer.example.com",
		"aud":     "cid",
		"sub":     "sub-1",
		"exp":     now + 600,
		"iat":     now,
		"at_hash": computeTestAtHashES256("the-victim-access-token"),
	})

	_, err = provider.OAuth2RetrieveProfile(t.Context(), OAuth2AccessToken{
		AccessToken: "attacker-supplied-token",
		IDToken:     idToken,
	})
	require.Error(t, err, "ID token whose at_hash does not match the access_token must be rejected")
	assert.Contains(t, err.Error(), "at_hash")
}

// TestOpenIDConnectAcceptsMissingAtHash verifies that ID tokens without an at_hash claim are accepted
// The claim is OPTIONAL in the authorization-code flow per OIDC Core 3.1.3.6
func TestOpenIDConnectAcceptsMissingAtHash(t *testing.T) {
	signer := newTestSigningKey(t)

	provider, err := newOpenIDConnectInternal(t.Context(),
		"openidconnect",
		ProviderMetadata{Name: "openidconnect"},
		// #nosec G101 - No credentials
		NewOpenIDConnectOptions{
			ClientID:     "cid",
			ClientSecret: "secret",
			TokenIssuer:  "https://issuer.example.com",
		},
		// #nosec G101 - No credentials
		OAuth2Endpoints{
			Authorization: "https://idp.example.com/authorize",
			Token:         "https://idp.example.com/token",
			UserInfo:      "https://idp.example.com/userinfo",
			JWKSUri:       "https://idp.example.com/jwks",
		},
	)
	require.NoError(t, err)

	provider.httpClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://idp.example.com/jwks" {
				return signer.serveJWKS(), nil
			}
			return nil, assert.AnError
		}),
	}

	now := time.Now().Unix()
	idToken := signer.SignClaims(t, map[string]any{
		"iss": "https://issuer.example.com",
		"aud": "cid",
		"sub": "sub-1",
		"exp": now + 600,
		"iat": now,
		// no at_hash
	})

	profile, err := provider.OAuth2RetrieveProfile(t.Context(), OAuth2AccessToken{
		AccessToken: "any-access-token",
		IDToken:     idToken,
	})
	require.NoError(t, err)
	assert.Equal(t, "sub-1", profile.ID)
}

// TestComputeAtHash checks at_hash values against vectors computed independently of this code
// The SHA-256 vector is the example in OIDC Core Appendix A.4
// The others hash the same access token with Python's hashlib, following the OpenID Connect Token Hash Algorithms guide
func TestComputeAtHash(t *testing.T) {
	// #nosec G101 - Example access token from OIDC Core Appendix A.4
	const accessToken = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"
	const (
		sha256Half = "77QmUPtjPfzWtF2AnpK9RQ"
		sha384Half = "jtAeDp945y1dDqU3nkIVGNZP1HjH_MFs"
		sha512Half = "q7nS86GgvvFaZkzALLWqJYaJIKw2wCDAVfCAsm5CrBM"
		// Left-most 32 bytes of SHAKE256 with 64 bytes of output
		shake256Half = "W6Ie3EoycJT-JESJ2WSAWX7LRP3FuHvmvNycBMeL-Nk"
	)

	tests := map[string]string{
		"RS256":     sha256Half,
		"ES256":     sha256Half,
		"PS256":     sha256Half,
		"HS256":     sha256Half,
		"RS384":     sha384Half,
		"ES384":     sha384Half,
		"PS384":     sha384Half,
		"HS384":     sha384Half,
		"RS512":     sha512Half,
		"ES512":     sha512Half,
		"PS512":     sha512Half,
		"HS512":     sha512Half,
		"EdDSA":     sha512Half,
		"ML-DSA-44": shake256Half,
		"ML-DSA-65": shake256Half,
		"ML-DSA-87": shake256Half,
	}
	for alg, expected := range tests {
		t.Run(alg, func(t *testing.T) {
			got, err := computeAtHash(alg, accessToken)
			require.NoError(t, err)
			assert.Equal(t, expected, got)
		})
	}

	// Algorithms without a defined hash must be rejected rather than fall back to a default
	t.Run("unsupported algorithms", func(t *testing.T) {
		for _, alg := range []string{"", "none", "ML-DSA", "ml-dsa-65", "SLH-DSA-SHAKE-128s"} {
			_, err := computeAtHash(alg, accessToken)
			require.Errorf(t, err, "alg %q", alg)
		}
	})
}

func TestFetchOIDCEndpoints(t *testing.T) {
	ts := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/.well-known/openid-configuration" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			_, _ = w.Write([]byte(`{"authorization_endpoint":"https://idp.example.com/auth","token_endpoint":"https://idp.example.com/token","userinfo_endpoint":"https://idp.example.com/userinfo"}`))
		}),
	)
	defer ts.Close()

	endpoints, err := fetchOIDCEndpoints(t.Context(), ts.URL, ts.Client(), 2*time.Second)
	require.NoError(t, err)
	assert.Equal(t, "https://idp.example.com/auth", endpoints.Authorization)
	assert.Equal(t, "https://idp.example.com/token", endpoints.Token)
	assert.Equal(t, "https://idp.example.com/userinfo", endpoints.UserInfo)
}

// jwksTestServer is a mock JWKS endpoint that counts the requests it receives
// It publishes all the keys it holds, as an IdP does while it rotates keys
type jwksTestServer struct {
	mu      sync.Mutex
	keys    []*signingKey
	fail    bool
	fetches int
}

func (s *jwksTestServer) client() *http.Client {
	return &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			s.mu.Lock()
			defer s.mu.Unlock()

			s.fetches++
			if s.fail {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       io.NopCloser(strings.NewReader("down")),
				}, nil
			}
			return jwksResponse(s.keys...)
		}),
	}
}

func (s *jwksTestServer) set(fail bool, keys ...*signingKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = keys
	s.fail = fail
}

func (s *jwksTestServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetches
}

func newTestJWKSFetcher(t *testing.T, srv *jwksTestServer) *jwksFetcher {
	t.Helper()
	httpClient := srv.client()
	f, err := newJWKSFetcher(t.Context(), "https://idp.example.com/jwks", func() *http.Client { return httpClient }, time.Second)
	require.NoError(t, err)
	return f
}

// allowForcedRefresh makes the next Get behave as if the last forced refresh happened long enough ago
func allowForcedRefresh(f *jwksFetcher) {
	f.lastForcedRefresh.Store(time.Now().Add(-2 * jwksForcedRefreshInterval).UnixNano())
}

// TestJWKSFetcherRefreshesOnUnknownKeyID verifies that a token signed with a key that isn't in the cached JWKS triggers a refresh, which is what happens after the IdP rotates its keys
func TestJWKSFetcherRefreshesOnUnknownKeyID(t *testing.T) {
	oldKey := newTestSigningKeyWithID(t, "old-key")
	newKey := newTestSigningKeyWithID(t, "new-key")
	srv := &jwksTestServer{keys: []*signingKey{oldKey}}
	f := newTestJWKSFetcher(t, srv)

	// The keys are fetched on first use
	set, err := f.Get(t.Context(), "old-key")
	require.NoError(t, err)
	_, ok := set.LookupKeyID("old-key")
	assert.True(t, ok)
	assert.Equal(t, 1, srv.count())

	// A known key doesn't cause a fetch
	_, err = f.Get(t.Context(), "old-key")
	require.NoError(t, err)
	assert.Equal(t, 1, srv.count())

	// The IdP rotates its keys
	srv.set(false, newKey)

	// Right after the first fetch, an unknown key doesn't cause another fetch, so tokens with made-up key IDs can't make us hammer the IdP
	set, err = f.Get(t.Context(), "new-key")
	require.NoError(t, err)
	_, ok = set.LookupKeyID("new-key")
	assert.False(t, ok)
	assert.Equal(t, 1, srv.count())

	// Once the interval has passed, the unknown key causes a refresh
	allowForcedRefresh(f)
	set, err = f.Get(t.Context(), "new-key")
	require.NoError(t, err)
	_, ok = set.LookupKeyID("new-key")
	assert.True(t, ok)
	assert.Equal(t, 2, srv.count())

	// Tokens without a key ID never cause a refresh
	allowForcedRefresh(f)
	_, err = f.Get(t.Context(), "")
	require.NoError(t, err)
	assert.Equal(t, 2, srv.count())
}

// TestJWKSFetcherFailures verifies that fetch failures are retried at most once per interval, and that the last keys fetched successfully keep being used
func TestJWKSFetcherFailures(t *testing.T) {
	key := newTestSigningKeyWithID(t, "key-1")
	srv := &jwksTestServer{keys: []*signingKey{key}, fail: true}
	f := newTestJWKSFetcher(t, srv)

	// The first fetch fails
	_, err := f.Get(t.Context(), "key-1")
	require.Error(t, err)
	assert.Equal(t, 1, srv.count())

	// Within the interval, there's no new attempt
	_, err = f.Get(t.Context(), "key-1")
	require.Error(t, err)
	assert.Equal(t, 1, srv.count())

	// After the interval, the IdP has recovered and the keys are fetched
	srv.set(false, key)
	allowForcedRefresh(f)
	set, err := f.Get(t.Context(), "key-1")
	require.NoError(t, err)
	_, ok := set.LookupKeyID("key-1")
	assert.True(t, ok)
	assert.Equal(t, 2, srv.count())

	// The IdP fails again: a refresh for an unknown key fails, but the keys we already have are still returned
	srv.set(true, key)
	allowForcedRefresh(f)
	set, err = f.Get(t.Context(), "other-key")
	require.NoError(t, err)
	_, ok = set.LookupKeyID("key-1")
	assert.True(t, ok)
	assert.Equal(t, 3, srv.count())
}

// TestIDTokenKeyID verifies that the key ID is read from the token's JWS header
func TestIDTokenKeyID(t *testing.T) {
	key := newTestSigningKeyWithID(t, "my-key")
	token := key.SignClaims(t, map[string]any{"sub": "user"})

	assert.Equal(t, "my-key", idTokenKeyID([]byte(token)))
	assert.Empty(t, idTokenKeyID([]byte("not-a-jwt")))
}

// TestIdPResponseSizeIsLimited verifies that a response from the identity provider larger than maxIdPResponseSize is rejected instead of being read whole
func TestIdPResponseSizeIsLimited(t *testing.T) {
	const doc = `{"issuer":"https://issuer.example.com","authorization_endpoint":"https://issuer.example.com/authorize","token_endpoint":"https://issuer.example.com/token","userinfo_endpoint":"https://issuer.example.com/userinfo","jwks_uri":"https://issuer.example.com/jwks"}`

	newServer := func(padding int) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			// Leading whitespace is valid JSON, so the document only fails to parse if the reader stops before reaching it
			_, _ = io.WriteString(w, strings.Repeat(" ", padding)+doc)
		}))
	}

	t.Run("within the limit", func(t *testing.T) {
		ts := newServer(maxIdPResponseSize - len(doc))
		defer ts.Close()

		endpoints, err := fetchOIDCEndpoints(t.Context(), ts.URL, ts.Client(), 2*time.Second)
		require.NoError(t, err)
		assert.Equal(t, "https://issuer.example.com/token", endpoints.Token)
	})

	t.Run("over the limit", func(t *testing.T) {
		ts := newServer(maxIdPResponseSize)
		defer ts.Close()

		_, err := fetchOIDCEndpoints(t.Context(), ts.URL, ts.Client(), 2*time.Second)
		require.Error(t, err)
	})
}

// newTestIDTokenProvider returns a provider that verifies ID tokens issued by https://issuer.example.com for the client "cid", using the keys published by srv
func newTestIDTokenProvider(t *testing.T, srv *jwksTestServer) *OpenIDConnect {
	t.Helper()

	provider, err := newOpenIDConnectInternal(t.Context(),
		"openidconnect",
		ProviderMetadata{Name: "openidconnect"},
		// #nosec G101 - No credentials
		NewOpenIDConnectOptions{
			ClientID:     "cid",
			ClientSecret: "secret",
			TokenIssuer:  "https://issuer.example.com",
		},
		// #nosec G101 - No credentials
		OAuth2Endpoints{
			Authorization: "https://idp.example.com/authorize",
			Token:         "https://idp.example.com/token",
			UserInfo:      "https://idp.example.com/userinfo",
			JWKSUri:       "https://idp.example.com/jwks",
		},
	)
	require.NoError(t, err)

	provider.httpClient = srv.client()
	return provider
}

// testIDTokenClaims returns the claims of an ID token that newTestIDTokenProvider accepts, with overrides added or replacing the defaults
func testIDTokenClaims(overrides map[string]any) map[string]any {
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": "https://issuer.example.com",
		"aud": "cid",
		"sub": "sub-1",
		"exp": now + 600,
		"iat": now,
	}
	maps.Copy(claims, overrides)
	return claims
}

// TestOpenIDConnectMLDSAIDToken verifies ID tokens signed with ML-DSA keys that the IdP publishes as AKP JWKs
// The signature, issuer, audience, and at_hash checks must apply to them as they do to other algorithms
func TestOpenIDConnectMLDSAIDToken(t *testing.T) {
	const accessToken = "the-real-access-token"

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			idpKey := newTestMLDSASigningKey(t, "mldsa-key", params)
			// Same key ID and parameter set as the IdP's key, but not published in the JWKS
			attackerKey := newTestMLDSASigningKey(t, "mldsa-key", params)
			provider := newTestIDTokenProvider(t, &jwksTestServer{keys: []*signingKey{idpKey}})

			tests := []struct {
				name   string
				key    *signingKey
				claims map[string]any
				// Empty if the token must be accepted
				errContains string
			}{
				{
					name:   "valid at_hash",
					key:    idpKey,
					claims: map[string]any{"at_hash": computeTestAtHashMLDSA(accessToken)},
				},
				{
					name: "no at_hash",
					key:  idpKey,
				},
				{
					name:        "at_hash for another access token",
					key:         idpKey,
					claims:      map[string]any{"at_hash": computeTestAtHashMLDSA("another-access-token")},
					errContains: "at_hash",
				},
				{
					// A verifier that picked the hash from a default rather than from the guide would accept this
					name:        "at_hash computed with SHA-256",
					key:         idpKey,
					claims:      map[string]any{"at_hash": computeTestAtHashES256(accessToken)},
					errContains: "at_hash",
				},
				{
					name:        "signed with a key not in the JWKS",
					key:         attackerKey,
					claims:      map[string]any{"at_hash": computeTestAtHashMLDSA(accessToken)},
					errContains: "signature",
				},
				{
					name:        "wrong issuer",
					key:         idpKey,
					claims:      map[string]any{"iss": "https://other-issuer.example.com"},
					errContains: `"iss"`,
				},
				{
					name:        "wrong audience",
					key:         idpKey,
					claims:      map[string]any{"aud": "other-client"},
					errContains: `"aud"`,
				},
			}

			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					idToken := tc.key.SignClaims(t, testIDTokenClaims(tc.claims))

					profile, err := provider.OAuth2RetrieveProfile(t.Context(), OAuth2AccessToken{
						AccessToken: accessToken,
						IDToken:     idToken,
					})
					if tc.errContains != "" {
						require.ErrorContains(t, err, tc.errContains)
						return
					}
					require.NoError(t, err)
					assert.Equal(t, "sub-1", profile.ID)
				})
			}
		})
	}
}

// TestOpenIDConnectJWKSRolloverToMLDSA simulates an IdP that moves from an ES256 signing key to an ML-DSA one
// While both keys are published, tokens signed with either are accepted, and once the old key is retired its tokens are rejected
func TestOpenIDConnectJWKSRolloverToMLDSA(t *testing.T) {
	const accessToken = "access-token"

	ecKey := newTestSigningKeyWithID(t, "es256-key")
	mlKey := newTestMLDSASigningKey(t, "mldsa-key", mldsa.MLDSA65())
	srv := &jwksTestServer{keys: []*signingKey{ecKey}}
	provider := newTestIDTokenProvider(t, srv)

	ecToken := ecKey.SignClaims(t, testIDTokenClaims(map[string]any{"at_hash": computeTestAtHashES256(accessToken)}))
	mlToken := mlKey.SignClaims(t, testIDTokenClaims(map[string]any{"at_hash": computeTestAtHashMLDSA(accessToken)}))
	retrieve := func(idToken string) error {
		_, err := provider.OAuth2RetrieveProfile(t.Context(), OAuth2AccessToken{AccessToken: accessToken, IDToken: idToken})
		return err
	}

	// Before the rollover, the IdP signs with its ES256 key
	require.NoError(t, retrieve(ecToken))
	assert.Equal(t, 1, srv.count())

	// The IdP publishes its ML-DSA key next to the old one and starts signing with it
	// The new key ID isn't in the cached JWKS, so the keys are refreshed
	srv.set(false, ecKey, mlKey)
	allowForcedRefresh(provider.jwks)
	require.NoError(t, retrieve(mlToken))
	assert.Equal(t, 2, srv.count())

	// Tokens signed with the old key are still accepted while it's published, without another fetch
	require.NoError(t, retrieve(ecToken))
	assert.Equal(t, 2, srv.count())

	// The IdP retires the old key, and the cache picks that up on its next background refresh
	srv.set(false, mlKey)
	_, err := provider.jwks.cache.Refresh(t.Context(), provider.jwks.uri)
	require.NoError(t, err)
	assert.Equal(t, 3, srv.count())

	require.ErrorContains(t, retrieve(ecToken), "failed to parse ID token")
	require.NoError(t, retrieve(mlToken))
	assert.Equal(t, 3, srv.count())
}

// TestOpenIDConnectLoginOverTLS runs a complete OpenID Connect sign-in against an IdP served over TLS
// It covers discovery, the code exchange, and verifying the ID token with a JWKS fetched over the same TLS connection pool
// The IdP's CA is the only trust anchor the client is given, so the sign-in only succeeds if the client validated the IdP's certificate chain
func TestOpenIDConnectLoginOverTLS(t *testing.T) {
	ecdsaKey := func(t *testing.T) crypto.Signer {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	mldsaKey := func(params mldsa.Parameters) func(t *testing.T) crypto.Signer {
		return func(t *testing.T) crypto.Signer {
			return testpki.NewMLDSAKey(t, params)
		}
	}

	tests := []struct {
		name       string
		caKey      func(t *testing.T) crypto.Signer
		serverKey  func(t *testing.T) crypto.Signer
		signingKey func(t *testing.T) *signingKey
		atHash     func(accessToken string) string
	}{
		{
			name:      "ML-DSA certificates and ID token",
			caKey:     mldsaKey(mldsa.MLDSA87()),
			serverKey: mldsaKey(mldsa.MLDSA65()),
			signingKey: func(t *testing.T) *signingKey {
				return newTestMLDSASigningKey(t, "mldsa-key", mldsa.MLDSA44())
			},
			atHash: computeTestAtHashMLDSA,
		},
		{
			// An IdP that keeps using its existing algorithms
			name:      "ECDSA certificates and ES256 ID token",
			caKey:     ecdsaKey,
			serverKey: ecdsaKey,
			signingKey: func(t *testing.T) *signingKey {
				return newTestSigningKeyWithID(t, "es256-key")
			},
			atHash: computeTestAtHashES256,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ca := testpki.NewCA(t, tc.caKey(t))
			serverCert := ca.IssueServer(t, tc.serverKey(t), "127.0.0.1")
			idpKey := tc.signingKey(t)

			mux := http.NewServeMux()
			ts := httptest.NewUnstartedServer(mux)
			ts.TLS = &tls.Config{
				Certificates: []tls.Certificate{serverCert.TLSCertificate},
				MinVersion:   tls.VersionTLS12,
			}

			// The listener exists before the server starts, so the issuer URL can go into the ID token before any request is served
			issuer := "https://" + ts.Listener.Addr().String()

			// #nosec G101 - No credentials
			const accessToken = "access-token-1"
			now := time.Now().Unix()
			idToken := idpKey.SignClaims(t, map[string]any{
				"iss":     issuer,
				"aud":     "cid",
				"sub":     "user-1",
				"exp":     now + 600,
				"iat":     now,
				"at_hash": tc.atHash(accessToken),
			})

			var userInfoCalls atomic.Int32
			mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"issuer":                 issuer,
					"authorization_endpoint": issuer + "/authorize",
					"token_endpoint":         issuer + "/token",
					"userinfo_endpoint":      issuer + "/userinfo",
					"jwks_uri":               issuer + "/jwks",
				})
			})
			mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(idpKey.jwksRaw)
			})
			mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
				if r.PostFormValue("code") != "code-1" {
					http.Error(w, "invalid code", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": accessToken,
					"token_type":   "Bearer",
					"expires_in":   3600,
					"id_token":     idToken,
				})
			})
			mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
				userInfoCalls.Add(1)
				http.Error(w, "the profile must come from the ID token", http.StatusInternalServerError)
			})

			ts.StartTLS()
			t.Cleanup(ts.Close)

			// Discovery is retried until the context is done, so a TLS failure ends the test instead of hanging it
			// The context isn't canceled before the test ends, because the JWKS cache stops when it is
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			t.Cleanup(cancel)

			provider, err := NewOpenIDConnect(ctx, NewOpenIDConnectOptions{
				ClientID:         "cid",
				ClientSecret:     "secret",
				TokenIssuer:      issuer,
				TLSCACertificate: ca.CertPEM,
				RequestTimeout:   5 * time.Second,
			})
			require.NoError(t, err)

			at, err := provider.OAuth2ExchangeCode(ctx, "state", "code-1", "https://app.example.com/callback")
			require.NoError(t, err)
			require.Equal(t, idToken, at.IDToken)

			profile, err := provider.OAuth2RetrieveProfile(ctx, at)
			require.NoError(t, err)
			assert.Equal(t, "user-1", profile.ID)
			assert.Zero(t, userInfoCalls.Load(), "the profile must come from the verified ID token")
		})
	}
}

// TestOpenIDConnectTLSValidatesMLDSACertificateChain verifies that the client used to reach the IdP validates ML-DSA certificate chains rather than accepting any certificate
func TestOpenIDConnectTLSValidatesMLDSACertificateChain(t *testing.T) {
	ca := testpki.NewCA(t, testpki.NewMLDSAKey(t, mldsa.MLDSA65()))
	otherCA := testpki.NewCA(t, testpki.NewMLDSAKey(t, mldsa.MLDSA65()))
	serverCert := ca.IssueServer(t, testpki.NewMLDSAKey(t, mldsa.MLDSA65()), "127.0.0.1")

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"authorization_endpoint":"https://idp.example.com/auth","token_endpoint":"https://idp.example.com/token","userinfo_endpoint":"https://idp.example.com/userinfo"}`))
	}))
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert.TLSCertificate},
		MinVersion:   tls.VersionTLS12,
	}
	ts.StartTLS()
	defer ts.Close()

	fetch := func(t *testing.T, caCert []byte) error {
		t.Helper()
		oauth2, err := NewOAuth2("openidconnect", ProviderMetadata{Name: "openidconnect"}, NewOAuth2Options{
			// #nosec G101 - No credentials
			Config:           OAuth2Config{ClientID: "cid", ClientSecret: "secret"},
			TLSCACertificate: caCert,
		})
		require.NoError(t, err)

		_, err = fetchOIDCEndpoints(t.Context(), ts.URL, oauth2.GetHTTPClient(), 5*time.Second)
		return err
	}

	t.Run("trusted CA", func(t *testing.T) {
		require.NoError(t, fetch(t, ca.CertPEM))
	})

	t.Run("another CA", func(t *testing.T) {
		err := fetch(t, otherCA.CertPEM)
		var unknownAuthority x509.UnknownAuthorityError
		require.ErrorAs(t, err, &unknownAuthority)
	})

	t.Run("system trust store", func(t *testing.T) {
		err := fetch(t, nil)
		var unknownAuthority x509.UnknownAuthorityError
		require.ErrorAs(t, err, &unknownAuthority)
	})
}
