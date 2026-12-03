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
	"maps"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/traefik-forward-auth/pkg/utils/testpki"
)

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
