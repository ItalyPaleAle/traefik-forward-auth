package auth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/traefik-forward-auth/pkg/utils/testpki"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// buildUnsignedJWT returns a JWT with `alg=none` (no signature)
// Used to verify the verifier rejects unsigned tokens — never use this to construct a "valid" token
func buildUnsignedJWT(claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]string{
		"alg": "none",
		"typ": "JWT",
	})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".", nil
}

// signingKey is a generated key pair plus its public JWK published as a one-key JWKS
type signingKey struct {
	priv    crypto.Signer
	alg     jwa.SignatureAlgorithm
	kid     string
	pub     jwk.Key
	jwksRaw []byte
}

// newTestSigningKey generates a fresh ECDSA P-256 key pair and serializes the public key as a JWKS suitable for serving from a mock JWKS endpoint
func newTestSigningKey(t *testing.T) *signingKey {
	t.Helper()
	return newTestSigningKeyWithID(t, "test-key-1")
}

// newTestSigningKeyWithID is like newTestSigningKey, with the given key ID
// Tests that simulate a key rotation use it to create keys with different IDs
func newTestSigningKeyWithID(t *testing.T, kid string) *signingKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return newSigningKeyFromSigner(t, kid, priv, jwa.ES256())
}

// newTestMLDSASigningKey generates an ML-DSA key pair with the given parameter set
// Its public key is published as an AKP JWK, which is how IdPs publish ML-DSA keys
func newTestMLDSASigningKey(t *testing.T, kid string, params mldsa.Parameters) *signingKey {
	t.Helper()
	alg, ok := jwa.LookupSignatureAlgorithm(params.String())
	require.True(t, ok, "jwx doesn't know the algorithm %s", params)

	return newSigningKeyFromSigner(t, kid, testpki.NewMLDSAKey(t, params), alg)
}

func newSigningKeyFromSigner(t *testing.T, kid string, priv crypto.Signer, alg jwa.SignatureAlgorithm) *signingKey {
	t.Helper()

	pub, err := jwk.Import[jwk.Key](priv.Public())
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.KeyIDKey, kid))
	require.NoError(t, pub.Set(jwk.AlgorithmKey, alg.String()))
	require.NoError(t, pub.Set(jwk.KeyUsageKey, "sig"))

	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))
	raw, err := json.Marshal(set)
	require.NoError(t, err)

	return &signingKey{priv: priv, alg: alg, kid: kid, pub: pub, jwksRaw: raw}
}

// SignClaims signs the given claims as a JWT with the test key, using the key's algorithm
func (s *signingKey) SignClaims(t *testing.T, claims map[string]any) string {
	t.Helper()
	tok := jwt.New()
	for k, v := range claims {
		require.NoError(t, tok.Set(k, v))
	}
	priv, err := jwk.Import[jwk.Key](s.priv)
	require.NoError(t, err)
	require.NoError(t, priv.Set(jwk.KeyIDKey, s.kid))
	signed, err := jwt.Sign(tok, jwt.WithKey(s.alg, priv))
	require.NoError(t, err)
	return string(signed)
}

// signClaimsWithKey signs the given claims with the provided ECDSA key
// Used to verify tokens signed with a key NOT present in the JWKS are rejected
func signClaimsWithKey(t *testing.T, priv *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	tok := jwt.New()
	for k, v := range claims {
		require.NoError(t, tok.Set(k, v))
	}
	jwkPriv, err := jwk.Import[jwk.Key](priv)
	require.NoError(t, err)
	require.NoError(t, jwkPriv.Set(jwk.KeyIDKey, "wrong-key"))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), jwkPriv))
	require.NoError(t, err)
	return string(signed)
}

// serveJWKS returns an http.Response that delivers the JWKS JSON
func (s *signingKey) serveJWKS() *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(string(s.jwksRaw))),
	}
}

// jwksResponse returns an http.Response that delivers a JWKS with the public keys of all the given signing keys
// It returns an error rather than failing the test because the JWKS cache calls it from its own goroutine
func jwksResponse(keys ...*signingKey) (*http.Response, error) {
	set := jwk.NewSet()
	for _, k := range keys {
		err := set.AddKey(k.pub)
		if err != nil {
			return nil, err
		}
	}

	raw, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}

	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}, nil
}

// computeTestAtHashES256 is the test-side mirror of computeAtHash for ES256 access tokens
// Tests use it to embed a valid at_hash claim into their signed ID tokens
func computeTestAtHashES256(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// computeTestAtHashMLDSA is the test-side mirror of computeAtHash for ML-DSA access tokens
// TestComputeAtHash checks the production code against a vector computed independently
func computeTestAtHashMLDSA(accessToken string) string {
	sum := sha3.SumSHAKE256([]byte(accessToken), 64)
	return base64.RawURLEncoding.EncodeToString(sum[:32])
}
