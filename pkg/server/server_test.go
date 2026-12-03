package server

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/traefik-forward-auth/pkg/config"
	"github.com/italypaleale/traefik-forward-auth/pkg/utils/testpki"
)

func TestServerLifecycle(t *testing.T) {
	// Create the server
	// This will create in-memory listeners with bufconn too
	srv, _ := newTestServer(t)
	require.NotNil(t, srv)
	startTestServer(t, srv)

	// Make a request to the /healthz endpoint in the app server
	appClient := clientForListener(srv.appListener)
	reqCtx, reqCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet,
		fmt.Sprintf("http://localhost:%d/healthz", testServerPort), nil)
	require.NoError(t, err)
	res, err := appClient.Do(req)
	require.NoError(t, err)
	defer closeBody(res)

	assert.Equal(t, http.StatusNoContent, res.StatusCode)
	healthzRes, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	assert.Empty(t, healthzRes)
}

// TestServerTLSWithMLDSACertificates verifies that the server terminates TLS with an ML-DSA certificate and authenticates clients that present ML-DSA certificates for mTLS
// The certificates are loaded from PEM values in the configuration and from files in tlsPath, which go through different parsing code
func TestServerTLSWithMLDSACertificates(t *testing.T) {
	gin.SetMode(gin.TestMode)

	serverCA := testpki.NewCA(t, testpki.NewMLDSAKey(t, mldsa.MLDSA87()))
	serverCert := serverCA.IssueServer(t, testpki.NewMLDSAKey(t, mldsa.MLDSA65()), "127.0.0.1")
	clientCA := testpki.NewCA(t, testpki.NewMLDSAKey(t, mldsa.MLDSA65()))
	clientCert := clientCA.IssueClient(t, testpki.NewMLDSAKey(t, mldsa.MLDSA44()), "trusted-client")
	untrustedCA := testpki.NewCA(t, testpki.NewMLDSAKey(t, mldsa.MLDSA65()))
	untrustedClientCert := untrustedCA.IssueClient(t, testpki.NewMLDSAKey(t, mldsa.MLDSA44()), "untrusted-client")

	setups := map[string]func(t *testing.T) func(c *config.Config){
		"PEM values": func(t *testing.T) func(c *config.Config) {
			return func(c *config.Config) {
				c.Server.TLSPath = ""
				c.Server.TLSCertPEM = string(serverCert.CertPEM)
				c.Server.TLSKeyPEM = string(serverCert.KeyPEM)
				c.Server.TLSCAPEM = string(clientCA.CertPEM)
				c.Server.TLSClientAuth = true
			}
		},
		"files in tlsPath": func(t *testing.T) func(c *config.Config) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, tlsCertFile), serverCert.CertPEM, 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, tlsKeyFile), serverCert.KeyPEM, 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, tlsCAFile), clientCA.CertPEM, 0o600))
			return func(c *config.Config) {
				c.Server.TLSPath = dir
				c.Server.TLSCertPEM = ""
				c.Server.TLSKeyPEM = ""
				c.Server.TLSCAPEM = ""
				c.Server.TLSClientAuth = true
			}
		},
	}

	for name, setup := range setups {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(config.SetTestConfig(setup(t)))

			srv := &Server{}
			tlsConfig, _, err := srv.loadTLSConfig(slog.New(slog.DiscardHandler))
			require.NoError(t, err)
			require.NotNil(t, tlsConfig)

			// Protect the route with the middleware the server uses to require mTLS
			router := gin.New()
			router.GET("/", srv.MiddlewareRequireClientCertificate, func(c *gin.Context) {
				c.String(http.StatusOK, c.Request.TLS.VerifiedChains[0][0].Subject.CommonName)
			})
			addr := serveTLSForTest(t, router, tlsConfig)

			serverRoots := x509.NewCertPool()
			require.True(t, serverRoots.AppendCertsFromPEM(serverCA.CertPEM))
			get := func(t *testing.T, clientCerts ...tls.Certificate) (*http.Response, error) {
				t.Helper()
				transport := &http.Transport{
					TLSClientConfig: &tls.Config{
						RootCAs:      serverRoots,
						Certificates: clientCerts,
						MinVersion:   tls.VersionTLS12,
					},
				}
				t.Cleanup(transport.CloseIdleConnections)

				reqCtx, reqCancel := context.WithTimeout(t.Context(), 5*time.Second)
				t.Cleanup(reqCancel)
				req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://"+addr+"/", nil)
				require.NoError(t, err)
				return (&http.Client{Transport: transport}).Do(req)
			}

			t.Run("trusted client certificate", func(t *testing.T) {
				res, err := get(t, clientCert.TLSCertificate)
				require.NoError(t, err)
				defer closeBody(res)

				// ML-DSA is only defined for TLS 1.3
				assert.Equal(t, uint16(tls.VersionTLS13), res.TLS.Version)
				assert.Equal(t, x509.MLDSA, res.TLS.PeerCertificates[0].PublicKeyAlgorithm)

				assert.Equal(t, http.StatusOK, res.StatusCode)
				body, err := io.ReadAll(res.Body)
				require.NoError(t, err)
				assert.Equal(t, "trusted-client", string(body))
			})

			t.Run("no client certificate", func(t *testing.T) {
				// The handshake succeeds because not every route requires mTLS, so the middleware rejects the request
				res, err := get(t)
				require.NoError(t, err)
				defer closeBody(res)

				assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
			})

			t.Run("untrusted client certificate", func(t *testing.T) {
				res, err := get(t, untrustedClientCert.TLSCertificate)
				if res != nil {
					closeBody(res)
				}
				require.ErrorContains(t, err, "unknown certificate authority")
			})
		})
	}
}

// serveTLSForTest serves handler over TLS on a local port, the same way the server serves its app listener
// It returns the address of the listener
func serveTLSForTest(t *testing.T, handler http.Handler, tlsConfig *tls.Config) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	httpSrv := &http.Server{
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		// Tests that expect a failed handshake would otherwise print it
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() {
		_ = httpSrv.ServeTLS(ln, "", "")
	}()
	t.Cleanup(func() {
		_ = httpSrv.Close()
	})

	return ln.Addr().String()
}
