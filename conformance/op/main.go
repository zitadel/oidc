// Command op runs the example OpenID Provider in a configuration suitable for
// the OpenID Foundation conformance suite (https://gitlab.com/openid/conformance-suite).
//
// The provider is served over TLS with a self-signed certificate that is
// generated at startup, because the conformance suite expects an https issuer.
// A minimal login session is added on top of the example, see session.go.
// The registered static clients match the "client", "client2" and
// "client_secret_post" entries of the conformance suite test configuration.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/example/server/exampleop"
	"github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

const (
	defaultIssuer      = "https://op:9998/"
	defaultRedirectURI = "https://localhost.emobix.co.uk:8443/test/a/zitadel-oidc/callback"
	clientSecret       = "secret"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger); err != nil {
		logger.Error("conformance op terminated", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	issuer := envOrDefault("ISSUER", defaultIssuer)
	issuerURL, err := url.Parse(issuer)
	if err != nil {
		return err
	}
	redirectURIs := strings.Split(envOrDefault("REDIRECT_URI", defaultRedirectURI), ",")

	storage.RegisterClients(
		storage.WebClient("client", clientSecret, redirectURIs...),
		storage.WebClient("client2", clientSecret, redirectURIs...),
		storage.WebClient("client-post", clientSecret, redirectURIs...).WithAuthMethod(oidc.AuthMethodPost),
	)
	stor := storage.NewStorage(storage.NewUserStore(issuer))
	router := exampleop.SetupServer(issuer, sessionStorage{stor}, logger, false)
	handler := sessionMiddleware(stor, &sessions{byID: make(map[string]*session)})(router)

	cert, err := selfSignedCertificate(issuerURL.Hostname())
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              ":" + issuerPort(issuerURL),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		},
	}
	logger.Info("conformance op listening", "issuer", issuer, "redirect_uris", redirectURIs)
	if err := server.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func envOrDefault(key, def string) string {
	if value, ok := os.LookupEnv(key); ok && value != "" {
		return value
	}
	return def
}

func issuerPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	return "443"
}

// selfSignedCertificate creates an ephemeral certificate for host.
// The conformance suite does not verify the certificate chain of the OP.
func selfSignedCertificate(host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
