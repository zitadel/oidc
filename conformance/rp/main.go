// Command rp runs a relying party built on pkg/client/rp against the OpenID
// Foundation conformance suite (https://gitlab.com/openid/conformance-suite).
//
// In the relying party tests the suite is the OpenID Provider: every test
// module gets an issuer of its own and waits for the relying party to log in.
// The suite's test runner has no hook that starts a relying party, so this
// command asks the suite which test modules are waiting (suite.go) and logs in
// once at each of them (login.go).
package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	defaultSuiteURL = "https://localhost.emobix.co.uk:8443"
	pollInterval    = 200 * time.Millisecond
	retryInterval   = 5 * time.Second
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	suiteURL := defaultSuiteURL
	if value, ok := os.LookupEnv("CONFORMANCE_SERVER"); ok && value != "" {
		suiteURL = strings.TrimSuffix(value, "/")
	}
	// The suite serves a self-signed certificate. Skipping its verification is
	// only acceptable here, where the suite is a container of the same test run.
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	suite := conformanceSuite{url: suiteURL, httpClient: httpClient}
	ctx := context.Background()

	logger.Info("conformance rp waiting for relying party tests", "suite", suiteURL, "redirect_uri", redirectURI)
	handled := make(map[string]bool)
	for {
		ids, err := suite.runningTestModules(ctx)
		if err != nil {
			logger.Warn("conformance suite is not available", "error", err)
			time.Sleep(retryInterval)
			continue
		}
		for _, id := range ids {
			if handled[id] {
				continue
			}
			module, err := suite.testModule(ctx, id)
			if err != nil {
				logger.Warn("test module cannot be read", "id", id, "error", err)
				continue
			}
			// The same suite runs the OP tests, which are not for this command.
			if !strings.HasPrefix(module.Name, "oidcc-client-") {
				handled[id] = true
				continue
			}
			if module.Status != "WAITING" {
				continue
			}
			handled[id] = true
			outcome, err := login(ctx, httpClient, module)
			if err != nil {
				logger.Info("login failed", "module", module.Name, "id", id, "error", err)
				continue
			}
			logger.Info("login finished", "module", module.Name, "id", id, "outcome", outcome)
		}
		time.Sleep(pollInterval)
	}
}
