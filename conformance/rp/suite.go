package main

import (
	"context"
	"net/http"

	httphelper "github.com/zitadel/oidc/v3/pkg/http"
)

// conformanceSuite is the API of the conformance suite, which its test runner
// and web interface use as well. It needs no credentials, because the suite is
// run in development mode.
type conformanceSuite struct {
	url        string
	httpClient *http.Client
}

// testModule is a test module the suite has created from a test plan.
type testModule struct {
	Name   string
	Status string
	// ClientAuth is the client_auth_type variant of the module: how it expects
	// the client to authenticate at the token endpoint.
	ClientAuth string
	// Issuer is where the module acts as the OpenID Provider.
	Issuer string
}

func (s conformanceSuite) runningTestModules(ctx context.Context) (ids []string, err error) {
	return ids, s.get(ctx, "/api/runner/running", &ids)
}

func (s conformanceSuite) testModule(ctx context.Context, id string) (testModule, error) {
	var info struct {
		TestName string `json:"testName"`
		Status   string `json:"status"`
		Variant  struct {
			ClientAuthType string `json:"client_auth_type"`
		} `json:"variant"`
	}
	if err := s.get(ctx, "/api/info/"+id, &info); err != nil {
		return testModule{}, err
	}
	var runner struct {
		Exposed struct {
			Issuer string `json:"issuer"`
		} `json:"exposed"`
	}
	if err := s.get(ctx, "/api/runner/"+id, &runner); err != nil {
		return testModule{}, err
	}
	return testModule{
		Name:       info.TestName,
		Status:     info.Status,
		ClientAuth: info.Variant.ClientAuthType,
		Issuer:     runner.Exposed.Issuer,
	}, nil
}

func (s conformanceSuite) get(ctx context.Context, path string, response any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url+path, nil)
	if err != nil {
		return err
	}
	return httphelper.HttpRequest(s.httpClient, req, response)
}
