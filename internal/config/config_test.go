package config

import (
	"strings"
	"testing"
)

func validService() *Service {
	return &Service{
		Name:          "openai",
		Upstream:      "https://api.openai.com",
		AuthHeader:    "Authorization",
		AuthFormat:    "Bearer {secret}",
		PhantomSHA256: strings.Repeat("a", 64),
		Allow:         []Rule{{Methods: []string{"GET"}, PathPrefix: "/v1/"}},
	}
}

func TestValidServicePasses(t *testing.T) {
	if err := validService().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestUnsafeServicesRejected(t *testing.T) {
	cases := map[string]func(*Service){
		"plain http":       func(s *Service) { s.Upstream = "http://api.openai.com" },
		"upstream path":    func(s *Service) { s.Upstream = "https://api.openai.com/v1" },
		"userinfo":         func(s *Service) { s.Upstream = "https://user:pw@api.openai.com" },
		"no allow rules":   func(s *Service) { s.Allow = nil },
		"cookie header":    func(s *Service) { s.AuthHeader = "Cookie" },
		"host header":      func(s *Service) { s.AuthHeader = "Host" },
		"no placeholder":   func(s *Service) { s.AuthFormat = "Bearer" },
		"header injection": func(s *Service) { s.AuthFormat = "{secret}\r\nX-Evil: 1" },
		"bad method":       func(s *Service) { s.Allow[0].Methods = []string{"CONNECT"} },
		"relative prefix":  func(s *Service) { s.Allow[0].PathPrefix = "v1/" },
		"bad name":         func(s *Service) { s.Name = "../etc" },
		"missing phantom":  func(s *Service) { s.PhantomSHA256 = "" },
		"negative cap":     func(s *Service) { s.DailyRequestCap = -1 },
	}
	for name, mutate := range cases {
		s := validService()
		mutate(s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestListenMustBeLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8787", "192.168.1.5:8787", "localhost:8787", "[::]:8787", "127.0.0.1:0"} {
		c := New()
		c.Listen = addr
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected rejection", addr)
		}
	}
	c := New()
	c.Listen = "[::1]:8787"
	if err := c.Validate(); err != nil {
		t.Errorf("::1 should be allowed: %v", err)
	}
}

func TestPresetsAreValid(t *testing.T) {
	for name, p := range Presets() {
		p.Name = name
		p.PhantomSHA256 = strings.Repeat("b", 64)
		if err := p.Validate(); err != nil {
			t.Errorf("preset %s invalid: %v", name, err)
		}
	}
	gh := Presets()["github"]
	for _, r := range gh.Allow {
		for _, m := range r.Methods {
			if m != "GET" && m != "HEAD" {
				t.Errorf("github preset should be read-only, found %s", m)
			}
		}
	}
}
