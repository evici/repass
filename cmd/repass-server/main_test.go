package main

import "testing"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestEnvOverridesDefault(t *testing.T) {
	cfg, err := parseConfig(nil, env(map[string]string{"REPASS_PORT": "9000"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.port != 9000 {
		t.Fatalf("port = %d, want 9000", cfg.port)
	}
}

func TestFlagOverridesEnv(t *testing.T) {
	cfg, err := parseConfig([]string{"--port", "7000"}, env(map[string]string{"REPASS_PORT": "9000"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.port != 7000 {
		t.Fatalf("port = %d, want 7000", cfg.port)
	}
}

func TestDashedFlagMapsToUnderscoreEnv(t *testing.T) {
	cfg, err := parseConfig(nil, env(map[string]string{"REPASS_PUBLIC_URL": "https://x.example"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.publicURL != "https://x.example" {
		t.Fatalf("publicURL = %q", cfg.publicURL)
	}
}

func TestInvalidEnvValueIsError(t *testing.T) {
	if _, err := parseConfig(nil, env(map[string]string{"REPASS_PORT": "abc"})); err == nil {
		t.Fatal("want error for REPASS_PORT=abc")
	}
}
