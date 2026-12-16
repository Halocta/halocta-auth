package cache

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestExternalRedisRejectsUnsafeSettings(t *testing.T) {
	const secret = "fixture-password"
	for _, endpoint := range []string{
		"redis://reader:" + secret + "@localhost:6379",
		"rediss://reader:" + secret + "@localhost",
		"rediss://reader:" + secret + "@localhost:6379?skip_verify=true",
		"rediss://reader:" + secret + "@localhost:6379",
	} {
		_, err := FromTLSURL(context.Background(), endpoint, t.TempDir()+"/missing-ca")
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatal("expected a sanitized error")
		}
	}
}

// Run against a disposable ACL-enabled, TLS-only Redis. No application keys are modified.
func TestExternalRedisTLS(t *testing.T) {
	endpoint := os.Getenv("HALOCTA_TEST_REDIS_URL")
	if endpoint == "" {
		t.Skip("requires a disposable TLS Redis instance")
	}
	client, err := FromTLSURL(context.Background(), endpoint, os.Getenv("HALOCTA_TEST_REDIS_CA"))
	if err != nil {
		t.Fatal("TLS Redis login failed")
	}
	client.Close()
	if c, err := FromTLSURL(context.Background(), endpoint, os.Getenv("HALOCTA_TEST_OTHER_CA")); err == nil {
		c.Close()
		t.Fatal("accepted an unrelated CA")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		t.Fatal("invalid fixture")
	}
	u.User = url.UserPassword(u.User.Username(), "incorrect-test-password")
	if c, err := FromTLSURL(context.Background(), u.String(), os.Getenv("HALOCTA_TEST_REDIS_CA")); err == nil {
		c.Close()
		t.Fatal("accepted an incorrect ACL password")
	}
}
