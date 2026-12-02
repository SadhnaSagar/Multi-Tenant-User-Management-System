package middleware

import "testing"

func TestMFASetupRouteAllowList(t *testing.T) {
	for path, want := range map[string]bool{
		"/api/v1/me/mfa/setup": true, "/api/v1/me/mfa/enable": true, "/api/v1/me": true,
		"/api/v1/auth/logout": true, "/api/v1/users": false, "/api/v1/me/sessions": false,
	} {
		if got := mfaSetupRoute(path); got != want {
			t.Errorf("mfaSetupRoute(%s) = %v, want %v", path, got, want)
		}
	}
}
