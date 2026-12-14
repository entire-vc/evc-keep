package registry

import "testing"

func TestExecVersionPairPolicy(t *testing.T) {
	prod := ExecVersionPairPolicy{Production: true}
	nonprod := ExecVersionPairPolicy{Nonprod: true}
	for _, tc := range []struct {
		name, class, platform, environment string
		policy                             ExecVersionPairPolicy
		known, shared, want                bool
	}{
		{"production", "prod", "linux", "production", prod, true, false, true},
		{"dev under production opt-in", "dev", "linux", "staging", prod, true, false, true},
		{"staging", "dev", "linux", "staging", nonprod, true, false, true},
		{"development", "dev", "linux", "development", nonprod, true, false, true},
		{"disabled prod", "prod", "linux", "production", ExecVersionPairPolicy{}, true, false, false},
		{"disabled dev", "dev", "linux", "staging", ExecVersionPairPolicy{}, true, false, false},
		{"nonprod only", "prod", "linux", "production", nonprod, true, false, false},
		{"prod on staging", "prod", "linux", "staging", prod, true, false, false},
		{"prod on development", "prod", "linux", "development", prod, true, false, false},
		{"dev on production", "dev", "linux", "production", prod, true, false, false},
		{"dev on production with nonprod opt-in", "dev", "linux", "production", nonprod, true, false, false},
		{"shared UID", "prod", "linux", "production", prod, true, true, false},
		{"unknown attributes", "prod", "linux", "production", prod, false, false, false},
		{"non-Linux", "prod", "darwin", "production", prod, true, false, false},
		{"missing environment", "prod", "linux", "", prod, true, false, false},
		{"other class", "test", "linux", "staging", prod, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			labels := map[string]string{"platform": tc.platform, "environment": tc.environment}
			if got := tc.policy.Allows(tc.class, tc.known, tc.shared, labels); got != tc.want {
				t.Fatalf("Allows = %t, want %t", got, tc.want)
			}
		})
	}
}
