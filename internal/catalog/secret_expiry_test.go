package catalog

import (
	"errors"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/tenancy"
)

func TestSecretExpiryInterval(t *testing.T) {
	f := newFixture(t)
	st := f.mustStore("expiry", tenancy.Org(f.org.ID))
	period := int64(3600)
	in := CreateRefInput{Org: f.org.ID, Scope: tenancy.Org(f.org.ID), StoreID: st.ID, Name: "expiry", Class: "credential", Type: "generic", ProviderRef: "builtin://expiry/one", RotateEvery: &period}
	for _, bad := range []int64{0, -1, 2147483648, 9223372036854775807} {
		in.RotateEvery = &bad
		_, err := f.cat.CreateRef(f.ctx, in)
		var classified *apperr.Error
		if !errors.As(err, &classified) || classified.Class != apperr.ClassInvalidArgument {
			t.Fatal("out-of-range interval was not rejected as invalid metadata")
		}
	}
	in.RotateEvery = &period
	s, err := f.cat.CreateRef(f.ctx, in)
	if err != nil || s.RotationDueAt != nil {
		t.Fatal("positive interval without a version failed")
	}
	v, err := f.cat.AddVersion(f.ctx, f.org.ID, s.ID, "1", "metadata-fingerprint", 9)
	if err != nil {
		t.Fatal("add metadata version failed")
	}
	base := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := f.pool.Exec(f.ctx, `UPDATE secret_versions SET created_at=$1 WHERE id=$2`, base, v.ID); err != nil {
		t.Fatal("set metadata version time failed")
	}
	got, err := f.cat.Meta(f.ctx, f.org.ID, s.ID, []tenancy.Scope{in.Scope})
	if err != nil || got.RotationDueAt == nil || !got.RotationDueAt.Equal(base.Add(time.Hour)) {
		t.Fatal("interval did not use the current version creation time")
	}
}
