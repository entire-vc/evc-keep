package tenancy

// LifetimeColumns extends a SELECT from secrets with lifetime metadata.
// The current version is the newest non-disabled catalog version, matching
// the versions API. Reading policy and version in one statement gives one
// snapshot. No current version means no interval deadline; LEAST ignores NULL.
// Past deadlines remain past: reading metadata never schedules rotation.
const LifetimeColumns = `expires_at, rotate_every,
 LEAST(expires_at, (SELECT v.created_at FROM secret_versions v
   WHERE v.org_id=secrets.org_id AND v.secret_id=secrets.id AND NOT v.disabled
   ORDER BY v.created_at DESC, v.id DESC LIMIT 1) + rotate_every * INTERVAL '1 second')`
