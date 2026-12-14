# Organization admins

`keep-server org-admin` grants or removes a user's `admin` role at the
organization scope (`org:<org-uuid>`). It is the supported way to make another
person an admin of an organization created by `bootstrap-org`; editing
`memberships` by hand bypasses the journal and has no supported rollback.

The command needs `KEEP_DATABASE_URL`, the root key settings of the server
(`console-2fa` reads the second factor state the same way) and schema version
00080, which adds the `org.membership.changed` journal action. Run
`keep-server migrate up` before using it.

```sh
keep-server org-admin --org <org-uuid> --user <user-uuid> --set on
keep-server org-admin --org <org-uuid> --user <user-uuid> --set off
```

On success stdout carries one line with ids and role names only:

```text
org_id=<org-uuid> user_id=<user-uuid> org_role=admin previous=member
```

- Only a user of that organization qualifies. An agent, a service or a user of
  another organization is refused with `error_class=not_found` and nothing
  changes.
- `on` replaces the user's `member` or `viewer` role at the organization scope
  (one role per scope). For a user who already is an admin it changes nothing,
  writes no journal record and exits 0.
- `off` removes only an `admin` membership at the organization scope. For a
  user with another role or none it changes nothing and exits 0.
- `off` is refused (`error_class=not_ready`) when the user is the
  organization's last admin, and, while `console-2fa --require on` is in
  effect, when no remaining user who may approve has a confirmed TOTP. The
  second refusal mirrors the check `console-2fa --require on` makes, so the
  requirement cannot be undermined after it was turned on.
- A change and its `org.membership.changed` journal record are written in one
  transaction: actor `keep-server-org-admin` via `cli`, reason
  `user_id=<user-uuid> role=<admin|none> previous=<role|none>`.

Exit codes: 0 done or nothing to do, 1 refused (stderr: `error_class` and a
fixed message), 2 usage error.

## Rollback

A granted role is removed with `--set off`, a removed one granted again with
`--set on`; both are journaled. To roll back the schema, stop the server and
downgrade with the standard Goose migration tooling to version 00079 before
restoring the previous build:

```sh
GOOSE_DRIVER=postgres GOOSE_DBSTRING="$KEEP_DATABASE_URL" \
  goose -dir internal/store/migrations down-to 79
```

The downgrade restores the previous action list with `NOT VALID`: journal
records already written with `org.membership.changed` are kept, new ones are
refused, so `org-admin` cannot change a role until 00080 is applied again. The
downgrade does not change memberships.
