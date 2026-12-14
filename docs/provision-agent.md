# Operator-managed agents

These local `keep-server` commands need `KEEP_DATABASE_URL` and the current
schema. They do not need an existing bearer token or a root key. Restrict
database and command access to trusted operators. Schema version 00079 adds the
three operator audit actions to `audit_records_action_closed`; it changes no
other constraint or table. The `agent_grants` schema remains unchanged.

## `provision-agent`

```sh
keep-server provision-agent --org <org-uuid> --sponsor <user-uuid> \
  --name adoption-requester --grant adopt_carrier \
  --token-file /absolute/private/path/requester.token --ttl 24h
```

All flags are required. The sponsor must be an active user of this organization
with the `admin` role at `org:<org-uuid>`. `--ttl` must be positive and at most
`720h`. The name must be nonempty single-line metadata, at most 128 runes.

`--grant` accepts a comma-separated list containing only `rotate`, `create_ref`
and `adopt_carrier`. Duplicates are collapsed. `approve` and every other name
are refused before any database write; provisioning cannot grant human approval
rights. These grants supplement the existing agent baseline permissions.

The command creates the agent, its explicit grants, an `agent.provision`
journal record and an agent token in one transaction. The journal append
precedes token issuance. Its metadata identifies the sponsor, agent, token and
grants; it contains no token value. A failure rolls back the database changes.

The token is written only to `--token-file`, mode `0600`. The path must be
absolute; an existing destination, including a symlink, is never overwritten.
A file-write failure rolls back the transaction. A commit failure removes the
new token file. stdout contains only `org_id`, `agent_id`, `token_id`,
`expires_at`, `token_file` and the sorted `grants`, one key per line. Deliver
the token file through the approved private credential channel; do not copy
its contents into command arguments, logs or tickets.

Errors use fixed messages with `error_class`, without database or filesystem
diagnostics. An invalid grant is `invalid_argument`; a sponsor outside the
organization is `not_found`; an inactive sponsor or missing organization admin
role is `permission_denied`; an existing token destination is `already_exists`.

## `agent-grants`

```sh
keep-server agent-grants --org <org-uuid> --agent <agent-uuid> --add adopt_carrier
keep-server agent-grants --org <org-uuid> --agent <agent-uuid> --remove adopt_carrier
```

Specify exactly one of `--add` and `--remove`, with one permission from the
same closed list. The agent must belong to the organization. Repeating an add
or removal is safe. Each successful operation appends `agent.grant` or
`agent.revoke` in the same transaction as the grant change; a refused operation
or journal failure changes neither. stdout contains the organization, agent,
action and permission, without credentials.

Removal is the rollback path for an explicit grant. Authorization reads the
current grants, so an existing token loses that permission on subsequent
requests. Removing a grant does not revoke the token or cancel an already
submitted approval request.

## Schema rollback

Remove unwanted explicit grants with `agent-grants --remove` while schema
00079 is still applied. Then stop the server and downgrade with the standard
Goose migration tooling to version 00078 before restoring the previous build:

```sh
GOOSE_DRIVER=postgres GOOSE_DBSTRING="$KEEP_DATABASE_URL" \
  goose -dir internal/store/migrations down-to 78
```

The downgrade restores the previous action list with `NOT VALID`, retaining
all existing journal records while rejecting new `agent.provision`,
`agent.grant` and `agent.revoke` records. Consequently these operator commands
cannot succeed after the downgrade; a grant removal attempted then rolls back
without changing rights. Reapply 00079 before using them again. The downgrade
does not remove agents, tokens or grants.
