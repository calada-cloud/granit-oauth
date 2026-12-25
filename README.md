# granit-oauth

The PostgreSQL module that lets people and applications open a [Calada](https://github.com/calada-cloud) database with their FerrisKey identity, without a password.

It is an [OAuth validator](https://www.postgresql.org/docs/18/oauth-validators.html) for PostgreSQL 18, written in Rust with [pgrx](https://github.com/pgcentralfoundation/pgrx). [granit](https://github.com/calada-cloud/granit) will load it in the databases it creates.

> **Status: prototype.** granit does not use it yet. [docs/plan.md](docs/plan.md) says how it will.

## How it works

```
psql ──▶ FerrisKey: sign in, get an access token
  │
  └──▶ PostgreSQL ──▶ granit_oauth: is the token valid, and is this identity listed for this role?
```

The module makes no network call. It reads six settings that only the server configuration can change:

| Setting | Content |
|---|---|
| `granit_oauth.issuer` | The FerrisKey realm, exactly as in the `iss` of its tokens. |
| `granit_oauth.audience` | What `aud` must contain. |
| `granit_oauth.keys` | The public keys of the realm, as served by its `jwks_uri`. |
| `granit_oauth.access` | Who can connect, and with which PostgreSQL role. |
| `granit_oauth.max_session` | How long a session can last. One hour by default, one day at most. |
| `granit_oauth.revision` | A number for whoever writes these settings, to tell which ones a server has loaded. Everybody can read it. |

```json
[
  {"role": "read", "claim": "sub", "value": "01a2ab61-5748-787a-9830-0658b4b66348"},
  {"role": "write", "claim": "groups", "value": "/example/web"}
]
```

- `sub` is a person, an application or an agent. In FerrisKey, an application has an account of its own, with its own `sub`.
- `groups` is a group. Its path has to start with the organization: two organizations can both have a `/web`.

A token is accepted when it is an RS256 access token of the realm, for the audience, not expired, and signed by one of the keys. The identity must then be listed for the exact role the client asks for. A setting that is missing or cannot be read lets nobody in.

**Removing an access** takes effect when PostgreSQL reloads its configuration:

- New connections are refused.
- An open session is closed before its next query.
- A query that is running is not interrupted, and a session that sends nothing is not closed, until `max_session` is over. To close them at once, use `pg_terminate_backend`.

**Every session** is closed after `max_session`, even in the middle of a query, and the client cannot change that. It is also the longest time a session lasts after somebody has left a group in FerrisKey: their open sessions are not checked again. Connection pools have to renew their connections more often than that.

The identity in `system_user` and in the logs is `oauth:<sub>`. No token is ever logged.

## Configuration

```
# postgresql.conf
shared_preload_libraries = 'granit_oauth'
oauth_validator_libraries = 'granit_oauth'

# pg_hba.conf
hostssl app app,read,write all oauth issuer="https://id.example.org/realms/calada" scope="openid granit" delegate_ident_mapping=1
```

Tokens are accepted without `shared_preload_libraries`, but then roles that connect with a password can read the access list.

`delegate_ident_mapping=1` is required: the module decides who opens which role, not `pg_ident.conf`. Without it, PostgreSQL also wants the role to be named like the `sub`.

In FerrisKey, the realm needs a client scope, `granit` here, with two mappers:

| Mapper | Configuration |
|---|---|
| `oidc-audience-mapper` | `included.client.audience`: `granit` |
| `oidc-group-membership-mapper` | `claim.name`: `groups`, `prefix.org`: `true` |

Give this scope only to the clients people use to open databases. Any client that has it can open the databases of the people who sign in to it.

To connect, with a public client that has the device flow:

```sh
psql "host=... dbname=app user=read sslmode=verify-full sslrootcert=... oauth_issuer=https://id.example.org/realms/calada oauth_client_id=psql"
```

psql shows an address and a code to approve in a browser. It needs the `libpq-oauth` package, and an issuer in `https`.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
./tests/e2e.sh
```

These only need Rust and Docker. The rules are in `crates/access`, which knows nothing about PostgreSQL. `crates/module` connects them to the server and only builds with the PostgreSQL headers, in the `Dockerfile`:

```sh
docker build --target extension -t granit-oauth:dev .
```

Every commit of `main` is published as `ghcr.io/calada-cloud/granit-oauth:<commit SHA>`, for amd64 and arm64. It is an [extension image](https://cloudnative-pg.io/documentation/current/imagevolume_extensions/) for CloudNativePG, for Debian 13 (trixie).

`./tests/e2e.sh` starts FerrisKey and PostgreSQL, then connects a person with `psql`, an application and a member of a group. It uses `http` between the containers, which libpq only allows in its debug mode.

## License

[Apache 2.0](LICENSE)
