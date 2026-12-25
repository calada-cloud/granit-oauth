# Access by identity: the plan

The answers to the four questions of [granit#9](https://github.com/calada-cloud/granit/issues/9), and what the prototype showed.

## Where the module lives

In this repository. It is built and published for a PostgreSQL version and a Debian version, not for granit.

## How an access maps to a token

| `spec.access[].kind` | Claim | Value |
|---|---|---|
| `User`, `Application`, `Agent` | `sub` | The identifier of the account in FerrisKey |
| `Group` | `groups` | The path of the group, with its organization: `/example/web` |

`sub` never changes and cannot be chosen by its owner, unlike an email or a user name.

**To settle in `contracts`:** the contract says that `name` is the name of an application. An access token of FerrisKey 0.12.1 only names its application in `azp`, which is also there when a person signs in through that application, and in the user name of its account. So `name` has to be the `sub` of the application, or something has to find that `sub` from the name.

## What each role grants

| `role` | PostgreSQL role | Grants |
|---|---|---|
| `read` | `read` | `pg_read_all_data`: read every table, those created later included. |
| `write` | `write` | The same, plus `pg_write_all_data`: insert, update and delete. Not the schema. |
| `admin` | `app` | The owner of the database: everything in it, the schema included. |

Administrators share `app`, so that what one creates can be changed by the others. `system_user` tells them apart.

## PostgreSQL 17

No access by identity: OAuth arrived in PostgreSQL 18. `AccessGranted` stays `False` for these databases and says why.

## What granit has to do

Checked by hand on Kubernetes 1.36 with CloudNativePG 1.31.0 and PostgreSQL 18.7:

1. `spec.postgresql.extensions` of the `Cluster` loads the image of the module. Adding it to an existing cluster restarts PostgreSQL.
2. `spec.managed.roles` creates `read` and `write`.
3. A `Database` resource with `permissions.connect` lets them in: CloudNativePG takes that right away from everybody. granit needs a new right on `databases` of `postgresql.cnpg.io`.
4. `spec.postgresql.pg_hba` gets the `oauth` rule.
5. `spec.postgresql.parameters` gets the settings, and `spec.postgresql.shared_preload_libraries` the module. Changing `granit_oauth.access` later reloads PostgreSQL without restarting it, and closed the session of the person who was removed.

To set `AccessGranted` to `True`, granit changes `granit_oauth.revision` with the other settings and waits until every copy reports it: the metrics of CloudNativePG have it as `cnpg_pg_settings_setting{name="granit_oauth.revision"}`.

granit also has to read the keys of the realm again regularly. After a rotation in FerrisKey, tokens signed with the new key are refused until it has.

## What changes for users

- With the `oauth` rule on `app`, the password of the `<name>-app` secret no longer works over TLS. Applications have to move to their identity at the same time, or `admin` needs another role until they have.
- Every session lasts one hour at most. A longer migration or export has to be split, or `max_session` raised.
- Applications need a driver that supports OAuth, or libpq 18.

## Not known yet

- Whether image volumes work on the platform where Calada runs. They need Kubernetes 1.35 and containerd 2.1.
