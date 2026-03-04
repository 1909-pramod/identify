# Database Schema

This service uses three tables managed by GORM with SQLite (default) or PostgreSQL.

---

## `identities`

The canonical internal user record. Every authenticated principal — human user, service account, or federated OIDC user — maps to exactly one row here. All other tables reference this as their source of truth.

| Column | Type | Description |
|---|---|---|
| `id` | uint (PK) | Auto-incrementing surrogate primary key. Referenced as a foreign key by `credentials.identity_id` and `provider_links.identity_id`. |
| `primary_identifier` | string | Stable, human-readable name for this identity (e.g. username or email). Embedded as the `sub` claim in every JWT issued by `POST /auth`. Also used for direct subject lookups on tokens that carry no `jti`. |
| `identifier_group_name` | string | Name of the logical group this identity belongs to (e.g. org name, tenant slug, team label). Used to scope identities in multi-tenant deployments. |
| `identifier_group_type` | string | Classifies the kind of group (e.g. `"org"`, `"team"`, `"department"`). Lets downstream services interpret `identifier_group_name` without out-of-band knowledge. |
| `user_type` | string | Distinguishes the class of principal (e.g. `"human"`, `"service"`, `"bot"`). Downstream services can apply different authorisation policies per type. |
| `created_at` | timestamp | Set by GORM on insert. |
| `updated_at` | timestamp | Set by GORM on every update. |
| `expiry_at` | timestamp (nullable) | When set, the identity is considered inactive after this point. Auth providers reject requests from expired identities regardless of credential validity. |

---

## `credentials`

Stores all typed credentials attached to an identity. A single identity can have multiple credentials of different types (e.g. a password and an API key).

| Column | Type | Description |
|---|---|---|
| `id` | uint (PK) | Auto-incrementing surrogate primary key. |
| `type` | string (indexed) | Discriminator for the credential kind. One of `"basic"`, `"jwt"`, `"session"`, `"apikey"`. Drives which provider handles the row. |
| `value` | string (unique) | The public-facing credential token. Meaning varies by type: username for `basic`, UUID `jti` for `jwt`, opaque token for `session`/`apikey`. Unique across the whole table — no two credentials share the same value regardless of type. |
| `secret` | string | The private secret. For `basic` credentials this holds the bcrypt hash of the password. Empty for all other types (their validation is token-based, not secret-based). |
| `identity_id` | uint (FK) | Foreign key to `identities.id`. Identifies which identity owns this credential. |
| `expiry_at` | timestamp (nullable) | When set, the credential is rejected after this time. For `jwt` rows this mirrors the JWT `exp` claim, enabling server-side expiry enforcement independently of the token signature. |
| `created_at` | timestamp | Set by GORM on insert. |

### Credential types

| `type` | `value` | `secret` | Notes |
|---|---|---|---|
| `basic` | username | bcrypt hash of password | Looked up by username; password verified with bcrypt. |
| `jwt` | UUID `jti` | _(empty)_ | One row per issued token. Deleting the row revokes the token. Rows are never automatically purged — expired rows accumulate over time. |
| `session` | opaque token | _(empty)_ | Reserved for future session-cookie auth. |
| `apikey` | opaque token | _(empty)_ | Reserved for future API key auth. |

---

## `provider_links`

Maps an external provider's user (identified by the OIDC `sub` claim) to an internal `Identity`. Enables federated login: the same identity can be reached via multiple external providers (e.g. Google and GitHub both linking to the same user).

| Column | Type | Description |
|---|---|---|
| `id` | uint (PK) | Auto-incrementing surrogate primary key. |
| `provider` | string (composite unique) | Name of the external provider (e.g. `"google"`, `"github"`). Part of the composite unique index `(provider, external_id)`. |
| `external_id` | string (composite unique) | The provider's stable identifier for the user — the `sub` claim from the OIDC token. Immutable on the provider's side; used as the lookup key, not email. Part of the composite unique index `(provider, external_id)`. |
| `email` | string | The email address returned by the provider at the time of link creation. Stored for informational purposes only — it can change and is never used as a lookup key. |
| `identity_id` | uint (FK) | Foreign key to `identities.id`. The internal identity this external account resolves to. |
| `created_at` | timestamp | Set by GORM on insert. Records when the external account was first linked. |

### First-login behaviour

On first login via an OIDC provider, if no `ProviderLink` exists for `(provider, sub)`, the system auto-creates both an `Identity` and a `ProviderLink` in a single transaction. Subsequent logins from the same external account resolve directly to the existing identity via this table.

---

## Entity relationships

```
identities
    │
    ├─── credentials (one-to-many, via identity_id)
    │        Each credential belongs to one identity.
    │        One identity can have many credentials of different types.
    │
    └─── provider_links (one-to-many, via identity_id)
             Each provider link belongs to one identity.
             One identity can be linked to multiple external providers.
```
