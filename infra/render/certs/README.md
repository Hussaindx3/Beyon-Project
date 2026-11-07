# Certificate authorities for the cloud host's database connections

Public certificates only (never a private key). Copied into the cloud image at `/opt/ran/certs/`.

**Empty on purpose for now.** Both databases of the recommended set-up are Neon projects, whose certificates come
from a public authority (Let's Encrypt), so the image's own trusted authorities are used
(`POSTGRES_SSLROOTCERT=system`, `ANCHOR_DB_SSLROOTCERT=system`).

Only if the anchor store is ever moved to Supabase (an alternative in `HOSTING_OPTIONS.md`): Supabase signs its
database certificates with its own authority, so its public certificate would go here as `supabase-ca.crt`
(Supabase > the project > *Database* > *Settings* > *SSL Configuration* > *Download certificate*), with
`ANCHOR_DB_SSLROOTCERT=/opt/ran/certs/supabase-ca.crt`.
