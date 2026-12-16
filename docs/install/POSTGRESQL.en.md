# Prepare PostgreSQL for Halocta Auth

[简体中文](POSTGRESQL.md) · [Return to step 4 of the installation guide](INSTALL.en.md)

For a fresh installation of the v0.1.0-rc.2 management package. PostgreSQL stores sites, accounts, policies and audit records. For a first evaluation, choose **Create locally**. Both options require a separate Redis service.

| Wizard option | What to prepare | When PostgreSQL starts |
|---|---|---|
| Create locally (由系统创建) | A new installation directory and a fresh volume | The installer starts bundled PostgreSQL 16.16 after you submit the wizard |
| Connect an existing service (连接已有服务) | A dedicated writable PostgreSQL 16.x primary, TLS, an installation account and the storage key mount | The database must be running before you submit. Your team manages failover |

## Create locally

1. Start the wizard using the [installation guide](INSTALL.en.md). At this stage it is normal to see no running PostgreSQL container.
2. Under Data services, keep the default PostgreSQL option, then enter Redis and the remaining settings. The installer takes care of database creation, credentials and SQL.
3. Select Initialize system. The installer uses generated credentials, stores data in the Compose `database` volume and waits for a successful database health check before initializing `halocta`. Services connect to `postgres:5432`. By default, Compose leaves the database port unpublished on the host.
4. Once the console is ready, run these read-only checks from the installation directory.

```sh
docker compose ps postgres
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U postgres -d halocta \
  -c "SELECT current_database(), current_setting('server_version'), EXISTS (SELECT FROM pg_extension WHERE extname = 'pgcrypto') AS crypto_installed;"
```

Expect `healthy`, database `halocta`, version 16.x and `crypto_installed = t`. If the installer discovers an existing volume, check the deployment directory, matching configuration and backups before proceeding. Never delete a volume to bypass the check.

## Connect an existing service

### 1. Ask your DBA to prepare a dedicated empty database

Use the writable endpoint of a PostgreSQL 16.x primary. Have your DBA check that the database name is available. Run this once in a maintenance database as the designated installation account. Alternatively, your DBA can create the database with the installation account as owner. See [CREATE DATABASE](https://www.postgresql.org/docs/16/sql-createdatabase.html).

```sql
CREATE DATABASE halocta TEMPLATE template0 ENCODING 'UTF8';
```

- Leave `public` empty and let setup create `halocta_private`. Roles are cluster-wide. Neither `halocta_management` nor `halocta_sso_runtime` may already exist. If there is a conflict, use another instance and preserve the existing roles.
- Make [pgcrypto](https://www.postgresql.org/docs/16/pgcrypto.html) available on the server. Setup creates the extension in `public`. The installation account needs privileges to create roles, schemas and database objects, grant access, install the extension and read the server-side file below. Table creation privileges alone are insufficient.
- Enable TLS. The setup container, management API and environment running `psql` must all resolve and reach the same endpoint. Setup uses the host's `psql` if available. Otherwise it runs a temporary client using the bundled PostgreSQL image. In each container `localhost` points to that container.

### 2. Start the wizard, then mount this installation's key

Complete step 3 of the [installation guide](INSTALL.en.md) on the management host. If the wizard is already open, continue without starting the installer again. The installer generates `secrets/storage-key` before displaying the wizard. Before submitting the form, run this check from the installation directory. It does not display the key.

```sh
test -r secrets/storage-key && test "$(wc -c < secrets/storage-key)" -eq 64 && echo OK
```

After you see `OK`, distribute **the same file** using your controlled secret delivery process. Mount it read-only on the primary and every potential failover node. For a containerized database, add this single-file mount to the existing service's `volumes` list. Replace the left side with the protected file location on the database host.

```yaml
volumes:
  - /secure/halocta/storage-key:/run/secrets/halocta-storage-key:ro
```

The PostgreSQL process must retain read access. Preserve the original 64 bytes without adding a newline, regenerating the key or unmounting it after setup. Restrict access to the host directory and mount only the key file. Database protection functions call [pg_read_file](https://www.postgresql.org/docs/16/functions-admin.html#FUNCTIONS-ADMIN-GENFILE) with their owner's privileges. Do not grant general file read access to the application role. Managed services that cannot provide this path or permission are unsuitable for this workflow.

### 3. Run read-only checks before submitting

From an authorized host with `psql`, replace the endpoint, port, installation user and public CA file path in this example. Enter your password at the prompt. With [full TLS verification](https://www.postgresql.org/docs/16/libpq-ssl.html), the endpoint must match the server certificate.

```sh
psql -X -W "host=pg.example.org port=5432 dbname=halocta user=install_dba sslmode=verify-full sslrootcert=/secure/pg-ca.crt target_session_attrs=read-write"
```

Run the following query in that session. It returns only check results and keeps the key out of the output.

```sql
SELECT current_database() = 'halocta' AS right_db,
       current_setting('server_version_num')::int / 10000 = 16 AS version_ok,
       NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off' AS writable,
       NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace)
         AND to_regnamespace('halocta_private') IS NULL AS empty_db,
       NOT EXISTS (SELECT FROM pg_roles WHERE rolname IN ('halocta_management', 'halocta_sso_runtime')) AS roles_free,
       EXISTS (SELECT FROM pg_available_extensions WHERE name = 'pgcrypto') AS crypto_available,
       pg_read_file('/run/secrets/halocta-storage-key') ~ '^[0-9a-f]{64}$' AS key_format_ok;
```

Expect `t` in every column. If the file read fails, check the mount path, operating system permissions and the installation account's file access on the database server. This query checks the key format. The wizard also compares key digests when you submit. The query cannot establish all object creation and grant privileges.

### 4. Connect and verify in the wizard

Return to [step 4 of the installation guide](INSTALL.en.md). Under Data services, choose Connect an existing service. Enter the primary hostname or IP alone, for example `pg.example.org`. Enter the port separately, default `5432`. Supply the installation username, password and public issuing CA certificate in PEM format. Do not paste a connection string or private key.

If the wizard returns to Data services, check TLS, the writable endpoint, database, roles and storage key. Correct the issue and resubmit. Once setup accepts the configuration, retries reuse the confirmed settings. Correct deployment issues before retrying.

Once the console is ready, run the HTTPS health check in the installation guide and sign in. With an external database, local Compose leaves PostgreSQL out of the running services. The management API uses the restricted `halocta_management` role. Protect the credentials in `.env` and `deployment.json`. Store the matching key separately from database backups.

**Verification scope**　An isolated fresh installation of rc.2 with bundled PostgreSQL and external Redis passed. The external PostgreSQL steps were checked against setup code and SQL. A complete installation with external PostgreSQL and failover remain unverified.
