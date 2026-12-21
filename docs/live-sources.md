# Live sources: a running database and a running website

> Design note, December 2026. Status: both readers are built and tested against a local PostgreSQL database and a local HireFlow-style website.

Until now `evidex` read only files: a database plan, code, Terraform and page templates. A file shows what a system is *meant* to be. A running system can differ: a column added by hand, a table nobody put in the migrations, a cookie the server sets that no template mentions. The live readers look at the running system directly and keep the same promises as the file readers.

This page sets the limits first, because a tool that connects to a company's real systems has to be safe by design, not only by care.

## The limits, for both readers

1. **It only reads.** Neither reader writes to, changes, or submits anything to the system it looks at.
2. **It looks only where you point it.** The database you name, or the website address you give. Network connections to any other address stay blocked while `evidex` runs, as they are today. (The PostgreSQL driver makes its connection from compiled code that this block cannot police; `evidex` gives it only the address you named, and `evidex`'s own lookups of that address go through the block.)
3. **It keeps no personal data.** What it records is structure (tables, column names and types, settings, headers, cookie names). Values it samples to recognise personal data are looked at in memory and thrown away. They never reach the inventory, the report, the live record, the evidence bundle or any log.
4. **It keeps no secrets.** Passwords and cookie values are never written anywhere. A connection string with a password in it is refused.
5. **Everything it saw is evidence.** Each live run writes a *live record*: what was read, from where, when, and as whom. `evidex bundle --live-record` puts it in the evidence bundle with its hash, so a reviewer can see what the live system showed at the time.
6. **It says what it could not see.** Each reader has its own list of blind spots, printed in every report.
7. **Its findings are leads.** As with the other readers, a fact found on a live system stays unconfirmed (`confirmed_by: null`) until a person confirms it, and a failure that rests on it goes to review until then.
8. **Use it on your own systems.** Only point `evidex` at a database or website that you run or have permission to check.

## Reading a running PostgreSQL database

```sh
export PGPASSWORD=...        # or use ~/.pgpass, or a service file
evidex discover --name "HireFlow" \
  --postgres "host=db.internal port=5432 dbname=hireflow user=evidex_readonly" \
  --live-record live-record.json -o inventory.yaml
```

### What it reads

From the database's own catalogue, the same lists any database tool shows:

- schemas, tables, views, columns, their types, and comments on tables and columns;
- primary keys, foreign keys and unique constraints;
- who may read or change each table (grants, including grants to everyone), whether row-level security is on, and which roles are superusers or can bypass row-level security;
- settings that touch security and are visible to an ordinary user: whether the server accepts encrypted connections, whether *this* connection is encrypted (and with which TLS version), how passwords are hashed, whether data checksums are on, and which extensions are installed (such as `pgcrypto` or `pg_tde`);
- the server version, the database name, the user it connected as, and whether the server is a read-only replica.

The columns go into the inventory exactly as they do for the SQL schema reader, so the same data categories come out. Everything else goes into the live record.

### How it stays read-only

- **Read-only transaction.** Every statement runs inside `BEGIN READ ONLY`. PostgreSQL itself refuses any write in such a transaction, whatever the role is allowed to do.
- **A fixed set of statements.** The reader runs only its own catalogue queries, plus `SELECT left(column::text, 2000) FROM table WHERE column IS NOT NULL LIMIT n` when sampling is on. Table and column names are quoted by the driver, never pasted into SQL text.
- **Short time limits.** Each statement is stopped after 30 seconds and waits at most 5 seconds for a lock, so the reader cannot hold up the application. Sampling as a whole stops after 300 seconds; columns not reached are listed as not sampled.
- **No reaching other servers.** Foreign tables (rows that live on another server) are listed but never sampled, so the reader never makes the database connect elsewhere.
- **Errors without contents.** If PostgreSQL stops the read, the reader says why in general terms (no permission, a query took too long) and does not repeat the server's message, which can quote values.
- **Recommended: a read-only role.** The safest set-up is a role that can only read. The reader says so in its output when the role it connected as is a superuser or may write to any table. A minimal role:

  ```sql
  CREATE ROLE evidex_readonly LOGIN PASSWORD '...';
  GRANT CONNECT ON DATABASE hireflow TO evidex_readonly;
  GRANT USAGE ON SCHEMA public TO evidex_readonly;
  -- Structure only (no sampling): nothing more is needed. The catalogue is readable by any role.
  -- To allow sampling, also:
  GRANT SELECT ON ALL TABLES IN SCHEMA public TO evidex_readonly;
  ```

### Credentials

- The connection string names the host, port, database and user. **It must not contain the password** (or `sslpassword`): `evidex` refuses one that does, because command lines end up in shell history and process lists.
- The password comes from where PostgreSQL tools normally take it: the `PGPASSWORD` environment variable or a `~/.pgpass` file. `--postgres-env NAME` reads the whole connection string, password included, from the environment variable `NAME` instead, for set-ups that keep it in a secret store. Service names (`service=`) are not supported yet.
- Add `sslmode=verify-full` to the connection string to make sure the connection is encrypted and goes to the right server. The live record says whether the connection was encrypted, and whether the server's certificate was checked. When it was encrypted but not checked and the server is not on this computer, `evidex discover` says so.
- Reports, the inventory and the live record name the database as `postgresql://host:port/dbname`. They never include the user's password, and the inventory does not include the user name either. The live record names the user, because a reviewer needs to know which role's view of the database the evidence shows.

### Sampling values (optional)

`--sample N` looks at up to N values in each text column (as it does for SQLite) to spot e-mail addresses, phone numbers and the like. Each value is cut to its first 2000 characters, read into memory, passed to the detector, and dropped. Only counts are kept: "47 of 50 values looked like e-mail addresses". Sampling needs `SELECT` on the tables; without it, the reader lists the tables it could not sample instead of stopping.

### What it cannot see

- **Encryption at rest.** Core PostgreSQL does not encrypt its files, and a database cannot see whether the disk under it is encrypted. `encryption_at_rest` stays unknown unless Terraform or a person says so.
- Tables in schemas the role may not see, other databases on the same server, and the rows of foreign tables.
- Values outside the sample, and data in files the database only points to.
- Access granted outside the database: network rules, connection poolers, `pg_hba.conf`, cloud IAM.
- Backups, replicas and copies made by other tools.

### Other databases

MySQL and MariaDB come next. The catalogue (`information_schema`) is close to PostgreSQL's, but there is no MySQL server here to test against, so it is not built yet: the tool will not ship a reader it has not run.

## Reading a running website

```sh
evidex discover --name "HireFlow" --site https://jobs.example.com/ --live-record live-record.json
```

It reads the site as a first-time visitor who has not signed in and has not accepted or refused cookies. Use it only on a site you run or have permission to check.

### What it checks

On the address you give, and on pages of the same site linked from it (20 pages at most, by default):

- **Cookies set before consent.** Cookies the server sets when a visitor first arrives, before they click anything. It records each cookie's name, domain, lifetime and flags, never its value. Cookies the server only deletes are left out, and names used by common analytics and advertising tools are marked as such (a hint from the name only).
- **A link to a privacy notice** on each page, and on each page with a form.
- **Forms that collect personal data**, by their field names, as the template reader does. It never fills in or sends a form. Forms with only search, language or sorting fields are listed on the page, not as collection points, and a form repeated on many pages (a footer sign-up) counts once. A form that sends its data to another site is also listed as a flow to that site.
- **Security headers**: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options` (or `frame-ancestors`), `Referrer-Policy` and `Permissions-Policy`.
- **Encrypted connections (TLS)**: whether the site answers over HTTPS with a certificate the computer trusts, the TLS version, when the certificate expires, and whether plain HTTP sends visitors to HTTPS (checked when the site is on the usual port, 443). If the certificate is not trusted, no page is read. For a test site with its own certificate authority, point to it with `--site-ca FILE`.
- **Third-party content**: scripts, frames, images and style sheets loaded from other sites. Each one is listed as a flow to that site: a visitor's browser sends at least their IP address to it. The reader never loads them.

### How it stays polite and contained

- **Only GET requests**, with no cookies sent back, no logins and no form submissions. Links that may do something when opened on a badly built site (log out, delete, remove, unsubscribe, cancel, confirm, `/api/`) are never followed, and neither are links to files such as PDFs and images.
- **Only the site you gave.** It follows links and redirects only on the same host and port. A link or redirect to another site, or a link that carries a user name, is recorded, not followed. If the address you give sends visitors to another site, the check says so and reads nothing there: give the other site's address instead. Network connections to any other host stay blocked. It connects directly, not through a proxy set in the environment.
- **It follows `robots.txt`**, as the tool `evidex`. If `robots.txt` answers 401 or 403, gives a server error, or cannot be reached, no page is read (as RFC 9309 asks). A redirect for `robots.txt` on the same site is followed. A `Crawl-delay` is honoured, up to 60 seconds.
- **Slowly.** One request at a time, one second apart by default (`--site-delay`, from 0.2 to 60), and 20 pages at most by default (`--site-pages`, up to 200; pages that fail or redirect count too). Each page is cut off at 2 MB and 10 seconds in all, however slowly the server sends.
- **It says who it is.** Requests carry the user agent `evidex/VERSION (read-only site check)`, so the site's owner can see them in their logs.

### What it cannot see

- **Anything JavaScript does.** The reader reads the HTML the server sends; it does not run scripts. Cookies, banners, links and forms added by scripts are not seen, and neither are calls scripts make to other sites. A page with scripts and no privacy link is recorded as "not seen", not "missing".
- Pages behind a login, pages not linked from the address given, and pages beyond the page limit.
- What happens after a visitor accepts or refuses cookies.
- What the server does with the data it receives.

## Where the results go

| What | Inventory | Live record | Report |
|---|---|---|---|
| Columns and data categories | yes, as the SQL reader's | table list | as today |
| Grants, row-level security, roles, database settings | no | yes | no |
| Forms and privacy links | `collection_points` | yes | feeds the notice rule (Art 13) |
| Third-party content | `flows` | yes | feeds the transfers rule (Art 44 to 46) as a question |
| Cookies, headers, TLS | `web_checks` | yes | listed under what the site check saw, for a person to judge; no rule uses them yet |
| What each reader could not see | `coverage.not_seen` | | blind spots |

`evidex bundle` refuses to bundle an inventory read from a live system without its live record, so the evidence for the live facts never goes missing. The inventory notes when each live source was read (`scan_scope.live_reads`), and the bundle accepts only the live record from that same reading, not an older or newer one.
