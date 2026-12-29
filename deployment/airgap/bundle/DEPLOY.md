# Container Migration Platform @VERSION@ — install on the air-gapped server

Everything needed is inside this bundle: the three container images (backend, web UI, PostgreSQL),
the compose file and scripts. **Nothing is downloaded** — no registry, no package mirror, no internet.

## 1. Prerequisites

| | |
|---|---|
| OS | Linux x86_64 |
| Docker | Docker Engine 20.10+ with the Compose plugin (`docker compose version` works) |
| Disk | ~4 GB free for images, plus space for the database and artifacts |
| Network | Users reach this server on port 8080 (HTTP) or 8443 (HTTPS). The server reaches your Docker hosts (SSH), registry and domain controllers (LDAPS 636 / LDAP 389) as needed |
| Tools | `bash`, `tar`, `gzip`, `sha256sum`, `openssl` (only for creating certificates) |

## 2. Verify and unpack

```bash
sha256sum -c cmp-airgap-@VERSION@.tar.gz.sha256
tar -xzf cmp-airgap-@VERSION@.tar.gz
cd cmp-airgap-@VERSION@
```

## 3. (Recommended) HTTPS certificate

Users type their **Active Directory password** into the sign-in page, so serve it over HTTPS.
Put `tls.crt` (server certificate + intermediates) and `tls.key` into `certs/` before installing —
see `certs/README.txt` for the `openssl` command that creates a request for your company CA.
Without certificates the UI is served over plain HTTP on port 8080.

## 4. Install

```bash
./install.sh
```

The script checks Docker, verifies every file, creates `.env` with generated passwords and an
encryption key, loads the images with `docker load`, starts the platform and waits until it is healthy.
At the end it prints the URL and the **first administrator** user name (password: `grep ADMIN_PASSWORD .env`).

> **Back up `.env` now** (e.g. to your password vault). `CMP_MASTER_KEY` decrypts stored secrets;
> without it they cannot be recovered.

Optional settings live in `.env` (ports, session length); run `./install.sh` again after changing them.

Check the installation (creates one project called `smoke-<time>`):

```bash
./smoke-test.sh
```

## 5. First sign-in

1. Open `https://<server>:8443` (or `http://<server>:8080`).
2. Sign in as the first administrator printed by `install.sh` (`admin` by default).
3. **Change the password**: user menu (top right) → *Change password*.

This local administrator always works, even when Active Directory is unreachable. Keep it as the
break-glass account.

## 6. Active Directory sign-in

Users sign in with their own AD account. **No service account or AD administrator account is needed**:
the platform checks the password by binding to AD as the user and reads only that user's own name and e-mail.
Passwords are never stored or logged.

Go to **Settings → Active Directory** (platform admins only):

| Field | Example | Notes |
|---|---|---|
| Domain controllers | `dc01.corp.example.local`, `dc02.corp.example.local` | Tried in order |
| Connection | LDAPS (port 636) | LDAPS recommended. StartTLS (389) also encrypts. Plain LDAP sends passwords unencrypted and must be confirmed explicitly |
| CA certificate | PEM of your AD root CA | Needed for LDAPS/StartTLS unless the CA is already trusted. The DC host name must match its certificate |
| Domain (UPN suffix) | `corp.example.local` | Users may type `alice` or `alice@corp.example.local` |
| NetBIOS name | `CORP` | Optional; allows `CORP\alice` |
| Search base | `DC=corp,DC=example,DC=local` | Optional; derived from the domain if empty |
| Default role | Viewer | Role given to AD users on their first sign-in |

Use **Test connection** with your own AD user name and password: it shows whether the server is
reachable, the certificate is trusted and the account was found. Nothing is saved by the test.
Then tick **Enable** and **Save**.

The sign-in page then mentions the domain. On the first sign-in an AD user is added to
**Users** with the default role.

## 7. Roles and user management

**Users** page (platform admins). Change a role with the drop-down; the change applies
immediately (the user's open sessions end).

| Role | Can |
|---|---|
| Platform admin | Everything, including settings, Active Directory and users |
| Migration engineer | Create projects, run discovery and migrations, generate manifests |
| Reviewer | Review and approve generated manifests |
| Deployment operator | Run approved deployments |
| Auditor | Read everything including the audit log; change nothing |
| Viewer | Read projects and results |

- **Deactivate** blocks sign-in (for AD users too) without deleting history.
- **AD users change their password in Active Directory** (Ctrl+Alt+Del on Windows). The platform has
  no password for them: *Change password* is not shown for them and the API refuses it.
- Local users can be created here and their password reset by an admin.
- You cannot remove your own admin role or deactivate yourself; at least one active platform admin always remains.
- A local account owns its user name: an AD user with the same name cannot sign in.

## 8. Add your Docker servers

Every server whose containers you want to migrate is added once, **including this server** if it
runs containers too. Each server needs Docker and `openssh-server`.

1. Go to **Docker servers → Add server**. Enter a name and the directories that hold the Compose
   files (e.g. `/srv/apps`).
2. Copy the command shown and run it **on that server**:

   ```bash
   curl -sSL https://<platform>:8443/api/v1/enroll/<one-time-token>/script | sudo bash
   ```

3. The dialog shows **Connected** within a few seconds.

The script creates the read-only account `cmp-discovery`, adds it to the `docker` group, gives it read
access to the Compose directories and installs the platform's SSH key, which is limited to this
platform's address when it is an IP (on the server the platform itself runs on, also from the local Docker
networks, because the platform container connects from there). It then reports the server's SSH host keys. The platform only
connects if the server presents one of those keys, so nobody needs to compare fingerprints by hand.
The command works once and expires after 30 minutes. It is safe to run again if something needed fixing.

- **The server cannot reach the platform over HTTP?** Use *Download the script*, copy the file to the
  server and run `sudo bash enroll-<name>.sh`. It prints an enrollment code; paste it into the dialog
  (*Server cannot reach the platform?*).
- **The platform reaches the server by another address** (NAT, DNS name)? Enter it as *Server address*.
- **Remove a server**: *More → Remove* on its card, then run `sudo userdel -r cmp-discovery` on the server.
- **Own SSH key**: if your policy requires managing accounts and keys yourself, use
  *Add server → Advanced: use my own SSH key*.

> The `docker` group is root-equivalent on that server. The key is unique per server, stored encrypted,
> usable only from the platform, and only fixed read-only commands are run.

## 9. Day-to-day

| Task | Command |
|---|---|
| Status | `docker compose ps` |
| Logs | `docker compose logs -f backend` |
| Stop / start | `docker compose stop` / `./install.sh` |
| Support bundle (secrets redacted) | `./collect-logs.sh` |

### Backup

```bash
docker compose exec -T postgres pg_dump -U cmp -d cmp --clean --if-exists | gzip > cmp-db-$(date +%F).sql.gz
docker run --rm --user 0 --entrypoint tar -v cmp_artifact-data:/a -v "$PWD":/b cmp-backend:@VERSION@ \
  -czf /b/cmp-artifacts-$(date +%F).tar.gz -C /a .
cp .env cmp-env-$(date +%F).backup      # store securely
```

### Restore (same `.env` as the backup)

```bash
cp cmp-env-<date>.backup .env && ./install.sh
docker compose stop backend
gunzip -c cmp-db-<date>.sql.gz | docker compose exec -T postgres psql -U cmp -d cmp
docker run --rm --user 0 --entrypoint tar -v cmp_artifact-data:/a -v "$PWD":/b cmp-backend:@VERSION@ \
  -xzf /b/cmp-artifacts-<date>.tar.gz -C /a
docker compose start backend
```

### Upgrade to a new bundle

```bash
tar -xzf cmp-airgap-<new>.tar.gz
cp cmp-airgap-@VERSION@/.env cmp-airgap-<new>/.env
cp cmp-airgap-@VERSION@/certs/tls.* cmp-airgap-<new>/certs/ 2>/dev/null || true
cd cmp-airgap-<new> && ./install.sh          # migrates the database automatically
```

Data stays in the Docker volumes; back up first.

### Uninstall

`./uninstall.sh` stops and removes the containers (data volumes kept). `./uninstall.sh --purge` also
deletes the database and artifacts — irreversible.

## 10. Troubleshooting

| Symptom | Fix |
|---|---|
| `sha256sum: WARNING ... did NOT match` | The copy is damaged: transfer the bundle again |
| `image ... is arm64/amd64, server is ...` | The bundle was built for another CPU: rebuild with `CMP_PLATFORM` |
| Backend not healthy | `docker compose logs backend` — usually the database password in `.env` was changed after the first install |
| Browser warns about the certificate | Issue `tls.crt` from a CA the browsers trust, with the DNS name users type |
| "Active Directory is unreachable" on sign-in | Firewall to the DCs (636/389), DNS of the DC names, or certificate: use **Test connection** |
| "certificate verify failed" in the test | Paste the AD root CA into *CA certificate*; use the DC's DNS name, not its IP |
| "Invalid user name or password" for an AD user | Wrong password, locked/expired AD account, or wrong *Domain*. Users from other domains are refused |
| AD user "account is disabled" | An admin deactivated them in **Users** |
| Forgot the admin password | Another platform admin resets it in **Users** |
