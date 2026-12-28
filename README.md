<div align="center">

<img src="docs/screenshots/logo.svg" alt="" width="72" height="72" />

# Docker to OpenShift

**Migrate running Docker and Docker Compose applications to Red Hat OpenShift —
without rebuilding images, without leaking secrets, and without internet access.**

![Version](https://img.shields.io/badge/version-0.6.1-4f46e5)
![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![OpenShift](https://img.shields.io/badge/Target-OpenShift-EE0000?logo=redhatopenshift&logoColor=white)
![Air-gapped](https://img.shields.io/badge/Runs-air--gapped-0f172a)
![License](https://img.shields.io/badge/License-Proprietary-64748b)

</div>

<p align="center">
  <img src="docs/screenshots/migrate.png" alt="Migrate wizard: select running containers on a Docker host" width="900" />
</p>

## Why I built this

Our applications ran for years as Docker Compose stacks on individual Docker hosts. Moving them to
OpenShift meant writing every Deployment, Service, Route, PVC and Secret by hand — reading
`docker inspect` output, chasing environment variables across several Compose and `.env` files,
translating health checks and `depends_on`, and making each workload pass OpenShift's
`restricted-v2` security policy. It was slow, easy to get subtly wrong, and secrets kept ending up in
YAML files and chat messages.

Our network is air-gapped, so SaaS migration tools were not an option either. I wrote this platform
to make the migration **repeatable, reviewable and safe**: it reads what is actually running, explains
what needs attention, and produces OpenShift YAML that is ready to apply — with secrets left as
placeholders and every step recorded.

## What it does

| | |
|---|---|
| 🔍 **Discovers** | Connects to Docker hosts over SSH (strict host-key verification, read-only allow-listed commands) and inventories running containers, images, volumes, networks and their Compose projects. |
| 🧩 **Understands Compose** | Merges multi-file Compose projects with interpolation, profiles and overrides, and resolves each service's environment with full provenance — where every value came from. |
| 🛡️ **Protects secrets** | Classifies sensitive values, masks them everywhere in the UI, encrypts them at rest and emits per-key `secretKeyRef` placeholders. Plaintext never reaches manifests, logs or reports. |
| ✅ **Checks compatibility** | Deterministic rules flag what will break on OpenShift — root users, privileged mode, host paths, missing health checks or resources — with the exact source file. |
| ⚙️ **Generates OpenShift YAML** | Deployments/StatefulSets, Services, Routes or MetalLB LoadBalancers, PVCs, ConfigMaps and Secret templates, wait-for init containers from `depends_on`, and liveness/readiness probes from Docker health checks. **Images are reused, never rebuilt.** |
| 🔒 **Validates and approves** | Offline schema and `restricted-v2` security validation, four-eyes approval bound to the manifest digest, and an exportable migration package. |
| 👥 **Fits the enterprise** | Active Directory sign-in (no service account needed), six roles, a full audit log, and optional AI explanations through a self-hosted LLM (vLLM, Ollama or any OpenAI-compatible endpoint). |

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/project.png" alt="Compatibility findings for a Compose project" /><p align="center"><sub>Compatibility findings with source references</sub></p></td>
    <td width="50%"><img src="docs/screenshots/directory.png" alt="Active Directory settings" /><p align="center"><sub>Active Directory sign-in — no service account</sub></p></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/users.png" alt="User management with roles" /><p align="center"><sub>User management and roles</sub></p></td>
    <td width="50%"><img src="docs/screenshots/login.png" alt="Sign-in page" /><p align="center"><sub>Sign in with a domain account</sub></p></td>
  </tr>
</table>

## How it works

```mermaid
flowchart LR
    A[Docker hosts] -- "SSH, read-only" --> B(Discovery)
    C[Compose files + .env] --> D(Application model)
    B --> D
    D --> E(Compatibility rules)
    E --> F(Planner + renderer)
    F --> G(Validation + approval)
    G --> H[[OpenShift YAML<br/>+ Secret templates]]
```

| Component | Technology |
|---|---|
| API and job worker | Python 3.11, FastAPI, SQLAlchemy 2, Alembic, Paramiko, ldap3 |
| Web UI | React 18, TypeScript, Vite, Tailwind CSS (served by unprivileged nginx) |
| Database | PostgreSQL 16 |
| Packaging | Docker images delivered as an offline bundle — nothing is downloaded at runtime |

## Deployment (air-gapped server)

The images are built **once on a machine with internet access** and carried to the air-gapped
server as a single archive.

```mermaid
flowchart LR
    R[This repository] -- make-source-kit.sh --> S[cmp-source-VERSION.tar.gz]
    S -- "build-airgap.sh (internet server)" --> B[cmp-airgap-VERSION.tar.gz]
    B -- "transfer + install.sh" --> P[Running platform]
```

### 1. Create the source kit (any machine with bash)

```bash
git clone https://github.com/mkamranr/docker-to-openshift.git
cd docker-to-openshift
deployment/make-source-kit.sh 0.6.1
# -> dist/cmp-source-0.6.1.tar.gz, .sha256 and BUILD-0.6.1.md
```

### 2. Build the images (Linux x86_64 server with internet access)

Requires Docker 20.10+ and access to Docker Hub, PyPI and npm (or internal mirrors — see
[`BUILD.md`](deployment/airgap/build/BUILD.md)).

```bash
sha256sum -c cmp-source-0.6.1.tar.gz.sha256
tar -xzf cmp-source-0.6.1.tar.gz && cd cmp-source-0.6.1
./build-airgap.sh
# -> dist/cmp-airgap-0.6.1.tar.gz (+ .sha256), containing the backend, web UI and PostgreSQL images
```

### 3. Install on the air-gapped server

Requires Linux x86_64 with Docker Engine and the Compose plugin. Copy both files over, then:

```bash
sha256sum -c cmp-airgap-0.6.1.tar.gz.sha256
tar -xzf cmp-airgap-0.6.1.tar.gz && cd cmp-airgap-0.6.1
./install.sh        # verifies files, generates .env secrets, docker load, starts, waits until healthy
./smoke-test.sh     # optional end-to-end check
```

Open `http://<server>:8080` and sign in as `admin` (password: `grep ADMIN_PASSWORD .env`).
**Back up `.env`** — it holds the database password and the encryption key for stored secrets.

### 4. Configure

| Task | Where |
|---|---|
| HTTPS (recommended) | Put `tls.crt` and `tls.key` in `certs/` and run `./install.sh` again |
| Different ports | Edit `CMP_UI_BIND`, `CMP_UI_TLS_BIND` or `CMP_API_BIND` in `.env`, run `./install.sh` |
| Active Directory sign-in | **Settings → Active Directory**: domain controllers, domain, default role, **Test connection**, enable |
| Roles | **Users**: change roles, deactivate accounts, add local users |
| Image registry for generated YAML | **Settings → Image registry** |
| AI explanations (optional) | **AI providers** |

The complete operator guide — upgrades, backup and restore, uninstall and troubleshooting — is
[`DEPLOY.md`](deployment/airgap/bundle/DEPLOY.md), which also ships inside the bundle.

## Development

```bash
# Backend (Python 3.11 + uv)
make setup && make test

# Frontend (Node 20)
make web-setup && make web-test

# Run locally: API on :8000, UI on :5173
make migrate && make run
make web-dev
```

Set `CMP_DATABASE_URL`, `CMP_MASTER_KEY` and `CMP_BOOTSTRAP_ADMIN_PASSWORD` in the environment
(see [`.env.example`](.env.example)).

## License

Proprietary — © 2026 Mohammad Kamran Rafi. All rights reserved. See [LICENSE](LICENSE).
