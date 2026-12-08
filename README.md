# Java Secure Auth API

A compact Spring Boot REST API demonstrating password-based authentication, signed JWT access tokens, role-based authorization, database migrations and automated security-focused integration tests.

## Features

- Public registration and login; registration can only create a `USER`.
- BCrypt password hashing (cost 12); password hashes never appear in API responses.
- HS256 JWTs with 15-minute lifetime by default, issuer/audience validation and role claims.
- Stateless Spring Security resource server; protected profile and admin endpoints.
- PostgreSQL persistence, Flyway schema migration and unique email enforcement.
- Basic authentication-event logs without passwords or tokens.
- Docker Compose for local execution and GitHub Actions for Maven tests against PostgreSQL.

## Architecture

```mermaid
flowchart TD
    A[Client] --> B[REST controllers and validation]
    B --> C[Authentication service]
    C --> D[Spring Security authentication manager]
    D --> E[(PostgreSQL users)]
    C --> F[JWT encoder]
    F --> A
    A -->|Bearer token| G[Spring Security JWT decoder]
    G --> H{Required role?}
    H -->|Allowed| I[Protected API]
    H -->|Denied| J[401 or 403]
```

## Stack

Java 21, Spring Boot 3.5.16, Spring Security, Spring Data JPA, PostgreSQL 16, Flyway, Maven, Docker, JUnit 5 and MockMvc. Spring Boot 3.5 is used for a familiar Spring Security 6 API rather than introducing the Spring Boot 4 migration into this small learning project.

## API

| Method | Path | Authorization | Expected success |
|---|---|---|---|
| POST | `/api/auth/register` | Public | 201 |
| POST | `/api/auth/login` | Public | 200 + access token |
| GET | `/api/users/me` | USER or ADMIN | 200 |
| GET | `/api/admin/status` | ADMIN | 200 |
| GET | `/actuator/health` | Public | 200 (healthy DB) |

Registration rejects invalid inputs, duplicate emails (409), and extra JSON fields such as `role`. Invalid credentials and missing/invalid tokens return 401. Authenticated users lacking the required role receive 403. The API uses bearer authorization headers rather than cookies.

## Quick start (Docker Compose)

Requirements: Docker with Compose v2. Alternatively use Java 21, Maven 3.9+ and PostgreSQL.

1. Copy `.env.example` to `.env` (`Copy-Item .env.example .env` on PowerShell).
2. Edit `.env`. Set a unique random database password and a Base64-encoded random JWT signing key (at least 32 bytes before encoding). Do not commit `.env`.

Generate a key in PowerShell (works with Windows PowerShell as well):

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
[Convert]::ToBase64String($bytes)
$rng.Dispose()
```

Or on Linux/macOS: `openssl rand -base64 32`. Copy the output into `JWT_SECRET_BASE64` in `.env`. Generate a separate password for `DB_PASSWORD` (hex is convenient for Compose interpolation).

3. Start the database and API:

```sh
docker compose up --build -d
docker compose logs -f api
```

4. When the API is ready, open `http://localhost:8080/actuator/health` or use the requests below. Ports are bound to localhost for development. If local port 5432 is already occupied, stop that local database or change the host-side mapping in `compose.yml`.

### Try the API (PowerShell)

```powershell
$base = 'http://localhost:8080'
$body = @{ email = 'user@example.test'; password = 'ExamplePassword123!' } | ConvertTo-Json

# Register once; the second registration returns 409.
Invoke-RestMethod -Method Post -Uri "$base/api/auth/register" -ContentType 'application/json' -Body $body

# Login and keep the access token in memory.
$login = Invoke-RestMethod -Method Post -Uri "$base/api/auth/login" -ContentType 'application/json' -Body $body
$headers = @{ Authorization = "Bearer $($login.accessToken)" }

# Authorized profile: 200
Invoke-RestMethod -Uri "$base/api/users/me" -Headers $headers

# Forbidden for USER: 403
Invoke-RestMethod -Uri "$base/api/admin/status" -Headers $headers
```

Example passwords are local demonstration fixtures, not deployment credentials. `requests.http` contains the same flow for IntelliJ HTTP Client.

### Create an admin (optional, local demonstration)

There is no public admin registration or role-change endpoint. To bootstrap an admin, set these in `.env` using a new email and a strong unique password of 12–72 UTF-8 bytes:

```dotenv
ADMIN_BOOTSTRAP_ENABLED=true
ADMIN_EMAIL=admin@example.test
ADMIN_PASSWORD=REPLACE_WITH_UNIQUE_STRONG_PASSWORD
```

Recreate the API container: `docker compose up -d --force-recreate api`. After the bootstrap log confirms creation, set `ADMIN_BOOTSTRAP_ENABLED=false`, clear `ADMIN_PASSWORD` and `ADMIN_EMAIL` in `.env`, then recreate the API again. The user remains in PostgreSQL. Bootstrap will never elevate an existing normal user or overwrite an existing admin password. Login as the admin to call `/api/admin/status`.

### Run without an application container

Start just the database: `docker compose up -d db`. Maven does not read `.env` automatically. Set the environment variables in your shell with the same DB password and JWT key from `.env`:

```powershell
$env:DB_PASSWORD = 'your-configured-database-password'
$env:JWT_SECRET_BASE64 = 'your-configured-base64-key'
mvn spring-boot:run
```

Defaults: `DB_URL=jdbc:postgresql://localhost:5432/secure_auth`, `DB_USERNAME=secure_auth`, `PORT=8080`. The API fails to start if the signing key is absent, malformed or too short. Use a non-default port if another app is running on 8080.

## Automated tests

Run `mvn clean verify` with JDK 21 and Maven installed. Local tests default to an isolated H2 database in PostgreSQL compatibility mode. The GitHub Actions workflow overrides the test database to a dedicated PostgreSQL service, so it exercises the actual SQL migration, JPA persistence and Spring Security filters. Test credentials and signing material are intentionally fixed fixtures, scoped to the test environment. Never point `TEST_DB_URL` at a shared or real database; the tests delete all users before each test.

The 16 integration tests cover:

- Registration, password hashing, duplicate accounts, invalid input and BCrypt's UTF-8 byte limit.
- Rejection of attempted privilege assignment, successful login, generic invalid-credential responses and protected profile access.
- Missing/malformed tokens, expiry, invalid issuer, audience and signature.
- USER/ADMIN authorization and public health.

Reports are written to `target/surefire-reports/` and uploaded as a GitHub Actions artifact. The Docker build packages without tests; run the CI or Maven tests as a separate gate before using the image.

## Security design and limitations

This is a learning project, not a production identity provider. JWTs are signed, not encrypted; do not put confidential information in claims. The role is captured in each token, so an administrative role change or account deletion does not immediately revoke all existing tokens. The default lifetime limits this window. The API deliberately omits refresh tokens, logout/revocation, MFA, email verification, password recovery and distributed login rate limiting. Duplicate-account responses expose account existence; a public production registration flow would need enumeration-resistant design. Use HTTPS, a secret manager, managed identity or an external identity provider, rate limits, request-size limits, dependency scanning, key rotation, monitoring and least-privilege database accounts before any real deployment. BCrypt limits inputs to 72 UTF-8 bytes; this demo rejects longer passwords rather than silently truncating them. CSRF is disabled only because credentials are not accepted through cookies. Do not reuse that setting for a cookie-based browser application. The same database account handles migrations and queries for local simplicity. Admin bootstrap is a local operator action, not a production provisioning mechanism. The audit logs are application events, not tamper-resistant audit storage.

## Cleanup

`docker compose down` stops services but preserves database data. `docker compose down -v` also deletes all local database data; use only for disposable development data.

## Project layout

```text
src/main/java/com/ahmedalhamad7/secureauth/
  admin/      Admin endpoint and optional bootstrap
  auth/       Registration and login DTOs, controller and service
  error/      API error handling
  security/   JWT issuance, validation and Spring Security configuration
  user/       User entity, role, repository and profile endpoint
src/main/resources/db/migration/   Flyway schema
src/test/                          Integration tests and test configuration
.github/workflows/ci.yml           CI against PostgreSQL
Dockerfile                         Multi-stage Java image
compose.yml                        Local API and database
requests.http                      Example requests
```

## References

- [Spring Boot 3.5 documentation](https://docs.spring.io/spring-boot/3.5/)
- [Spring Security JWT resource server](https://docs.spring.io/spring-security/reference/servlet/oauth2/resource-server/jwt.html)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)

## Validation status

Java source syntax and configuration files were checked when the project was packaged. Maven and Docker were unavailable in that environment, and Maven Central could not be reached. Compilation, dependency resolution, actual test results and container execution must therefore be verified locally or in GitHub Actions; no successful runtime or test result is claimed.
