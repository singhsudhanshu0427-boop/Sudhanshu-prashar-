# PrivaChat v1

A production-minded starter for a private, username-based chat platform.

## Included
- Email/password authentication
- Unique @username identity
- Owner/admin/user roles
- Admin suspension/review/permanent-ban controls
- 1-to-1 realtime messaging over WebSocket
- Basic group creation and group membership
- Message delete-for-me / delete-for-everyone
- One-view messages (server marks them consumed after first retrieval)
- Image/document upload with authenticated access
- Basic business automation rules
- IP addresses are never returned by the API to normal users
- Helmet security headers and rate limiting

## Run locally

Requirements: Node.js 18+.

```bash
npm install
npm start
```

Open `http://localhost:3000`.

The first registered account becomes the OWNER. For a real deployment, change this behavior to a preconfigured owner account/secret and use HTTPS.

## Important production work before public launch
- Use PostgreSQL instead of SQLite for a multi-instance deployment.
- Put uploads in private object storage (S3/R2/etc.) with signed URLs.
- Use a persistent WebSocket/pub-sub layer (Redis or managed realtime service).
- Add email verification, password reset, CSRF protection where applicable, refresh-token rotation, audit logs, malware scanning for uploads, content-size limits, backups and monitoring.
- Configure a reverse proxy with HTTPS.
- Do not expose server logs or database files publicly.
- Add abuse/report tooling and a clear moderation policy.

This starter deliberately keeps IP/server information server-side; it does not implement peer-to-peer connections that could expose user IPs.
