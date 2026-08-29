# PrivaChat Deployment

## Render
1. Upload the project to a GitHub repository.
2. In Render, create a new Web Service and connect the repository.
3. Build command: `npm install`
4. Start command: `npm start`
5. Set `NODE_ENV=production`.
6. Set `JWT_SECRET` to a long random secret (do not commit the real secret).
7. Deploy and open the HTTPS URL provided by Render.

Health check:
`https://YOUR-DOMAIN/health`

## Local Termux
```bash
npm install
npm start
```
Then open `http://127.0.0.1:3000`.

## Production notes
This v1 is a deployment-ready starter. For a serious public launch, use PostgreSQL instead of SQLite for multi-instance persistence, private object storage for uploads, a persistent realtime/pub-sub layer, HTTPS, stronger validation/rate limits, backups, monitoring, upload scanning, and secure secret management.
