# EL Fra3na Properties

A full-stack real-estate website (Arabic) for listing, browsing, and managing properties for sale and rent, with an owner account and an admin area.

![Node](https://img.shields.io/badge/Node.js-22.13%2B-339933?logo=node.js&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-built--in-003B57?logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)

## Stack

- **Backend:** `server.js`, Node.js 22.13+ only, using the built-in SQLite module. No npm dependencies, no `npm install`.
- **Frontend:** static files in `public/`.
- **Deploy:** Docker / docker-compose, or plain Node behind HTTPS.

## Run locally

```bash
node server.js
# open http://localhost:3000
```

On first run, a setup code is printed to the console and saved to `data/setup-code.txt`. Enter it on the site to create the owner account.

## Deploy to a real server

1. HTTPS is required. Easiest options: a host that includes TLS (Render, Railway, Fly.io) or a VPS with Caddy.
2. With Docker:

```bash
docker compose up -d --build
```

Data is persisted in the `efp_data` volume, with automatic backups kept under the data directory.
