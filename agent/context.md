# vido-web
Video downloader. React 19 + Vite + Tailwind (client/, port 35179). Express 5 (server/server.js, port 39101). Downloads via the yt-dlp CLI spawned with child_process.spawn (args array, no shell). Docker Compose for dev.

## No-touch
- Do not change yt-dlp format logic (`-f <id>+bestaudio/best`, merge to mp4, mp3 extraction)
- Do not change docker-compose.yml, Dockerfiles, install.sh, packages/
- Minimal fixes only, keep existing API routes and response shapes

## Check first
- /formats and /download: `url` is unvalidated. A value starting with `-` becomes a yt-dlp option (argument injection). Fix: require http(s) URL, reject leading `-`, put `--` before the URL in spawn args
- `formatId` from the request body goes into `-f`: validate against a strict pattern
- /jobs, /download/:id/* have no auth and no rate limit; no cap on concurrent yt-dlp processes
- `express.json()` body size limit; `title`/`thumbnail` fields stored in history.json
- Server listens on 0.0.0.0

## Known and accepted
- CORS origin fixed to http://localhost:35179 (intended)
- Downloads go to ~/Downloads, history to ~/.vido (intended, single-user local app)
- 0.0.0.0 binding is needed inside Docker
