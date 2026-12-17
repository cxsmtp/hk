import { onEveryEngine } from "../container";
import type { GuideTopic } from "../types";

/** app/main.py (health), app/services/https_proxy.py (/api), app/api/routers/updates.py (the report),
 * app/services/self_recovery.py and app/services/diagnostics_bundle.py (self-recovery, the bundle), deploy/install.sh. */
export const troubleshooting: GuideTopic = {
  slug: "troubleshooting",
  title: "Troubleshooting",
  summary: "Health addresses, the logs, self-recovery, the diagnostics bundle for the OEM, and the usual problems with what to do about each.",
  sections: [
    {
      id: "health",
      title: "Is it running?",
      blocks: [
        {
          kind: "p",
          text: "The API answers under `/api` on Hawk AI's address. These need no sign-in and stay open even without a licence, or when it has ended:",
        },
        {
          kind: "table",
          head: ["Address", "What it says"],
          rows: [
            ["`/api/health/live`", "The API process answers."],
            ["`/api/health/ready`", "Ready for work: 200, or 503 with what is not ready. The installer waits for this one."],
            ["`/api/health`", "\"ok\" or \"degraded\", the version, and whether the database is up to date."],
            ["`/api/health/schema`", "The database's migrations: what is missing, if anything."],
          ],
        },
        {
          kind: "p",
          text: "On the server, `docker compose -f deploy/compose.yaml ps` lists every service and whether it is healthy.",
        },
      ],
    },
    {
      id: "logs",
      title: "The logs",
      who: "Whoever runs the server",
      blocks: [
        onEveryEngine({
          one: ["ENGINE logs hawk-ai", "ENGINE logs --tail 100 hawk-ai", "ENGINE logs -f hawk-ai"],
          compose: [
            "docker compose -f deploy/compose.yaml logs api",
            "docker compose -f deploy/compose.yaml logs --tail 100 worker",
            "docker compose -f deploy/compose.yaml logs -f proxy",
          ],
          caption: "The log; its last 100 lines; follow it as it grows (Ctrl C stops).",
          oneNote: "The one container has one log for all its services.",
          composeNote: "One service's log at a time. The services are proxy, web, api, worker, beat, migrate, postgres, redis and, with published images, updater.",
        }),
        {
          kind: "p",
          text: "Lines starting with `!` are problems Hawk AI noticed and says what to do about.",
        },
      ],
    },
    {
      id: "report",
      title: "The troubleshooting report",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "**Download troubleshooting report** on [Settings → Updates](/settings/updates) or [Settings → Backups & health](/settings/backups) saves a JSON file with the versions, the updater and its recent events, the integrity check, the disk, the HTTPS mode, the last backup and the time zone: no secrets, keys or customer data. For the OEM, the diagnostics bundle (below) has much more.",
        },
      ],
    },
    {
      id: "self-recovery",
      title: "Self-recovery",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "Every `SELF_RECOVERY_EVERY_SECONDS` (300) Hawk AI reads its error log (the API's, the worker's and the scheduler's), its failed background jobs, the updater's events and the installer's result, recognises the failures it knows and puts them right. Each fix has a limit; a pause that doubles between attempts; and a circuit breaker, so a kind of fix that keeps failing is left alone for a while. When the attempts run out, or the failure is one Hawk AI does not know, it stops trying, marks it **Needs OEM help** and prepares the diagnostics bundle. Everything it does is in its history on [Settings → Backups & health](/settings/backups) and in the audit log (Updates & system).",
        },
        {
          kind: "table",
          head: ["What it recognises", "What it does", "At most"],
          rows: [
            ["A background job failed.", "Runs it again, waiting longer each time (a job that needs its own schedule is waited for).", "3 times in 6 hours"],
            ["A lock was left behind: an update request no updater took, a database session idle in a transaction.", "Clears it.", "2 times an hour"],
            ["The database or Redis connection dropped.", "Empties the connection pool and connects again.", "3 times an hour"],
            ["The worker or the scheduler stopped answering.", "Asks the updater to restart that service alone.", "2 times in 6 hours"],
            ["The disk is almost full.", "Removes old error logs, half-written files and older prepared bundles; never a backup.", "2 times in 6 hours"],
            ["The database schema looks out of date.", "Runs the migration check again.", "2 times in 6 hours"],
            ["An update failed, or the new version is unhealthy.", "Goes back to the version before through the updater, then checks it is running and healthy within 30 minutes.", "once per version"],
            ["The installer reported a problem.", "Checks Hawk AI is running and healthy now.", "3 times a day"],
            ["Errors it does not recognise (the same one 3 times in 30 minutes).", "Nothing: Needs OEM help at once.", "—"],
          ],
        },
        {
          kind: "p",
          text: "When the worker or the scheduler is down, the API runs self-recovery itself. **Try again** next to an issue that needed help gives it its attempts back, once the OEM has advised.",
        },
        {
          kind: "p",
          text: "Underneath, each container restarts itself when it stays unhealthy. Docker and Podman never restart a container for failing its health check, so the API's, the worker's and the scheduler's health checks (and the appliance's) count their failures: at the 5th in a row, 2.5 minutes, they stop the service and `restart: unless-stopped` starts it again. The first 5 minutes after a start are not counted. The proxy starts only once the API and the web app are healthy. `docker compose ps` (or `podman ps`) shows each container's health and how long it has been up.",
        },
      ],
    },
    {
      id: "diagnostics-bundle",
      title: "The diagnostics bundle for the OEM",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "Open [Settings → Backups & health](/settings/backups) and find **Self-recovery**.",
            "**Download diagnostics bundle**: one `.tar.gz` file. When an issue needed help, **Bundle prepared** is the one Hawk AI made at that moment.",
            "Send it to the OEM with the reference shown (`REC-…`, or `JOB-…` for a background job).",
          ],
        },
        {
          kind: "p",
          text: "It holds the recent errors, the failed jobs, the update and rollback history, the self-check's and self-recovery's events, the installer's log, the versions, health (database, Redis, worker, scheduler, disk, schema) and the settings in force, with every secret, key and password replaced by `[redacted]`: no prompt text or customer data. `manifest.json` lists every file with its SHA-256 and `manifest.sig.json` signs it with the server's evidence key (`keys.json` has the public keys), so the OEM can check it came from this server unchanged.",
        },
        {
          kind: "note",
          tone: "info",
          text: "The owners and admins of the first organisation set up on the server get the whole installation's bundle. Those of another organisation get their own organisation's only, and see the installation's problems as a line with a time and a reference, never their text. Every download is in the audit log.",
        },
      ],
    },
    {
      id: "port-80-busy",
      title: "Port 80 is taken on this machine",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI cannot start its proxy while another program uses `HTTP_REDIRECT_PORT` (80). Set another port in `deploy/.env`, for example `HTTP_REDIRECT_PORT=8080`, and run `sudo deploy/install.sh` again. Let's Encrypt then cannot check the name: it needs port 80.",
        },
      ],
    },
    {
      id: "certificate-warning",
      title: "The browser warns about the certificate",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI is using its self-signed certificate. Put your own in place or get one from Let's Encrypt ([HTTPS](/settings/guide/https)). A warning with your own certificate usually means a missing intermediate certificate or a name it does not cover: Settings → HTTPS says which when you **Check it**.",
        },
      ],
    },
    {
      id: "https-locked-out",
      title: "Locked out after an HTTPS change",
      who: "Whoever runs the server",
      blocks: [
        onEveryEngine({ one: ["ENGINE exec -it hawk-ai hawk python -m app.cli.https both"], compose: ["docker compose -f deploy/compose.yaml exec api python -m app.cli.https both"] }),
        {
          kind: "p",
          text: "Plain http works again within 5 seconds, next to HTTPS; fix the certificate on Settings → HTTPS ([more](/settings/guide/https#locked-out)).",
        },
      ],
    },
    {
      id: "lost-password",
      title: "Nobody can sign in as an administrator",
      who: "Whoever runs the server",
      blocks: [
        onEveryEngine({ one: ["ENGINE exec -it hawk-ai hawk python -m app.cli.reset_admin"], compose: ["docker compose -f deploy/compose.yaml exec api python -m app.cli.reset_admin"] }),
        {
          kind: "p",
          text: "It prints a new temporary password and takes two-step sign-in off ([more](/settings/guide/first-sign-in#lost-admin-password)). A single person locked after five wrong passwords: wait 15 minutes, or **Unlock** them under [Settings → People](/settings/people).",
        },
      ],
    },
    {
      id: "licence-ended",
      title: "Every page says the product has been deactivated",
      blocks: [
        {
          kind: "p",
          text: "No licence has been uploaded yet (the page then says Hawk AI needs a licence: there is no trial), or the licence has expired. Nothing is deleted: an owner or admin of the server signs in on that page and uploads the `.hawkai` licence made for the installation ID it shows, and everything comes back ([Licence](/settings/guide/licence)).",
        },
      ],
    },
    {
      id: "not-ready",
      title: "The installer says the API was not ready",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "It waited 600 seconds (`HAWK_WAIT_SECONDS`), read the logs and tried one fix on its own: the migrations again when they failed, unused images and build cache removed when the disk was full, the database restarted when it did not answer, or the API restarted; then it waited once more. If that did not help it printed the last 40 lines of the API's log and saved what happened in the updater folder (`install-status.json`, `install.log`), which self-recovery reads and the diagnostics bundle carries. Read them, or `docker compose -f deploy/compose.yaml logs api` and `docker compose -f deploy/compose.yaml logs migrate`. A first build takes several minutes; on a slow machine, run the installer again with a longer `HAWK_WAIT_SECONDS`.",
        },
      ],
    },
    {
      id: "text-in-images",
      title: "Screenshots and scanned PDFs are not checked",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI reads the text in images (PNG, JPEG, WebP, TIFF, BMP, the first frame of a GIF) and in scanned PDF pages with an OCR engine, tesseract, which comes with the api image, then checks that text like any other: card numbers, keys, customer records. [Settings → About](/settings/about) shows **Text in images: Available** with the engine's version and how many languages it reads, or **Unavailable** and why. `/health` says the same (`ocr_available`).",
        },
        {
          kind: "list",
          items: [
            "**Unavailable, the OCR engine is not installed.** The api image was built without it (an image older than HK-0.3.40, or a custom one). Update, or rebuild from `infra/Dockerfile.api`. Until then every image and scanned PDF counts as content that could not be checked: in Mask and Block mode the person gives a business reason before uploading it, and in Monitor it is recorded as not checked.",
            "**Unavailable, turned off.** `OCR_ENABLED` is false in `deploy/.env`: remove it, then `sudo deploy/install.sh`.",
            "**Images are slow or marked \"ocr_timeout\".** Each file's OCR has `OCR_TIME_BUDGET_SECONDS` (8): a long scanned PDF or a very large photo can run out of time, and what was not read counts as not checked. At most `OCR_MAX_CONCURRENT` (2) run at once; a file that waits too long is \"ocr_busy\". The extension waits up to 10 seconds for a file's check (`EXTENSION_FILE_CONFIRMATION_TIMEOUT_MS`).",
            "**Only part of a scanned PDF is read (\"ocr_page_limit\").** The first `OCR_PDF_MAX_PAGES` (20) scanned pages are read; pages that already have text are always read. A scanned PDF inside a ZIP archive is not read by OCR.",
            "**Text in another language is missed.** With `OCR_LANGUAGES` at auto, English and Arabic are always read, and Hindi, Marathi, Urdu, Persian, Bengali, Gujarati, Tamil, Telugu or Malayalam when the image is in that script. For French, German, Spanish, Italian, Portuguese or Dutch accents, list them: `OCR_LANGUAGES=eng+ara+fra+deu`.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "The reason a file was not checked is in its evidence (`content_unverified_reason`): ocr_unavailable, ocr_timeout, ocr_busy, ocr_page_limit, ocr_no_text (an image with no text OCR could find), image_too_large (over 40 million pixels).",
        },
      ],
    },
    {
      id: "other-problems",
      title: "Other common problems",
      blocks: [
        {
          kind: "table",
          head: ["What you see", "What to do"],
          rows: [
            ["No email arrives (password links, Get help, hands-off).", "The email server is not tested with the settings in force: **Test connection** on Settings → Email (SMTP)."],
            ["A proxy change on Settings → Network & proxy did nothing.", "Restart: `docker compose -f deploy/compose.yaml restart api worker beat`."],
            ["Software integrity says \"Not confirmed yet\".", "The server cannot reach `api.github.com`: allow it, or set `INTEGRITY_OFFLINE=allow` ([Updates](/settings/guide/updates#integrity))."],
            ["A notice at the top of every page says the backup key is not saved, or backups are not encrypted.", "Save the key, or turn encryption on, on Settings → Backups & health ([Backups](/settings/guide/backups#backup-key))."],
            ["Screenshots and scanned PDFs pass as \"could not be checked\".", "Settings → About shows whether text in images is available ([Screenshots and scanned PDFs](/settings/guide/troubleshooting#text-in-images))."],
            ["Other machines cannot open Hawk AI.", "`BIND_ADDRESS` is `127.0.0.1` by default: set `0.0.0.0` and `HAWK_HOST` in `deploy/.env`, then `sudo deploy/install.sh`."],
          ],
        },
      ],
    },
  ],
};
