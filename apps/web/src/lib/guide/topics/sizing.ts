import type { GuideTopic } from "../types";

/**
 * deploy/.env.example (API_WORKERS, HAWK_API_MEMORY: "3 by default, for up to about 200 browsers on 4 CPU cores. 5 or 6
 * for 300 or more, on 8 cores"), infra/appliance/rootfs/etc/s6-overlay/s6-rc.d/api/run (uvicorn --workers
 * "${API_WORKERS:-3}"), the built-in database's max_connections=200 (infra/appliance s6-rc.d/postgres/run and
 * deploy/compose.yaml), apps/api/app/core/config.py (db_pool_size 20 + db_max_overflow 30 per process), and the load
 * test of HK-00.03.67 (200 browsers at once on 4 CPU cores: 99.96% answered, prompt check 0.37 s typical and 0.76 s for
 * 95 in 100; 2 processes: 1.5 s and 8.7 s; 300 browsers on 3 processes: 4.0 s and 11 s).
 */
export const sizing: GuideTopic = {
  slug: "sizing",
  title: "Sizing and capacity",
  summary: "How large a server to give Hawk AI for 20 to more than 1,000 people, what was measured and what is projected, and the one setting that grows with it.",
  sections: [
    {
      id: "by-users",
      title: "Server size by number of people",
      who: "Server administrators",
      blocks: [
        {
          kind: "p",
          text: "Count the people who will use AI tools through Hawk AI, add about a quarter for growth, and pick the row. Each step up is a larger machine and, from 300 people, one setting: the data stays where it is, so an installation can start small and grow without a reinstall. Version 0.3.67 or later is needed above 50 people.",
        },
        {
          kind: "table",
          head: ["People", "Server", "API processes (`API_WORKERS`)", "Basis"],
          rows: [
            ["Up to 20", "2 CPU cores, 8 GB memory", "2", "Estimate: half the 50-person server"],
            ["Up to 50", "4 CPU cores, 16 GB memory", "3 (the default)", "Tested"],
            ["Up to 100", "4 CPU cores, 16 GB memory", "3 (the default)", "Tested (inside the 200-person test)"],
            ["Up to 200", "4 CPU cores, 16 GB memory; 8 cores for busy peaks", "3 (the default)", "Tested: see below"],
            ["Up to 500", "16 CPU cores, 64 GB memory", "Planned with Cyquake", "Projected from the 200- and 300-person tests"],
            ["Up to 1,000", "32 CPU cores, 128 GB memory", "Planned with Cyquake", "Projected"],
            ["Over 1,000", "Designed with Cyquake for your installation", "Planned with Cyquake", "Design"],
          ],
        },
        {
          kind: "list",
          items: [
            "Disk: 64 GB for the system, and for the data 64 GB up to 20 people, 128 GB up to 100 and 256 GB up to 200. The data disk holds the database, the evidence, 14 daily backups and the previous version for a rollback.",
            "**Tested** rows were measured with browsers sending prompts at once. **Projected** rows are worked out from those results: test at the size you need before you go live. Above 1,000 people, Cyquake designs the installation with you.",
            "What the server spends its time on is checking prompts and files, so CPU cores matter more than memory. Reading the text in screenshots and scanned PDFs is the heaviest work.",
          ],
        },
      ],
    },
    {
      id: "measured",
      title: "What was measured",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI 0.3.67 on one server with 4 CPU cores and 16 GB of memory, with every browser sending prompts at the same time:",
        },
        {
          kind: "table",
          head: ["Browsers at once", "API processes", "Requests answered", "Prompt check: typical / 95 in 100 within"],
          rows: [
            ["200", "3", "99.96%", "0.37 s / 0.76 s"],
            ["200", "2", "100%", "1.5 s / 8.7 s"],
            ["300", "3", "99.97%", "4.0 s / 11 s"],
          ],
        },
        {
          kind: "p",
          text: "So 4 cores and the default 3 processes carry 200 people with prompts checked in well under a second. At 300 people on the same 4 cores every request is still answered, but people wait several seconds: give it 8 cores and more processes.",
        },
      ],
    },
    {
      id: "api-workers",
      title: "More API processes",
      who: "Server administrators",
      blocks: [
        {
          kind: "p",
          text: "`API_WORKERS` is the number of API processes: 3 when it is empty. For 300 people or more give the server 8 cores and set it to 5 or 6, with `HAWK_API_MEMORY` raised by about 750 MB for each process past 3 (the default 3 GB holds 3).",
        },
        {
          kind: "list",
          items: [
            "The one container: an `Environment=API_WORKERS=5` line in its Podman service file, or `-e API_WORKERS=5` in the command that creates it, then start it again. The container does not remember this one: give it every time the container is created.",
            "The installer (`deploy/`): set `API_WORKERS` in `deploy/.env` and run `sudo deploy/install.sh`.",
          ],
        },
        {
          kind: "note",
          tone: "warn",
          text: "Each API process may hold up to 50 database connections under load (`DB_POOL_SIZE` 20 and `DB_MAX_OVERFLOW` 30), and the built-in database allows 200. More processes than the database can serve make requests wait: beyond 500 people, plan the server and its database with Cyquake.",
        },
      ],
    },
    {
      id: "when-to-grow",
      title: "When to move up a step",
      blocks: [
        {
          kind: "list",
          items: [
            "The CPU stays above 70% during working hours.",
            "More people use AI than the size was chosen for: [Settings → Licence](/settings/activation) shows the licensed users in use.",
            "Prompts take more than a second or two to be checked on a busy morning.",
          ],
        },
      ],
    },
  ],
};
