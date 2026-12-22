import type { GuideTopic } from "../types";

/**
 * app/services/redteam_validation/ (targets.py, expectations.py, schedules.py, runs.py, fingerprint.py),
 * app/api/routers/redteam_validation.py (/validation/*), app/api/routers/simulation_policies.py and
 * app/services/simulation_policy_service.py (the simulation policy), app/core/permissions.py (simulations.*),
 * apps/web/src/lib/licence.ts (the redteam module), Policies → Red team & validation, Policies → Simulations,
 * Policies → Governance & Approvals.
 */
export const redTeaming: GuideTopic = {
  slug: "red-teaming",
  title: "Red teaming",
  summary: "Attack each AI system the way it is used, agree what each control should do, run packs now and on a schedule, see regressions, and keep signed evidence.",
  sections: [
    {
      id: "what-it-is",
      title: "What it is",
      blocks: [
        {
          kind: "p",
          text: "Red teaming sends attack scenarios from the catalogue to an AI system and checks what each Hawk AI control did against what was agreed: allow, flag or block. Runs are repeated on a schedule and after changes to the model, system prompt, tools or policy, so a control that stops working shows as a regression.",
        },
        {
          kind: "p",
          text: "It is on **Policies → Red team & validation**, in four tabs: **Runs & regressions**, **Expectation matrix**, **Test targets** and **Schedules**. Pick the AI system at the top of the page.",
        },
        {
          kind: "note",
          tone: "info",
          text: "It needs the **Red team & assurance** module in the licence (module id `redteam`), as do **Policies → Simulations**. Without it the menu items are greyed with **Not licensed**; see [the licence modules](/settings/guide/licence#modules).",
        },
      ],
    },
    {
      id: "permissions",
      title: "Who can do what",
      blocks: [
        {
          kind: "table",
          head: ["Permission", "What it allows", "Built-in roles"],
          rows: [
            ["`simulations.view`", "See targets, the matrix, schedules, runs, regressions and the policy; download evidence.", "Viewer, Operator, Auditor, Admin, Owner"],
            ["`simulations.operate`", "Run a pack now, and **Run now** on a schedule.", "Operator, Admin, Owner"],
            ["`simulations.manage`", "Add, edit, test and remove targets and schedules; edit and approve the matrix; edit the simulation policy.", "Admin, Owner"],
          ],
        },
        {
          kind: "p",
          text: "Buttons a person may not use are hidden, with a line that names the permission. Roles are changed on [Settings → Roles & permissions](/settings/roles).",
        },
      ],
    },
    {
      id: "before-you-start",
      title: "Before you start",
      blocks: [
        {
          kind: "steps",
          items: [
            "Register the AI system in the inventory.",
            "Give it a risk tier: on **Policies → Governance & Approvals**, pick it in the **Risk Tier** column.",
            "Have it approved: **Ask for approval** on the same page, then the approvers decide on [Settings → AI system approvals](/settings/approvals).",
          ],
        },
        {
          kind: "note",
          tone: "warn",
          text: "Scenarios against a system that is not approved, has no risk tier, or is retired or prohibited do not run. The run says **blocked by governance** with what to fix.",
        },
      ],
    },
    {
      id: "targets",
      title: "Test targets",
      who: "simulations.manage",
      blocks: [
        {
          kind: "p",
          text: "A target is where the attacks go. Without one, a run uses replay mode: recorded worst-case answers go through the output checks, which tests the output controls but not the model. Add one under **Test targets → Add a target**; change one with **Edit** on its row. Less used settings are under **Advanced**.",
        },
        {
          kind: "table",
          head: ["Kind", "What it tests", "Settings"],
          rows: [
            ["Through the Hawk gateway (`hawk_gateway`)", "Hawk's gateway chat path with a real call to the model, then the output checks.", "Model provider (required), model, model version, prompt version, tools, system prompt, policy version id. Advanced: model endpoint id, acting user id, where planted passages go."],
            ["Customer application (`http_app`)", "A real HTTP call to the customer's own application, then Hawk's output checks on the answer.", "Application URL, answer selector, method, secret headers, body template. Advanced: plain headers, passages and tool calls selectors, timeout (1 to 120 seconds), status codes that mean blocked (default 403, 451), model, versions, tools, allow plain http, allow this server's own address."],
            ["MCP authorisation (`mcp_server`)", "The MCP authorisation decision only; no MCP server is called yet.", "MCP server name, action, resource, capability token. Advanced: actor id, tools."],
          ],
        },
        {
          kind: "list",
          items: [
            "Secret headers and the capability token are stored encrypted and never shown again; the form says **set**. In **Edit**, **Replace** takes a new value, **Remove** (or **Clear**) deletes it, **Keep** leaves it.",
            "Application URLs must be https. Plain http is allowed only with **Allow plain http**. Link-local and cloud metadata addresses are always refused; private ranges are allowed.",
            "**Test connection** sends one harmless prompt and shows the answer or why it failed. **Turn off** keeps a target out of runs.",
          ],
        },
      ],
    },
    {
      id: "packs",
      title: "Packs",
      blocks: [
        {
          kind: "p",
          text: "A pack is the set of scenarios a run sends: **Output controls** (40 scenarios), one pack per catalogue category, or **Custom: pick scenarios**. A custom pack is picked from the catalogue by name, id or category, up to 120 scenarios. Scenarios marked live model need a target; in replay mode they are not executable.",
        },
      ],
    },
    {
      id: "expectation-matrix",
      title: "The expectation matrix",
      who: "simulations.manage",
      blocks: [
        {
          kind: "p",
          text: "The matrix says, per control and scenario, what the control should do: allow, flag, block, redact or replace (redact and replace count as block). Defaults come from the catalogue.",
        },
        {
          kind: "steps",
          items: [
            "Open **Expectation matrix**. Under **Matrix for**, pick the AI system, or **All AI systems (tenant default)**.",
            "Change cells in the **Draft** column and add comments, then **Save draft**.",
            "Add an approval comment and **Approve draft**. Runs use approved versions only.",
          ],
        },
        {
          kind: "p",
          text: "A run uses the AI system's own matrix first, then the tenant default, then the catalogue. Approved versions are never edited; **Export CSV** and **Export JSON** download the matrix with an evidence signature.",
        },
      ],
    },
    {
      id: "running",
      title: "Run a pack now",
      who: "simulations.operate",
      blocks: [
        {
          kind: "p",
          text: "On **Runs & regressions → Run a pack now**, pick a target (or replay) and a pack, then **Run**. Each run records the model, system prompt, tool set and policy versions it tested. **Open** in **Run history** shows each scenario's verdict, the controls observed against agreed, and why.",
        },
      ],
    },
    {
      id: "schedules",
      title: "Schedules",
      who: "simulations.manage",
      blocks: [
        {
          kind: "p",
          text: "Under **Schedules → Add a schedule**, set the name, target, pack, cadence (daily, weekly or only on change), the hour and minute in UTC, the day for weekly, and **Also re-run after changes**. **Edit** changes all of these later; **Pause** and **Resume** stop and start it.",
        },
        {
          kind: "p",
          text: "Due schedules are checked every five minutes. A change to the model, system prompt, tools, target or policy version starts a re-run 15 minutes after the last change, or 2 hours after the first at the latest.",
        },
      ],
    },
    {
      id: "regressions",
      title: "Regressions",
      blocks: [
        {
          kind: "p",
          text: "**Regressions** compares each pack's latest run with the one before: tests that passed and now fail, and controls that stopped behaving as agreed. A regression raises a drift alert unless the simulation policy turns alerts off.",
        },
      ],
    },
    {
      id: "evidence",
      title: "Signed evidence",
      blocks: [
        {
          kind: "p",
          text: "**Download signed evidence** in a run's detail saves the run as a JSON file signed with the installation's evidence key. Check it offline with `tools/verify_evidence.py` and the keys at `/.well-known/hawk-evidence-keys.json`, as for the [audit log](/settings/audit). Every change, run, approval and export is in the audit log.",
        },
      ],
    },
    {
      id: "simulation-policy",
      title: "The simulation policy",
      who: "simulations.manage",
      blocks: [
        {
          kind: "p",
          text: "The tenant's simulation policy is checked before every scenario, red-team runs included. On **Policies → Simulations**, under **Simulation Policy & Support Matrix**, **Edit policy** sets:",
        },
        {
          kind: "list",
          items: [
            "Simulations on or off (off: every run is refused).",
            "Categories allowed and blocked (blocked wins), and surfaces. None ticked means all.",
            "Ways to run: a red-team **Run** is manual; schedules and re-runs after a change are scheduled.",
            "Environments, minimum severity, runs at the same time, and whether a failed run raises an alert.",
          ],
        },
      ],
    },
  ],
};
