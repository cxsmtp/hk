/**
 * The Knowledge center (Settings → Knowledge center, at /settings/guide): the topics grouped in categories, in order,
 * and what the pages, the search, Jump to and the printable file need from them. Content lives in ./topics, one file
 * per topic.
 */
import { alertsAndSiem } from "./topics/alerts-and-siem";
import { approvals } from "./topics/approvals";
import { audit } from "./topics/audit";
import { backups } from "./topics/backups";
import { browserExtensionRollout } from "./topics/browser-extension-rollout";
import { compliance } from "./topics/compliance";
import { dataDetection } from "./topics/data-detection";
import { email } from "./topics/email";
import { faq } from "./topics/faq";
import { firstSignIn } from "./topics/first-sign-in";
import { forEmployees } from "./topics/for-employees";
import { https } from "./topics/https";
import { install } from "./topics/install";
import { integrations } from "./topics/integrations";
import { licence } from "./topics/licence";
import { network } from "./topics/network";
import { people } from "./topics/people";
import { protectionModes } from "./topics/protection-modes";
import { redTeaming } from "./topics/red-teaming";
import { selfCheck } from "./topics/self-check";
import { singleSignOn } from "./topics/single-sign-on";
import { sizing } from "./topics/sizing";
import { troubleshooting } from "./topics/troubleshooting";
import { updates } from "./topics/updates";
import type { GuideCategory, GuideTopic } from "./types";

export type { GuideBlock, GuideCategory, GuideSection, GuideTopic } from "./types";
export { inlineParts, plainText } from "./inline";
export type { InlinePart } from "./inline";

/** Where the Knowledge center lives in the console (its address from when it was the Guide). */
export const GUIDE_HREF = "/settings/guide";

/** Its name, wherever it is shown: the Settings menu, its pages, Jump to and the printable file. */
export const GUIDE_NAME = "Knowledge center";

/** For whom it is written, and how to read its commands: shown on its first page and in the printed file. */
export const GUIDE_INTRO = [
  "For the IT administrators who install and look after Hawk AI, and for the people whose browsers it protects ([For your employees](/settings/guide/for-employees) is written for them). Everyone signed in can read it; what only owners and admins (or whoever runs the server) can do is marked beside each section.",
  "Commands are typed on the server, in the Hawk AI folder (the one that holds `deploy/`), as root: put `sudo` in front of a command if you are not root. The settings named in `code` go in `deploy/.env`; run `sudo deploy/install.sh` after changing one.",
];

const ALL_TOPICS: readonly GuideTopic[] = [
  install,
  firstSignIn,
  licence,
  selfCheck,
  faq,
  people,
  singleSignOn,
  protectionModes,
  dataDetection,
  approvals,
  redTeaming,
  compliance,
  browserExtensionRollout,
  network,
  https,
  email,
  integrations,
  alertsAndSiem,
  backups,
  updates,
  audit,
  sizing,
  troubleshooting,
  forEmployees,
];

/** The categories, in order: every topic is in exactly one (tests/guide.test.mjs). */
export const GUIDE_CATEGORIES: readonly GuideCategory[] = [
  { id: "get-started", title: "Get started", summary: "Install Hawk AI, sign in, upload the licence and check it is healthy.", slugs: ["install", "first-sign-in", "licence", "self-check-and-help", "faq"] },
  { id: "users-and-access", title: "Users & access", summary: "People, roles, two-step sign-in, single sign-on and provisioning.", slugs: ["people-and-access", "single-sign-on"] },
  { id: "protect", title: "Protect", summary: "Protection modes, sensitive data, approvals, red teaming and compliance.", slugs: ["protection-modes", "data-detection", "ai-system-approvals", "red-teaming", "compliance"] },
  { id: "roll-out", title: "Roll out", summary: "Put the browser extension on every machine, and the network, HTTPS and email it needs.", slugs: ["browser-extension-rollout", "network", "https", "email"] },
  { id: "integrate", title: "Integrate", summary: "Connectors to your other systems, alerts and SIEM streaming.", slugs: ["integrations", "alerts-and-siem"] },
  { id: "operate", title: "Operate", summary: "Backups, updates, the audit log, sizing the server and fixing problems.", slugs: ["backups", "updates", "audit-and-evidence", "sizing", "troubleshooting"] },
  { id: "for-your-employees", title: "For your employees", summary: "What Hawk AI does in their browser and what its messages mean: a page to share.", slugs: ["for-employees"] },
];

/** Every topic, category by category: the order of the contents, the pager and the printed file. */
export const GUIDE_TOPICS: readonly GuideTopic[] = GUIDE_CATEGORIES.flatMap((category) =>
  category.slugs.map((slug) => {
    const topic = ALL_TOPICS.find((t) => t.slug === slug);
    if (!topic) throw new Error(`Knowledge center: no topic ${slug}`);
    return topic;
  }),
);

/** The category a topic is in. */
export function guideCategoryOf(slug: string): GuideCategory | undefined {
  return GUIDE_CATEGORIES.find((category) => category.slugs.includes(slug));
}

/** The topics of a category, in order. */
export function guideCategoryTopics(category: GuideCategory): GuideTopic[] {
  return category.slugs.map((slug) => GUIDE_TOPICS.find((t) => t.slug === slug)).filter((t): t is GuideTopic => Boolean(t));
}

export function guideTopic(slug: string): GuideTopic | undefined {
  return GUIDE_TOPICS.find((topic) => topic.slug === slug);
}

export function guideTopicHref(slug: string, section?: string): string {
  return `${GUIDE_HREF}/${slug}${section ? `#${section}` : ""}`;
}

/** The topics before and after this one, for the links at the foot of a page. */
export function guideNeighbours(slug: string): { previous?: GuideTopic; next?: GuideTopic } {
  const at = GUIDE_TOPICS.findIndex((topic) => topic.slug === slug);
  if (at < 0) return {};
  return { previous: GUIDE_TOPICS[at - 1], next: GUIDE_TOPICS[at + 1] };
}

/** Jump to (Ctrl K): the Knowledge center and each of its topics, for everyone signed in. */
export function guideJumpEntries(): { title: string; sub: string; href: string }[] {
  const sub = `Settings · ${GUIDE_NAME} · help`;
  return [
    { title: GUIDE_NAME, sub, href: GUIDE_HREF },
    ...GUIDE_TOPICS.map((topic) => ({ title: `${GUIDE_NAME}: ${topic.title}`, sub, href: guideTopicHref(topic.slug) })),
  ];
}
