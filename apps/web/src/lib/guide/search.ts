/**
 * The Knowledge center's search: in the browser, over what the pages show (topic titles and summaries, section titles
 * and every block's text, marks removed). A result is a section of a topic, or a topic itself when only its title or
 * summary matches; every word typed must be found. Titles weigh more than body text, and the words together as typed
 * more than the words apart.
 */
import { plainText } from "./inline";
import { GUIDE_TOPICS, guideTopicHref } from "./index";
import type { GuideBlock } from "./types";

export type GuideSearchResult = {
  href: string;
  topic: string;
  /** The section's title; absent for a topic that matched by its own title or summary only. */
  section?: string;
  /** A piece of the text around the first word found. */
  snippet: string;
  score: number;
};

type Entry = { href: string; topic: string; section?: string; title: string; body: string };

function blockText(block: GuideBlock): string {
  switch (block.kind) {
    case "p":
    case "note":
      return plainText(block.text);
    case "list":
    case "steps":
      return block.items.map(plainText).join(" ");
    case "table":
      return [...block.head, ...block.rows.flat()].map(plainText).join(" ");
    case "code":
      return [block.caption ? plainText(block.caption) : "", ...block.lines].join(" ");
    case "commands":
      return [block.caption ? plainText(block.caption) : "", ...block.variants.flatMap((v) => [v.label, ...v.lines, v.note ? plainText(v.note) : ""])].join(" ");
    default:
      return "";
  }
}

let index: Entry[] | undefined;

function entries(): Entry[] {
  if (index) return index;
  index = GUIDE_TOPICS.flatMap((topic) => [
    { href: guideTopicHref(topic.slug), topic: topic.title, title: topic.title, body: plainText(topic.summary) },
    ...topic.sections.map((section) => ({
      href: guideTopicHref(topic.slug, section.id),
      topic: topic.title,
      section: section.title,
      title: `${topic.title} ${section.title}`,
      body: section.blocks.map(blockText).join(" "),
    })),
  ]);
  return index;
}

const fold = (text: string) => text.toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "");

/** The words of a query: at least two characters each, at most eight. */
export function searchWords(query: string): string[] {
  return [...new Set(fold(query).split(/[^\p{L}\p{N}_.@/-]+/u).filter((word) => word.length >= 2))].slice(0, 8);
}

function snippet(body: string, word: string): string {
  const at = fold(body).indexOf(word);
  if (at < 0) return body.slice(0, 160).trim() + (body.length > 160 ? "…" : "");
  const start = Math.max(0, at - 60);
  const end = Math.min(body.length, at + 120);
  return `${start > 0 ? "…" : ""}${body.slice(start, end).trim()}${end < body.length ? "…" : ""}`;
}

/** The sections and topics that hold every word of the query, best first. */
export function searchGuide(query: string, limit = 20): GuideSearchResult[] {
  const words = searchWords(query);
  if (!words.length) return [];
  const phrase = words.length > 1 ? words.join(" ") : "";
  const results: GuideSearchResult[] = [];
  for (const entry of entries()) {
    const title = fold(entry.title);
    const body = fold(entry.body);
    let score = 0;
    let all = true;
    for (const word of words) {
      const inTitle = title.includes(word);
      const inBody = body.includes(word);
      if (!inTitle && !inBody) {
        all = false;
        break;
      }
      score += (inTitle ? 10 : 0) + (inBody ? Math.min(5, body.split(word).length - 1) : 0);
    }
    if (!all) continue;
    // The words side by side, as typed, rank first.
    if (phrase && (title.includes(phrase) || body.includes(phrase))) score += title.includes(phrase) ? 25 : 15;
    // A topic's own entry only when its title or summary is what matched, so a section is not listed twice.
    if (!entry.section) score += 2;
    const first = words.find((word) => body.includes(word)) ?? words[0];
    results.push({ href: entry.href, topic: entry.topic, section: entry.section, snippet: snippet(entry.body, first), score });
  }
  return results.sort((a, b) => b.score - a.score || a.href.localeCompare(b.href)).slice(0, limit);
}
