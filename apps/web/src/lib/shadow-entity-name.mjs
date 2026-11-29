// The name people see for a shadow AI entity: the vendor's product name ("OpenAI ChatGPT"), not the internal canonical
// key ("openai_chatgpt"). An API entity (canonical key ending in _api) says "API", so "Anthropic API" and "Anthropic
// Claude" are told apart. The canonical key stays visible as a secondary detail.

function titleCase(key) {
  return String(key || "")
    .split(/[_\s-]+/)
    .filter(Boolean)
    .map((part) => (part.length <= 3 && part === part.toLowerCase() && /^(ai|api|llm|mcp)$/.test(part) ? part.toUpperCase() : part.charAt(0).toUpperCase() + part.slice(1)))
    .join(" ");
}

export function shadowEntityDisplayName(entity) {
  const key = String(entity?.canonical_name || "").trim();
  const vendor = String(entity?.vendor || "").trim();
  if (!vendor) return titleCase(key) || "Unnamed AI app";
  if (/_api$/i.test(key) && !/\bAPI\b/i.test(vendor)) return `${vendor} API`;
  return vendor;
}
