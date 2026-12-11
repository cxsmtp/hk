/**
 * Settings → Exact data match: what the page does with a records CSV before it sends it (apps/api/app/services/
 * detection/edm_rows.py keeps keyed digests only). The browser reads the first line for the column names, and sends
 * only the columns chosen, so the rest of the file never leaves the computer.
 */

/** The separator of the first line: a comma, or a semicolon, tab or bar when there are more of those (as the server sniffs). */
export function csvDelimiter(text) {
  const first = String(text || "").split(/\r?\n/, 1)[0].replace(/"[^"]*"/g, "");
  let best = ",";
  let most = 0;
  for (const candidate of [",", ";", "\t", "|"]) {
    const count = first.split(candidate).length - 1;
    if (count > most) {
      best = candidate;
      most = count;
    }
  }
  return best;
}

/** The CSV's rows (RFC 4180: quoted fields, "" for a quote, line breaks inside quotes), the first `limit` only if given. */
export function parseCsv(text, limit = Infinity) {
  const delimiter = csvDelimiter(text);
  const rows = [];
  let row = [];
  let field = "";
  let quoted = false;
  const source = String(text || "").replace(/^\uFEFF/, "");
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    if (quoted) {
      if (ch === '"') {
        if (source[i + 1] === '"') {
          field += '"';
          i += 1;
        } else quoted = false;
      } else field += ch;
      continue;
    }
    if (ch === '"' && field === "") quoted = true;
    else if (ch === delimiter) {
      row.push(field);
      field = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && source[i + 1] === "\n") i += 1;
      row.push(field);
      field = "";
      if (row.some((cell) => cell !== "")) rows.push(row);
      row = [];
      if (rows.length >= limit) return rows;
    } else field += ch;
  }
  row.push(field);
  if (row.some((cell) => cell !== "")) rows.push(row);
  return rows;
}

/** The column names of the first line, trimmed. */
export function csvColumns(text) {
  const first = parseCsv(text, 1)[0] || [];
  return first.map((name) => name.trim());
}

function quote(cell) {
  return /[",\r\n]/.test(cell) ? `"${cell.replace(/"/g, '""')}"` : cell;
}

/**
 * The CSV cut down to the chosen columns, in the order of the first line, with the number of records. Names are
 * matched as the server matches them: trimmed, any case.
 */
export function keepColumns(text, chosen) {
  const rows = parseCsv(text);
  const header = (rows[0] || []).map((name) => name.trim());
  const wanted = new Set(chosen.map((name) => name.trim().toLowerCase()));
  const keep = header.map((name, index) => (wanted.has(name.toLowerCase()) ? index : -1)).filter((index) => index >= 0);
  const lines = rows.map((row) => keep.map((index) => quote(row[index] ?? "")).join(","));
  return { csv: lines.join("\n"), columns: keep.map((index) => header[index]), records: Math.max(rows.length - 1, 0) };
}

/** The match rule's default: two fields of one record, or one when a single column is chosen. */
export function defaultMinFields(columnCount) {
  return Math.min(2, Math.max(columnCount, 1));
}

/** How the match rule reads, as the page and the guide say it. */
export function ruleText(minFields, columnCount) {
  if (minFields <= 1) return "any one of the chosen fields on its own";
  return `${minFields} of the ${columnCount} chosen fields from the same record`;
}

/** The import request's body. */
export function importBody({ name, category, csv, columns, minFields }) {
  return { name: String(name || "").trim(), category: category || "custom", csv, columns, min_fields: minFields };
}
