"use client";

import Link from "@/components/link";
import { useId, useMemo, useState } from "react";

import { GUIDE_NAME } from "@/lib/guide";
import { searchGuide, searchWords } from "@/lib/guide/search";

/**
 * The Knowledge center's search box, on its first page: results replace the categories while something is typed
 * (children are the categories). Runs in the browser over the topics themselves (lib/guide/search.ts): no request.
 */
export function GuideSearch({ children, initialQuery = "" }: { children: React.ReactNode; initialQuery?: string }) {
  const [query, setQuery] = useState(initialQuery);
  const id = useId();
  const results = useMemo(() => searchGuide(query), [query]);
  const searching = searchWords(query).length > 0;
  return (
    <div className="guide-search-wrap">
      <form className="guide-search" role="search" onSubmit={(event) => event.preventDefault()}>
        <label htmlFor={id} className="set-label">
          Search the {GUIDE_NAME.toLowerCase()}
        </label>
        <input
          id={id}
          type="search"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="For example: licence, SAML, backup key, personal accounts"
          autoComplete="off"
          data-guide-search
        />
      </form>
      {searching ? (
        <div className="guide-results mt" aria-live="polite">
          <p className="muted small">{results.length ? `${results.length === 20 ? "The first 20" : results.length} result${results.length === 1 ? "" : "s"}` : "Nothing found. Try fewer or other words."}</p>
          <ol>
            {results.map((result) => (
              <li key={result.href} className="panel">
                <Link href={result.href}>
                  <b>{result.section ?? result.topic}</b>
                </Link>
                {result.section ? <span className="crumbs"> · {result.topic}</span> : null}
                <span className="muted small">{result.snippet}</span>
              </li>
            ))}
          </ol>
        </div>
      ) : (
        children
      )}
    </div>
  );
}
