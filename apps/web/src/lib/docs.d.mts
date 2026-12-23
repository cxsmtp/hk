export const DOCS_URL: string;
export const DOCS_NAME: string;
export function docsUrl(topic?: string, section?: string): string;
export const OLD_GUIDE_ALIASES: Record<string, string>;
export function oldGuideRedirects(): { source: string; destination: string; permanent: boolean }[];
