/** Types for data-match.mjs (Settings → Exact data match). */
export function csvDelimiter(text: string): string;
export function parseCsv(text: string, limit?: number): string[][];
export function csvColumns(text: string): string[];
export function keepColumns(text: string, chosen: readonly string[]): { csv: string; columns: string[]; records: number };
export function defaultMinFields(columnCount: number): number;
export function ruleText(minFields: number, columnCount: number): string;
export function importBody(input: { name: string; category?: string; csv: string; columns: string[]; minFields: number }): {
  name: string;
  category: string;
  csv: string;
  columns: string[];
  min_fields: number;
};

export type EdmDataset = {
  id: string;
  name: string;
  category: string;
  columns: string[];
  min_fields: number;
  rows: number;
  cells: number;
  skipped_cells: number;
  enabled: boolean;
  created_at: string | null;
  created_by: string | null;
};

export type EdmView = {
  datasets: EdmDataset[];
  limits: { datasets: number; columns: number; rows_per_dataset: number; cells_per_tenant: number; csv_chars: number; min_cell_chars: number };
};
