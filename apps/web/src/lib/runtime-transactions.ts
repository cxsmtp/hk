import { ApiError, errorText } from "@/lib/api-error";

/** Why an AI transaction page could not load, in words a person can act on (never the API's raw answer). */
export type TransactionLoadProblem = { notFound: boolean; message: string };

export const TRANSACTION_NOT_FOUND =
  "No AI transaction with this reference was found. It may be older than the evidence window, or the link may be wrong. Open the transaction list to pick one that was recorded.";

export function transactionLoadProblem(error: unknown): TransactionLoadProblem {
  if (error instanceof ApiError && error.status === 404) return { notFound: true, message: TRANSACTION_NOT_FOUND };
  return { notFound: false, message: errorText(error, "The AI transaction could not be loaded. Try again in a moment.") };
}

export { readableStatus } from "@/lib/status-words";
