import type { ParsedUpi } from "../../types/domain.js";

export function parseUpi(raw: string): ParsedUpi {
  if (!URL.canParse(raw)) throw new Error("Malformed UPI URI.");

  const uri = new URL(raw);
  if (uri.protocol !== "upi:" || uri.hostname !== "pay") {
    throw new Error("Unsupported UPI URI format.");
  }

  // NOTE: when a key repeats (`pa=a&pa=b`) the last value wins. See REVIEW.md, "R4".
  const params = Object.fromEntries(uri.searchParams);

  return {
    vpa: params.pa || null,
    payeeName: params.pn || null,
    amount: params.am || null,
    currency: params.cu || null,
    transactionReference: params.tr || null,
    transactionNote: params.tn || null,
    categoryCode: params.mc || null,
    rawParameters: params
  };
}
