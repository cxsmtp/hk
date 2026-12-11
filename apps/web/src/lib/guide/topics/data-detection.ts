import type { GuideTopic } from "../types";

/**
 * app/services/detection/identifiers.py and structured.py (the detectors and their check digits),
 * app/services/detection/data_types.py (the table below, region by region, with the compliance packs each type counts
 * for), app/services/detection/edm_rows.py and app/api/routers/detection.py (exact data match), Settings → Exact data
 * match. tests/guide.test.mjs checks that each row matches data_types.py.
 */
export const dataDetection: GuideTopic = {
  slug: "data-detection",
  title: "Sensitive data types and exact data match",
  summary: "The national IDs, tax, health and bank numbers Hawk AI finds by region, how each is checked, and how to import your own customer records so that they are caught when someone pastes or uploads them.",
  sections: [
    {
      id: "data-types",
      title: "Data types by region",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI checks prompts, uploaded files and answers for these types, in the browser extension and again on the server. A number counts only when its check digit is right (a mistyped or made-up number is not reported), and types marked **with a context word** count only when a word such as \"Iqama\", \"NHS number\" or \"routing number\" is near: on their own they are ordinary numbers too often.",
        },
        {
          kind: "table",
          head: ["Region", "Data type", "How it is checked", "Compliance packs"],
          rows: [
            ["Global", "Payment card number", "Luhn and card network prefix", "PCI DSS"],
            ["Global", "IBAN", "ISO 13616 mod 97 and country length", "GDPR, SAMA CSF, GLBA"],
            ["Global", "Passport number", "MRZ check digits, or a passport label", "GDPR, DPDP, UAE PDPL, KSA PDPL, US state privacy"],
            ["Global", "Email address", "Address shape", "GDPR, DPDP, UAE PDPL, KSA PDPL"],
            ["Global", "Phone number", "International or national format", "GDPR, DPDP, UAE PDPL, KSA PDPL"],
            ["Global", "Date of birth", "A date after a birth label", "GDPR, HIPAA, DPDP"],
            ["Global", "Medical record number", "After 'MRN', 'patient ID' or 'medical record number'", "HIPAA, GDPR, DPDP"],
            ["Global", "Health plan member ID", "After 'member ID', 'subscriber ID' or 'health plan ID'", "HIPAA"],
            ["Global", "ICD-10 diagnosis code", "ICD-10 shape near 'diagnosis', 'ICD' or 'dx'", "HIPAA, GDPR"],
            ["UAE", "Emirates ID", "784 prefix, birth year and Luhn", "UAE PDPL"],
            ["Saudi Arabia", "Saudi national ID", "10 digits starting 1, Luhn; with a context word", "KSA PDPL, NCA ECC, SAMA CSF"],
            ["Saudi Arabia", "Saudi Iqama (resident ID)", "10 digits starting 2, Luhn; with a context word", "KSA PDPL, NCA ECC, SAMA CSF"],
            ["Kuwait", "Kuwait civil ID", "Birth date and mod-11 check digit; with a context word", "GCC data protection"],
            ["Qatar", "Qatar ID (QID)", "Century, year and nationality code; with a context word", "GCC data protection"],
            ["Bahrain", "Bahrain CPR", "Birth year and month; with a context word", "GCC data protection"],
            ["Oman", "Oman civil number", "7 to 9 digits; with a context word", "GCC data protection"],
            ["India", "Aadhaar number", "Verhoeff check digit; 4-4-4 groups, or a context word", "DPDP"],
            ["India", "India PAN", "Fixed layout with the holder-type letter", "DPDP"],
            ["Singapore", "Singapore NRIC / FIN", "Weighted mod-11 check letter", "SG PDPA"],
            ["Australia", "Australia tax file number", "Weighted mod 11; with a context word", "AU Privacy Act"],
            ["Australia", "Australia Medicare card number", "Weighted mod-10 check digit", "AU Privacy Act"],
            ["United States", "US social security number", "Allocation rules", "US state privacy, GLBA, HIPAA"],
            ["United States", "US ITIN", "9XX and the IRS group ranges", "US state privacy, GLBA"],
            ["United States", "US passport number", "9 digits, or a letter and 8 digits, after 'US passport'", "US state privacy"],
            ["United States", "ABA routing number", "3-7-1 weighted checksum and Federal Reserve prefix; with a context word", "GLBA, PCI DSS"],
            ["United States", "US National Provider Identifier", "Luhn with the 80840 prefix; with a context word", "HIPAA"],
            ["United States", "DEA registration number", "DEA checksum; with a context word", "HIPAA"],
            ["United States", "Medicare beneficiary identifier (MBI)", "CMS 11-character layout", "HIPAA"],
            ["Canada", "Canada social insurance number", "Luhn; with a context word", "PIPEDA"],
            ["Brazil", "Brazil CPF", "Two mod-11 check digits", "LGPD"],
            ["Brazil", "Brazil CNPJ (company)", "Two mod-11 check digits", "LGPD"],
            ["United Kingdom", "UK national insurance number", "Prefix and suffix rules", "UK GDPR"],
            ["United Kingdom", "UK NHS number", "Weighted mod-11 check digit; with a context word", "UK GDPR, HIPAA"],
            ["United Kingdom", "UK driving licence number", "DVLA layout (birth month and day)", "UK GDPR"],
            ["Spain", "Spain DNI / NIE", "Mod-23 check letter", "GDPR"],
            ["Italy", "Italy codice fiscale", "Odd/even tables, mod-26 check letter", "GDPR"],
            ["France", "France NIR (sécurité sociale)", "Mod-97 key", "GDPR"],
            ["Germany", "Germany Steuer-ID", "ISO 7064 MOD 11,10 and digit rule; with a context word", "GDPR"],
            ["Netherlands", "Netherlands BSN", "11-proof; with a context word", "GDPR"],
            ["Poland", "Poland PESEL", "Birth date and weighted check digit; with a context word", "GDPR"],
            ["Sweden", "Sweden personnummer", "Birth date and Luhn", "GDPR"],
            ["EU, UK, Gulf, India", "VAT / GST / TRN number", "Country shape and check where public (DE, IT, FR, BE, GSTIN); with a context word", "GDPR, KSA PDPL, DPDP"],
          ],
        },
        {
          kind: "p",
          text: "Each type counts for the packs beside it on [Settings → Compliance](/settings/compliance), and shows in the POV / value report under its category (an Aadhaar number under Aadhaar, an Iqama under Iqama). The policies treat them as sensitive data: Monitor records them, Mask replaces them, Block stops the prompt or upload.",
        },
        {
          kind: "note",
          tone: "info",
          text: "The extension checks the same rules on the computer, from the same test numbers as the server, so a number is masked before it leaves the browser. Bahrain, Oman and Qatar numbers have no public check digit: they are found only near a context word and from their date or nationality parts.",
        },
      ],
    },
    {
      id: "exact-data-match",
      title: "Exact data match: your own records",
      who: "Owners and admins import and delete; everyone who sees the policies sees the list",
      blocks: [
        {
          kind: "p",
          text: "Patterns find any Aadhaar number; exact data match finds **your** customers. Import a CSV of real records once, and a prompt or file that carries enough fields of one record is caught, however the fields are written (case, spaces and dashes do not matter).",
        },
        {
          kind: "steps",
          items: [
            "Export the records as a CSV whose first line names the columns: a customer number, name, email, phone, account or national ID.",
            "Open [Settings → Exact data match](/settings/data-match) and choose the file. It is read in the browser; only the columns you choose are sent.",
            "Tick the columns to match (up to 8), and choose the rule: **2 of the chosen fields from the same record** is the usual one, as a name alone is common but a name with its customer number is a record. One field on its own suits a column that is unique and long, such as an account number.",
            "Name the dataset and **Import**. The list shows its records, its columns and its rule. A match is reported as an exact data match and follows the policies like any other sensitive data.",
            "To replace the data, import the new file and **Delete** the old dataset. Both are in the audit log.",
          ],
        },
        {
          kind: "table",
          head: ["What is kept", "What is not"],
          rows: [
            ["A keyed digest (HMAC-SHA256) of each chosen cell, made with this server's `SECRET_KEY` and a random value of your organisation, with its record and column number", "The records themselves: the file is not stored, and the digests cannot be reversed without the server's key"],
            ["The dataset's name, column names, rule and counts, and who imported it", "Columns you did not choose: they never leave the browser"],
          ],
        },
        {
          kind: "list",
          items: [
            "Limits: 20 datasets, 100,000 records each, 400,000 cells in all; cells shorter than 4 characters are left out.",
            "Matching is done on the server, on the prompts and files it checks, including those the extension sends. The extension does not get a copy of the digests: even digests of customer data stay on the server.",
            "A server moved with another `SECRET_KEY` cannot match the old digests: import the files again.",
          ],
        },
      ],
    },
  ],
};
