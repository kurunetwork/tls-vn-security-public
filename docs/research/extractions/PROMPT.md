# Prompt trích yêu cầu độc lập (dùng chung cho mọi agent)

Gửi nguyên văn cho Codex, Antigravity và OpenCode ngày 03/12/2026. Claude trích theo
cùng prompt. Các agent chạy chỉ đọc và chỉ được cấp thư mục chứa nguồn gốc.

---

You are extracting requirements from two primary standards for an academic project.
Work ONLY from these files (read the .txt; open the .pdf only to confirm a page number):

- NIST SP 800-52 Rev.2 (August 2019): nist-sp800-52r2.txt / nist-sp800-52r2.pdf
- BSI TR-02102-2, version 2026-01: bsi-tr02102-2.txt / bsi-tr02102-2.pdf

Do NOT read any other file in any repository, any existing rule pack, JSON, spec or
code, and do NOT use your memory of these standards as a source. If the text does not
say it, do not include it. This is a blind, independent extraction; other reviewers
are doing the same task separately.

Scope: requirements and recommendations that concern a TLS SERVER's configuration
or its server certificate (protocol versions, cipher suites, key exchange groups,
signature algorithms, certificates and key sizes, extensions, renegotiation,
compression, session resumption, 0-RTT, OCSP stapling, fallbacks/exceptions, and dates
or transition periods). Skip client-only, PSK-only and FIPS-module requirements, but
list each skipped topic once in a final "skipped" section.

Output: one JSON object per line (JSONL), no prose before it, with exactly these keys:

- "std": "NIST" or "BSI"
- "section": section number as printed (e.g. "3.3.1.1")
- "page": page label as printed in the document
- "quote": verbatim text, at most 30 words, that carries the requirement
- "level": the normative strength exactly as the text expresses it
  (e.g. SHALL, SHALL NOT, SHOULD, SHOULD NOT, MAY, "recommended", "not recommended",
  "may be used until YYYY")
- "applies_to": who/what the text says it applies to (e.g. "government-only servers",
  "citizen or business-facing", "all TLS 1.2 servers", "if CBC is used")
- "valid_until": end date of the recommendation if the text gives one, else null
- "topic": short label (e.g. "protocol version", "cipher suite", "certificate key size")
- "observable": "yes", "partial" or "no" — can an external scanner that only connects
  to the server (no admin access) decide this?
- "evidence": what an external scan must record to decide it (e.g. "negotiated cipher
  in an exact TLS 1.2 handshake offering only that suite")
- "notes": ambiguities, conditions, or conflicts you noticed; "" if none

After the JSONL, print a line "### skipped" and the skipped topics, then a line
"### doubts" listing places where the text was unclear or where you were unsure of the
page/section. Do not summarise; do not add requirements that are not in the text.
