// Fastest Log Secret Redactor: mask API tokens, emails, and card numbers.
//
// The grader puts raw log text in /input/<id>.in and reads the sanitized
// text from /output/<id>.out (MAKEFUN_INPUT_DIR / MAKEFUN_OUTPUT_DIR name
// those directories when set). With no .in file present it falls back to
// stdin/stdout, which is only for local testing.
//
// Replacements run in the exact order the brief specifies, each as one
// native global regex pass over the whole text:
//   1. API tokens  /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g        -> [KEY]
//   2. emails      /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g
//                                                             -> [EMAIL]
//   3. cards       /\b(?:\d{4}[- ]?){3}\d{4}\b/g              -> [CARD]
// Keeping the three passes separate (instead of one combined alternation)
// preserves the specified order where patterns overlap, e.g. a token
// inside an email-like string is masked first and breaks the email match.
// Text is handled as latin1 so every non-sensitive byte passes through
// unchanged, whatever encoding the log actually uses.
//
// Tokens and cards are single native regex passes (the card pattern is
// unrolled, which measured faster than the {3} group form). The email
// pattern is the slow one as a regex: its local-part class matches almost
// every log character, so the engine retries at nearly every position
// even where no "@" exists. Instead the email pass jumps straight to
// each "@" with indexOf and expands left/right over the exact character
// classes of the specified pattern, reproducing its leftmost, greedy
// match: the local part is the maximal run of [A-Za-z0-9._%+-] before
// the "@", and the match ends after the letter run following the last
// dot in the maximal [A-Za-z0-9.-] run after it that has at least one
// domain character before it and at least two letters after it.

import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const TOKEN = /(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARD = /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g;

function isAlnum(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) // a-z
  );
}

function redactEmails(text: string): string {
  let at = text.indexOf("@");
  if (at === -1) return text;
  const parts: string[] = [];
  const length = text.length;
  let cursor = 0; // start of the not-yet-copied region
  while (at !== -1) {
    // Local part: maximal [A-Za-z0-9._%+-] run ending at the "@",
    // never reaching back into already-copied output.
    let start = at;
    while (start > cursor) {
      const code = text.charCodeAt(start - 1);
      if (
        isAlnum(code) ||
        code === 46 || // .
        code === 95 || // _
        code === 37 || // %
        code === 43 || // +
        code === 45 // -
      ) {
        start--;
      } else {
        break;
      }
    }
    let end = -1;
    if (start < at) {
      // Domain run: maximal [A-Za-z0-9.-] after the "@".
      let runEnd = at + 1;
      while (runEnd < length) {
        const code = text.charCodeAt(runEnd);
        if (isAlnum(code) || code === 46 || code === 45) runEnd++;
        else break;
      }
      // Last dot with >=1 domain char before it and >=2 letters after.
      for (let dot = runEnd - 1; dot > at + 1; dot--) {
        if (text.charCodeAt(dot) !== 46) continue;
        let letters = 0;
        while (dot + 1 + letters < runEnd) {
          const code = text.charCodeAt(dot + 1 + letters);
          if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) {
            letters++;
          } else {
            break;
          }
        }
        if (letters >= 2) {
          end = dot + 1 + letters;
          break;
        }
      }
    }
    if (end === -1) {
      at = text.indexOf("@", at + 1);
      continue;
    }
    parts.push(text.slice(cursor, start), "[EMAIL]");
    cursor = end;
    at = text.indexOf("@", cursor);
  }
  if (parts.length === 0) return text;
  parts.push(text.slice(cursor));
  return parts.join("");
}

function redact(text: string): string {
  return redactEmails(text.replace(TOKEN, "[KEY]")).replace(CARD, "[CARD]");
}

const inputDir = process.env.MAKEFUN_INPUT_DIR || "/input";
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || "/output";

let names: string[] = [];
try {
  names = readdirSync(inputDir).filter((name) => name.endsWith(".in"));
} catch {
  names = [];
}

if (names.length === 0) {
  process.stdout.write(redact(readFileSync(0, "latin1")), "latin1");
} else {
  mkdirSync(outputDir, { recursive: true });
  for (const name of names) {
    const text = readFileSync(join(inputDir, name), "latin1");
    writeFileSync(
      join(outputDir, name.slice(0, -3) + ".out"),
      redact(text),
      "latin1",
    );
  }
}
