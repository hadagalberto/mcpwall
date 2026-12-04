import type { RE2JS } from "re2js";
import { safeRegex } from "./policy-match.js";

export interface RedactionRule {
  id: string;
  regex: RE2JS;
  group?: number;
  accept?: (text: string) => boolean;
}

interface Match {
  start: number;
  end: number;
  priority: number;
}

const secretField = String.raw`(?:password|passwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|token)`;
const tokenCharacters = String.raw`[A-Za-z0-9+/_=~.%#-]`;
const awsField = "aws_secret_access_key";
const awsSecret = /^[A-Za-z0-9+/]{40}$/;
const sensitiveField = safeRegex("^(?:" + secretField + ")$", "i");
const token = safeRegex("^" + tokenCharacters + "{20,}$");
const maxMatches = 16_384;

function highEntropy(text: string): boolean {
  const frequencies = new Map<string, number>();
  for (const char of text)
    frequencies.set(char, (frequencies.get(char) ?? 0) + 1);
  let entropy = 0;
  for (const count of frequencies.values()) {
    const fraction = count / text.length;
    entropy -= fraction * Math.log2(fraction);
  }
  return entropy >= 3.5;
}

export const builtinRules: readonly RedactionRule[] = [
  {
    id: "aws-access-key",
    regex: safeRegex(String.raw`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`),
  },
  {
    id: "aws-secret-key",
    regex: safeRegex(
      String.raw`\baws_secret_access_key["']?\s*[:=]\s*["']?([A-Za-z0-9+/]{40})(?:[^A-Za-z0-9+/]|$)`,
      "i",
    ),
    group: 1,
  },
  {
    id: "github-token",
    regex: safeRegex(
      String.raw`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})`,
    ),
  },
  {
    id: "anthropic-key",
    regex: safeRegex(String.raw`\bsk-ant-[A-Za-z0-9_-]{20,}`),
  },
  {
    id: "openai-key",
    regex: safeRegex(
      String.raw`\bsk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}`,
    ),
  },
  {
    id: "slack-token",
    regex: safeRegex(String.raw`\b(?:xox[aboprs]|xapp)-[A-Za-z0-9-]{12,}`),
  },
  {
    id: "jwt",
    regex: safeRegex(
      String.raw`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)?`,
    ),
  },
  {
    id: "pem-private-key",
    regex: safeRegex(
      String.raw`-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9]+ )?PRIVATE KEY-----`,
      "s",
    ),
  },
  {
    id: "high-entropy",
    regex: safeRegex(
      String.raw`\b` +
        secretField +
        String.raw`["']?\s*[:=]\s*["']?(` +
        tokenCharacters +
        "{20,})",
      "i",
    ),
    group: 1,
    accept: highEntropy,
  },
];

export class Redactor {
  private readonly rules: readonly RedactionRule[];

  constructor(
    private readonly builtins: boolean,
    rules: readonly RedactionRule[],
  ) {
    this.rules = builtins ? [...builtinRules, ...rules] : rules;
  }

  redact(text: string, field?: string): string {
    const matches: Match[] = [];
    for (const [priority, rule] of this.rules.entries()) {
      const matcher = rule.regex.matcher(text);
      while (matcher.find()) {
        const start = matcher.start(rule.group);
        const end = matcher.end(rule.group);
        if (
          start === end ||
          (rule.accept && !rule.accept(text.slice(start, end)))
        )
          continue;
        if (matches.length === maxMatches)
          throw new Error("Too many redactions");
        matches.push({ start, end, priority });
      }
    }
    if (this.builtins && field !== undefined) {
      const id =
        field.toLowerCase() === awsField && awsSecret.test(text)
          ? "aws-secret-key"
          : sensitiveField.test(field) && token.test(text) && highEntropy(text)
            ? "high-entropy"
            : undefined;
      if (id) {
        const priority = builtinRules.findIndex((rule) => rule.id === id);
        matches.push({ start: 0, end: text.length, priority });
      }
    }
    if (!matches.length) return text;
    matches.sort((a, b) => a.start - b.start);
    const parts: string[] = [];
    let cursor = 0;
    let match = matches[0]!;
    for (const next of matches.slice(1)) {
      if (next.start < match.end) {
        match.end = Math.max(match.end, next.end);
        match.priority = Math.min(match.priority, next.priority);
      } else {
        parts.push(
          text.slice(cursor, match.start),
          this.marker(match.priority),
        );
        cursor = match.end;
        match = next;
      }
    }
    parts.push(
      text.slice(cursor, match.start),
      this.marker(match.priority),
      text.slice(match.end),
    );
    return parts.join("");
  }

  private marker(priority: number): string {
    return "[REDACTED:" + this.rules[priority]!.id + "]";
  }
}
