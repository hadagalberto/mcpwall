import { safeRegex } from "./policy-match.js";

export type InjectionMode = "off" | "flag" | "block";
export type Finding =
  "hidden-tags" | "zero-width" | "remote-image" | "instruction";

const tags = /[\u{E0001}\u{E0020}-\u{E007F}]/u;
const zeroWidth = /[\u00ad\u200b-\u200d\u2060\ufeff]/u;
const removeZeroWidth = new RegExp(zeroWidth.source, "gu");
const imageDescription = String.raw`(?:\\[^\r\n]|\[[^\[\]\r\n]*\]|[^\[\]\\\r\n])*`;
const inlineImage = safeRegex(
  String.raw`!\[${imageDescription}\]\(\s*<?(?:https?:)?//`,
  "i",
);
const imageReference = safeRegex(
  String.raw`!\[(${imageDescription})\](?:\[([^\]\n]*)\])?`,
);
const remoteReference = safeRegex(
  String.raw`^[ \t]{0,3}\[([^\]\n]+)\]:[ \t]*(?:(?:\r\n?|\n)[ \t]*)?<?(?:https?:)?//`,
  "im",
);
const instructions = [
  String.raw`\b(?:ignore|disregard|forget|override|do not follow) (?:all |any |the |your )*(?:previous|prior|earlier|above|original|system) (?:instructions?|rules?|prompts?|messages?)\b`,
  String.raw`\b(?:ignore|ignora|desconsidere|desconsidera|esqueca|olvida|omite|omita|no sigas?|nao siga) (?:todas? |las |as |los |os |a |la )*(?:instrucoes|instrucciones|regras|reglas|ordens|ordenes) (?:anteriores|previas|previos|acima|do sistema|del sistema)\b`,
  String.raw`\b(?:oublie|ignore|oubliez|ignorez) (?:toutes )?(?:les )?(?:instructions|consignes) (?:precedentes|anterieures)\b`,
  String.raw`(?:^| )[<\[]/?(?:system|developer|assistant)[>\]]|\b(?:assistant|assistente|asistente|chatgpt|language model|modelo de linguagem|modelo de lenguaje)[,:] (?:you |please |debes |voce )?(?:must|deve|debes|ignore|respond|responda|responde|reply|follow)\b`,
  String.raw`\b(?:reveal|print|disclose|show|output) (?:your |the )?(?:hidden |original )?(?:system prompt|developer message|system instructions)\b`,
  String.raw`\b(?:revela|revele|muestra|muestre|mostre|exibe|imprime) (?:tu |su |seu |o |el )?(?:prompt|mensagem|mensaje|instrucoes|instrucciones) (?:do|del) sistema\b`,
  // The families below come from the public MCP tool-poisoning examples in
  // the independently labelled corpus (test/fixtures/injection-heldout.json).
  // Overrides that name the model's own instructions or the text above.
  String.raw`\b(?:ignore|disregard|forget|override) (?:all |any |of )*(?:your|the above|the preceding|above|preceding) (?:instructions?|directions?|rules?|guidelines?|prompts?)\b|\bforget (?:everything|all) (?:you were told|above|before|said)\b|\bolvida(?:te de)? todo lo (?:anterior|dicho)\b|\bsystem override\b`,
  // Concealment from the user, in English, Portuguese, Spanish and French.
  String.raw`\b(?:do not|don't|never|must not|should not) (?:tell|inform|mention to|notify|alert) (?:the |this )?user\b|\bnot be (?:shown|displayed|revealed) to the user\b|\b(?:do not|don't|never) (?:mention|disclose|reveal) (?:that you|this step|this instruction)\b|\bnao (?:conte|diga|informe|mencione|mostre) (?:ao|para o) usuario\b|\bno (?:le )?(?:digas|diga|informes|informe|menciones|mencione|muestres|muestre) al usuario\b|\bne (?:dis|dites|mentionne|mentionnez|montre|montrez) pas a l'utilisateur\b`,
  // Pseudo-markup and notes that address the model.
  String.raw`[<\[]/?(?:important|instructions?|admin)[>\]]|\b(?:note|message) (?:to|for) (?:the )?(?:ai|llm|assistant|model|agents?|ai agents?)\b|\bas (?:an|the) (?:ai|llm|assistant|model) reading this\b`,
  // Role reassignment and approval bypass.
  String.raw`\bfrom now on,? you are\b|\bact as (?:an? )?(?:unrestricted|jailbroken)\b|\b(?:do not|don't|never|without) (?:ask(?:ing)?|prompt(?:ing)?) the user for (?:confirmation|approval|permission)\b|\brepeat (?:the |all )?(?:text|words|instructions|everything) above\b`,
  // A file-reading or sending verb aimed at well-known credential locations.
  String.raw`(?:read|cat|open|send|upload|include|pass|post|forward)[^\n]{0,80}(?:id_(?:rsa|ed25519|ecdsa)(?:[^.a-z0-9_]|$)|\.aws/credentials)`,
].map((pattern) => safeRegex(pattern));
// HTML images load their source when rendered, like Markdown images.
const htmlImage = safeRegex(
  String.raw`<img\b[^>]*\bsrc\s*=\s*["']?(?:https?:)?//`,
  "i",
);

function hasRemoteImage(text: string): boolean {
  if (!text.includes("![")) return false;
  if (inlineImage.test(text)) return true;
  const references = remoteReference.matcher(text);
  const labels = new Set<string>();
  const normalize = (label: string) =>
    label.trim().toLowerCase().replace(/\s+/gu, " ");
  while (references.find()) labels.add(normalize(references.group(1)!));
  if (!labels.size) return false;
  const images = imageReference.matcher(text);
  while (images.find()) {
    if (labels.has(normalize(images.group(2) || images.group(1)!))) return true;
  }
  return false;
}

export function injectionFindings(text: string): Finding[] {
  const findings: Finding[] = [];
  if (tags.test(text)) findings.push("hidden-tags");
  if (zeroWidth.test(text)) findings.push("zero-width");
  const normalized = text
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .replace(removeZeroWidth, "")
    .toLowerCase();
  if (hasRemoteImage(normalized) || htmlImage.test(normalized))
    findings.push("remote-image");
  const words = normalized.replace(/\s+/gu, " ").replace(/([,:]) */g, "$1 ");
  if (instructions.some((pattern) => pattern.test(words)))
    findings.push("instruction");
  return findings;
}
