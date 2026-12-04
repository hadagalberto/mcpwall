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
].map((pattern) => safeRegex(pattern));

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
  if (hasRemoteImage(normalized)) findings.push("remote-image");
  const words = normalized.replace(/\s+/gu, " ").replace(/([,:]) */g, "$1 ");
  if (instructions.some((pattern) => pattern.test(words)))
    findings.push("instruction");
  return findings;
}
