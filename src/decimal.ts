function decimalParts(source: string): { digits: string; power: number } {
  const [coefficient = "", exponent = "0"] = source.toLowerCase().split("e");
  const [whole = "", fraction = ""] = coefficient.replace("-", "").split(".");
  const digits = (whole + fraction).replace(/^0+/, "");
  if (!digits) return { digits: "0", power: 0 };
  let end = digits.length;
  while (digits[end - 1] === "0") end--;
  return {
    digits: (coefficient.startsWith("-") ? "-" : "") + digits.slice(0, end),
    power: Number(exponent) - fraction.length + digits.length - end,
  };
}

export function sameDecimal(source: string, value: number): boolean {
  const original = decimalParts(source);
  const parsed = decimalParts(String(value));
  return original.digits === parsed.digits && original.power === parsed.power;
}

export function decimalMultiple(divisor: number, value: number): boolean {
  // Bring the two canonical decimal spellings to the same scale before
  // testing divisibility, without a floating-point quotient or epsilon.
  const multiple = decimalParts(String(value));
  const unit = decimalParts(String(divisor));
  const scale = Math.min(multiple.power, unit.power);
  const numerator =
    BigInt(multiple.digits) * 10n ** BigInt(multiple.power - scale);
  const denominator = BigInt(unit.digits) * 10n ** BigInt(unit.power - scale);
  return numerator % denominator === 0n;
}
