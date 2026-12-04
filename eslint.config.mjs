import { defineConfig, globalIgnores } from "eslint/config";
import tseslint from "typescript-eslint";

export default defineConfig(
  globalIgnores(["dist", "coverage", ".npm-cache", ".tmp"]),
  tseslint.configs.recommended,
);
