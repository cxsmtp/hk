import nextPlugin from "@next/eslint-plugin-next";
import typescriptPlugin from "@typescript-eslint/eslint-plugin";
import typescriptParser from "@typescript-eslint/parser";
import reactHooksPlugin from "eslint-plugin-react-hooks";

// Native flat config with the three plugins the console uses, installed directly
// (not through eslint-config-next, whose import, jsx-a11y and react plugins are not
// used here and do not yet support ESLint 10).
export default [
  {
    ignores: [
      "**/._*",
      ".next*/**",
      "node_modules/**",
      "coverage/**",
      "dist/**",
      "build/**",
      "next-env.d.ts",
    ],
  },
  {
    files: ["**/*.{js,mjs,cjs,jsx,ts,tsx}"],
    languageOptions: {
      parser: typescriptParser,
      parserOptions: {
        ecmaVersion: "latest",
        sourceType: "module",
        ecmaFeatures: { jsx: true },
      },
    },
    plugins: {
      "@next/next": nextPlugin,
      "@typescript-eslint": typescriptPlugin,
      "react-hooks": reactHooksPlugin,
    },
    rules: {
      ...nextPlugin.configs.recommended.rules,
      ...nextPlugin.configs["core-web-vitals"].rules,
      ...reactHooksPlugin.configs.recommended.rules,
      // eslint-plugin-react-hooks 7 adds rules written for the React Compiler, which this console does not use.
      // These three only flag patterns that are correct without the compiler: a state update in an effect, a
      // useMemo the compiler would keep differently, and reading the clock during render for "5 minutes ago".
      // The rest of its new rules (components created during render, variables changed after render) stay on.
      "react-hooks/set-state-in-effect": "off",
      "react-hooks/preserve-manual-memoization": "off",
      "react-hooks/purity": "off",
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "@typescript-eslint/no-explicit-any": "off",
      // Links go through src/components/link.tsx, which does not prefetch (every page renders per request).
      "no-restricted-imports": ["error", { paths: [{ name: "next/link", message: "Import Link from \"@/components/link\" (no prefetch)." }] }],
    },
  },
  {
    files: ["src/components/link.tsx"],
    rules: { "no-restricted-imports": "off" },
  },
];
