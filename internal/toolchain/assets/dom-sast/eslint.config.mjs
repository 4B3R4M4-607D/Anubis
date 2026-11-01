import noUnsanitized from "eslint-plugin-no-unsanitized";

export default [{
  files: ["**/*.js"],
  languageOptions: {
    ecmaVersion: "latest",
    sourceType: "module",
    parserOptions: { ecmaFeatures: { jsx: true } },
  },
  plugins: { "no-unsanitized": noUnsanitized },
  rules: {
    "no-unsanitized/property": "warn",
    "no-unsanitized/method": "warn",
  },
}];
