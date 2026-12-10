// Writes the placeholder packages that hold the unscoped npm names (published by mistake on 2026-11-25, unpublished on
// 2026-11-26). Without them anyone could publish malware under a name people type by habit. Each placeholder fails on
// import with the scoped name to use instead. Run: node tools/npm-placeholders/make.mjs, then see README.md.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const VERSION = "0.1.2"; // 0.0.0-stage, 0.1.0 and 0.1.1 were used before and can't be published again

for (const name of ["licenserail", "licenserail-embedded", "licenserail-youtrack"]) {
  const scoped = `@codeo-engineering/${name}`;
  const message = `"${name}" is not the LicenseRail package. Install ${scoped} instead: npm install ${scoped}`;
  const dir = join(here, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({
    name,
    version: VERSION,
    description: `Placeholder. The LicenseRail package is ${scoped}.`,
    license: "MIT",
    author: "Codeo Mühendislik ve Bilişim Teknolojileri Sanayi Ticaret Limited Şirketi",
    homepage: "https://licenserail.com",
    repository: { type: "git", url: "git+https://github.com/codeo-engineering/licenserail-sdks.git", directory: "tools/npm-placeholders" },
    main: "index.js",
    files: ["index.js"],
  }, null, 2) + "\n");
  writeFileSync(join(dir, "index.js"), `throw new Error(${JSON.stringify(message)});\n`);
  writeFileSync(join(dir, "README.md"), `# ${name}\n\nThis name is held by Codeo, the developer of LicenseRail, so nobody else can publish under it. It contains no code.\n\nThe LicenseRail package is [\`${scoped}\`](https://www.npmjs.com/package/${scoped}):\n\n\`\`\`\nnpm install ${scoped}\n\`\`\`\n`);
}
console.log("written");
