import { createRequire } from "node:module";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const srcDir = resolve(rootDir, "src");
const distDir = resolve(rootDir, "dist");

function listFilesRecursive(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

describe("@paymos/supabase package metadata, portability, and dist exports", () => {
  it("declares clean package metadata, files whitelist, and zero runtime dependencies", () => {
    const pkg = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8")) as {
      name: string;
      version: string;
      license: string;
      author: string;
      files: string[];
      dependencies?: Record<string, string>;
    };

    expect(pkg.name).toBe("@paymos/supabase");
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(pkg.license).toBe("MIT");
    expect(pkg.author).toBe("Paymos Labs <support@paymos.io>");
    expect(pkg.files).toEqual(["dist", "supabase", "README.md", "LICENSE", "CHANGELOG.md"]);
    expect(pkg.dependencies).toBeUndefined();
  });

  it("contains zero Node-only imports in src/ for Supabase Edge (Deno) portability", () => {
    const srcFiles = listFilesRecursive(srcDir).filter((f) => f.endsWith(".ts"));
    expect(srcFiles.length).toBeGreaterThanOrEqual(6);

    const nodeImportRe = /\bfrom\s+["'](?:node:|fs|path|crypto|http|https|url|buffer|stream|util|os|child_process)["']/;
    for (const file of srcFiles) {
      const content = readFileSync(file, "utf8");
      expect(nodeImportRe.test(content), `Found Node-only import in ${file}`).toBe(false);
    }
  });

  it("emits zero .map files in dist/ and exports identical runtime APIs in both ESM and CJS", async () => {
    expect(statSync(distDir).isDirectory()).toBe(true);
    const distFiles = listFilesRecursive(distDir);
    const mapFiles = distFiles.filter((f) => f.endsWith(".map"));
    expect(mapFiles).toEqual([]);

    const esmUrl = pathToFileURL(resolve(distDir, "esm", "index.js")).href;
    const esmMod = (await import(esmUrl)) as Record<string, unknown>;

    const require = createRequire(import.meta.url);
    const cjsMod = require(resolve(distDir, "cjs", "index.js")) as Record<string, unknown>;

    const requiredExports = [
      "PAYMOS_API_BASE_URL",
      "PAYMOS_USER_AGENT",
      "PROBLEM_CONTENT_TYPE",
      "PROBLEM_TYPE_BASE",
      "PaymosEdgeClient",
      "PaymosError",
      "PaymosConfigurationError",
      "PaymosApiError",
      "SupabasePaymosStore",
      "createPaymosCheckoutHandler",
      "createPaymosWebhookHandler",
      "createProblemResponse",
      "redactSecrets",
      "signRequest",
      "verifyWebhookSignature",
      "buildCanonicalQuery",
    ];

    for (const name of requiredExports) {
      expect(esmMod[name], `ESM missing ${name}`).toBeDefined();
      expect(cjsMod[name], `CJS missing ${name}`).toBeDefined();
    }

    const pkg = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8")) as {
      version: string;
    };
    expect(esmMod.PAYMOS_USER_AGENT).toBe(`paymos-supabase/${pkg.version}`);
    expect(cjsMod.PAYMOS_USER_AGENT).toBe(`paymos-supabase/${pkg.version}`);
  });
});
