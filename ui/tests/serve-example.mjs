// Build the example-data UI, then serve the static bundle for Playwright.
//
// Starting a static server only after `dx build` finishes avoids the dev
// server's "app is being rebuilt" page: the tests never run against a stale
// wasm bundle. `dx` comes from PATH (Nix) or from DX_BIN (the local wrapper).
import { spawnSync } from "node:child_process";
import { copyFileSync, createReadStream, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";

const dx = process.env.DX_BIN || "dx";
const port = Number(process.env.PORT ?? 8082);
const host = process.env.HOST ?? "127.0.0.1";

const targetDir = process.env.CARGO_TARGET_DIR
  ? path.resolve(process.env.CARGO_TARGET_DIR)
  : path.resolve("..", "target");
const candidates = [
  path.join(targetDir, "dx", "fora-ui", "debug", "web", "public"),
  path.join(targetDir, "dx", "fora-ui", "release", "web", "public"),
];
const existingBundle = candidates.find((candidate) =>
  existsSync(path.join(candidate, "index.html")),
);
if (process.env.SKIP_DX_BUILD === "1") {
  if (!existingBundle) {
    console.error(
      `SKIP_DX_BUILD=1 was set, but no prebuilt bundle was found under ${targetDir}. Run \`dx build --package fora-ui --features example-data,no-sync\` first or unset SKIP_DX_BUILD.`,
    );
    process.exit(1);
  }
  console.log(`SKIP_DX_BUILD=1: reusing existing bundle at ${existingBundle}`);
} else {
  // A clean checkout has no generated styles.css, or tailwind.css may be newer.
  // CI downloads the stylesheet from the Rust job and skips npm if styles.css
  // is already up to date.
  const stylesCss = path.resolve("assets", "styles.css");
  const tailwindCss = path.resolve("assets", "tailwind.css");
  const cssNeedsBuild =
    !existsSync(stylesCss) ||
    (existsSync(tailwindCss) &&
      statSync(tailwindCss).mtimeMs > statSync(stylesCss).mtimeMs);
  if (cssNeedsBuild) {
    console.log("Building Tailwind CSS...");
    const npmOptions = {
      stdio: "inherit",
      shell: process.platform === "win32",
    };
    if (!existsSync(path.resolve("node_modules"))) {
      let installStep = spawnSync(
        "npm",
        ["install", "--no-audit", "--no-fund"],
        npmOptions,
      );
      if (installStep.error) {
        console.error(`Could not run npm install: ${installStep.error.message}`);
        process.exit(1);
      }
      if (installStep.status !== 0) {
        process.exit(installStep.status ?? 1);
      }
    }
    const step = spawnSync("npm", ["run", "build:css"], npmOptions);
    if (step.error) {
      console.error(`Could not run npm run build:css: ${step.error.message}`);
      process.exit(1);
    }
    if (step.status !== 0) {
      process.exit(step.status ?? 1);
    }
  }
  if (existsSync(stylesCss)) {
    copyFileSync(stylesCss, path.resolve("public", "styles.css"));
  }
  const logoSvg = path.resolve("assets", "fora_logo.svg");
  if (existsSync(logoSvg)) {
    copyFileSync(logoSvg, path.resolve("public", "fora_logo.svg"));
  }

  // The UI fetches contract and delegate WASMs from ui/public/contracts/.
  // CI downloads the contract bundle there from the `wasms` job; locally, build
  // them on demand if any are missing.
  const requiredWasms = [
    "fora_contract.wasm",
    "fora_blob.wasm",
    "fora_dm_contract.wasm",
    "fora_dm_inbox_contract.wasm",
    "fora_topic_contract.wasm",
    "fora_section_contract.wasm",
    "fora_activity_contract.wasm",
    "fora_moderation_contract.wasm",
    "fora_profile_contract.wasm",
    "fora_member_contract.wasm",
    "fora_secret_contract.wasm",
    "fora_directory_contract.wasm",
    "fora_vault_contract.wasm",
    "fora_delegate.wasm",
    "fora_dm_delegate.wasm",
  ].map((name) => path.resolve("public", "contracts", name));
  if (requiredWasms.some((file) => !existsSync(file))) {
    console.log("Building contract and delegate WASMs...");
    const step = spawnSync(
      "cargo",
      [
        "run",
        "--locked",
        "--quiet",
        "--manifest-path",
        "tools/wasm-tool/Cargo.toml",
        "--",
        "sync",
      ],
      { cwd: path.resolve(".."), stdio: "inherit" },
    );
    if (step.error) {
      console.error(`Could not run cargo: ${step.error.message}`);
      process.exit(1);
    }
    if (step.status !== 0) {
      process.exit(step.status ?? 1);
    }
  }
  if (existsSync(stylesCss)) {
    copyFileSync(stylesCss, path.resolve("public", "styles.css"));
  }
  const logoSvg = path.resolve("assets", "fora_logo.svg");
  if (existsSync(logoSvg)) {
    copyFileSync(logoSvg, path.resolve("public", "fora_logo.svg"));
  }

  const build = spawnSync(
    dx,
    ["build", "--package", "fora-ui", "--features", "example-data,no-sync"],
    { stdio: "inherit" },
  );
  if (build.error) {
    console.error(`Could not run ${dx}: ${build.error.message}`);
    process.exit(1);
  }
  if (build.status !== 0) {
    process.exit(build.status ?? 1);
  }
}

const root = path.resolve(
  candidates.find((candidate) => existsSync(path.join(candidate, "index.html"))) ??
    "",
);
if (!root || !existsSync(path.join(root, "index.html"))) {
  console.error(
    `Could not find ${path.join(targetDir, "dx", "fora-ui", "*", "web", "public", "index.html")} after dx build.`,
  );
  process.exit(1);
}

const types = new Map([
  [".html", "text/html; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".mjs", "text/javascript; charset=utf-8"],
  [".wasm", "application/wasm"],
  [".css", "text/css; charset=utf-8"],
  [".json", "application/json"],
  [".svg", "image/svg+xml"],
  [".png", "image/png"],
  [".jpg", "image/jpeg"],
  [".jpeg", "image/jpeg"],
  [".gif", "image/gif"],
  [".webp", "image/webp"],
  [".ico", "image/x-icon"],
  [".woff", "font/woff"],
  [".woff2", "font/woff2"],
  [".ttf", "font/ttf"],
  [".map", "application/json"],
]);

function resolvePath(url) {
  let pathname;
  try {
    pathname = decodeURIComponent(new URL(url, "http://localhost").pathname);
  } catch {
    return path.join(root, "index.html");
  }
  const normalized = path.normalize(pathname).replace(/^(\.\.[/\\])+/, "");
  let file = path.resolve(root, normalized.replace(/^[/\\]+/, ""));
  // Keep the static server inside the bundle.
  if (file !== root && !file.startsWith(root + path.sep)) {
    file = path.join(root, "index.html");
  }
  if (existsSync(file) && statSync(file).isFile()) {
    return file;
  }
  // Hash routing only needs index.html, but direct routes get the SPA too.
  return path.join(root, "index.html");
}

const server = createServer((req, res) => {
  const file = resolvePath(req.url ?? "/");
  const type = types.get(path.extname(file).toLowerCase()) ?? "application/octet-stream";
  res.writeHead(200, {
    "Content-Type": type,
    "Cache-Control": "no-store",
  });
  if (req.method === "HEAD") {
    res.end();
    return;
  }
  createReadStream(file).pipe(res);
});

server.listen(port, host, () => {
  console.log(`Serving ${root} on http://${host}:${port}/`);
});

function stop() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2_000).unref();
}
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
