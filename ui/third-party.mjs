import fs from "node:fs";
import path from "node:path";

// Resolve the package owning each rendered module. An es/ directory may carry
// a package.json defining only its module type, so continue to the named root.
export function thirdPartyNotices() {
  return {
    name: "halocta-third-party-notices",
    generateBundle(_, bundle) {
      const packages = new Map();
      const roots = new Map();
      const include = (module, asset) => {
        const id = module.replaceAll("\0", "").split("?")[0];
        if (!id.includes("/node_modules/")) return;
        let dir = path.dirname(id);
        while (dir.includes("/node_modules/")) {
          const file = path.join(dir, "package.json");
          if (fs.existsSync(file)) {
            const pkg = JSON.parse(fs.readFileSync(file, "utf8"));
            if (pkg.name && pkg.version) {
              const key = pkg.name + "@" + pkg.version;
              if (!packages.has(key)) {
                const texts = fs.readdirSync(dir, {withFileTypes: true}).filter(
                  entry => entry.isFile() && /^(licen[cs]e|copying|notice|copyright)([.-].*)?$/i.test(entry.name)
                ).map(entry => entry.name).sort();
                for (const name of texts) this.emitFile({
                  type: "asset", fileName: "third-party/" + key + "/" + name,
                  source: fs.readFileSync(path.join(dir, name)),
                });
                if (!texts.length && key === "@ant-design/icons-svg@4.6.0") {
                  const license = "Ant-Design-icons-svg-4.6.0-LICENSE";
                  this.emitFile({type: "asset", fileName: "third-party/" + key + "/LICENSE",
                    source: fs.readFileSync(path.resolve("../deploy/release/upstream", license))});
                  texts.push("LICENSE");
                }
                packages.set(key, {name: pkg.name, version: pkg.version, license: pkg.license || "REVIEW",
                  source: "https://www.npmjs.com/package/" + pkg.name + "/v/" + pkg.version,
                  modification: "compiled from installed npm package", assets: new Set(), texts});
              }
              roots.set(id, key);
              packages.get(key).assets.add(asset);
              return;
            }
          }
          dir = path.dirname(dir);
        }
      };
      for (const chunk of Object.values(bundle)) {
        if (chunk.type !== "chunk") continue;
        for (const [id, module] of Object.entries(chunk.modules)) {
          if (!module.renderedLength) continue;
          if (roots.has(id)) packages.get(roots.get(id)).assets.add(chunk.fileName);
          else include(id, chunk.fileName);
        }
      }
      for (const [name, asset] of [["vite", "bundler helpers"], ["tailwindcss", "generated CSS"]]) {
        include(path.resolve("node_modules", name, "package.json"), asset);
      }
      const fonts = [
        {name: "DM Sans", version: "4.004", asset: "dm-sans-", licenseFile: "DM-OFL.txt", source: "https://github.com/googlefonts/dm-fonts", modification: "Latin WOFF2 subset"},
        {name: "Noto Sans SC", version: "2.004", asset: "console-han-", licenseFile: "Noto-OFL.txt", source: "https://github.com/notofonts/noto-cjk", modification: "WOFF2 subset of console interface characters"},
      ];
      for (const {name, version, asset, licenseFile, source, modification} of fonts) {
        const key = name + "@" + version;
        const assets = new Set(Object.keys(bundle).filter(file => file.startsWith("assets/" + asset)));
        if (!assets.size) continue;
        this.emitFile({type: "asset", fileName: "third-party/" + key + "/OFL.txt",
          source: fs.readFileSync(path.resolve("src/assets/fonts", licenseFile))});
        packages.set(key, {name, version, source, modification, license: "OFL-1.1", texts: ["OFL.txt"], assets});
      }
      const entries = [...packages.values()].sort((a,b) => a.name.localeCompare(b.name))
        .map(pkg => ({...pkg, assets: [...pkg.assets].sort()}));
      this.emitFile({type: "asset", fileName: "third-party/index.json", source: JSON.stringify(entries, null, 2)});
    },
  };
}
