import express, { type Express } from "express";
import path from "node:path";

/** Only browser assets and allowlisted public media belong on static routes. The same output
 * directory also contains private server and monitoring bundles. */
export function serveProductionFrontend(app: Express, distDirectory: string): void {
  app.use("/assets", express.static(path.join(distDirectory, "assets"), {
    index: false,
    dotfiles: "deny",
    fallthrough: true,
  }));
  for (const filename of ["animated-ui.mp4", "animated-ui-poster.png"]) {
    app.get(`/${filename}`, (_req, res) => res.sendFile(path.join(distDirectory, filename)));
  }

  app.get("*", (req, res) => {
    let requestPath: string;
    try {
      requestPath = decodeURIComponent(req.path);
    } catch {
      return res.status(404).type("text/plain").send("Not found");
    }
    // Missing assets must not return the SPA, and no arbitrary output file may
    // be published through a future expansion of the build directory.
    if (requestPath.startsWith("/assets/") || requestPath === "/api" || requestPath.startsWith("/api/") || path.extname(requestPath)) {
      return res.status(404).type("text/plain").send("Not found");
    }
    return res.sendFile(path.join(distDirectory, "index.html"));
  });
}
