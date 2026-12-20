export default {
  worker: {
    name: "citadel-browser-site",
    triggers: [{ type: "fetch", pattern: "citadelbrowser.com/*", zone: "citadelbrowser.com" }],
    compatibilityDate: "2026-12-01",
    assets: { notFoundHandling: "none" },
  },
};
