import { defineConfig } from "tsdown";

export default defineConfig({
  entry: {
    index: "src/index.ts",
    device: "src/device.ts",
    keeper: "src/keeper.ts",
    dpop: "src/dpop.ts",
    verify: "src/verify.ts",
    testing: "src/testing.ts",
  },
  format: "esm",
  platform: "neutral",
  target: "es2022",
  dts: true,
  sourcemap: false,
  clean: true,
});
