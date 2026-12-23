// SPDX-License-Identifier: Apache-2.0
/*
 * Starts the dust background on the landing page. Loaded as a module from `<head>`, so it runs
 * once the document is parsed and the canvas exists. The pages are server-rendered and are
 * replaced whole on navigation, so nothing needs tearing down on leaving.
 *
 * Both themes draw the same pattern in grays. The dark theme is dark with lighter spots, the
 * light theme is its inverse: light with darker spots. Neither reaches black or white. The
 * first tone of each palette is the background and the last is the strongest. Switching theme,
 * by hand or with the system setting, mounts the background again with the other palette.
 */
import { mountVoidDust } from "./void-dust.js";

const LIGHT_PALETTE = ["#e8e8e8", "#e0e0e0", "#d4d4d4", "#c4c4c4"];
const DARK_PALETTE = ["#171717", "#1f1f1f", "#2b2b2b", "#3b3b3b"];

const canvas = document.querySelector("canvas[data-void-dust]");
const system = window.matchMedia("(prefers-color-scheme: dark)");

function isDark() {
  const chosen = document.documentElement.getAttribute("data-theme");
  return chosen ? chosen === "dark" : system.matches;
}

if (canvas) {
  let background = null;
  let shownDark = null;

  const show = () => {
    const dark = isDark();
    if (dark === shownDark) {
      return;
    }
    shownDark = dark;
    if (background) {
      background.destroy();
    }
    background = mountVoidDust(canvas, { palette: dark ? DARK_PALETTE : LIGHT_PALETTE });
  };

  show();
  system.addEventListener("change", show);
  new MutationObserver(show).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ["data-theme"],
  });
}
