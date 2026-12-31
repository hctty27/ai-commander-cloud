# Console interface conventions

The Vue console uses semantic tokens and common primitives, inspired by
Cloudflare Kumo's consistency and accessibility principles, not its React
package or visual branding.

- Preserve the five existing destinations: Devices, Shared spaces, Clients,
  Usage, Account. Desktop and mobile use separate shells and shared data.
- A page has one heading, only useful context, and a clear primary action.
  Secondary and dangerous actions must never look alike. Do not add a nested
  details screen or duplicate a tab's navigation action.
- Use the primitives in `frontend/src/console/styles/base.css` and
  `styles/tokens.css`: `.primary`, `.secondary`, `.ghost-danger`, `.icon-btn`,
  `.badge`, `.status`, `.panel`, `.page-heading`, `.mobile-page-head`,
  `.empty`, `.inline-note`, and `.toast`. Prefer design tokens over custom
  palette values, radii, box shadows, or size values.
- The shared `Icon.vue` renders decorative functional SVG icons on a
  24-unit viewBox with the same 1.8 stroke and round caps. Keep accessible text
  or labels on controls; do not substitute glyphs/emoji. Preserve operating
  system and authorized-client brand/identity indicators separately.
- Lists use bounded pages, named filters, and visible action triggers. Show
  selected filters and current navigation by both text/state and semantic
  color. Desktop tables collapse only when space requires it; mobile uses
  independent cards and touch-sized controls, not a horizontally scrolling table.
- Long user content must fit on all viewports. Modal content scrolls, with
  primary and cancel actions accessible; a destructive action requires
  explicit confirmation by the existing API flow. Busy/unknown/rejected work
  is described on its row; do not disable unrelated actions.
- Maintain light, dark and system modes, Chinese and English, visible keyboard
  focus, proper menu/check state, and at least 44px touch controls.
- Run the browser suite, especially `tests/dashboard_visual_consistency.py`,
  `dashboard_control_console.py`, and `dashboard_mobile.py`. Screenshots use
  synthetic accounts only. Run `npm run format:check` and `npm run build`
  under `frontend/` to regenerate the signed-web asset inputs.
