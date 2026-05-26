/**
 * `hyperframes auth refresh` — force-refresh the OAuth access_token
 * using the stored refresh_token.
 *
 * Mostly useful for testing the refresh path or for users on flaky
 * networks who want to pre-emptively refresh before a long render
 * job. Status's 401-retry path already does this automatically.
 */

import { defineCommand } from "citty";
import {
  isAuthError,
  readStore,
  refreshTokens,
  requireOAuthConfigured,
  writeStore,
  type Credentials,
} from "../../auth/index.js";
import { c } from "../../ui/colors.js";

export default defineCommand({
  meta: { name: "refresh", description: "Force-refresh the OAuth access token" },
  args: {},
  // fallow-ignore-next-line complexity
  async run() {
    requireOAuthConfigured();

    const { credentials, source } = await readStore();
    if (source === "absent" || !credentials.oauth?.refresh_token) {
      console.error(c.warn("No OAuth refresh token to use. Run `hyperframes auth login` first."));
      process.exit(1);
    }

    try {
      const tokens = await refreshTokens(credentials.oauth.refresh_token);
      // `refreshTokens` already persists via `oauth.ts:persistOAuth`,
      // but be defensive: surviving refresh_tokens that the server
      // rotated must end up on disk regardless.
      const merged: Credentials = { ...credentials, oauth: tokens };
      await writeStore(merged);
      console.log(c.success("✓ Refreshed OAuth access token."));
    } catch (err) {
      if (isAuthError(err) && err.code === "REFRESH_FAILED") {
        console.error(c.error(err.message));
        if (err.hint) console.error(c.dim(err.hint));
        process.exit(1);
      }
      throw err;
    }
  },
});
