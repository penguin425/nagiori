// Only used with wrangler.local.toml. Production never imports this file.
import { dispatch } from "../src/worker.js";
export { NetworkEvents } from "../src/ws.js";

export default {
  fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.protocol !== "http:" || url.hostname !== "127.0.0.1") {
      return new Response(null, { status: 403 });
    }
    return dispatch(request, env, ctx, request.headers.get("X-Test-Cert"),
      new Date(Date.now() + 300_000).toUTCString());
  },
};
