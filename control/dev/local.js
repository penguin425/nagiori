// This module exists only in the development bundle. Even direct requests
// to the simulator's own loopback socket must arrive through our mTLS edge.
import worker from "../src/worker.js";
export { NetworkEvents } from "../src/ws.js";

export default {
  fetch(request, env, ctx) {
    if (!env.DEV_CAPABILITY || request.cf?.devCapability !== env.DEV_CAPABILITY) {
      return new Response(null, { status: 403 });
    }
    return worker.fetch(request, env, ctx);
  },
};
