// The seam of the world stage. A frame goes in and only two callbacks come out, so a later
// stage can replace the drawing without touching the rest of the client.
//
// A frame is { tick, maxTick, areas: [{ id, label, value }], links: [[from, to]] }, where a
// value is a number from -1 to 1, or null when there is none.

import { createStage } from "./stage-2d.js";

export function mount(element, { onSelectEntity, onProposeAction }) {
  return createStage(element, { onSelectEntity, onProposeAction });
}
