// The seam of the world stage. A frame goes in and only two callbacks come out, so a later
// stage can replace the drawing without touching the rest of the client.
//
// A frame is { tick, maxTick, areas: [{ id, label, value }], links: [[from, to]] }, where a
// value is a number, or null when there is none. A bar is full at -1 and at 1. A host that has
// nothing to propose from leaves `onProposeAction` out.
//
// A stage that replaces this one says "simulated" itself, in what it draws and in what a screen
// reader is told: the frame carries no such words. It returns `show(frame)` and `unmount()`,
// which releases everything it took and leaves `element` empty.

import { createStage } from "./stage-2d.js";

export function mount(element, { onSelectEntity, onProposeAction }) {
  return createStage(element, { onSelectEntity, onProposeAction });
}
