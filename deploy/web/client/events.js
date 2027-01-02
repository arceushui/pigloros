// The only module that reads what a committed Event carries, so that a change of the Event
// forms is made here alone.

export const AREAS = [
  { id: "area_a", label: "Area A" },
  { id: "area_b", label: "Area B" },
  { id: "area_c", label: "Area C" },
];

// Area B reacts to area A, and area C to area B.
const LINKS = [
  ["area_a", "area_b"],
  ["area_b", "area_c"],
];

export function eventRow(event) {
  return { seq: event.seq, type: event.event_type, entity: event.entity };
}

export function eventPayloadHex(event) {
  return typeof event?.payload_hex === "string" ? event.payload_hex : "";
}

// The simulated actions of a factual Timeline. Each is one Tick of it.
export function actionRows(events) {
  return events.filter((event) => event.event_type === "world.action.v1").map(eventRow);
}

// The area values of a Fork, one entry for each of its Ticks in order. An Event holds no Tick
// number: the n-th Event of an area after the cut is the Fork's n-th Tick.
export function forkTicks(events, cutSeq) {
  const ticks = [];
  const seen = new Map();
  for (const event of events) {
    const area = AREAS.find((each) => event.event_type === `society.signal.${each.id}`);
    if (area === undefined || event.seq <= cutSeq) {
      continue;
    }
    const tick = seen.get(area.id) ?? 0;
    seen.set(area.id, tick + 1);
    ticks[tick] ??= {};
    const value = event.payload?.value;
    ticks[tick][area.id] = typeof value === "number" ? value : null;
  }
  return ticks;
}

// Only a Fork commits area Events, so a frame without `values` has none.
export function worldFrame(tick, maxTick, values = {}) {
  return {
    tick,
    maxTick,
    areas: AREAS.map((area) => ({ ...area, value: values[area.id] ?? null })),
    links: LINKS,
  };
}
