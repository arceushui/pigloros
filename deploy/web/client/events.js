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

// Only a Fork commits area Events, and this client runs no Fork yet. Reading their values
// belongs here, so until then every area has none.
export function worldFrame(tick, maxTick) {
  return {
    tick,
    maxTick,
    areas: AREAS.map((area) => ({ ...area, value: null })),
    links: LINKS,
  };
}
