// What the browser keeps for one person: for each thing they made its kind, id, revision, time
// and mark, and their unsettled requests. No response body is ever stored.

const PREFIX = "piglor.person.";

export const MARKS = {
  deleted: "deleted",
  revoked: "consent taken back",
  "not-found-or-unavailable": "not available",
};

// The storage key of a person, so that their id itself is not stored for the list.
export async function storageKey(person) {
  const bytes = new TextEncoder().encode(`piglor-web-client:${person}`);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return PREFIX + [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

// The storage keys of every person who has a list in this browser.
export function storedKeys(storage = localStorage) {
  return Array.from({ length: storage.length }, (_, index) => storage.key(index)).filter((key) =>
    key.startsWith(PREFIX),
  );
}

export function createStore(key, storage = localStorage) {
  return {
    read() {
      const text = storage.getItem(key);
      return text === null ? { things: [], unsettled: [] } : JSON.parse(text);
    },
    write(value) {
      storage.setItem(key, JSON.stringify(value));
    },
    forget() {
      storage.removeItem(key);
    },
  };
}

export function createThings({ store, changed, now = Date.now }) {
  const isThing = (thing, kind, id, revision) =>
    thing.kind === kind && thing.id === id && (revision === undefined || thing.revision === revision);

  function save(value) {
    store.write(value);
    changed();
  }

  return {
    all: () => store.read().things,
    of: (kind) => store.read().things.filter((thing) => thing.kind === kind),
    add(kind, id, revision = null) {
      const value = store.read();
      if (!value.things.some((thing) => isThing(thing, kind, id, revision))) {
        value.things.push({ kind, id, revision, madeAt: now(), mark: null });
        save(value);
      }
    },
    // Marks by the problem's code. Any other answer leaves the mark as it was.
    mark(kind, id, revision, code) {
      const value = store.read();
      const found = value.things.filter((thing) => isThing(thing, kind, id, revision));
      if (MARKS[code] && found.some((thing) => thing.mark !== code)) {
        found.forEach((thing) => {
          thing.mark = code;
        });
        save(value);
      }
    },
  };
}
