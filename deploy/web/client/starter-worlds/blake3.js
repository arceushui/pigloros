// Pure-JavaScript BLAKE3 unkeyed 32-byte hash for offline client-side template digest verification.

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;
const BLOCK_LEN = 64;
const CHUNK_LEN = 1024;

function rotr(value, bits) {
  return (value >>> bits) | (value << (32 - bits));
}

function g(state, a, b, c, d, mx, my) {
  state[a] = (state[a] + state[b] + mx) >>> 0;
  state[d] = rotr(state[d] ^ state[a], 16) >>> 0;
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr(state[b] ^ state[c], 12) >>> 0;
  state[a] = (state[a] + state[b] + my) >>> 0;
  state[d] = rotr(state[d] ^ state[a], 8) >>> 0;
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr(state[b] ^ state[c], 7) >>> 0;
}

function round(state, m) {
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
}

function compress(cv, blockWords, counter, blockLen, flags) {
  const state = new Uint32Array(16);
  state.set(cv, 0);
  state[8] = IV[0];
  state[9] = IV[1];
  state[10] = IV[2];
  state[11] = IV[3];
  state[12] = counter >>> 0;
  state[13] = Math.floor(counter / 0x100000000) >>> 0;
  state[14] = blockLen >>> 0;
  state[15] = flags >>> 0;

  let m = Uint32Array.from(blockWords);
  for (let index = 0; index < 7; index += 1) {
    round(state, m);
    if (index < 6) {
      const next = new Uint32Array(16);
      for (let slot = 0; slot < 16; slot += 1) {
        next[slot] = m[MSG_PERMUTATION[slot]];
      }
      m = next;
    }
  }
  for (let index = 0; index < 8; index += 1) {
    state[index] = (state[index] ^ state[index + 8]) >>> 0;
    state[index + 8] = (state[index + 8] ^ cv[index]) >>> 0;
  }
  return state;
}

function readBlockWords(bytes, offset, length) {
  const padded = new Uint8Array(BLOCK_LEN);
  padded.set(bytes.subarray(offset, offset + length), 0);
  const view = new DataView(padded.buffer);
  const words = new Uint32Array(16);
  for (let index = 0; index < 16; index += 1) {
    words[index] = view.getUint32(index * 4, true);
  }
  return words;
}

function chunkOutput(bytes, start, end, counter) {
  let cv = Uint32Array.from(IV);
  const total = end - start;
  const blockCount = Math.max(1, Math.ceil(total / BLOCK_LEN));
  for (let blockIndex = 0; blockIndex < blockCount - 1; blockIndex += 1) {
    const offset = start + blockIndex * BLOCK_LEN;
    const words = readBlockWords(bytes, offset, BLOCK_LEN);
    const flags = blockIndex === 0 ? CHUNK_START : 0;
    cv = compress(cv, words, counter, BLOCK_LEN, flags).subarray(0, 8);
  }
  const lastBlock = blockCount - 1;
  const offset = start + lastBlock * BLOCK_LEN;
  const length = Math.min(BLOCK_LEN, Math.max(0, end - offset));
  const flags = (lastBlock === 0 ? CHUNK_START : 0) | CHUNK_END;
  return { cv, words: readBlockWords(bytes, offset, length), counter, blockLen: length, flags };
}

function parentOutput(left, right) {
  const words = new Uint32Array(16);
  words.set(left, 0);
  words.set(right, 8);
  return { cv: Uint32Array.from(IV), words, counter: 0, blockLen: BLOCK_LEN, flags: PARENT };
}

function chainingValue(output) {
  return compress(
    output.cv,
    output.words,
    output.counter,
    output.blockLen,
    output.flags,
  ).subarray(0, 8);
}

// Compute the 32-byte unkeyed BLAKE3 digest of `input` (Uint8Array or ArrayBuffer).
export function blake3(input) {
  let bytes;
  if (input instanceof Uint8Array) {
    bytes = input;
  } else if (input instanceof ArrayBuffer) {
    bytes = new Uint8Array(input);
  } else {
    throw new TypeError("blake3 input must be a Uint8Array or ArrayBuffer");
  }
  const chunkCount = Math.max(1, Math.ceil(bytes.length / CHUNK_LEN));
  const stack = [];
  for (let counter = 0; counter < chunkCount - 1; counter += 1) {
    let cv = chainingValue(
      chunkOutput(bytes, counter * CHUNK_LEN, (counter + 1) * CHUNK_LEN, counter),
    );
    let total = counter + 1;
    while ((total & 1) === 0) {
      cv = chainingValue(parentOutput(stack.pop(), cv));
      total >>>= 1;
    }
    stack.push(cv);
  }
  const lastIndex = chunkCount - 1;
  let output = chunkOutput(bytes, lastIndex * CHUNK_LEN, bytes.length, lastIndex);
  while (stack.length > 0) {
    output = parentOutput(stack.pop(), chainingValue(output));
  }
  const words = compress(
    output.cv,
    output.words,
    output.counter,
    output.blockLen,
    output.flags | ROOT,
  );
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let index = 0; index < 8; index += 1) {
    view.setUint32(index * 4, words[index], true);
  }
  return out;
}

// Compute the lowercase 64-character hex BLAKE3 digest of `input`.
export function blake3Hex(input) {
  const digest = blake3(input);
  let hex = "";
  for (const byte of digest) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}
