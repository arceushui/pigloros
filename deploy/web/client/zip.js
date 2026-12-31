// Packs files into a ZIP archive, each stored as it is, so that one download keeps the names and
// folders of its files.

const CRC = Uint32Array.from({ length: 256 }, (_, byte) => {
  let value = byte;
  for (let bit = 0; bit < 8; bit += 1) {
    value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
  }
  return value >>> 0;
});

function crc32(bytes) {
  let value = 0xffffffff;
  for (const byte of bytes) {
    value = CRC[(value ^ byte) & 0xff] ^ (value >>> 8);
  }
  return (value ^ 0xffffffff) >>> 0;
}

// Little-endian numbers of 2 or 4 bytes, one after the other.
function numbers(...fields) {
  const bytes = new Uint8Array(fields.reduce((size, [, width]) => size + width, 0));
  const view = new DataView(bytes.buffer);
  let at = 0;
  for (const [value, width] of fields) {
    if (width === 2) {
      view.setUint16(at, value, true);
    } else {
      view.setUint32(at, value, true);
    }
    at += width;
  }
  return bytes;
}

// `files` is a list of names, of ASCII letters, with their bytes.
export function zip(files) {
  const parts = [];
  const directory = [];
  let offset = 0;
  for (const [name, data] of files) {
    const encoded = new TextEncoder().encode(name);
    // Version 2.0, no flags, stored, dated 1 January 1980, checksum, both sizes, name, no extra.
    const about = [
      [20, 2], [0, 2], [0, 2], [0, 2], [0x21, 2], [crc32(data), 4],
      [data.length, 4], [data.length, 4], [encoded.length, 2], [0, 2],
    ];
    const header = numbers([0x04034b50, 4], ...about);
    parts.push(header, encoded, data);
    directory.push(
      numbers([0x02014b50, 4], [20, 2], ...about, [0, 2], [0, 2], [0, 2], [0, 4], [offset, 4]),
      encoded,
    );
    offset += header.length + encoded.length + data.length;
  }
  const size = directory.reduce((total, part) => total + part.length, 0);
  const end = numbers(
    [0x06054b50, 4], [0, 2], [0, 2], [files.length, 2], [files.length, 2], [size, 4], [offset, 4], [0, 2],
  );
  return new Blob([...parts, ...directory, end], { type: "application/zip" });
}
