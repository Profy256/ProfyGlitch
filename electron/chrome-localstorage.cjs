// Profy Glitch — Reads localStorage out of a Chromium browser's profile.
//
// Why this exists: not every provider keeps its login in a cookie. DeepSeek
// authenticates with a bearer token held in localStorage['userToken'], so the
// cookie importer — however correct — can never produce a signed-in DeepSeek
// session. Google's embedded-browser wall blocks the in-app login path for
// Google-linked accounts, which leaves reading the real browser's localStorage
// as the only way to carry that session across.
//
// Chromium stores localStorage in a LevelDB database at
// `<profile>/Local Storage/leveldb`. Reading it means implementing three
// formats, all of which are stable and platform-independent — the same bytes on
// Windows, macOS and Linux:
//
//   * Snappy decompression        (LevelDB compresses most blocks)
//   * LevelDB SST tables (.ldb)   (the compacted on-disk levels)
//   * LevelDB write-ahead log     (.log — holds writes not yet compacted, which
//                                  is exactly where a *recent* login lands)
//
// All pure JS on top of Buffer, deliberately: a native LevelDB binding would
// reintroduce the build step that `sql.js` was chosen to avoid, and would have
// to be rebuilt per Electron ABI per platform.

const fs = require('fs');
const os = require('os');
const path = require('path');

// ── varint ───────────────────────────────────────────────────────────────────
// LevelDB uses protobuf-style base-128 varints. Multiply rather than shift:
// `<<` is 32-bit in JS and offsets in a large SST exceed that.
function readVarint(buf, pos) {
    let result = 0;
    let shift = 1;
    let byte;
    do {
        if (pos >= buf.length) throw new Error('varint overruns buffer');
        byte = buf[pos++];
        result += (byte & 0x7f) * shift;
        shift *= 128;
    } while (byte & 0x80);
    return [result, pos];
}

// ── Snappy ───────────────────────────────────────────────────────────────────
// Raw snappy block format (not the framed stream format): a varint holding the
// uncompressed length, then tagged literal/copy elements.
function snappyDecompress(input) {
    let [outLen, pos] = readVarint(input, 0);
    const out = Buffer.allocUnsafe(outLen);
    let outPos = 0;

    while (pos < input.length) {
        const tag = input[pos];
        const type = tag & 0x03;

        if (type === 0) {
            // Literal. The tag's upper 6 bits hold (length - 1); values 60..63
            // mean the length-1 instead follows in 1..4 little-endian bytes.
            let len = tag >> 2;
            pos++;
            if (len >= 60) {
                const extra = len - 59;
                len = 0;
                for (let i = 0; i < extra; i++) len += input[pos + i] * Math.pow(256, i);
                pos += extra;
            }
            len += 1;
            input.copy(out, outPos, pos, pos + len);
            outPos += len;
            pos += len;
        } else {
            // Back-reference into what we've already written.
            let len;
            let offset;
            if (type === 1) {
                len = 4 + ((tag >> 2) & 0x07);
                offset = ((tag >> 5) << 8) | input[pos + 1];
                pos += 2;
            } else if (type === 2) {
                len = (tag >> 2) + 1;
                offset = input.readUInt16LE(pos + 1);
                pos += 3;
            } else {
                len = (tag >> 2) + 1;
                offset = input.readUInt32LE(pos + 1);
                pos += 5;
            }
            if (offset <= 0 || offset > outPos) throw new Error('bad snappy back-reference');
            // Copies may overlap their own output (run-length encoding), so this
            // has to be byte-at-a-time — a bulk copy would read stale bytes.
            for (let i = 0; i < len; i++) {
                out[outPos] = out[outPos - offset];
                outPos++;
            }
        }
    }
    return out.subarray(0, outPos);
}

// ── LevelDB SST tables (.ldb) ────────────────────────────────────────────────

const FOOTER_LEN = 48;
const BLOCK_TRAILER_LEN = 5; // 1 byte compression type + 4 byte CRC

// A block's payload, decompressed if needed.
function readBlock(file, offset, size) {
    const raw = file.subarray(offset, offset + size);
    const compression = file[offset + size];
    if (compression === 1) return snappyDecompress(raw);
    if (compression === 0) return raw;
    // 2/3/4 are zstd variants Chromium does not currently use for these stores.
    throw new Error(`unsupported block compression ${compression}`);
}

// Entries within a block are prefix-compressed against the previous key, with a
// restart-point array pinned at the tail.
function blockEntries(block) {
    if (block.length < 4) return [];
    const numRestarts = block.readUInt32LE(block.length - 4);
    const entriesEnd = block.length - 4 - numRestarts * 4;

    const entries = [];
    let pos = 0;
    let lastKey = Buffer.alloc(0);

    while (pos < entriesEnd) {
        let shared, nonShared, valueLen;
        [shared, pos] = readVarint(block, pos);
        [nonShared, pos] = readVarint(block, pos);
        [valueLen, pos] = readVarint(block, pos);

        const key = Buffer.concat([lastKey.subarray(0, shared), block.subarray(pos, pos + nonShared)]);
        pos += nonShared;
        const value = block.subarray(pos, pos + valueLen);
        pos += valueLen;

        entries.push({ key, value });
        lastKey = key;
    }
    return entries;
}

// Walk a whole .ldb: footer → index block → each data block.
function parseTable(file) {
    if (file.length < FOOTER_LEN) return [];
    const footer = file.subarray(file.length - FOOTER_LEN);

    let pos = 0;
    let metaOffset, metaSize, indexOffset, indexSize;
    [metaOffset, pos] = readVarint(footer, pos);
    [metaSize, pos] = readVarint(footer, pos);
    [indexOffset, pos] = readVarint(footer, pos);
    [indexSize, pos] = readVarint(footer, pos);

    const out = [];
    const indexBlock = readBlock(file, indexOffset, indexSize);
    for (const { value } of blockEntries(indexBlock)) {
        // Each index value is a BlockHandle: varint offset, varint size.
        let handleOffset, handleSize, p = 0;
        [handleOffset, p] = readVarint(value, 0);
        [handleSize, p] = readVarint(value, p);
        try {
            for (const entry of blockEntries(readBlock(file, handleOffset, handleSize))) {
                out.push(entry);
            }
        } catch (_) {
            // One unreadable block shouldn't lose the rest of the table.
        }
    }
    return out;
}

// SST keys are *internal* keys: user key + an 8-byte trailer whose first byte is
// the record type (1 = put, 0 = delete).
function splitInternalKey(key) {
    if (key.length < 8) return null;
    return {
        userKey: key.subarray(0, key.length - 8),
        deleted: key[key.length - 8] === 0
    };
}

// ── LevelDB write-ahead log (.log) ───────────────────────────────────────────
// 32 KiB blocks of records: crc(4) length(2) type(1) payload. A logical record
// may be fragmented across blocks (FIRST/MIDDLE/LAST).

const LOG_BLOCK_SIZE = 32768;

function parseWriteBatch(batch, out) {
    // 8-byte sequence number, 4-byte count, then the operations.
    let pos = 12;
    while (pos < batch.length) {
        const type = batch[pos++];
        if (type !== 0 && type !== 1) break; // not an op we know — stop this batch
        let keyLen, valLen;
        [keyLen, pos] = readVarint(batch, pos);
        const key = batch.subarray(pos, pos + keyLen);
        pos += keyLen;

        if (type === 1) {
            [valLen, pos] = readVarint(batch, pos);
            const value = batch.subarray(pos, pos + valLen);
            pos += valLen;
            out.push({ key, value, deleted: false });
        } else {
            out.push({ key, value: Buffer.alloc(0), deleted: true });
        }
    }
}

function parseLog(file) {
    const out = [];
    let pending = [];
    let pos = 0;

    while (pos + 7 <= file.length) {
        const room = LOG_BLOCK_SIZE - (pos % LOG_BLOCK_SIZE);
        if (room < 7) { pos += room; continue; } // block tail padding

        const length = file.readUInt16LE(pos + 4);
        const type = file[pos + 6];
        const data = file.subarray(pos + 7, pos + 7 + length);
        pos += 7 + length;

        if (type === 1) {            // FULL
            try { parseWriteBatch(data, out); } catch (_) { }
        } else if (type === 2) {     // FIRST
            pending = [data];
        } else if (type === 3) {     // MIDDLE
            pending.push(data);
        } else if (type === 4) {     // LAST
            pending.push(data);
            try { parseWriteBatch(Buffer.concat(pending), out); } catch (_) { }
            pending = [];
        } else {
            break; // zero padding or corruption — nothing useful past here
        }
    }
    return out;
}

// ── Chromium's localStorage key/value encoding ───────────────────────────────
// Key:   '_' <origin> 0x00 <encoding> <key chars>
// Value: <encoding> <value chars>
// encoding 0x00 = UTF-16LE, 0x01 = one byte per char (Latin-1).
function decodeString(buf) {
    if (!buf || buf.length === 0) return '';
    const body = buf.subarray(1);
    return buf[0] === 0 ? body.toString('utf16le') : body.toString('latin1');
}

function decodeKey(key) {
    if (key.length < 3 || key[0] !== 0x5f) return null; // must start with '_'
    const sep = key.indexOf(0x00);
    if (sep < 0) return null;
    return {
        origin: key.subarray(1, sep).toString('utf8'),
        name: decodeString(key.subarray(sep + 1))
    };
}

// ── Public API ───────────────────────────────────────────────────────────────

function leveldbDir(base, profile) {
    return path.join(base, profile, 'Local Storage', 'leveldb');
}

/**
 * Read localStorage for the given origins out of a browser profile.
 *
 * @param {string} base     Browser's user-data dir (holds the profile folders)
 * @param {string} profile  Profile directory name ('Default', 'Profile 1', …)
 * @param {string[]} origins  Origins to keep, e.g. ['https://chat.deepseek.com']
 * @returns {Object<string, Object<string,string>>} origin → { key: value }
 */
function readLocalStorage(base, profile, origins) {
    const dir = leveldbDir(base, profile);
    if (!fs.existsSync(dir)) return {};

    const wanted = new Set(origins);
    let files;
    try {
        files = fs.readdirSync(dir);
    } catch (_) {
        return {};
    }

    // Apply oldest → newest so later writes win: compacted tables first, then
    // the write-ahead log, which holds anything not yet compacted (a login from
    // five minutes ago lives here and nowhere else).
    const tables = files.filter(f => f.endsWith('.ldb')).sort();
    const logs = files.filter(f => f.endsWith('.log')).sort();

    // Copy before reading: the browser may be running and mid-write, and on
    // Windows the live files are locked outright.
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'profy-ls-'));
    const result = {};

    try {
        for (const name of [...tables, ...logs]) {
            const tmp = path.join(tmpDir, name);
            let buf;
            try {
                fs.copyFileSync(path.join(dir, name), tmp);
                buf = fs.readFileSync(tmp);
            } catch (_) {
                continue;
            }

            let entries;
            try {
                entries = name.endsWith('.ldb')
                    ? parseTable(buf).map(e => ({ ...splitInternalKey(e.key), value: e.value }))
                    : parseLog(buf).map(e => ({ userKey: e.key, deleted: e.deleted, value: e.value }));
            } catch (_) {
                continue; // a malformed file must not sink the whole import
            }

            for (const entry of entries) {
                if (!entry || !entry.userKey) continue;
                const decoded = decodeKey(entry.userKey);
                if (!decoded || !wanted.has(decoded.origin) || !decoded.name) continue;

                if (!result[decoded.origin]) result[decoded.origin] = {};
                if (entry.deleted) delete result[decoded.origin][decoded.name];
                else result[decoded.origin][decoded.name] = decodeString(entry.value);
            }
        }
    } finally {
        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) { }
    }

    return result;
}

module.exports = {
    readLocalStorage,
    // exported for testing
    snappyDecompress,
    parseTable,
    parseLog,
    decodeKey,
    decodeString
};
