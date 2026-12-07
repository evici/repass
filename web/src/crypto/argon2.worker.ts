// Runs one Argon2id derivation, then the caller terminates this worker, which
// is the only way to release hash-wasm's 64 MiB of WASM memory (SPEC D1).
import { argon2Local, type Bytes } from './envelope';

self.onmessage = async (e: MessageEvent<{ password: Bytes; salt: Bytes }>) => {
    try {
        const out = await argon2Local(e.data.password, e.data.salt);
        self.postMessage({ ok: true, out }, { transfer: [out.buffer] });
    } catch (err) {
        self.postMessage({ ok: false, error: String(err) });
    }
};
