/** SHA-256 and HMAC (FIPS 180-4, RFC 2104). Written out, because a native crypto module would need a new build of the app. */
const K = new Uint32Array(64), H0 = new Uint32Array(8);
(() => { // the first 32 bits of the fractions of the cube and square roots of the first primes
  const frac = (x: number) => ((x - Math.floor(x)) * 4294967296) | 0;
  for (let n = 2, i = 0; i < 64; n++) {
    let prime = true;
    for (let f = 2; f * f <= n; f++) if (n % f === 0) { prime = false; break; }
    if (!prime) continue;
    if (i < 8) H0[i] = frac(Math.sqrt(n));
    K[i++] = frac(Math.cbrt(n));
  }
})();

export function sha256(m: Uint8Array): Uint8Array {
  const b = new Uint8Array(((m.length + 8) >> 6) * 64 + 64), w = new Uint32Array(64), h = Uint32Array.from(H0);
  b.set(m); b[m.length] = 0x80;
  const bits = m.length * 8;
  for (let i = 0; i < 4; i++) { b[b.length - 1 - i] = bits >>> (8 * i); b[b.length - 5 - i] = Math.floor(bits / 4294967296) >>> (8 * i); }
  for (let o = 0; o < b.length; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = (b[o + 4 * i] << 24) | (b[o + 4 * i + 1] << 16) | (b[o + 4 * i + 2] << 8) | b[o + 4 * i + 3];
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      w[i] = w[i - 16] + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + w[i - 7] + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10));
    }
    let [a, c, d, e, f, g, p, q] = h; // a b c d e f g h
    for (let i = 0; i < 64; i++) {
      const t1 = (q + (((f >>> 6) | (f << 26)) ^ ((f >>> 11) | (f << 21)) ^ ((f >>> 25) | (f << 7))) + ((f & g) ^ (~f & p)) + K[i] + w[i]) | 0;
      const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & c) ^ (a & d) ^ (c & d))) | 0;
      q = p; p = g; g = f; f = (e + t1) | 0; e = d; d = c; c = a; a = (t1 + t2) | 0;
    }
    [a, c, d, e, f, g, p, q].forEach((v, i) => { h[i] += v; });
  }
  const out = new Uint8Array(32);
  h.forEach((v, i) => { for (let j = 0; j < 4; j++) out[4 * i + j] = v >>> (24 - 8 * j); });
  return out;
}

export function hmac(key: Uint8Array, message: Uint8Array): Uint8Array {
  const k = new Uint8Array(64);
  k.set(key.length > 64 ? sha256(key) : key);
  const inner = new Uint8Array(64 + message.length), outer = new Uint8Array(96);
  inner.set(k.map((x) => x ^ 0x36)); inner.set(message, 64);
  outer.set(k.map((x) => x ^ 0x5c)); outer.set(sha256(inner), 64);
  return sha256(outer);
}
