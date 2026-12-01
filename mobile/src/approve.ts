import { hmac, sha256 } from './sha256';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** The 20 bytes of a secret as the agent prints it, or null. Spaces, dashes and case do not matter. */
export function readSecret(text: string): Uint8Array | null {
  const t = text.replace(/[\s-]/g, '');
  if (!/^[A-Za-z2-7]{32}$/.test(t)) return null; // checked first: some other letters turn into these in upper case
  const s = t.toUpperCase();
  const out = new Uint8Array(20);
  let acc = 0, bits = 0, n = 0;
  for (const c of s) {
    acc = ((acc << 5) | B32.indexOf(c)) & 0xfff; bits += 5;
    if (bits >= 8) { bits -= 8; out[n++] = (acc >>> bits) & 0xff; }
  }
  return out;
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const KNOWN = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'; // of "abc"

export type Action = 'restart' | 'reboot' | 'run';
export type Approval = { endpoint_id: string; approver: string; action: Action; target: string; at: number; proof: string };

/** What the agent checks (agent/internal/remote/approve.go): this agent, this approver, this action, this target, now. */
export function approve(secret: string, endpoint_id: string, approver: string, action: Action, target: string, at: number): Approval {
  const key = readSecret(secret), text = ['siemless-remote-v1', endpoint_id, approver, action, target, String(at)];
  if (!key) throw new Error('The secret is not valid. Pair this phone again.');
  // Only plain characters: nothing else is ever listed, and a line break would change what the parts mean.
  if (text.some((t) => !/^[\x20-\x7e]*$/.test(t)) || !/^[0-9a-f-]{36}$/.test(endpoint_id) || !Number.isSafeInteger(at)) throw new Error('That cannot be approved.');
  if (hex(sha256(new Uint8Array([97, 98, 99]))) !== KNOWN) throw new Error('This phone computes approvals wrongly. Nothing was sent.');
  const m = text.join('\n'), bytes = new Uint8Array(m.length);
  for (let i = 0; i < m.length; i++) bytes[i] = m.charCodeAt(i);
  return { endpoint_id, approver, action, target, at, proof: hex(hmac(key, bytes)) };
}
