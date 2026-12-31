// Local browser-only AES-256-GCM encrypted vault for per-node SSH credentials.
// Credentials are encrypted via Web Crypto API before storing in localStorage
// and are NEVER persisted on the backend database.

export interface StoredSSHCred {
  sshHost: string;
  sshPort: string;
  sshUser: string;
  authType: 'password' | 'key';
  sshPass?: string;
  sshKey?: string;
  sshKeyFileName?: string;
  sshPassphrase?: string;
  savedAt: number;
}

const VAULT_KEY_STORAGE = 'aegis_ssh_vault_k1';
const CRED_PREFIX = 'aegis_ssh_cred_v1_';

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromBase64(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function getOrCreateVaultKey(): Promise<CryptoKey | null> {
  if (typeof window === 'undefined' || !window.crypto?.subtle) return null;
  try {
    const existing = localStorage.getItem(VAULT_KEY_STORAGE);
    if (existing) {
      const raw = fromBase64(existing);
      if (raw.length === 32) {
        return await window.crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
      }
    }
    const rawKey = new Uint8Array(32);
    window.crypto.getRandomValues(rawKey);
    localStorage.setItem(VAULT_KEY_STORAGE, toBase64(rawKey));
    return await window.crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  } catch {
    return null;
  }
}

export async function saveNodeSSHCred(nodeId: number, cred: StoredSSHCred): Promise<void> {
  const key = await getOrCreateVaultKey();
  if (!key) return;
  try {
    const iv = new Uint8Array(12);
    window.crypto.getRandomValues(iv);
    const plain = new TextEncoder().encode(JSON.stringify(cred));
    const cipherBuf = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain);
    const payload = JSON.stringify({
      v: 1,
      iv: toBase64(iv),
      ct: toBase64(new Uint8Array(cipherBuf)),
    });
    localStorage.setItem(`${CRED_PREFIX}${nodeId}`, payload);
  } catch {
    // ignore storage quota / crypto errors
  }
}

export async function loadNodeSSHCred(nodeId: number): Promise<StoredSSHCred | null> {
  const key = await getOrCreateVaultKey();
  if (!key) return null;
  try {
    const raw = localStorage.getItem(`${CRED_PREFIX}${nodeId}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { v?: number; iv?: string; ct?: string };
    if (!parsed.iv || !parsed.ct) return null;
    const iv = fromBase64(parsed.iv);
    const ct = fromBase64(parsed.ct);
    const plainBuf = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    const text = new TextDecoder().decode(plainBuf);
    return JSON.parse(text) as StoredSSHCred;
  } catch {
    return null;
  }
}

export function clearNodeSSHCred(nodeId: number): void {
  try {
    localStorage.removeItem(`${CRED_PREFIX}${nodeId}`);
  } catch {
    // ignore
  }
}
