/**
 * The facts of an X.509 certificate that the TLS & HTTP list and the nginx
 * card check (PLAN.md §4.1, §4.8, SGP.26 / SGP.32 Table 5 and 27): subject
 * and issuer names, validity, the SAN dNSName and registeredID entries, key
 * usage, extended key usage, the policies and the key identifiers, the curve
 * of the public key, the signature algorithm. A small DER walker on the
 * certificate's own structure; the full tree, field by field, comes from the
 * PKIX module of the ASN.1 registry (esipaDecoder.decode(der, 'Certificate')).
 */

export interface X509Summary {
  subject: string;
  subjectCn: string;
  issuer: string;
  issuerCn: string;
  serialHex: string;
  notBefore: Date | null;
  notAfter: Date | null;
  /** dNSName entries of subjectAltName. */
  dnsNames: string[];
  /** registeredID entries of subjectAltName, dotted. */
  registeredIds: string[];
  ipAddresses: string[];
  keyUsage: string[];
  extendedKeyUsage: string[];
  /** basicConstraints: null when absent. */
  ca: boolean | null;
  pathLen: number | null;
  hasCertificatePolicies: boolean;
  hasCrlDistributionPoints: boolean;
  subjectKeyIdHex: string;
  authorityKeyIdHex: string;
  /** "P-256", "brainpoolP256r1", "RSA", or the OID. */
  publicKey: string;
  signatureAlgorithm: string;
  /** SHA-256 of the DER, upper-case hex. */
  sha256Hex: string;
  derBytes: number;
  /** The decoding error, when the bytes are not a certificate. */
  error?: string;
}

interface Tlv { tag: number; cls: number; constructed: boolean; start: number; contentStart: number; end: number }

function readTlv(b: Uint8Array, pos: number): Tlv | null {
  if (pos + 2 > b.length) return null;
  const first = b[pos];
  let tag = first & 0x1f;
  let p = pos + 1;
  if (tag === 0x1f) { tag = 0; while (p < b.length && b[p] & 0x80) { tag = (tag << 7) | (b[p] & 0x7f); p++; } tag = (tag << 7) | (b[p] & 0x7f); p++; }
  let len = b[p++];
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[p++]; }
  if (p + len > b.length) return null;
  return { tag, cls: first >> 6, constructed: !!(first & 0x20), start: pos, contentStart: p, end: p + len };
}

function children(b: Uint8Array, t: Tlv): Tlv[] {
  const out: Tlv[] = [];
  let p = t.contentStart;
  while (p < t.end) { const c = readTlv(b, p); if (!c) break; out.push(c); p = c.end; }
  return out;
}

const hex = (b: Uint8Array, from: number, to: number) => Array.from(b.subarray(from, to), x => x.toString(16).padStart(2, '0').toUpperCase()).join('');

function oidOf(b: Uint8Array, t: Tlv): string {
  const c = b.subarray(t.contentStart, t.end);
  if (!c.length) return '';
  const parts: number[] = [];
  let v = 0;
  for (let i = 0; i < c.length; i++) {
    v = v * 128 + (c[i] & 0x7f);
    if (c[i] & 0x80) continue;
    if (parts.length === 0) parts.push(v < 80 ? Math.floor(v / 40) : 2, v < 80 ? v % 40 : v - 80);   // the first subidentifier folds the two first arcs (2.999 = 1079)
    else parts.push(v);
    v = 0;
  }
  return parts.join('.');
}

const OID_NAMES: Record<string, string> = {
  '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.5': 'serialNumber',
  '1.2.840.10045.2.1': 'EC', '1.2.840.113549.1.1.1': 'RSA',
  '1.2.840.10045.3.1.7': 'P-256', '1.3.36.3.3.2.8.1.1.7': 'brainpoolP256r1', '1.3.132.0.34': 'P-384', '1.3.36.3.3.2.8.1.1.11': 'brainpoolP384r1',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256', '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.3.6.1.5.5.7.3.1': 'serverAuth', '1.3.6.1.5.5.7.3.2': 'clientAuth',
};
const KEY_USAGE_BITS = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly'];

function nameOf(b: Uint8Array, t: Tlv): { text: string; cn: string } {
  const parts: string[] = [];
  let cn = '';
  for (const rdn of children(b, t)) {
    for (const atv of children(b, rdn)) {
      const [oid, val] = children(b, atv);
      if (!oid || !val) continue;
      const o = oidOf(b, oid);
      const text = new TextDecoder().decode(b.subarray(val.contentStart, val.end));
      const label = OID_NAMES[o] ?? o;
      parts.push(`${label}=${text}`);
      if (label === 'CN') cn = text;
    }
  }
  return { text: parts.join(', '), cn };
}

function timeOf(b: Uint8Array, t: Tlv): Date | null {
  const s = new TextDecoder().decode(b.subarray(t.contentStart, t.end));
  const m = t.tag === 23 ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(s) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(s);
  if (!m) return null;
  const year = t.tag === 23 ? (Number(m[1]) >= 50 ? 1900 : 2000) + Number(m[1]) : Number(m[1]);
  return new Date(Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0)));
}

async function sha256(b: Uint8Array): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', b);
  return Array.from(new Uint8Array(d), x => x.toString(16).padStart(2, '0').toUpperCase()).join('');
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const empty = (): X509Summary => ({ subject: '', subjectCn: '', issuer: '', issuerCn: '', serialHex: '', notBefore: null, notAfter: null, dnsNames: [], registeredIds: [], ipAddresses: [], keyUsage: [], extendedKeyUsage: [], ca: null, pathLen: null, hasCertificatePolicies: false, hasCrlDistributionPoints: false, subjectKeyIdHex: '', authorityKeyIdHex: '', publicKey: '', signatureAlgorithm: '', sha256Hex: '', derBytes: 0 });

/** Reads the facts of one DER certificate; the error field says when the bytes are no certificate. */
export function summarizeCertificate(der: Uint8Array): X509Summary {
  const s = empty();
  s.derBytes = der.length;
  try {
    const cert = readTlv(der, 0);
    if (!cert || cert.tag !== 16) throw new Error('not a SEQUENCE');
    const [tbs, sigAlg] = children(der, cert);
    if (!tbs || !sigAlg) throw new Error('no tbsCertificate');
    const tbsParts = children(der, tbs);
    let i = 0;
    if (tbsParts[0]?.cls === 2 && tbsParts[0].tag === 0) i++;   // version [0]
    const serial = tbsParts[i++];
    s.serialHex = hex(der, serial.contentStart, serial.end);
    i++;                                                        // signature algorithm (repeated outside)
    const issuer = nameOf(der, tbsParts[i++]);
    s.issuer = issuer.text; s.issuerCn = issuer.cn;
    const [nb, na] = children(der, tbsParts[i++]);
    s.notBefore = timeOf(der, nb); s.notAfter = timeOf(der, na);
    const subject = nameOf(der, tbsParts[i++]);
    s.subject = subject.text; s.subjectCn = subject.cn;
    const spki = tbsParts[i++];
    const [alg] = children(der, spki);
    const [algOid, algParam] = children(der, alg);
    const algName = OID_NAMES[oidOf(der, algOid)] ?? oidOf(der, algOid);
    s.publicKey = algName === 'EC' && algParam ? (OID_NAMES[oidOf(der, algParam)] ?? oidOf(der, algParam)) : algName;
    const [sigOid] = children(der, sigAlg);
    s.signatureAlgorithm = OID_NAMES[oidOf(der, sigOid)] ?? oidOf(der, sigOid);
    for (; i < tbsParts.length; i++) {
      const t = tbsParts[i];
      if (t.cls !== 2 || t.tag !== 3) continue;                 // extensions [3]
      const [extSeq] = children(der, t);
      for (const ext of children(der, extSeq)) {
        const parts = children(der, ext);
        const oid = oidOf(der, parts[0]);
        const value = parts[parts.length - 1];
        const inner = readTlv(der, value.contentStart);
        if (!inner) continue;
        switch (oid) {
          case '2.5.29.17': {                                     // subjectAltName
            for (const gn of children(der, inner)) {
              if (gn.tag === 2) s.dnsNames.push(new TextDecoder().decode(der.subarray(gn.contentStart, gn.end)));
              else if (gn.tag === 8) s.registeredIds.push(oidOf(der, gn));
              else if (gn.tag === 7 && gn.end - gn.contentStart === 4) s.ipAddresses.push(Array.from(der.subarray(gn.contentStart, gn.end)).join('.'));
            }
            break;
          }
          case '2.5.29.15': {                                     // keyUsage BIT STRING
            const bits = der.subarray(inner.contentStart + 1, inner.end);
            KEY_USAGE_BITS.forEach((name, bit) => { const byte = bits[bit >> 3]; if (byte !== undefined && byte & (0x80 >> (bit & 7))) s.keyUsage.push(name); });
            break;
          }
          case '2.5.29.37':
            for (const o of children(der, inner)) s.extendedKeyUsage.push(OID_NAMES[oidOf(der, o)] ?? oidOf(der, o));
            break;
          case '2.5.29.19': {
            const bc = children(der, inner);
            s.ca = bc[0]?.tag === 1 ? der[bc[0].contentStart] !== 0 : false;
            const pl = bc.find(x => x.tag === 2);
            s.pathLen = pl ? der[pl.contentStart] : null;
            break;
          }
          case '2.5.29.32': s.hasCertificatePolicies = true; break;
          case '2.5.29.31': s.hasCrlDistributionPoints = true; break;
          case '2.5.29.14': s.subjectKeyIdHex = hex(der, inner.contentStart, inner.end); break;
          case '2.5.29.35': {
            const kid = children(der, inner).find(x => x.cls === 2 && x.tag === 0);
            if (kid) s.authorityKeyIdHex = hex(der, kid.contentStart, kid.end);
            break;
          }
        }
      }
    }
  } catch (err) {
    s.error = err instanceof Error ? err.message : String(err);
  }
  return s;
}

/** The summary with its SHA-256 filled in. */
export async function summarizeCertificateWithHash(der: Uint8Array): Promise<X509Summary> {
  const s = summarizeCertificate(der);
  try { s.sha256Hex = await sha256(der); } catch { /* no SubtleCrypto (file: page) — the hash stays empty */ }
  return s;
}

export interface CertCheck { text: string; tone: 'ok' | 'ko' | 'warn' | 'neutral'; title?: string }

/**
 * The tone pills of PLAN §4.1 for the served chain: SAN matches eimFqdn, EKU serverAuth, no certificatePolicies,
 * notBefore in the past, chains to ci-root.pem — the last by issuer name and key identifier (no signature check here;
 * the s_client line of A.7 does that), plus the Table 5 / 27 points of SGP.26.
 */
export function checkLeaf(leaf: X509Summary, fqdn: string, anchor: X509Summary | null, now = new Date()): CertCheck[] {
  if (leaf.error) return [{ text: `not a certificate — ${leaf.error}`, tone: 'ko' }];
  const out: CertCheck[] = [];
  const sanOk = leaf.dnsNames.some(n => n.toLowerCase() === fqdn.toLowerCase());
  out.push(sanOk ? { text: `SAN matches ${fqdn}`, tone: 'ok' } : { text: `SAN ${leaf.dnsNames.length ? leaf.dnsNames.join(', ') : 'has no dNSName'} ≠ ${fqdn}`, tone: 'ko', title: 'The eUICC compares the dNSName with eimFqdn — a mismatch ends the handshake with bad_certificate (42)' });
  out.push(leaf.extendedKeyUsage.includes('serverAuth') ? { text: 'EKU serverAuth', tone: 'ok' } : { text: 'EKU without serverAuth', tone: 'ko' });
  out.push(leaf.keyUsage.includes('digitalSignature') ? { text: 'KU digitalSignature', tone: 'ok' } : { text: 'KU without digitalSignature', tone: 'ko' });
  out.push(leaf.hasCertificatePolicies ? { text: 'certificatePolicies present', tone: 'warn', title: 'SGP.26 Table 27 lists no certificatePolicies for CERT.EIM.TLS' } : { text: 'no certificatePolicies', tone: 'ok' });
  out.push(leaf.hasCrlDistributionPoints ? { text: 'CRL distribution points present', tone: 'warn' } : { text: 'no CRL distribution points', tone: 'ok' });
  if (leaf.notBefore) out.push(leaf.notBefore <= now ? { text: 'notBefore in the past', tone: 'ok', title: leaf.notBefore.toISOString() } : { text: `notBefore ${leaf.notBefore.toISOString()} is in the future`, tone: 'ko' });
  if (leaf.notAfter) out.push(leaf.notAfter > now ? { text: `valid until ${leaf.notAfter.toISOString().slice(0, 10)}`, tone: 'ok' } : { text: `expired ${leaf.notAfter.toISOString().slice(0, 10)}`, tone: 'ko' });
  out.push(leaf.registeredIds.length ? { text: `registeredID ${leaf.registeredIds.join(', ')}`, tone: 'ok', title: 'SGP.26 Table 27: the role OID in the SAN' } : { text: 'no registeredID in the SAN', tone: 'warn', title: 'eim-tls-norid.pem, the non-conformant A/B variant of §4.8 — or a foreign certificate' });
  out.push(/P-256|brainpoolP256r1/.test(leaf.publicKey) ? { text: `key ${leaf.publicKey}`, tone: 'ok' } : { text: `key ${leaf.publicKey || 'unknown'}`, tone: 'warn', title: 'SGP.32 mandates ECDSA on P-256 or brainpoolP256r1' });
  if (anchor && !anchor.error) {
    const byName = leaf.issuer === anchor.subject;
    const byKid = !!leaf.authorityKeyIdHex && leaf.authorityKeyIdHex === anchor.subjectKeyIdHex;
    out.push(byName || byKid ? { text: `issued by ${anchor.subjectCn || anchor.subject}`, tone: 'ok', title: byKid ? 'authorityKeyIdentifier = the anchor\'s subjectKeyIdentifier' : 'issuer name = the anchor\'s subject' } : { text: `issuer ${leaf.issuerCn || leaf.issuer} is not ${anchor.subjectCn || anchor.subject}`, tone: 'ko', title: 'A sub-CA in between must be served (chain = leaf+subca) or held by the eUICC' });
  }
  return out;
}
