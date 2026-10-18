/**
 * APDU helpers of the PCSC reader view: reading the APDUs typed by the user,
 * the follow-up a T=0 card asks for (GET RESPONSE after 61xx / 9Fxx, the
 * command again with the right Le after 6Cxx), and a short meaning for the
 * common status words of ISO/IEC 7816-4 and ETSI TS 102 221.
 */

export interface ParsedScript {
  /** The APDUs in order, uppercase hex without separators. */
  apdus: string[];
  /** What is wrong with the text, when something is. */
  error?: string;
}

/**
 * One APDU per line (or separated by ";"). Spaces, ":" and "-" between bytes
 * are ignored, and so is the rest of a line after "#" or "//".
 */
export function parseApduScript(text: string): ParsedScript {
  const apdus: string[] = [];
  const lines = text.split(/\r?\n/);
  for (let n = 0; n < lines.length; n++) {
    const code = lines[n].replace(/(#|\/\/).*$/, '');
    for (const part of code.split(';')) {
      const hex = part.replace(/[\s:-]/g, '').toUpperCase();
      if (!hex) continue;
      const where = lines.length > 1 ? `Line ${n + 1}: ` : '';
      if (!/^[0-9A-F]*$/.test(hex)) return { apdus, error: `${where}"${part.trim()}" is not hexadecimal` };
      if (hex.length % 2 !== 0) return { apdus, error: `${where}Odd number of hex digits` };
      if (hex.length < 8) return { apdus, error: `${where}An APDU has at least 4 bytes (CLA INS P1 P2)` };
      apdus.push(hex);
    }
  }
  return { apdus };
}

/**
 * CLA of the GET RESPONSE that follows a command: same logical channel,
 * interindustry class — or the GSM class A0 for a 2G SIM command.
 */
export function getResponseCla(cla: number): number {
  if (cla === 0xa0) return 0xa0;
  // Further interindustry classes (40-7F, and the proprietary C0-FF): channels 4 to 19.
  if (cla & 0x40) return 0x40 | (cla & 0x0f);
  return cla & 0x03;
}

/** "3B9F96…" -> "3B 9F 96 …" */
export const spacedHex = (hex: string) => hex.match(/.{1,2}/g)?.join(' ') ?? '';

const byteHex = (b: number) => b.toString(16).toUpperCase().padStart(2, '0');

/**
 * The command a T=0 card asks for next, or null when the exchange is done:
 * 61xx and 9Fxx announce xx bytes to fetch with GET RESPONSE, 6Cxx asks for
 * the same command again with Le = xx.
 */
export function followUpCommand(commandHex: string, responseHex: string): string | null {
  if (commandHex.length < 8 || responseHex.length < 4) return null;
  const sw1 = parseInt(responseHex.slice(-4, -2), 16);
  const sw2 = parseInt(responseHex.slice(-2), 16);
  const cla = parseInt(commandHex.slice(0, 2), 16);
  if (sw1 === 0x61 || (sw1 === 0x9f && cla === 0xa0)) {
    return `${byteHex(getResponseCla(cla))}C00000${byteHex(sw2)}`;
  }
  // Wrong Le: only a command that ends with its Le can be sent again with another one.
  if (sw1 === 0x6c) {
    const bytes = commandHex.length / 2;
    const lc = bytes > 5 ? parseInt(commandHex.slice(8, 10), 16) : 0;
    const endsWithLe = bytes === 5 || (lc > 0 && bytes === 6 + lc);
    return endsWithLe ? commandHex.slice(0, -2) + byteHex(sw2) : null;
  }
  return null;
}

const STATUS_WORDS: Record<string, string> = {
  '9000': 'OK',
  '6200': 'Warning, no information',
  '6281': 'Returned data may be corrupted',
  '6282': 'End of file reached before Le bytes',
  '6283': 'Selected file invalidated',
  '6285': 'Selected file in termination state',
  '62F1': 'More data available',
  '6300': 'Authentication failed',
  '6400': 'Execution error',
  '6581': 'Memory problem',
  '6700': 'Wrong length',
  '6881': 'Logical channel not supported',
  '6882': 'Secure messaging not supported',
  '6981': 'Command incompatible with file structure',
  '6982': 'Security status not satisfied',
  '6983': 'Authentication method blocked',
  '6984': 'Referenced data invalidated',
  '6985': 'Conditions of use not satisfied',
  '6986': 'Command not allowed (no current EF)',
  '6A80': 'Incorrect parameters in the data field',
  '6A81': 'Function not supported',
  '6A82': 'File or application not found',
  '6A83': 'Record not found',
  '6A84': 'Not enough memory space',
  '6A86': 'Incorrect P1 P2',
  '6A88': 'Referenced data not found',
  '6B00': 'Wrong parameters P1 P2',
  '6D00': 'Instruction not supported',
  '6E00': 'Class not supported',
  '6F00': 'Technical problem, no precise diagnosis',
  '9240': 'Memory problem',
  '9408': 'File inconsistent with the command',
  '9804': 'Access condition not fulfilled',
  '9840': 'CHV blocked',
  '9862': 'Authentication error, application specific',
};

/** A few words on what a status word means, or '' when it is not a known one. */
export function describeStatusWord(sw: string): string {
  const code = sw.toUpperCase();
  if (code.length !== 4) return '';
  const known = STATUS_WORDS[code];
  if (known) return known;
  const sw1 = code.slice(0, 2);
  const xx = parseInt(code.slice(2), 16);
  switch (sw1) {
    case '61': return `${xx || 256} bytes available (GET RESPONSE)`;
    case '6C': return `Wrong Le, ${xx || 256} bytes expected`;
    case '91': return `OK, proactive command pending (${xx} bytes)`;
    case '92': return `OK after ${xx & 0x0f} internal retries`;
    case '9F': return `${xx} bytes available (GET RESPONSE)`;
    case '63': return (xx & 0xf0) === 0xc0 ? `Verification failed, ${xx & 0x0f} retries left` : 'Warning, non-volatile memory changed';
  }
  return '';
}
