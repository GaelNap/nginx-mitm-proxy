/**
 * The ASN.1 type registry esipaXplorer decodes with (PLAN.md §4.5): the same
 * schema files as comXplorer's IPAd tab — card-trace's SGP.32 v1.2-based
 * module with the vendor additions, the ES9+ binding for DIRECT-mode messages
 * (tag 'A2'), the PKIX X.509 types and the approximated SGP.22 imports —
 * built once at module load and shared by the ESipa exchanges tab and the
 * ASN.1 parser tab, so both decode against the same registry.
 *
 * Earlier modules win: when the vendor overlay is split out (M4) it goes first
 * in this list, and the SGP.32 v1.3 Annex C text replaces the v1.2 module.
 */
import vendorOverlayText from '../assets/sgp32-vendor-overlay.asn?raw';
import sgp32Text from '../assets/sgp32-ipae-configuration.asn?raw';
import pkixStubsText from '../assets/pkix-stubs.asn?raw';
import sgp22StubsText from '../assets/sgp22-stubs.asn?raw';
import es9plusText from '../assets/es9plus-binding.asn?raw';
import { buildRegistry, type SchemaRegistry } from './asn1Schema';
import { Asn1Decoder } from './asn1Decoder';

export const esipaRegistry: SchemaRegistry = buildRegistry([vendorOverlayText, sgp32Text, es9plusText, pkixStubsText, sgp22StubsText]);
export const esipaDecoder = new Asn1Decoder(esipaRegistry);

/**
 * The registry label shown in the ASN.1 tab header (PLAN §4.5). The GSMA part is still the v1.2-based module: the
 * SGP.32 v1.3 Annex C text could not be fetched from GSMA's site in this environment (HTTP 403 without an account),
 * so it is not redistributed here — drop the downloaded module in as src/assets/SGP32Definitions-v1.3.asn, point the
 * import above at it and update this label (README, "Schema").
 */
export const ESIPA_SCHEMA_LABEL = 'SGP.32 v1.2 Final schema + vendor overlay (sgp32-vendor-overlay.asn) + ES9+ binding';

export type EsipaServer = 'eim' | 'smdp';

/** Root type of an ESipa payload, from the interface it went through and its direction. */
export function esipaRootType(server: EsipaServer, direction: 'sent' | 'received'): string {
  if (server === 'smdp') return direction === 'sent' ? 'RemoteProfileProvisioningRequest' : 'RemoteProfileProvisioningResponse';
  return direction === 'sent' ? 'EsipaMessageFromIpaToEim' : 'EsipaMessageFromEimToIpa';
}
