# Files copied from card-trace

esipaXplorer reuses comXplorer's pure utilities and a few components, copied
from the [GaelNap/card-trace](https://github.com/GaelNap/card-trace) repository
at commit **`8b7781c`** — copied, never linked, and card-trace itself is never
changed (PLAN.md §5). `*` marks a verbatim copy, `°` a copy with the edits
recorded below. `npm run vendor:check` compares every file with the SHA-256
recorded here, and with a read-only checkout when its path is given
(`npm run vendor:check -- ../card-trace`); `-- --record` rewrites the SHA-256
columns after a deliberate change.

| Local file | Source in card-trace | | Source SHA-256 | Local SHA-256 |
|---|---|---|---|---|
| `src/utils/asn1Schema.ts` | `src/utils/asn1Schema.ts` | * | `c978227a91e49fa01efc2de157866122c8de4ac359797939466a44fda824b875` | `c978227a91e49fa01efc2de157866122c8de4ac359797939466a44fda824b875` |
| `src/utils/asn1Decoder.ts` | `src/utils/asn1Decoder.ts` | * | `0b716a321a16c8064cea5d24dc6d1d5b1404cd199ef8df1af70bb51eb289edce` | `0b716a321a16c8064cea5d24dc6d1d5b1404cd199ef8df1af70bb51eb289edce` |
| `src/utils/asn1Notation.ts` | `src/utils/asn1Notation.ts` | * | `4c48b5614159ebca44fb9774e56aaa7b721273245dc8572c9fd71260cbc8a008` | `4c48b5614159ebca44fb9774e56aaa7b721273245dc8572c9fd71260cbc8a008` |
| `src/utils/asn1Workflow.ts` | `src/utils/asn1Workflow.ts` | * | `5251851f1ae8ba31b1d7767af24b64bdb9ba6d232bbbabeed6bfb2f714f15996` | `5251851f1ae8ba31b1d7767af24b64bdb9ba6d232bbbabeed6bfb2f714f15996` |
| `src/utils/channelParser.ts` | `src/utils/channelParser.ts` | * | `4f4ba9387fc2d3b6291a957069d5cf807b59ebe993a419a9bb07645057353372` | `4f4ba9387fc2d3b6291a957069d5cf807b59ebe993a419a9bb07645057353372` |
| `src/utils/dnsExtractor.ts` | `src/utils/dnsExtractor.ts` | * | `decf9a926526703965a7b0157ce7164c804ae566ba1d8f86b209a66c501b7d1a` | `decf9a926526703965a7b0157ce7164c804ae566ba1d8f86b209a66c501b7d1a` |
| `src/utils/tlsExtractor.ts` | `src/utils/tlsExtractor.ts` | * | `6a12fa5d8f7cf8e7fa784df35508dcc0727855387ce4da2aef96d82e9279afa9` | `6a12fa5d8f7cf8e7fa784df35508dcc0727855387ce4da2aef96d82e9279afa9` |
| `src/utils/tlsHandshake.ts` | `src/utils/tlsHandshake.ts` | * | `0c39f90dd14b087310685f5c761f24eceb7afb5e1dfa4b8a3a71cb8c2a8501df` | `0c39f90dd14b087310685f5c761f24eceb7afb5e1dfa4b8a3a71cb8c2a8501df` |
| `src/utils/tlsAnnotator.ts` | `src/utils/tlsAnnotator.ts` | * | `dc06b5bd24f8427e999dfc60d6332bf16485911739f77f1fdd5983da9a72b0c9` | `dc06b5bd24f8427e999dfc60d6332bf16485911739f77f1fdd5983da9a72b0c9` |
| `src/utils/etsiInstructions.ts` | `src/utils/etsiInstructions.ts` | * | `e0b82614baf2254124dc9e84902b6a2fe99c25b78530dca94755b2622745590c` | `e0b82614baf2254124dc9e84902b6a2fe99c25b78530dca94755b2622745590c` |
| `src/utils/sessionAnalyzer.ts` | `src/utils/sessionAnalyzer.ts` | * | `780dee3675ed9e1d0ca7016c73187ea55b7a23c6ec55e6ef2715ff56bc7c6975` | `780dee3675ed9e1d0ca7016c73187ea55b7a23c6ec55e6ef2715ff56bc7c6975` |
| `src/utils/serverNames.ts` | `src/utils/serverNames.ts` | * | `75190aed65c4e59317c2a3401db84e252a7255760bc4db82defe58f53d5a4635` | `75190aed65c4e59317c2a3401db84e252a7255760bc4db82defe58f53d5a4635` |
| `src/utils/hexExporter.ts` | `src/utils/hexExporter.ts` | * | `7febf5bd336040313514a9a9b76f36bcd3063e7bea81b60bc111d5353f9e8d02` | `7febf5bd336040313514a9a9b76f36bcd3063e7bea81b60bc111d5353f9e8d02` |
| `src/utils/traceTime.ts` | `src/utils/traceTime.ts` | * | `9cd9b36f097b4204d52746cbccf6faab74004650254df46b02246647eb5d3fd0` | `9cd9b36f097b4204d52746cbccf6faab74004650254df46b02246647eb5d3fd0` |
| `src/utils/sideFiles.ts` | `src/utils/sideFiles.ts` | ° | `34f990e2076622630853953290b8757aef12f0dc348979b5ef7d995c791db837` | `bc5b5730069a760d90c71b62a0fb1e431969c7120dd2894a0e788cb5f9c6be7e` |
| `src/utils/ctlv.ts` | `src/utils/ctlv.ts` | ° | `311a0a20f117f8e503c34a9c54c920d8c70e4086b9fae220fb252de4a3503bc6` | `88e72b584f32c4f4063d2d60b27a0c7533e77437f1885fd02d1a071572cbea3b` |
| `src/utils/terminalInfo.ts` | `src/utils/terminalInfo.ts` | ° | `472e49f91695065cb9e809547a3f6181f3daddaa91909ac5e160235f3f36b17c` | `99557f00c680effa5028d6c6ff6bf5493a8c38b7e4594fba78915245ee1459b1` |
| `src/components/CopyButton.tsx` | `src/components/CopyButton.tsx` | * | `c33b2f7df86c5c5a69edbaab099d488059e06e2a580b97f51946764e8bf80e58` | `c33b2f7df86c5c5a69edbaab099d488059e06e2a580b97f51946764e8bf80e58` |
| `src/components/IpadPayloadView.tsx` | `src/components/IpadPayloadView.tsx` | * | `cb0f45f20c1c600d268f464658a47f923cc968b894350d229af406979698fd7a` | `cb0f45f20c1c600d268f464658a47f923cc968b894350d229af406979698fd7a` |
| `src/components/SessionOverview.tsx` | `src/components/SessionOverview.tsx` | * | `4101af3c1e4d39202e1818d80ba56794e15087df0257401e428ac73c2d9544d7` | `4101af3c1e4d39202e1818d80ba56794e15087df0257401e428ac73c2d9544d7` |
| `src/components/Asn1Parser.tsx` | `src/components/Asn1Parser.tsx` | ° | `49fed969abebefa6fffdbcfed44ad158ffe8186e1dd8d2206770a018d7f07da5` | `80f4708d6d134b12f5b362d5b9a7afdc7a7e250976dddc0cd493775aaf3171d7` |
| `src/live/LiveTraceViewer.tsx` | `src/live/LiveTraceViewer.tsx` | * | `ba02a8980d1c488d044463174a856a4ee654fc7cfd8f0b31b7794687a8b8b6d1` | `ba02a8980d1c488d044463174a856a4ee654fc7cfd8f0b31b7794687a8b8b6d1` |
| `src/live/simtraceParser.ts` | `src/live/simtraceParser.ts` | * | `3c505266c7e4f764124b04f1a1f9227fb829520de97c40057573d8e9098f87a1` | `3c505266c7e4f764124b04f1a1f9227fb829520de97c40057573d8e9098f87a1` |
| `src/live/useSimtraceLive.ts` | `src/live/useSimtraceLive.ts` | * | `c2edcd23442cf0c74043ffba28eb9ec44b3bc1ae5ac5ad5bad1ebca557b62dd6` | `c2edcd23442cf0c74043ffba28eb9ec44b3bc1ae5ac5ad5bad1ebca557b62dd6` |
| `src/live/tpduReassembler.ts` | `src/live/tpduReassembler.ts` | * | `303ab3c96e2b60600bb05c2a2720848967b1e58a4135b87efdc4bf483b893e0d` | `303ab3c96e2b60600bb05c2a2720848967b1e58a4135b87efdc4bf483b893e0d` |
| `src/pcsc/PcscReaderPicker.tsx` | `src/pcsc/PcscReaderPicker.tsx` | * | `7e2df8b6b220606237586f074c08b9633a07b13885284717fcf23c16f2f5640c` | `7e2df8b6b220606237586f074c08b9633a07b13885284717fcf23c16f2f5640c` |
| `src/pcsc/usePcscReader.ts` | `src/pcsc/usePcscReader.ts` | * | `7dfa579b140f4a96da8cc57504af691a7ed7fd0b26cb2e94621f4d197a173992` | `7dfa579b140f4a96da8cc57504af691a7ed7fd0b26cb2e94621f4d197a173992` |
| `src/pcsc/pcscApdu.ts` | `src/pcsc/pcscApdu.ts` | * | `bfdf2ecf33f4614ca4810f19b5c332cff634acf98372443d2dca38b24a0969c7` | `bfdf2ecf33f4614ca4810f19b5c332cff634acf98372443d2dca38b24a0969c7` |
| `local-bridge/pcsc-helper.cs` | `local-bridge/pcsc-helper.cs` | * | `1339594b223589f3b360dde88efded33271755674fa25427da860baf0f738cf4` | `1339594b223589f3b360dde88efded33271755674fa25427da860baf0f738cf4` |
| `src/types/file-system-access.d.ts` | `src/types/file-system-access.d.ts` | * | `3adfed931695ff39121f94181cfa7cf0c6a45a74a0b92a324d06778d30542231` | `3adfed931695ff39121f94181cfa7cf0c6a45a74a0b92a324d06778d30542231` |
| `src/types/index.ts` | `src/types/index.ts` | * | `c19a62ed8a2bc3e5c56a614bebe47e5b25fa328172d7abf486ed19cb18cf3f13` | `c19a62ed8a2bc3e5c56a614bebe47e5b25fa328172d7abf486ed19cb18cf3f13` |
| `src/index.css` | `src/index.css` | * | `e540e8080ec5c9fc3467b6a8620290714afda4ec1ff178c2fa929e5b7cfa3afe` | `e540e8080ec5c9fc3467b6a8620290714afda4ec1ff178c2fa929e5b7cfa3afe` |
| `src/main.tsx` | `src/main.tsx` | * | `832842269af94b055b2cd42fd27a0f212773b36d20083b631b863cbb5f0fd09e` | `832842269af94b055b2cd42fd27a0f212773b36d20083b631b863cbb5f0fd09e` |
| `src/vite-env.d.ts` | `src/vite-env.d.ts` | * | `65996936fbb042915f7b74a200fcdde7e410f32a669b1ab9597cfaa4b0faddb5` | `65996936fbb042915f7b74a200fcdde7e410f32a669b1ab9597cfaa4b0faddb5` |
| `src/assets/sgp32-ipae-configuration.asn` | `src/assets/sgp32-ipae-configuration.asn` | ° | `ee8b3467410a27a797980ae7c9cb3baa99bba5b3593aa9d0f8ca2d9961d66112` | `bbd2e6ba624df405b5a5535d19674d4f7cea8eb78076f141f3e8059ed490a891` |
| `src/assets/es9plus-binding.asn` | `src/assets/es9plus-binding.asn` | * | `7e8048c21a54810e10fac05c47fadcd6bd91acba22f256744b362b84c29cbf32` | `7e8048c21a54810e10fac05c47fadcd6bd91acba22f256744b362b84c29cbf32` |
| `src/assets/pkix-stubs.asn` | `src/assets/pkix-stubs.asn` | * | `0bacc4455d326949c453989fe100624bde00a14c21c5a5f2824c49dcf7bff510` | `0bacc4455d326949c453989fe100624bde00a14c21c5a5f2824c49dcf7bff510` |
| `src/assets/sgp22-stubs.asn` | `src/assets/sgp22-stubs.asn` | * | `9af70ecf2853c7724fdd39b77bb0c6e7d0d0cb81a1fba2976d58c35adfdab649` | `9af70ecf2853c7724fdd39b77bb0c6e7d0d0cb81a1fba2976d58c35adfdab649` |
| `vite.config.ts` | `vite.config.ts` | * | `37ec587ac6129885452b6f72bf68d2c6d68acea30a7b4318b14f72f662a871d7` | `37ec587ac6129885452b6f72bf68d2c6d68acea30a7b4318b14f72f662a871d7` |
| `tsconfig.json` | `tsconfig.json` | * | `770b4140bbb581e2dfd9ea9946ffc9c75a1d86ba7d2db5f77c83e37cbdf9d808` | `770b4140bbb581e2dfd9ea9946ffc9c75a1d86ba7d2db5f77c83e37cbdf9d808` |
| `tsconfig.app.json` | `tsconfig.app.json` | * | `5dea726e0460f4b1c4c8cd0dab11544af8ae8f89445d8618f0d643762e2c5a0a` | `5dea726e0460f4b1c4c8cd0dab11544af8ae8f89445d8618f0d643762e2c5a0a` |
| `tsconfig.node.json` | `tsconfig.node.json` | * | `1a270cb8020d1fa879262423b9c222fa38d94b830ec61164a46b558ea9d2a526` | `1a270cb8020d1fa879262423b9c222fa38d94b830ec61164a46b558ea9d2a526` |
| `eslint.config.js` | `eslint.config.js` | * | `fa3cc12579fb0ef678a3153b31ec396d81ef2fec284a1a5ecb779c0ff336cfe0` | `fa3cc12579fb0ef678a3153b31ec396d81ef2fec284a1a5ecb779c0ff336cfe0` |

card-trace's folder layout is kept (`src/live/`, `src/pcsc/`, `src/utils/`,
`src/components/`, `src/types/`): the relative imports of the copied files
(`./simtraceParser`, `../components/CopyButton`, `../types`…) resolve without a
change. The transitive dependencies are copied whole for the same reason
(`useSimtraceLive.ts` for its `LiveStatus` type, `usePcscReader.ts` and
`pcscApdu.ts` behind `PcscReaderPicker.tsx`, `types/index.ts` behind almost
everything, `types/file-system-access.d.ts` for the File System Access API
calls of `hexExporter.ts` and `sideFiles.ts`).

## Recorded edits

- **`src/assets/sgp32-ipae-configuration.asn`** — the vendor additions are
  split out into `src/assets/sgp32-vendor-overlay.asn` (M4, PLAN §4.5): the
  Custom IPA Service types (`BF7F`), the IPA configuration request and result
  (`EA`), the IPAe install parameters (`E2`), `ReasonForPollingType`,
  `TrigPayload`, the vendor OIDs with the `VendorExtensions` registry and the
  redefined `VendorSpecificExtension`, the `…Copy` aliases, and the vendor
  field / alternatives of `GetEimPackageRequest`, `GetEimPackageResponse` and
  `EimPackageResult` (redefined whole in the overlay, which comes first in
  `buildRegistry`). The GSMA part keeps card-trace's "Version 0.14" text
  otherwise; every fixture and session payload decodes to the same value
  notation with the two files as with the one (checked at the split).
- **`src/utils/sideFiles.ts`** — the `localStorage` key prefix
  `comxplorer.sidefile.` becomes `esipaxplorer.sidefile.`, so a comXplorer
  page on the same origin never shares its remembered `servers.ini` /
  `asn1-workflow.ini` with this one.
- **`src/utils/ctlv.ts`** — two decoding quirks fixed against TS 102 223:
  device identities `'21'..'27'` are channels 1..7 and `'10'..'17'` are card
  readers 1..7 (§8.7; card-trace had them swapped), and the IMEI object
  (`'14'`) is decoded as a TS 24.008 Mobile Identity: the low nibble of its
  first byte is the type-of-identity field (2 = IMEI, with the odd/even bit),
  not a digit, so it is no longer printed as one.
- **`src/utils/terminalInfo.ts`** — a 33rd `ByteSpec` is added to
  `PROFILE_BYTES` (TS 102 223 V18.3.0 §5.2, thirty-third byte): b1 "DNS server
  address request for OPEN CHANNEL (class "aa")", b2 "Network Access Name
  reuse indication for CLOSE CHANNEL (class "z")", so that the Network tab's
  profile chips name the bit PLAN.md §4.7's DNS hand-out depends on. The
  comment above the table says "bytes 1 to 33".
- **`src/components/Asn1Parser.tsx`** — one import line: `sgp32Decoder`,
  `sgp32Registry` and `SCHEMA_LABEL` come from `../utils/esipaRegistry`
  (`esipaDecoder`, `esipaRegistry`, `ESIPA_SCHEMA_LABEL`, aliased to the old
  names) instead of `../utils/sgp32Registry`, which is not copied: the tab
  decodes against the same registry as the ESipa exchanges tab (with the ES9+
  binding) and shows its label.

## Derived, not copied

- `src/utils/esipaRegistry.ts` — written after `src/utils/ipadRegistry.ts`
  (same `buildRegistry` list and `esipaRootType`, exported under the esipa
  names).
- `src/utils/esipaDecode.ts` — the ESipa decoding helpers extracted from
  `src/utils/ipadAnalyzer.ts` (`decodeEsipaPayload`, `pduIdentity`,
  `chosenAlternative`, `rootMismatch`, the flag heuristics,
  `expectedWorkflow` and `alignWorkflow`), exported, plus `decodeHttpBody`.
- `src/components/EsipaExchanges.tsx` — the `EsipaCard`, `Facts`,
  `ServerPill`, `KindBadge`, `Tone`, `Chip` and `CompactList` parts of
  `src/components/IpadOverview.tsx`, with the IPAd log replaced by the
  bridge's flows.
- `local-bridge/bridge-common.mjs` — the conventions of
  `local-bridge/pcsc-bridge.mjs` (origin allow-list, 403 contract, CORS, SSE)
  rewritten as a shared module; `local-bridge/pcsc-helper.cs` will be copied
  verbatim in M3.
