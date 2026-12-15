# Check Point PQE · VPN API map

[Run the app](README.md) · [Check logic and examples](PQE-DIGEST.md) · [Management API reference](https://sc1.checkpoint.com/documents/latest/APIs/index.html)

The [local server](src/server.js) uses CP-API-Framework to inventory all visible security gateways and clusters in one management domain, optionally verify their ML-KEM override, release and Jumbo Hotfix take, and assess selected site-to-site VPNs. The browser lets users select communities and authorized gateway checks for a readiness assessment. It cannot supply commands, script contents or individual target lists. PQE makes no configuration changes.

## How the app uses the API

| Stage | Responsibility | Where to check a missing command or field |
| --- | --- | --- |
| Session | Pin the API version and allow only supported operations | [Server](src/server.js), [session manager](src/session-manager.js), [paged HTTPS client](src/check-point-client.js) |
| Collection | Select the request, verify object identities and keep the required nested fields | [VPN collector](src/workflows/pqe/collect.js) and [SIC and output checks](src/workflows/pqe/gateway.js) |
| Evaluation | Evaluate Q1, Q2, Q4, Q5 and X1 per community. Q2 combines the proposal and fallback result for each phase of Custom and both Suite-B-GCM presets. | [VPN evaluator](src/workflows/pqe/quantum.js) |
| Reporting | Keep individual results, group request counts and classify issues | [Report](src/workflows/pqe/report.js) and [diagnostic codes](src/workflows/pqe/debug.js) |
| Review | Display community results and evidence gaps. Download the PDF readiness report, full assessment JSON or redacted debug JSON. | [Evidence summaries and redaction](public/insights.js), [report interface](public/report-ui.js) and [PDF report](public/pdf-report.js) |

To propose an additional read, identify the check, Management API version, documented command and selector, expected reply field and an example using fictional values. Confirm whether the field already appears in a full response. The [review workbook](PQE-DIGEST.md#review-workbook) has a template.

## Session and scope

1. `POST /api/login` accepts `host`, optional `port`, and `managementType` of `sms`, `smart1-cloud` or `mds`. Supply `username` and `password`, or set `authMode` to `api-key` and supply `apiKey`. Only Smart-1 Cloud accepts a tenant path. MDS requires the selected CMA in `domain`. Set `ignoreTls` to `false` to verify the management certificate. The default skips verification.
2. The [session manager](src/session-manager.js) sends a fresh HTTPS `POST /web_api/login` with either `user` and `password` or `api-key`, plus the MDS domain when applicable. The browser selects **Enable gateway diagnostics** by default and sends `gatewayCheck: true`. Only this explicit boolean requests `"read-only": false` to use the account’s existing permissions. Clearing the checkbox or omitting `gatewayCheck` from a direct API request forces `"read-only": true`. No roles are changed. The server never retries with broader permissions. The local option `primaryOnly: true` suppresses extra MDS, Global and System Data logins. The management SID stays on the server for `X-chkp-sid`. The browser receives a separate `sessionId` and a `gatewayCheck` flag indicating whether the session allows diagnostic requests. The flag does not guarantee management will authorize a script.
3. Unversioned `show-api-versions` with `{}` discovers `supported-versions`. The server pins the highest advertised and bundled version in order of preference — `v2.2`, `v2.1`, `v2`. All eight configuration commands and three optional diagnostic operations use `primary` and `/web_api/<version>/<command>` under the selected host or tenant. Failed Management API version discovery or an expired SID closes login. Empty VPN discovery still allows gateway assessments. Unavailable community lists produce warnings.
4. `POST /api/scan` takes `sessionId` and `options` with a `communityUids` array and a `goal`. The browser always sends `goal: "readiness"`, including for the sample. Existing API clients can still send `goal: "required"`. Reports retain `scope.goal`. The server deduplicates UIDs and rejects unknown selections. Pass `communityUids: []` to skip community details, profile lookups and VPN scoring. Every run inventories the domain, including when no community has members. Set `options.gatewayCheck` to `true` for diagnostics across all eligible domain targets in an enabled session. Omit it or pass `false` for configuration only.
5. Reconnect to change the login mode or refresh community discovery. `/api/progress` and `/api/cancel` operate locally. `/api/logout`, idle cleanup and shutdown attempt unversioned `logout` with `{}`.

### Diagnostic scope on the scan request

| Scan options | Gateway activity |
| --- | --- |
| Both flags omitted or false | Read management inventory only. |
| `gatewayCheck: true` with `versionCheck` omitted or false | Test SIC and read the override on verified, communicating targets. |
| `gatewayCheck: true` and `versionCheck: true` | Add the filtered CPshared release and Jumbo Hotfix read to that same script. |

The browser selects both checks by default after a diagnostic login and in the offline sample. Clearing **Read installed release and Jumbo Hotfix take** restores the override-only script. The server rejects `versionCheck: true` without `gatewayCheck: true`. The separate `show-api-versions` request determines Management API compatibility.

## Eight configuration commands

The [collector](src/workflows/pqe/collect.js) uses `details-level` of `standard` for the first two lists and `full` for every other read. The [client](src/check-point-client.js) pages all four lists with `limit: 500` and initial `offset: 0`. It advances by the returned `objects` count and rejects inconsistent totals, unexpected `to`, stalled pages and missing or repeated UIDs.

| Command | Trigger and selector | Evidence |
| --- | --- | --- |
| `show-vpn-communities-star` | Login, paged | `uid`, `name`, star type assigned locally |
| `show-vpn-communities-meshed` | Login, paged | `uid`, `name`, meshed type assigned locally |
| `show-vpn-community-star` | Each selected star by `uid` | `center-gateways`, `satellite-gateways`, `mesh-center-gateways` and shared settings below |
| `show-vpn-community-meshed` | Each selected mesh by `uid` | `gateways` and shared settings below |
| `show-multiple-key-exchanges` | Unresolved profile reference in a Custom or Suite-B-GCM phase, once per `uid` or `name` | `key-exchange-methods` and `additional-key-exchange-N-methods` for slots 1–7 |
| `show-gateways-and-servers` | Every scan, paged | Gateway and cluster UID, name, type, configured version and external management information in the selected domain |
| `show-interoperable-devices` | Every scan, paged once per domain | Device UID, name and reported IPv4 or IPv6 addresses for the external gateway inventory |
| `show-simple-cluster` | Diagnostics only, by cluster UID | Member identities for individual SIC tests and script targeting |

Configuration-only runs use up to seven command types. Every assessment reads both domain inventories, even for gateway-only runs. Each list costs one request per page. The collector skips per-device detail requests. Only diagnostics require cluster membership reads. Management-only servers are excluded.

The [report](src/workflows/pqe/report.js) separates `inventory.gateways` from `inventory.communities` and `findings`. **Gateway PQE Support Status** excludes gateways marked `externallyManaged` from its table, search matches and totals. The full JSON report retains the complete domain inventory. **Externally Managed Gateways** appears last inside each readable VPN community with confirmed external members. It lists each member’s name and IP address once per community, even with diagnostics off. Gateway-only assessments have no community entries. This table adds no requests or scored checks.

The collector matches external gateways by UID across the domain inventories and typed gateway references from selected star and mesh communities. For example, a community may identify an `interoperable-device` by UID and name while `show-interoperable-devices` supplies its IP address. **Not reported** means the app could not determine the address. These references never authorize diagnostic targets. [Confirm PQE compatibility with the external administrator](PQE-DIGEST.md#externally-managed-gateways) before enabling PQE.

For **Community ML-KEM overrides** in Q2, PQE matches UIDs from a star’s `center-gateways` and `satellite-gateways` or a mesh’s `gateways` to the domain inventory. Both phases reuse verified diagnostic readings of `use_mlkem_over_kyber = 1`. A matched cluster contributes only the individual members with that reading. Display names come from the inventory and its cluster details. Membership adds no requests or diagnostic targets.

## Three optional diagnostic operations

The server checks each distinct verified managed simple gateway or individual simple cluster member UID across the domain. It skips external, unsupported and unresolved targets. Cluster objects are never script targets. Each operation uses the same primary management session. The account needs permission to test SIC and [run a one-time script](https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_SecurityManagement_AdminGuide/Content/Topics-SECMG/Running_Scripts.htm). See [the read-only account limitation](https://community.checkpoint.com/t5/API-CLI-Discussion/API-Get-VPN-Active-Client-Info/td-p/192280) and the domain permission field `run-one-time-script` in the [Management API schema](https://sc1.checkpoint.com/documents/latest/APIs/data/v2.2/dynamic/apis.json).

| Operation | Request body with fictional IDs | Decision |
| --- | --- | --- |
| `test-sic-status` | `{"uid":"member-1"}` | Only a fresh `sic-status` of `communicating` permits the next step. A stored SIC state or successful HTTP response alone is insufficient. |
| `run-script` | The server supplies `script-name` and `script` for the selected mode, with `targets: ["member-1"]` and `timeout: 30` seconds | Submit one fixed script to the same UID. Both variants read the [integer kernel parameter](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SecurityGateway_Guide/Content/Topics-FWG/Kernel-Parameters/FireWall-Kernel-Parameters.htm). The combined variant also checks the member release. |
| `show-task` | `{"task-id":"task-1","details-level":"full"}` | Poll the returned task as needed. Check completion and the corresponding target’s decoded output before accepting a value. |

The [gateway check](src/workflows/pqe/gateway.js) requires a successful task and one matching execution. A mismatched target invalidates the reading. The override command is `fw ctl get int use_mlkem_over_kyber`. PQE accepts an unambiguous `use_mlkem_over_kyber = 0` or `use_mlkem_over_kyber = 1` assignment. Missing or invalid values remain unknown.

The script named `PQE ML-KEM override` performs the kernel read alone. With version checking enabled, `PQE ML-KEM and JHF` also runs `cpinfo -y all 2>&1` and filters the result on the target with `awk`. It checks the line immediately after a single `[CPshared]` header. For example, `HOTFIX_R82_10_JUMBO_HF_MAIN Take: 24` yields release `R82.10` and Jumbo Hotfix take `24`. See the [Check Point package command reference](https://sc1.checkpoint.com/documents/CPUSE/Content/Topics/Gaia-Clish-Syntax.htm).

The combined script returns two records, each containing a filtered value or a fixed failure marker. PQE validates them independently. Extra output invalidates the combined reading. No extra API command, SIC test or script submission is required. Reports exclude raw script output, diagnostic logs and the full package listing.

The report format remains `checkpoint-pqe/2`. Every run includes `"gatewayScope": "domain"` and `"vpnScope": "community"` in the scope hash. Diagnostic runs record `scope.gatewayCheck: true` and combined runs also record `scope.versionCheck: true`. Member diagnostics include `name`, `sic`, `value` and `reason`. A value of `0` leaves the configured algorithm in effect. A value of `1` replaces configured Kyber with ML-KEM on that target.

Combined diagnostics add `release`, `take` and `versionReason`. The configured object’s `version` stays separate. PQE binds detected evidence by verified target UID. When the target’s configured and installed releases disagree, PQE records `release_mismatch` in **API Collection**.

The [gateway view](public/report-ui.js) derives **PQE support** locally from each communicating member’s verified installed release and take. Only R82 below [Jumbo Hotfix Take 41](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm) triggers the ML-KEM upgrade recommendation. The [version reference](PQE-DIGEST.md#gateway-diagnostics) explains the release rules.

**Key exchange by community** shows the encryption suite, Phase 2 PFS (On, Off or Unknown) and the Q2 exchange labels for both phases. Possible exchange labels are `ML-KEM required`, `PQC required` (which may allow Kyber), `Standard fallback allowed`, `Standard only`, `Unknown` or `N/A`. Q2 uses the saved proposals and the community’s IKE settings. A verified override never rewrites a Kyber profile in the community assessment. See [Check Point’s description of the override and fallback settings](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm).

The top-level `criteria.Q4` field identifies the local tunnel baseline as `aes-gcm-dh19-v2`.

## API Collection and debug files

| Report field | Meaning |
| --- | --- |
| `debug.requests[]` | Actual management request counts by `phase` and command `name`, with `count` and `failed`. Session discovery includes `show-api-versions` and the two community lists. Assessment covers the latest run. Both include each page and task poll where applicable. Login and logout are excluded. |
| `debug.issues[]` | Command, phase, target, HTTP status when available, recognized code or local category, reason and next step. A valid reply can raise a local issue without a failed request. The app omits raw exceptions, bodies, API messages and task IDs. |
| `reads[]` | Logical operations for this assessment only. Each paged list counts once. This field predates the per-request counters. |
| `inventory.communities[].evidence` | Detail command, default suite, IKE method, phase field presence, multiple exchange and standard proposal flags, Phase 2 PFS, override count and membership counts. A missing list differs from an empty one. |
| `inventory.communities[].evidence.tunnel` | For a custom suite, the cipher and applicable DH group for each phase. The Phase 2 DH group applies only with PFS enabled. |
| `inventory.communities[].evidence.access` | Implied access and scope, Wire Mode traffic and routing flags, and the number of excluded services. |
| `inventory.communities[].managedGatewayUids` | Known managed members linked to the gateway inventory by UID. For readable communities, `membershipIncomplete` indicates a missing list or unresolved gateway. |
| `inventory.communities[].externalGatewayUids` | Unique external member UIDs for this community, linked to `inventory.gateways[]` by UID. Present only when the collector confirms at least one match. |
| `inventory.communities[].mlKemOverrides` | When diagnostics run and the community is readable, `members` lists names and parent clusters for verified readings of 1. `incomplete` flags missing membership or unverified readings. Both Q2 phases share this table. |
| `inventory.gateways[]` | Gateway UID, name, type and configured version. External entries include `externallyManaged: true` and an `ipAddress` string for the reported IPv4 or IPv6 addresses. Optional diagnostics hold SIC status, override, installed release and take when requested for eligible targets. |
| `findings[]` | One result per community, check and applicable phase. The optional `cause` helps explain Unknown results. The Q2 `exchange` field identifies the configured path for each phase. Custom and both Suite-B-GCM presets give six results. VPN A, VPN B and missing or unrecognized suites give five, with Q2 and Q4 Unknown. An unreadable community gives five Unknown results. |
| `findings[].exchangeMethods` | Optional Q2 label for the recognized ML-KEM methods in a proposal, including Kyber when also offered. |
| `findings[].technicalDetails` | Optional text with the Q1 IKE method and support flag, Q2 proposal switches and exchange slots, Q4 phase algorithms, community DH groups and PFS for a custom suite finding, the Q5 PFS flag, or the [X1 community access settings](PQE-DIGEST.md#x1-community-access). **Technical Details** starts collapsed and remains searchable. The full JSON report retains this value. |

Discovery totals remain the same across scans in one session. Count discovery once, then add each assessment’s request counts. The offline sample makes zero management requests.

**Export reports → Save PDF report** builds the PDF locally in the browser from the complete assessment, regardless of screen filters. It issues no additional management requests or gateway commands. The **Force ML-KEM** column shows the validated `use_mlkem_over_kyber` reading for the managed gateway or cluster member. The community’s Q2 results separately describe configured key exchange and fallback. The PDF can contain sensitive object names and external gateway IP addresses.

**Export reports → Save JSON** saves the complete `checkpoint-pqe/2` assessment, including the scope, inventory, diagnostics, community findings and request summaries. Store this file securely because it may contain hostnames, external gateway addresses, object names and UIDs.

**Export reports → Save redacted debug JSON** creates `checkpoint-pqe-debug/1` with aliases for targets, request counts, issue categories and next steps, community field summaries and grouped Unknown causes. It excludes host, tenant, domain, gateway IP addresses, real names and UIDs, timestamps and raw replies. Review counts and settings before sharing.

## Evidence and boundaries

- **Q1** checks the community’s `encryption-method`. IKEv2 only meets the check. A method that allows IKEv1 or an explicit `supportIkeV2: false` directly on the community raises a finding. A missing or unrecognized method leaves Q1 Unknown unless a blocker is explicit. Only the top-level community fields are evaluated. **Confirm Traditional Mode is off manually in SmartConsole**, even when Q1 passes. See [Check Point’s quantum-safe VPN guidance](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm).
- **Q2, Q4 and Q5** use the community’s `encryption-suite`, `ike-phase-1` and `ike-phase-2` even if no gateway is visible. If `granular-encryptions` contains exceptions, PQE reports the count and warns that these need separate review. It skips their profiles and scores the community defaults. The collector reuses a complete embedded profile. Explicitly disabled MKE or PFS skips the corresponding profile lookup.
- **Q2** evaluates the proposal and fallback together for each phase for Custom, Suite-B-GCM-128 and Suite-B-GCM-256. The [Check Point API parameter table](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm) explains the two switches.
  - Phase 2 requires explicit PFS. With PFS off, Phase 2 Q2 is N/A. Review disabled PFS in Q5. With PFS unavailable, Phase 2 Q2 and Q5 are Unknown.
  - On an active phase, `use-multiple-key-exchanges: false` raises a Q2 finding even if `multiple-key-exchanges` contains ML-KEM. With `use-standard-proposal: true`, Q2 shows **Standard only**, a medium finding for `readiness` and a high finding for `required`. A false, missing or malformed standard flag leaves the exchange label Unknown while Q2 still flags disabled MKE.
  - The recommendation for disabled MKE is to check compatibility, open **VPN Communities** in SmartConsole, select the community, open **Encryption** and enable **Quantum Safe Key Exchange**. Rerun the assessment and verify `use-multiple-key-exchanges: true` in the affected phase. PQE sends no configuration changes.
  - When the MKE switch is false, the full report’s `phase1Flags` or `phase2Flags` can include `inactiveMethods`. This list contains only distinct, recognized ML-KEM and legacy Kyber methods from inline slots 1–7. The evaluator ignores names and comments and never requests a disabled profile to fill this list.
  - When multiple key exchanges are enabled, PQE checks the profile and standard proposal flag for ML-KEM and fallback paths, including optional `none` slots under [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.1). A missing or malformed MKE flag, or an enabled MKE flag with an unavailable standard flag, leaves Q2 Unknown.
  - The browser’s readiness assessment accepts optional ML-KEM with IKEv2 only and shows when standard fallback is allowed. API clients using `required` receive a high finding for a path without ML-KEM. Q2 also considers the community IKE method, an explicit `supportIkeV2: false` conflict and legacy Kyber without standard fallback. See the [Q2 scoring rules](PQE-DIGEST.md#q2-proposal-contents).
- **Q4** accepts `suite-b-gcm-128` and `suite-b-gcm-256`. VPN A, VPN B and missing or unrecognized suite names leave Q4 Unknown. For [Custom suites](PQE-DIGEST.md#q4-tunnel-settings), each phase’s `encryption-algorithm` must be AES-GCM-128 or AES-GCM-256. The two phases can differ. For GCM, `data-integrity` is informational.
  - Q4 always checks `ike-phase-1.diffie-hellman-group`. It checks `ike-phase-2.ike-p2-pfs-dh-grp` only when `ike-phase-2.ike-p2-use-pfs` is boolean `true`. The proposal switches and all DH groups in MKE profiles have no effect on Q4.
  - A required community DH group below 19 raises a finding. If there is no known gap, a missing or unrecognized required group leaves Q4 Unknown.
- **Q5** checks `ike-phase-2.ike-p2-use-pfs` independently for every suite using the existing community detail response. Boolean `true` meets the goal and `false` raises a medium finding. A missing or nonboolean value leaves Q5 Unknown. Confirm the Phase 2 PFS setting manually in SmartConsole.
- **X1** reads community `encrypted-traffic.enabled`, star `encrypted-traffic.community-members`, `excluded-services` and two `wire-mode` flags, `allow-uninspected-encrypted-traffic` and `allow-uninspected-encrypted-routing`. [API v2](https://sc1.checkpoint.com/documents/latest/APIs/data/v2/dynamic/apis.json) lacks these details and triggers a warning. [v2.1](https://sc1.checkpoint.com/documents/latest/APIs/data/v2.1/dynamic/apis.json) and [v2.2](https://sc1.checkpoint.com/documents/latest/APIs/data/v2.2/dynamic/apis.json) describe these fields and explicit ML-KEM request choices. Verify [implied acceptance](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Advanced-VPN-Settings.htm) and trusted interfaces separately.

Membership counts describe inventory coverage. They do not multiply scores or establish live tunnel state. No access policy, traffic logs or tunnel state are collected. Verify gateway releases, hotfixes and support separately. Test establishment, rekey and failover at both ends before removing fallback.

## Offline verification

Run `npm run check` for syntax checks and [tests](test/). Run `npm run audit:commands` for the [simulated MDS assessment](scripts/audit-pqe-commands.mjs), or append `-- --json` to inspect request bodies. The fixture exercises all 11 versioned commands on v2, v2.1 and v2.2. Each version generates 23 simulated requests across ten configuration reads, five SIC tests, four script submissions and four task polls. One simulated SIC response reports no communication and skips the script. The configuration-only fixture uses nine requests across seven commands. The audit excludes unversioned calls, so the equivalent live **API Collection** trace would also count one `show-api-versions` request. The audit checks top-level request keys and required alternatives against the bundled catalogs. Response shapes and live permissions still need lab validation. The in-app sample simulates the diagnostic evidence without contacting management or running a script.
