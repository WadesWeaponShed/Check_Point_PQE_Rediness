# Check Point PQE review guide

December 14, 2026 · Implementation review · VPN configuration and gateway diagnostics · Offline validation

**Start with Gateway PQE Support Status.** Every assessment lists visible security gateways and clusters in the selected management domain, including gateways outside any VPN. Optional diagnostics show each eligible gateway or cluster member’s Kyber override, installed release and Jumbo Hotfix take. For selected site-to-site VPNs, five checks assess the saved configuration, including whether peers can still choose a conventional exchange. Live negotiation remains unverified until you check both ends of the tunnel.

[Walk through the sample](#worked-example) · [Investigate failures and Unknown results](#reading-a-report) · [Inspect a request](#request-examples) · [Review external gateways](#externally-managed-gateways) · [Check SIC and the gateway flag](#gateway-diagnostics) · [Read the five checks](#check-index) · [Review a discrepancy](#review-workbook)

## Review priorities

PQE can use **eight versioned configuration commands** and, when enabled, **three diagnostic commands**. It reads VPN community settings, key exchange profiles and gateway information. It never requests firewall rules, policy packages, layers or usage history. X1 uses fields from the community itself. The app recommends changes and makes no changes to management.

| Start here | What to compare | Why it matters |
| --- | --- | --- |
| 1 · IKE method | Check the community’s IKE method in Q1. Review gateway releases and hotfixes separately in **Gateway PQE Support Status**. | The community’s configured IKE method and a gateway’s runtime compatibility answer different questions. |
| 2 · Proposals | Check each phase’s proposal switches before inspecting the multiple key exchange profile. | Management can return a saved ML-KEM profile even when the phase has multiple key exchanges disabled. |
| 3 · Goal | In Q2, compare the key exchange for each phase with the selected goal. | Optional ML-KEM can meet the migration goal. Requiring it affects compatibility with peers that still need fallback. |
| 4 · Coverage | Review the suite in Q4, Phase 2 Perfect Forward Secrecy (PFS) in Q5 and community access in X1. | An approved suite can still have PFS disabled. X1 identifies service exclusions and Wire Mode settings. |

### What a result means

- **Review** (`finding`) means a programmed condition matched. Read the evidence and recommendation before acting.
- **Meets goal** (`met`) is specific to one check. A phase can meet the Q2 migration goal while still allowing standard fallback.
- **Unknown** (`unknown`) means a needed value or interpretation is missing. A known blocker can take precedence over missing evidence.
- **Not applicable** (`na`) explains an intentional exclusion, such as a separate Phase 2 exchange when PFS is off.

Custom, Suite-B-GCM-128 and Suite-B-GCM-256 each produce **six results per community**. Q1, Q4, Q5 and X1 each run once. Q2 reports the proposal and fallback decision together, once for Phase 1 and once for Phase 2. VPN A, VPN B and missing or unrecognized suites produce **five results** because Q2 reports one unresolved result. These counts apply to both star and mesh communities, including those with zero or one visible gateway.

**API Collection** separates management requests from checks calculated locally. [Reading a report](#reading-a-report) shows how a Suite-B community can pass the suite check and still offer a standard exchange only.

## Worked example

In the [local app](http://127.0.0.1:3182/), choose **Open sample assessment**. **Gateway PQE Support Status** opens above **VPN Communities**. No scripts run in sample mode.

Find **Denver-Branch** among the six gateways. Its simulated SIC test succeeds and **Installed / JHF** shows **R82 · Take 39**. The **PQE support** column shows **Hybrid Kyber** and recommends upgrading to R82 JHF Take 41 or higher for standard ML-KEM. The override reading is unavailable, but the installed version is sufficient for this recommendation.

**Standalone-Gateway** runs R82.10 Take 24 and belongs to no community. Its simulated override reads 0. The Take 41 threshold applies only to R82. Chicago-Hub and Boston-Branch run R82.20 Take 12. Depot-Edge fails SIC and skips the script.

The sample starts with **Migration readiness** and all three communities. In the sidebar, open **Partner-East → Externally Managed Gateways** to find **Partner-Gateway** by name and IP address. Then compare the two phases under **Partner-East**.

| Community | Observed settings | Assessment |
| --- | --- | --- |
| Partner-East | IKEv2 only. Both phases offer ML-KEM-768 and a standard proposal. | Q1 and both Q2 phases meet the migration criteria. Both Q2 titles read “ML-KEM optional: **Standard Fallback Allowed**”. X1 flags implied acceptance for satellite gateways. The external gateway’s capabilities need separate confirmation. |
| Distribution Centers | IKEv1 is allowed. Phase 1 has ML-KEM-1024 configured but inactive and offers a standard exchange with DH group 14. Both phases use AES-128. Phase 2 PFS is off. | Q1, Q2 Phase 1, Q4 and Q5 flag gaps. Q2 shows **Standard only** for Phase 1 and **N/A** for Phase 2. |
| Branch Mesh | IKEv2 only. Both phases require ML-KEM. Phase 2 PFS is on. | All six community results meet the sample criteria. Both phases require ML-KEM-768 with standard fallback disabled. Check a live tunnel to see which method the gateways used. |

Expand **Distribution Centers** to review three related results.

- **Quantum Safe Key Exchange Disabled** shows why Phase 1 uses only standard key exchange even though the community has ML-KEM-1024 configured. **Community ML-KEM overrides** lists Chicago-Hub with a simulated `use_mlkem_over_kyber = 1`. This override cannot enable the community setting. Depot-Edge has no verified reading because its SIC test failed.
- **Phase 2 Key Exchange Depends on Phase 1** explains why there is no independent Phase 2 exchange to assess. Q5 flags disabled PFS separately.
- **Tunnel Cryptography Requires Improvement** identifies AES-128 in both phases and DH group 14 in Phase 1. Compare them with the options in **Supported PQE Ciphers**.

Open **Key exchange by community** to compare both phases, **Encryption suite** and **Phase 2 PFS** (On, Off or Unknown) on one row. The printed report includes these columns too. Chicago-Hub’s simulated override is 1, while Partner-East allows standard fallback. Branch Mesh requires ML-KEM in its configuration even though Denver-Branch needs an upgrade to support it.

Under **Assessment scope**, choose **Clear selection** and **Run again**. All six gateway records remain visible with zero VPN checks. Select only Partner-East and run again for six VPN results and the same six gateway records. Switch to **Require post-quantum exchange** and run again. Both Q2 results become high findings because the standard proposal allows fallback. The exchange labels stay the same because the configuration did not change.

Select all three communities to reproduce these totals.

| Sample selection | Results | Review | Unknown | Meets goal | N/A |
| --- | ---: | ---: | ---: | ---: | ---: |
| Migration readiness | 18 | 5 | 0 | 12 | 1 |
| Require post-quantum exchange | 18 | 7 | 0 | 10 | 1 |

The [sample](src/workflows/pqe/sample.js) sends a prepared snapshot to the evaluator without a management connection. The [offline command audit](#offline-verification) separately exercises request construction.

## Collection flow

1. **Connect** to an SMS, Smart-1 Cloud tenant or selected MDS domain/CMA. The login form selects **Enable gateway diagnostics** by default. This requests the account’s assigned permissions, which can include write privileges. Clear the checkbox before logging in for a read-only session limited to inventory and VPN configuration. PQE uses the same primary session for all operations and never changes configuration. It asks `show-api-versions` for support, preferring v2.2, then v2.1, then v2. Unsupported versions stop discovery.
2. **Discover** both star and meshed communities. An unavailable list raises a warning. If discovery returns no communities, the active session still supports a gateway-only assessment.
3. **Select** a goal and any communities to review. Only UIDs from this session are valid. Duplicate selections are collapsed. An empty list (`communityUids: []`) skips community details, profiles and all VPN checks. The goal changes Q2 scoring and never triggers extra reads.
4. **Collect** community details and any incomplete profile references from the community’s two phases. On every run, page through the gateway and interoperable device inventories for UIDs, names, types, configured versions and external addresses. The collector limits concurrent work to four items per stage before framework throttling.
5. **Check gateways** when the session allows diagnostics. Under **Assessment scope**, the browser selects both **Check the gateway ML-KEM override** and **Read installed release and Jumbo Hotfix take** by default. Clear the version check for an override-only assessment or clear the override check to skip diagnostics for this run. Diagnostics cover **all eligible targets in the domain**, even when you clear the community selection. [See the SIC and script sequence](#gateway-diagnostics).
6. **Evaluate** each selected community once. The gateway inventory and diagnostics have their own results. Gateway releases, hotfixes, SIC and script output never alter the community scores. A stopped assessment or expired session discards the partial report. Logout closes the primary session.

Login, version discovery and logout are separate from the configuration and diagnostic commands. The app exposes no generic command route. The guide’s request viewer contains offline examples only.

Code · [Request boundaries](src/server.js) · [Session handling](src/session-manager.js) · [Discovery](src/workflows/pqe/collect.js#L42) · [Collection](src/workflows/pqe/collect.js#L293)

## Command inventory

List requests use `limit: 500` and start at `offset: 0`. Standard and full refer to `details-level`. A detail response must match its requested identity.

| Management API command | When PQE sends it | What PQE uses |
| --- | --- | --- |
| `show-vpn-communities-star` | Standard list at login | Star names and UIDs for selection |
| `show-vpn-communities-meshed` | Standard list at login | Mesh names and UIDs for selection |
| `show-vpn-community-star` | Full by `uid` for each selected star | Center and satellite membership, center mesh flag, IKE method, suite, phases, exception count and access settings |
| `show-vpn-community-meshed` | Full by `uid` for each selected mesh | Membership, IKE method, suite, phases, exception count and access settings |
| `show-multiple-key-exchanges` | Full by `uid` or `name` for unresolved profiles in Custom and Suite-B-GCM phases | Base group and additional method lists 1 through 7 for Q2, plus Custom DH checks in Q4 |
| `show-gateways-and-servers` | Paged inventory on every run | Gateway and cluster UID, name, type, configured version and external management information |
| `show-interoperable-devices` | Full, paged inventory on every run | External device UID, name and reported IPv4 or IPv6 addresses |
| `show-simple-cluster` | Full by cluster UID, only for diagnostics | Member identities for SIC and script targeting |

PQE reuses complete embedded profiles. It skips extra profile reads for disabled multiple key exchanges and Phase 2 with PFS off. The same selector is looked up once.

To compare a mesh with SmartConsole, use a read-only management session and the [full community command](https://sc1.checkpoint.com/documents/latest/APIs/index.html#cli/show-vpn-community-meshed~v2.2.1). Substitute the community name in this example. The app selects the same object by UID. Keep the full response private because it can contain certificate and authentication material.

```text
mgmt_cli show vpn-community-meshed name "Example Mesh" details-level full --format json
```

**Gateway inventory** · Every run reads both domain inventories once, with one request per page and no additional requests for individual external peers. If diagnostics are enabled, only eligible clusters require an additional read to identify their members.

**API v2** omits encrypted traffic acceptance, service exclusions and Wire Mode details. Expect a coverage warning when communities are selected. Check X1 manually where the fields are absent. See the [Management API reference](https://sc1.checkpoint.com/documents/latest/APIs/index.html) and the [implementation map](API-MAP.md).

## Externally Managed Gateways

**Before enabling PQE**, contact the administrator of each external gateway participating in the VPN. Confirm that the gateway supports IKEv2 and that both ends are configured to use the same ML-KEM method. Agree on whether to allow standard fallback. Test tunnel establishment and rekey together before requiring post-quantum protection. An incompatible peer could lose connectivity when fallback is disabled.

Expand a VPN community in the sidebar. **Externally Managed Gateways** appears last when the app can confirm at least one external member. The table lists each peer by **Name** and **IP Address**, even with diagnostics off. A shared peer appears once in each community it belongs to.

Unreadable communities and gateway-only assessments have no external member table. **Gateway PQE Support Status** and the gateway CSV still cover the domain inventory. External gateways receive no SIC tests or scripts. Listing them adds no API requests, leaves VPN scores unchanged and does not confirm PQE readiness.

PQE matches gateway UIDs across the domain inventory, the interoperable device list and typed gateway references from selected star and mesh communities. For example, a community can return an `interoperable-device` with a name and UID but no IP. PQE uses the matching device record to supply its IPv4 or IPv6 address.

**Not reported** means the address was unavailable. Check the object in SmartConsole and review `show-interoperable-devices` in **API Collection**. If the list request failed, check the selected domain and permissions to read interoperable devices.

## Gateway diagnostics

**The kernel flag answers one question.** When the profile specifies Kyber, will this member substitute ML-KEM? Check Point documents this override in its [quantum-safe VPN guidance](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm). A separate setting controls standard fallback.

### Which gateways receive the check

Keep **Enable gateway diagnostics** selected only with an account authorized to test Secure Internal Communication (SIC) and [run one-time scripts](https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_SecurityManagement_AdminGuide/Content/Topics-SECMG/Running_Scripts.htm). If the server returns a read-only session, PQE stays in configuration-only mode. No automatic privilege change or alternate login is attempted.

The inventory covers visible gateways and clusters in the management domain, including gateways outside any VPN. Management-only hosts and log servers are excluded.

PQE uses the inventory UID for managed simple gateways. For clusters, it obtains individual member UIDs from the cluster detail reply. A name alone cannot authorize a check. Each eligible UID is tested once. Cluster objects, external devices, unsupported types and unverified members receive no script. The browser cannot supply a command or target list.

| Management API operation | Request | Required result |
| --- | --- | --- |
| `test-sic-status` | One gateway or member `uid` | A fresh `sic-status` of `communicating`. Any other response, denial or error skips the script. |
| `run-script` | One target UID, the fixed script for the selected diagnostic mode and a 30-second timeout | A completed result or a task ID to follow. No shell arguments are accepted from the browser. |
| `show-task` | Returned `task-id` and full details as needed | One successful task and one matching execution. A conflicting identity, error or ambiguous result leaves the override Unknown. |

### ML-KEM override

Both modes use the same [integer kernel parameter read](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SecurityGateway_Guide/Content/Topics-FWG/Kernel-Parameters/FireWall-Kernel-Parameters.htm). This is the entire script when version checking is off.

```sh
fw ctl get int use_mlkem_over_kyber
```

| Decoded output | Member interpretation |
| --- | --- |
| `use_mlkem_over_kyber = 0` | Override off. A profile can still require ML-KEM directly. |
| `use_mlkem_over_kyber = 1` | Override on. Configured Kyber is replaced with ML-KEM. A standard proposal can still be available. |
| No verified value | Unknown. Check the SIC status, permissions, release, hotfix and task result. |

### Installed release and Jumbo Hotfix take

When **Read installed release and Jumbo Hotfix take** is selected, PQE uses the fixed `PQE ML-KEM and JHF` script. It includes [Check Point’s package listing command](https://sc1.checkpoint.com/documents/CPUSE/Content/Topics/Gaia-Clish-Syntax.htm), `cpinfo -y all 2>&1`. A fixed `awk` filter on the gateway selects the line immediately following a single `[CPshared]` header. Version detection adds no Management API command, extra SIC test or second script. Clearing the option selects `PQE ML-KEM override`.

For example, this package entry identifies **R82.10** and **Jumbo Hotfix take 24**.

```text
[CPshared]
HOTFIX_R82_10_JUMBO_HF_MAIN Take: 24
```

The script returns two records in order, one for the override and one for the package line. Each record contains a filtered value or a fixed failure marker. PQE accepts a positive take from 1 through 9999. A missing, malformed or ambiguous package match leaves the installed release unverified.

| Issue in API Collection | What to check |
| --- | --- |
| `getter_failed` or `unexpected_output` | The override read failed or its output did not match the expected assignment. The package reading may still be valid. |
| `cpinfo_failed` | The package command failed. Verify its availability and permissions on this member. |
| `cpshared_missing` or `cpshared_ambiguous` | The package output contained zero or multiple CPshared headers. Check the format on this member. |
| `hotfix_unknown` | PQE could not verify the Jumbo Hotfix package and take. Check the line directly after the header. |
| `unexpected_records` | The task returned more than two records. PQE rejects both readings. Check the response format. |
| `release_mismatch` | Compare the installed release with management’s version for this target. A member’s release is checked independently of its parent cluster. |

The framework decodes the task response from Base64. PQE checks the task and target, validates the expected override assignment and, when requested, parses the filtered package evidence. Raw responses, package listings, task logs and SIC messages stay out of exports. Stopping a scan prevents further diagnostic steps and discards results. It cannot recall a script already sent.

### PQE support by version

**Gateway PQE Support Status** opens above **VPN Communities**. **Configured** shows the management object’s release. With version checking on, **PQE support** uses only the **Installed / JHF** reading verified after successful SIC for that gateway or cluster member. The app never substitutes the parent cluster’s version or the override value. The result adds no requests and leaves VPN scores unchanged.

**PQE support by version** opens expanded so you can compare releases. Select the heading to collapse it. Both print views and the gateway CSV include each member’s support result and any upgrade recommendation.

| Installed software | Site-to-site VPN capability |
| --- | --- |
| Earlier than R82, including R81.20 | No native post-quantum key exchange. |
| R82 below Take 41 | Hybrid key exchange with Kyber. **Upgrade to R82 Jumbo Hotfix Take 41 or higher** for standardized ML-KEM. |
| [R82 Take 41 or higher](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm) | Supports standardized ML-KEM. |
| [R82.10 and above](https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_RN/Content/Topics-RN/Whats-New.htm) | Includes standard ML-KEM for VPNs and hybrid X25519MLKEM768 for HTTPS Inspection. PQE groups R82.10 and [R82.20](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm) together and does not assess HTTPS Inspection. |

Unverified or unlisted releases get no upgrade recommendation. Review the override and version readings separately. **Not run** means diagnostics were off, the member was skipped or SIC failed. **Unknown** means PQE could not verify a reading. The sample labels its simulated output. **API Collection** shows inventory, request counts and validation issues.

If the run says **Configuration only**, check **Assessment scope**. If the gateway checkbox is unavailable, save any reports you need and log in again with **Enable gateway diagnostics** selected. A server restart is unnecessary.

See **Key exchange by community** for the Q2 results. A phase may require post-quantum exchange even when the gateway override is off. A setting of 1 alone cannot prove a tunnel is restricted to post-quantum exchange or that it negotiated ML-KEM.

Code · [Gateway types](src/workflows/pqe/collect.js#L100) · [Target selection](src/workflows/pqe/collect.js#L122) · [UID deduplication](src/workflows/pqe/collect.js#L253) · [SIC and output validation](src/workflows/pqe/gateway.js) · [Task polling](src/session-manager.js)

## Request examples

### VPN detail and profile lookup

Example `show-vpn-community-star` body, followed by a separate `show-multiple-key-exchanges` body for a profile referenced by name. To select a profile by UID, replace `name` with `uid` and use the profile UID.

```json
{"uid":"partners","details-level":"full"}
```

```json
{"name":"Hybrid ML-KEM 768","details-level":"full"}
```

A representative fragment from a synthetic Phase 1 reply shows why seeing the profile name is insufficient. The standard proposal is enabled, so Q2 reports optional ML-KEM even though the first additional slot contains only ML-KEM.

```json
{
  "ike-phase-1": {
    "use-multiple-key-exchanges": true,
    "use-standard-proposal": true,
    "multiple-key-exchanges": {
      "uid": "mke",
      "name": "Hybrid ML-KEM 768",
      "key-exchange-methods": ["group-19"],
      "additional-key-exchange-1-methods": ["ML-KEM-768"]
    }
  }
}
```

### Pagination and missing evidence

- Lists must contain `objects`, stable nonnegative integer `total`, unique UIDs, forward progress and a matching `to` when present. The next offset advances by the actual number returned. A short page of 50 advances by 50.
- Missing details for a selected community produce one Unknown row for each of the five checks. A failed profile lookup can affect proposal results. An unavailable inventory affects gateway coverage independently.
- The inventory covers objects visible to this session. If gateways are missing, check the selected domain and gateway read permissions under **API Collection**. A membership change can alter the Q2 override table while the community proposals and domain inventory stay the same.

Code · [List validation](src/check-point-client.js#L134) · [Allowed evidence fields](src/workflows/pqe/collect.js#L10) · [Profile lookups](src/workflows/pqe/collect.js#L67)

## Check index

| ID | Question | Unit |
| --- | --- | --- |
| [Q1](#q1-community-ike-method) | Does the community require IKEv2 only? | Community |
| [Q2](#q2-proposal-contents) | Does the proposal offer ML-KEM, and do its fallback paths meet the selected goal? | Community and phase |
| [Q4](#q4-tunnel-settings) | Do the conventional tunnel settings meet the app baseline? | Community across both phases |
| [Q5](#q5-phase-2-pfs) | Is Perfect Forward Secrecy enabled in Phase 2? | Community |
| [X1](#x1-community-access) | Does the community itself change access, encryption or inspection? | Selected community |

### Which settings are assessed

PQE uses the selected community’s own settings. Membership lists describe inventory coverage. Their size and topology never change how often a check runs. For example, a mesh with 11 gateways has one IKE method to assess and one set of community proposals.

If `granular-encryptions` contains exceptions, PQE reports the count and warns that these entries need separate review. It does not request their profiles or apply them to the community defaults. Review those exceptions in SmartConsole before relying on a community result for an individual tunnel.

For example, a Custom phase with AES-GCM-128, DH group 15, ML-KEM-1024 in slot 1 and both proposal switches enabled offers ML-KEM with fallback. Q2 flags fallback when the goal requires ML-KEM. Q4 accepts the cipher and flags group 15 under either goal because the local minimum is 19.

**Interpreting a preset** · The [v2.2 API schema](https://sc1.checkpoint.com/documents/latest/APIs/data/v2.2/dynamic/apis.json) describes the phase objects as Custom settings. Full Suite-B community replies can also include proposal switches, profiles and a Phase 2 PFS flag. PQE uses those explicit values for Q2 and Q5. Q4 accepts either Suite-B-GCM preset by name, so values left in the Custom cipher and DH fields cannot override the preset. Verify discrepancies in SmartConsole. These results describe the reported configuration and cannot confirm a live exchange.

For VPN A, VPN B or a missing or unrecognized suite, Q2 and Q4 remain Unknown. Verify `encryption-suite` in the full community reply. Q1, Q5 and X1 run independently.

Code · [Community fields](src/workflows/pqe/quantum.js#L42) · [Community evaluation](src/workflows/pqe/quantum.js#L492)

## Q1 Community IKE method

Select the IKE result directly under a community. **VPN Community Requires IKEv2 Only** means the community meets the IKE requirement. Check both Q2 phases separately to see whether ML-KEM is required.

**VPN Community Allows IKEv1 Fallback** means the community prefers IKEv2 but allows IKEv1 for peers that need it. Confirm that all VPN members support IKEv2 before selecting **IKEv2 Only** in SmartConsole. In either result, expand **Technical Details** to see the reported method and any explicit IKEv2 support flag.

**Read the community first.** Look for `encryption-method` at the root of the full star or mesh reply. It identifies the IKE versions the community permits. A direct `supportIkeV2` field, when returned at that same level, belongs to this check.

**Decisions** · A confirmed community-level `false` takes precedence. Otherwise Q1 evaluates the IKE method. A `true` flag alone cannot establish whether IKEv1 is also allowed.

| Community evidence | Q1 result |
| --- | --- |
| An explicit boolean `supportIkeV2: false` on the community | Review the community’s IKEv2 setting. |
| `encryption-method` is `ikev2 only` | Meets goal, including when the API omits the optional flag. |
| The method allows IKEv1 | Review the configured method. |
| Missing or unrecognized method | Unknown. Check the full reply and confirm the community’s Encryption settings in SmartConsole. |

Q1 reads the IKE method and optional flag only at the top level of the community response. Nested gateway metadata does not affect this check.

**Manual prerequisites** · Confirm Traditional Mode is off. Review release and hotfix support on every participating gateway and cluster member. Get confirmation from the owners of externally managed gateways before changing proposals.

The [Check Point quantum-safe VPN guide](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm) documents the R82 minimum and Traditional Mode limitation. Meeting Q1 confirms only the configured community method.

Code · [Community IKE method](src/workflows/pqe/quantum.js#L131)

## Q2 Proposal contents

Select either phase directly under the VPN community. The **Key exchange** field, evidence and recommendation describe that phase in a single result. **Community ML-KEM overrides** shows the same gateway setting in both phases. It lists only community gateways and individual cluster members with a verified `use_mlkem_over_kyber = 1`. Check **Gateway PQE Support Status** to distinguish a verified `0` from an unknown or skipped reading.

The [gateway override](#gateway-diagnostics) substitutes ML-KEM when a proposal uses Kyber. It cannot activate a disabled proposal or confirm which method a live tunnel negotiated. Q2 scores the saved community settings.

**Reads** · For Custom and both Suite-B-GCM presets, PQE evaluates the community’s `ike-phase-1` and `ike-phase-2` objects separately. MKE means multiple key exchanges. ML-KEM is the post-quantum method this app looks for. PFS means Perfect Forward Secrecy. The profile includes a base Diffie–Hellman (DH) choice and up to seven lists of additional choices.

1. Check PFS before evaluating Phase 2. With `ike-p2-use-pfs: false`, the Phase 2 Q2 result is N/A. Review disabled PFS in Q5. Missing or malformed PFS leaves the Phase 2 Q2 result Unknown.
2. For an active phase, `use-multiple-key-exchanges: false` raises a finding even if a saved profile lists ML-KEM. If `use-standard-proposal` is `true`, Q2 shows **Standard only**. Otherwise the exchange label stays **Unknown**. A missing or malformed MKE flag leaves Q2 Unknown. With MKE on, PQE needs a boolean standard flag and an embedded or resolved profile to score the proposal. See the [API parameters for advanced configuration in Check Point’s guide](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm).
3. The evaluator normalizes case, spaces, underscores and hyphens. It recognizes DH groups 1, 2, 5, 14–21 and 24, ML-KEM or Kyber with sizes 512, 768 or 1024, and `none` in additional slots. Missing or malformed base groups, no visible extra choices, unsupported methods or an impossible combination give Unknown.
4. It looks for a feasible selection of distinct methods across mandatory slots. A slot containing `none` may be skipped. It repeats the test excluding ML-KEM. This models proposal choices using [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.1). It does not simulate the remote peer.
5. PQE evaluates each method as configured. A gateway flag of 1 can affect a running gateway’s choice, but a Kyber entry stays Kyber in the community report.
6. If ML-KEM appears, a standard proposal or a feasible choice without ML-KEM makes it **optional**. Otherwise it is **required by this proposal**. Q2 then checks the IKE method, compatibility and selected goal.

**Quantum Safe Key Exchange Disabled** means only the standard proposal is enabled for that phase. If the community reply identifies a saved ML-KEM or legacy Kyber method, the evidence names it. Expand **Technical Details** to see the proposal switches and the numbered slots containing those methods. A profile name, comment or UID alone cannot confirm which methods are saved. PQE skips lookups for disabled profiles.

**Phase 2 Key Exchange Depends on Phase 1** means PFS is off. VPN traffic stays encrypted, but Phase 2 relies on key material from Phase 1. The exchange result is **N/A**. Expand **Technical Details** to check the PFS flag and reported proposal settings.

**If MKE is disabled** · Verify compatibility, then open **VPN Communities** in SmartConsole. Select the affected community, open **Encryption** and enable **Quantum Safe Key Exchange**. Run the assessment again. Check **API Collection → Community IKE settings** for multiple key exchanges **On** and verify `use-multiple-key-exchanges: true` in the affected phase’s full reply. Check Q5 as well if Phase 2 PFS was off. PQE only recommends these steps.

**Review** · Check the binding of each phase to its actual profile. A base group 19 plus one additional choice of ML-KEM-768 with standard disabled requires ML-KEM in this model. Add `none` to that slot and ML-KEM becomes optional. A different IKE path or an incompatible peer can still invalidate the rollout. Check the community IKE method in Q1 before considering enforcement.

### Exchange labels and fallback

The goal affects only the Q2 score. **Key exchange by community** shows the configured path for each phase independently of that goal.

When a phase requires ML-KEM, **Evidence** names the configured methods and explains why the exchange stops if the gateways cannot agree. When a phase also offers a standard proposal, **Evidence** explains how a peer can choose that option. Expand **Technical Details** in either result to see the profile, DH group, exchange slots and proposal settings. Search still finds these values while the section is closed. The full print report shows them expanded. JSON and VPN checks CSV keep them in `technicalDetails`.

When the standard proposal is enabled, the two [Management API examples](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm) under **Recommendation** use sample names for a mesh and a star. Each example affects both phases of a custom encryption suite. Confirm compatibility, both phases’ Quantum Safe Key Exchange settings and Phase 2 PFS first. The app never runs these commands.

| Key exchange | Meaning |
| --- | --- |
| ML-KEM required | IKEv2 only and no feasible configured path without ML-KEM. |
| PQC required | IKEv2 only and no classical path. An exchange may still use Kyber. |
| Standard fallback allowed | An enabled standard proposal, feasible classical choice or alternate IKEv1 path allows a conventional exchange. |
| Standard only | No post-quantum method is offered by the recognized configuration. |
| Unknown | The evidence is insufficient to classify the path. |
| N/A | PFS is off, so there is no independent Phase 2 exchange. |

**How the goal affects the review**

| First matching condition for a phase with sufficient proposal evidence | Q2 result |
| --- | --- |
| MKE off and the standard proposal enabled | **Standard only**. Medium finding for migration, high finding when ML-KEM is required. |
| MKE off and the standard proposal flag false, missing or malformed | Medium finding for disabled MKE. The exchange label stays Unknown. |
| The community offers ML-KEM but reports `supportIkeV2: false` directly on the community | High finding. The exchange label stays Unknown until the conflict is resolved. |
| Required mode, ML-KEM is optional, missing or legacy only, or a recognized method permits IKEv1 | High finding |
| The profile includes legacy Kyber and standard fallback is disabled | High compatibility finding |
| Migration mode, no ML-KEM and no separate compatibility concern | Medium finding for a missing post-quantum proposal or a legacy Kyber profile. |
| ML-KEM present but IKE method unknown | Unknown |
| Migration mode, ML-KEM present but IKEv1 permitted | Medium finding. Review the community IKE method in Q1. |
| Remaining IKEv2-only cases | Meets goal. Migration accepts optional or mandatory ML-KEM. Required mode needs mandatory ML-KEM. |

**Review** · Configured proposals cannot establish interoperability, installed hotfixes or successful rekeys. Check both ends and a tested fallback plan before removing standard proposals. [Check Point’s guidance](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm) describes the connectivity risk.

Code · [Distinct selection](src/workflows/pqe/quantum.js#L172) · [Proposal interpretation](src/workflows/pqe/quantum.js#L220) · [Exchange labels](src/workflows/pqe/quantum.js#L287) · [Goal and fallback scoring](src/workflows/pqe/quantum.js#L322)

## Q4 Tunnel settings

Select the tunnel result directly under its community. A passing result reads **Tunnel cryptography meets baseline**. **Tunnel Cryptography Requires Improvement** identifies which custom ciphers or active DH groups fall below the app’s baseline. Expand **Technical Details** for each phase’s algorithms, active DH groups and the Phase 2 PFS setting. **Supported PQE Ciphers** lists the two presets and the custom options. In saved JSON, `criteria.Q4` identifies this baseline as `aes-gcm-dh19-v1`.

**Preset suites** · Q4 accepts either [Suite-B preset in SmartConsole](https://sc1.checkpoint.com/documents/R82/SmartConsole_OLH/EN/CP_R82_SmartConsole_OLH.pdf#page=230) by name. VPN A, VPN B and missing or unrecognized suite names leave Q4 Unknown.

| Suite | Encryption | Integrity | EC DH group |
| --- | --- | --- | --- |
| Suite-B-GCM-128 | AES-GCM-128 | SHA-256 | 19 |
| Suite-B-GCM-256 | AES-GCM-256 | SHA-384 | 20 |

**Custom ciphers** · Q4 reads `encryption-algorithm` in both phases, even when PFS is off. Each phase can use **AES-GCM-128** or **AES-GCM-256**, and the phases can use different sizes. A different cipher, including plain AES-128 or AES-256, is a finding. A missing cipher leaves that phase unverified. For GCM, Q4 treats the separate `data-integrity` field as informational even when the API returns a hash. PQE also reports positive integer `ike-p1-rekey-time` and `ike-p2-rekey-time` values without affecting the score.

**Custom DH groups** · Q4 flags active groups below **19**, even alongside ML-KEM-1024. [Check Point’s R82.20 site-to-site VPN guide](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/IPsec-and-IKE.htm) lists groups 19 (256-bit ECP), 20 (384-bit ECP) and 21 (521-bit ECP) for both phases. Group 24 also passes the app’s numeric threshold. If it appears in the API reply, confirm that both gateways support it. Missing or unrecognized groups remain unverified.

| Where to look | What Q4 checks |
| --- | --- |
| Phase 1 standard proposal | `ike-phase-1.diffie-hellman-group` |
| Phase 2 standard proposal | `ike-phase-2.ike-p2-pfs-dh-grp` when `ike-p2-use-pfs` is `true` |
| Active multiple key exchange profiles | Each DH group in `key-exchange-methods` and in `additional-key-exchange-N-methods` for slots 1–7. Empty slots are unused. Phase 2 groups apply only with PFS enabled. |

For example, AES-GCM-128 with group 19 in Phase 1 and AES-GCM-256 with group 20 in Phase 2 meet Q4 if all other active DH choices also meet the minimum. Adding a group 18 alternative to either active proposal raises a finding. Q5 checks PFS separately.

A known gap gives a medium finding. With no known gap, missing evidence leaves Q4 Unknown. Otherwise Q4 meets the local baseline. Review [Check Point’s VPN encryption guidance](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm) separately for platform support. Passing Q4 establishes neither PFS nor live ML-KEM negotiation.

Code · [Tunnel checks](src/workflows/pqe/quantum.js#L374)

## Q5 Phase 2 PFS

Perfect Forward Secrecy (PFS) gives the gateways a fresh key exchange when they renew the tunnel’s encryption keys. This helps protect earlier traffic if a key is compromised later. With PFS disabled, traffic stays encrypted, but Phase 2 keys depend on the Phase 1 exchange. Review Q2 separately to see whether the community requires post-quantum protection.

**Read the flag directly.** For every suite, PQE checks `ike-phase-2.ike-p2-use-pfs` once in the full star or mesh community reply. This uses the same response as Q4 and adds no API calls.

| Value in the community reply | Q5 result | Manual review |
| --- | --- | --- |
| `true` | Meets goal | Keep PFS enabled. Check whether Phase 2 also requires Quantum Safe Key Exchange. |
| `false` | Review · Medium | Confirm that all VPN members support the selected Diffie-Hellman group before enabling PFS. |
| Missing, null or any nonboolean value | Unknown | Check Phase 2 in SmartConsole. Strings such as `"true"` and numbers such as `1` cannot verify PFS. |

Expand **Technical Details** to see the reported boolean for either result. The full print report shows this value automatically.

An accepted Suite-B or Custom suite can pass Q4 and still have a Q5 finding. For presets, confirm the effective setting in SmartConsole because management may return inactive phase fields. Open the VPN community, go to **Encryption → Phase 2** and look for **Use Perfect Forward Secrecy**. See [Check Point’s IPsec and IKE guide](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/IPsec-and-IKE.htm).

Code · [PFS check](src/workflows/pqe/quantum.js#L439)

## X1 Community access

**Why This Matters** · Post-quantum encryption protects the key exchange. Access Control determines which systems and services can communicate through the tunnel. X1 reviews the VPN community’s access settings separately from PQE. It never reads firewall rules or verifies which connections actually succeed.

**VPN Community Requires Explicit Access Control Rules** means **Accept all encrypted traffic** is off, both Wire Mode options are off and no services are excluded from encryption. Keep these settings and use [explicit rules](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Getting-Started.htm) to permit only the sources, destinations and services each site needs.

**VPN Community Allows Implied Access** means an [implied rule](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Advanced-VPN-Settings.htm) accepts all encrypted VPN traffic within its scope, regardless of service. The scope covers all mesh members. In a star, it covers **satellite gateways only** or **both center and satellite gateways**, depending on the selected option. If the scope is unavailable, verify it in SmartConsole. Confirm that explicit rules cover required connections before clearing **Accept all encrypted traffic**.

Keep [Wire Mode](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Wire-Mode.htm) off so traffic between trusted interfaces remains subject to stateful firewall inspection. X1 checks the community options for uninspected traffic and routing. It does not verify trusted interfaces. Review any services excluded from VPN encryption. The report lists up to eight service names and counts any additional exclusions.

**Scoring** · Implied access or either enabled Wire Mode option raises a high finding. Service exclusions alone raise a medium finding. Missing fields leave the result Unknown unless another setting already warrants a finding. API v2 lacks these fields and triggers a coverage warning.

Expand **Technical Details** to inspect `encrypted-traffic.enabled`, the star community’s `encrypted-traffic.community-members` scope when applicable, `excluded-services` and both `wire-mode` flags, `allow-uninspected-encrypted-traffic` and `allow-uninspected-encrypted-routing`.

Code · [Community assessment](src/workflows/pqe/quantum.js)

## Reading a report

### Did a command fail?

Open **API Collection** from the results summary or the sidebar. The top line shows the number of API requests, distinct commands and failed requests. The app keeps request failures, validation issues and missing VPN evidence separate.

| Look here | How to interpret it |
| --- | --- |
| **API requests** | Discovery includes `show-api-versions` and every page of both community lists at sign-in. Assessment includes each request in the latest run, including each inventory page, SIC test, script and task poll. Login and logout are excluded. |
| **Request and validation issues** | Find the stage, command, target or page offset, HTTP status when available and recognized code or local error category. Read the reason and suggested next step. Local validation can flag an issue even when the failed request count is zero. |
| **Why checks are unknown** | Find the affected community, checks and result count for each evidence gap. A single missing field can affect several decisions. |
| **Community evidence** | Compare the detail command, returned membership counts, default suite, phase fields and override count against SmartConsole. A list count of zero means an empty list. A missing list means no usable list was available. Phase fields can be present, empty, missing or invalid. |
| **Community IKE settings** | Compare the IKE method, `use-multiple-key-exchanges`, `use-standard-proposal` and Phase 2 PFS for each community. Verify any exceptions separately in SmartConsole. |

An HTTP 403 suggests checking role and object permissions. An `identity_mismatch` means PQE could not verify the returned object. A `sic_unconfirmed` issue means the gateway check skipped the script. A `target_mismatch` means the task identified a different gateway, so PQE discarded the reading. The issue list uses local explanations and recognized codes to keep raw response text out of reports.

**Counting reruns** · Each report includes the same discovery requests for that session plus the latest assessment. Add discovery only once when totaling several runs. In the full JSON, `debug.requests` counts actual requests and `debug.issues` records actionable issues. The older `reads` field counts logical assessment operations, with each paginated list counted once. Earlier reports without request counters cannot establish exact HTTP totals. The offline sample sends zero requests.

### Why Suite-B can pass while Phase 1 uses a standard exchange

Suppose a Suite-B-GCM-256 community returns this excerpt. The same logic applies to Suite-B-GCM-128.

```json
{
  "encryption-suite": "suite-b-gcm-256",
  "ike-phase-1": {
    "use-standard-proposal": true,
    "use-multiple-key-exchanges": false,
    "multiple-key-exchanges": {
      "key-exchange-methods": ["group-15"],
      "additional-key-exchange-1-methods": ["ml-kem-1024"]
    }
  },
  "ike-phase-2": { "ike-p2-use-pfs": false, "use-standard-proposal": true, "use-multiple-key-exchanges": false }
}
```

| Check | Expected result |
| --- | --- |
| Q2 · Phase 1 | **Quantum Safe Key Exchange Disabled**. Phase 1 does not use the saved ML-KEM-1024 method. **Key exchange** shows **Standard only**. This is a medium finding for migration and a high finding when ML-KEM is required. |
| Q2 · Phase 2 | **Phase 2 Key Exchange Depends on Phase 1**. PFS is off, so the separate exchange check is **N/A**. |
| Q4 | **Meets goal**. The Suite-B-GCM-256 preset meets the local cipher and DH baseline. |
| Q5 | **Review**. The community explicitly disables PFS. |

Q1 and X1 use the community’s method and access fields separately, for **six results** in total. Follow the [Q2 SmartConsole steps](#q2-proposal-contents) to enable **Quantum Safe Key Exchange** and verify the flag on rerun. Check [Q5](#q5-phase-2-pfs) for Phase 2 PFS. A gateway diagnostic failure stays in the gateway report and API Collection.

### Evidence and comparisons

- **Print summary / Save as PDF** includes gateway status, API Collection and community outcomes. **Print all community details** includes each result’s evidence and recommendation and expands **Technical Details** automatically. You can search these details in the app even when the section is closed.
- **Save redacted debug JSON** in **Export reports** or **API Collection** writes a separate `checkpoint-pqe-debug/1` file. It retains the API version, diagnostic mode, request counts, issues, community field summaries and grouped Unknown causes. Object names become aliases. It omits server and domain identifiers, gateway IP addresses, real UIDs, credentials, request bodies and raw replies. Review the settings and counts before sharing.
- **Save JSON** preserves the complete assessment, including community and result IDs for comparison. **Save gateway CSV** includes domain inventory, external management status, external IP addresses and available diagnostics, even with no VPN checks. **Save VPN checks CSV** includes every VPN finding regardless of the current filter. It identifies the community by name and includes the evidence and recommendation. Both the full JSON and VPN checks CSV retain `technicalDetails` where available.
- Export before changing scope, reloading or logging out. Full exports may contain sensitive hostnames, IP addresses, community names and UIDs.
- **Compare assessments** accepts an earlier `checkpoint-pqe/2` JSON file with `scope.gatewayScope` set to `domain`, `scope.vpnScope` set to `community`, and the same source, management label, domain, API version, community UIDs, goal, gateway diagnostics and version check settings. Save a new baseline if either scope field is missing. The optional company label is for display.
- The gateway comparison counts new, changed and missing gateways separately from VPN results. It checks names, types, versions and member diagnostics. A cluster counts once even if several members change. Missing gateways remain unverified.
- Result IDs use the community, check and phase. A missing result stays unverified. A change from Review to Meets goal counts as a confirmed improvement only when the current report has no coverage warnings. For reports saved before Q2 included fallback, the comparison ignores the retired fallback rows and marks matching Q2 results **Criteria changed**. These results cannot count as confirmed improvements. If the earlier report lacks `criteria.Q4` or uses a different baseline version, the comparison marks matching Q4 results **Criteria changed** and excludes them from confirmed improvements. Other checks compare as usual.
- Live negotiation stays **Unverified**. PQE cannot confirm the installed revision, peer acceptance, active tunnel state or effective traffic. It does not assess Remote Access VPNs.

Code · [Issue classification](src/workflows/pqe/debug.js) · [Report construction](src/workflows/pqe/report.js) · [Evidence summaries and redaction](public/insights.js) · [Browser comparisons and exports](public/report-ui.js)

## Offline verification

With Node.js 20 or later, run these commands in the project root. All use synthetic data.

```sh
npm run audit:commands
node scripts/audit-pqe-commands.mjs --json
npm run check
```

The [audit](scripts/audit-pqe-commands.mjs) runs the actual server handlers, session manager, pager and collector against simulated MDS responses. It includes a gateway outside every VPN, a cluster, a partner device, stars, a mesh and separate UID and name profile references. With diagnostics enabled, the fixture uses ten versioned configuration requests including the two community lists, both domain inventories and one cluster lookup, five SIC tests, four combined script submissions and four task polls. Each submission reads both the override and the installed version. The simulated Depot-Edge reply reports no SIC communication and prevents a fifth script.

**Configuration only** · The same fixture needs nine requests across seven distinct commands. Enabling diagnostics adds one cluster lookup and the SIC, script and task requests. The table below covers the diagnostic run. The audit excludes login, logout and unversioned `show-api-versions`. Including the version request brings the diagnostic total to 24 and the configuration-only total to ten in **API Collection**.

| API | Distinct commands | Simulated requests | Top-level field discrepancies |
| --- | ---: | ---: | ---: |
| v2 | 11 | 23 | 0 |
| v2.1 | 11 | 23 | 0 |
| v2.2 | 11 | 23 | 0 |

The audit checks required keys, alternatives and allowed request keys against the bundled API catalogs. Live permissions, response structure, nested values and server behavior still need verification. The v2 coverage warning is expected.

| Symptom | Where to look | Offline regression |
| --- | --- | --- |
| Session or discovery failure | [Session and version selection](src/server.js) | [Server tests](test/server.test.js) |
| Unsupported request fields | [Simulated requests](scripts/audit-pqe-commands.mjs) | [Command tests](test/command-audit.test.js) |
| A missing profile or member | [VPN collector](src/workflows/pqe/collect.js) | [Collection tests](test/collect.test.js) |
| Unexpected IKE method or proposal result | [VPN evaluator](src/workflows/pqe/quantum.js) | [VPN fixtures](test/quantum.test.js) |
| Unverified gateway value | [SIC gate and parser](src/workflows/pqe/gateway.js) | [Output tests](test/gateway.test.js) and [framework polling](test/framework.test.js) |
| Export or comparison differs | [Report fields](src/workflows/pqe/report.js) | [Report tests](test/report.test.js) |

## Review workbook

Start with **Save redacted debug JSON** and one community on a known revision. A sanitized example helps separate a request problem from a response mapping or scoring problem. If a supported API read would fill the gap, include its documented name, selector, API version and exact reply field. The [implementation map](API-MAP.md) identifies the collector, evaluation and reporting files.

| Review pass | Minimum evidence | What to check |
| --- | --- | --- |
| Request | API version, context, command, sanitized body and response status | Does management accept this selector and details level? |
| Community settings | Star or mesh type, `encryption-method`, `encryption-suite`, membership and exception counts | Do the community defaults match SmartConsole? Is the optional IKEv2 flag at the root of the community response? |
| Custom tunnel settings | Each phase’s `encryption-algorithm`, standard DH group and active MKE choices | Does each phase use AES-GCM-128 or AES-GCM-256? Does any active DH choice fall below group 19? |
| Phase 2 PFS | `ike-phase-2.ike-p2-use-pfs` with the original JSON type | Does the returned boolean agree with the community’s effective Phase 2 setting in SmartConsole? |
| Member release | Configured version, detected release and take, diagnostic mode and validation code | Does the member have a single CPshared package entry? Does the installed release agree with management? Use a fictional package example and omit the full listing. |
| Proposal | Both phase objects and the referenced methods | Does the community use the intended profile? Can a standard exchange or `none` avoid ML-KEM? |
| Evaluation | Check ID, current result, expected result and reason | Which mapping, threshold or message needs a regression test? Check both goals and missing evidence. |

### Copy this discrepancy record

```text
Check and result title
API version / management type / context
Command and sanitized request body
Relevant reply fragment or HTTP status and sanitized error code
Proposed read, selector and response field path if a field is missing
Expected SmartConsole value for the same revision
Current PQE result
Expected result and reason
Smallest fixture that would catch this again
```

Use consistent fictional IDs across linked objects. Keep field names, data types, nesting and the distinction between missing, null, false and empty lists. Remove credentials, API keys, session headers and IDs, shared secrets, private keys, certificates, private network details, real object identifiers and customer names. A field-level example is enough. Avoid pasting raw response bodies, full logs or full exports.
