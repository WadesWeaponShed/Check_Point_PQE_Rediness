# Check Point PQE Review

Review post-quantum encryption (PQE) readiness for Check Point site-to-site VPNs in a local browser. See which communities require ML-KEM, which allow standard fallback, and which have a post-quantum method saved but disabled.

**Preview the PDF report.** Once the app is running, choose **Open sample assessment**, then **Export reports → Save PDF report**. The sample uses fictional data and works offline. It includes an executive summary, gateway evidence, individual VPN community findings and a recommended action plan. Follow the **Partner-East** fallback recommendation to see the Management API example for a star community.

**PQE makes recommendations only.** It never edits objects, publishes changes, installs policy or runs the example `set` commands in the guide. Gateway diagnostics are on by default and run fixed read commands on eligible managed gateways. For an inventory and configuration review with no gateway commands, clear **Enable gateway diagnostics** before signing in.

[Install](#install-and-run) · [Try the sample](#try-the-offline-sample) · [Connect to management](#assess-gateways-and-vpns) · [Review checks](#first-checks) · [Troubleshoot](#investigate-an-unknown-result) · [Export reports](#export-reports) · [API map](API-MAP.md)

## Install and run

Install [Node.js](https://nodejs.org/en/download) version 20 or later with npm. Check your version with `node --version`. The app includes its API catalogs, review guide and PDF generator. You can run it without a build step, database, configuration file or separate dependency installation.

**With Git**, open Terminal or PowerShell and run the following commands.

```sh
git clone https://github.com/WadesWeaponShed/Check_Point_PQE_Rediness.git
cd Check_Point_PQE_Rediness
npm start
```

**Without Git**, choose **Code → Download ZIP** on GitHub, extract the archive and open a terminal in the folder containing `package.json`. Run `npm start` there. You can also run `node src/server.js` directly.

Leave the terminal open and visit [http://127.0.0.1:3182](http://127.0.0.1:3182). The server listens only on this computer. To shut it down, log out in the app and press **Ctrl+C** in the terminal.

If port 3182 is busy, choose another port such as 3183, then open [http://127.0.0.1:3183](http://127.0.0.1:3183).

| Terminal | Start on port 3183 |
| --- | --- |
| macOS or Linux | `PORT=3183 npm start` |
| Windows PowerShell | Run `$env:PORT = '3183'` followed by `npm start` |

### Update an existing installation

Save any reports you want to keep, log out and stop the server with **Ctrl+C**. For a Git checkout, run `git pull --ff-only` in the project folder. If you installed from a ZIP, download the latest ZIP and extract it into a new folder. Run `npm start` from the updated folder and refresh your browser.

## Try the offline sample

Select **Open sample assessment** on the sign-in screen. The sample includes five managed gateways, one external gateway and three VPN communities. One managed gateway sits outside all three communities. The sample runs 15 PQE checks and three separate access checks without credentials or a management connection.

| Open | What to look for |
| --- | --- |
| **Gateway PQE Support Status** | Search for `upgrade` to see why **Denver-Branch** on R82 Take 39 gets an upgrade recommendation. Compare its configured version and simulated installed release. |
| **Branch Mesh** | See why all six community checks can pass while one member still needs an upgrade. Both phases require ML-KEM, but **Denver-Branch** runs R82 Take 39. |
| **Partner-East** | See where standard fallback is allowed. Open **Externally Managed Gateways** at the end of the community to find the partner’s name and IP address. |
| **Distribution Centers** | See how a saved ML-KEM method can be inactive, why Phase 2 depends on Phase 1 when PFS is off, and which tunnel settings need attention. |
| **Export reports → Save PDF report** | Download a sample report and use its table of contents to jump to the managed gateways or a VPN community. The **Force ML-KEM** column shows the simulated Kyber override. |

For a gateway-only review, open **Assessment scope**, choose **Clear selection** and select **Run again**. **Managed Gateway Information** still shows all five managed gateways, with zero VPN checks.

## What the review covers

- **VPN communities** get one review per selected star or mesh community. Phase 1 and Phase 2 results explain the configured methods, active proposals and standard fallback. The app does not generate a result for every possible pair of gateways.
- **Gateways and cluster members** get a domain-wide inventory, including gateways outside the selected VPNs. Optional diagnostics read the Kyber override, installed release and Jumbo Hotfix take after a successful SIC test.
- **External gateways** appear inside each community they belong to. Their administrators must confirm compatibility. The app skips diagnostics on them.
- **Community access** flags implied access, Wire Mode and excluded services separately from PQE. The app never reads the Access Control rule base.
- **Evidence and reporting** include searchable results, recommendations, technical details, API request counts, a PDF readiness report and full or redacted JSON downloads. A configuration review cannot establish what a live tunnel negotiated.

## Credentials and privacy

- Enter the management password or API key only in the login form. The app sends the selected credential for authentication and clears it from the form. It never writes login credentials to disk, browser storage, application logs or report exports. No `.env` file is needed.
- The local server holds active management session identifiers in memory. Use **Log out** when finished. Decline any browser or password manager prompt to save credentials if you want to keep them off disk.
- Use a trusted management certificate and clear **Allow self-signed certificate** when possible. That option disables certificate verification and is selected by default.
- Treat full assessments as sensitive. They can contain object names, IP addresses, identifiers and configuration details. Keep them outside the checkout. Review the **redacted debug JSON** before sharing it.

## Assess gateways and VPNs

1. Connect over HTTPS to a Security Management Server (SMS), a Smart-1 Cloud tenant URL or one Multi-Domain Server (MDS) domain. Use an account with read access to VPN communities, the domain gateway inventory, interoperable devices and multiple key exchange profiles. Cluster diagnostics also require access to cluster membership.
2. The login form selects **Enable gateway diagnostics** by default. Clear it before logging in for a read-only session limited to inventory and VPN configuration. Under **Assessment scope**, diagnostics include the ML-KEM override and a version check by default. Clear **Read installed release and Jumbo Hotfix take** to read only the override. Diagnostics cover all eligible gateways in the selected domain, regardless of community selection.
3. Select star or mesh communities to include VPN checks, or choose **Clear selection** for a gateway-only review. You can still run the assessment when no communities are accessible. For each VPN phase, Q2 shows whether ML-KEM is required, optional or unavailable. A phase can pass the readiness check while still allowing standard fallback.
4. Select **Run assessment**. **Gateway PQE Support Status** opens by default above **VPN Communities**. The **Managed Gateway Information** table and status totals cover only managed gateways and cluster members. With diagnostics enabled, the table also shows each member’s SIC status and validated command output or the reason no value is available. The VPN totals count only the selected communities’ checks.

PQE negotiates Management API v2, v2.1 or v2.2. Some community access settings are unavailable on v2. If the gateway inventory is empty, check the selected domain, gateway read permissions and **API Collection** for failed operations.

## Externally Managed Gateways

Expand a VPN community in the sidebar. If it has confirmed external members, **Externally Managed Gateways** appears last and lists each one by **Name** and **IP Address**. A shared gateway appears once in each community it belongs to, even with diagnostics off. In the offline sample, open **Partner-East → Externally Managed Gateways** to find **Partner-Gateway**.

Unreadable communities and gateway-only assessments have no community list of external peers. The full JSON report retains the entire domain inventory, including external gateways.

Before enabling PQE, work with the administrator of each participating external gateway to confirm that both ends support IKEv2 and are configured for the same ML-KEM method. Agree on fallback settings and test tunnel establishment and rekey together before requiring PQE. The app skips SIC and scripts on these gateways, so this report does not establish readiness or affect VPN scores.

If an address shows **Not reported**, check the gateway object in SmartConsole and the `show-interoperable-devices` request in **API Collection**. The [review guide](PQE-DIGEST.md#externally-managed-gateways) explains how the app identifies each peer.

## Optional gateway diagnostics

With diagnostics selected, PQE requests the account’s assigned permissions, which may include write access. The account needs [Run One Time Script permission](https://community.checkpoint.com/t5/API-CLI-Discussion/API-Get-VPN-Active-Client-Info/td-p/192280). PQE cannot grant permissions or upgrade an existing session.

The domain inventory supplies gateway UIDs, names, types and configured versions. With diagnostics enabled, PQE also reads each eligible cluster’s member identities. It tests Secure Internal Communication (SIC) once per verified managed gateway or member UID. External, unsupported and unverified targets are skipped. Only a **communicating** result permits one fixed script for that target. Both diagnostic modes use this [kernel parameter read](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SecurityGateway_Guide/Content/Topics-FWG/Kernel-Parameters/FireWall-Kernel-Parameters.htm).

```sh
fw ctl get int use_mlkem_over_kyber
```

With version checking on, the same script filters [`cpinfo -y all`](https://sc1.checkpoint.com/documents/CPUSE/Content/Topics/Gaia-Clish-Syntax.htm) on the gateway for the line after `[CPshared]`. For example, `HOTFIX_R82_10_JUMBO_HF_MAIN Take: 24` identifies **R82.10, Jumbo Hotfix take 24**. An absent or ambiguous match leaves the detected version unverified. The app omits raw output from reports. No extra script submission is needed. The offline sample simulates these checks.

In **Gateway PQE Support Status**, **Configured** shows the gateway or cluster release in management. **Installed / JHF** shows the release and take detected on each target. The two reads are validated separately, so an unknown version can appear next to a verified override. Open **API Collection** for the reason.

With version checking on, **PQE support** uses each member’s verified installed release and take. For **R82 below Take 41**, the row recommends upgrading to [R82 Jumbo Hotfix Take 41 or higher](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm) for standardized ML-KEM. [R82.10](https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_RN/Content/Topics-RN/Whats-New.htm) already supports ML-KEM, so Take 24 on that release gets no upgrade warning.

**PQE support by version** opens expanded. Select the heading to collapse it. Search for `upgrade` to find affected gateways. A matching member keeps the entire cluster visible.

| Gateway value | Meaning |
| --- | --- |
| `0` | The override is off. The gateway follows the configured algorithm. |
| `1` | The gateway substitutes ML-KEM for configured Kyber. |
| Not run | The check was disabled, the member was skipped or SIC communication was unconfirmed. |
| Unknown | SIC succeeded but the command did not yield a verified value. Check the reason in **Gateway PQE Support Status**. |

Expand a VPN community and select either Q2 phase directly under it. **Community ML-KEM overrides** lists only gateways and individual cluster members in that community with a verified `use_mlkem_over_kyber = 1`. The override substitutes ML-KEM for Kyber when Kyber is configured. It cannot enable **Quantum Safe Key Exchange** or confirm a live tunnel’s negotiated method.

**Read the Key exchange field in Q2 to see what each phase requires.** A gateway can report `1` while its community allows a standard proposal. It can also report `0` when the profile already requires ML-KEM. Check Point documents these settings separately in its [quantum-safe VPN guide](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm). Gateway diagnostics never change the community scores.

## First checks

| Check | What to review |
| --- | --- |
| Q1 · Community IKE method | Does `encryption-method` require IKEv2 only? A direct community `supportIkeV2` value of `false` also warrants review. |
| Q2 · Post-quantum proposals | Which methods does each phase offer? Can a standard proposal, an alternate method or IKEv1 allow an exchange without ML-KEM? |
| Q4 · Tunnel cryptography | Suite-B-GCM-128 and Suite-B-GCM-256 pass. For [Custom suites](PQE-DIGEST.md#q4-tunnel-settings), both phases require AES-GCM-128 or AES-GCM-256. The community’s Diffie-Hellman (DH) group must be 19 or higher in Phase 1 and, when PFS is enabled, in Phase 2. Q2 handles exchange profiles and proposal switches separately. |
| Q5 · Phase 2 PFS | Each community gets a separate Perfect Forward Secrecy check. Expand **Technical Details** to see `ike-phase-2.ike-p2-use-pfs`. Boolean `true` meets the goal. Boolean `false` raises a finding. If the value is missing or invalid, verify PFS in SmartConsole. |
| X1 · Community access | [Community access settings](PQE-DIGEST.md#x1-community-access) are separate from PQE. X1 explains where an implied rule accepts all encrypted VPN traffic, whether Wire Mode permits uninspected traffic and which services are excluded from encryption. It never reads the Access Control rule base. |

Q1, Q4, Q5 and X1 run once per community. For **Custom, Suite-B-GCM-128 and Suite-B-GCM-256**, Q2 combines the proposal and fallback checks into one result per phase, giving six results per community. VPN A, VPN B and missing or unrecognized suites give five results, including a single unresolved Q2. An unreadable community gives five Unknown results. Membership counts have no effect. If `granular-encryptions` contains exceptions, review them separately in SmartConsole. PQE reports their count and evaluates the community defaults.

**Check the proposal switches first.** For an active phase, `use-multiple-key-exchanges: false` raises a medium Q2 finding even when the saved profile lists ML-KEM-1024. If `use-standard-proposal` is `true`, Q2 shows **Standard only**. If the standard flag is false, missing or invalid, Q2 still flags disabled multiple key exchanges and shows **Unknown** for the exchange. See the [worked Suite-B example](PQE-DIGEST.md#reading-a-report).

**If multiple key exchanges are disabled**, review compatibility first. In SmartConsole, open **VPN Communities**, select the community, open **Encryption** and enable **Quantum Safe Key Exchange**. Rerun the assessment and confirm `use-multiple-key-exchanges: true` for each affected phase. If Phase 2 PFS is off, its Q2 result stays N/A. Review PFS in Q5. The app recommends these actions and never changes the community.

**Key exchange by community** shows **Encryption suite** and **Phase 2 PFS** (On, Off or Unknown) alongside the exchange results. When Quantum Safe Key Exchange is off, each phase lists any PQE methods visible in its saved profile as **configured but inactive**.

**Confirm Traditional Mode is off manually.** PQE cannot verify that setting, live negotiation or end-to-end access. [Removing fallback can disconnect incompatible peers](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm). Verify gateway support and test tunnel establishment, rekey and failover before making changes.

## Investigate an Unknown result

**Community IKE settings** in **API Collection** shows the IKE method and both phases’ proposal flags. Q1 uses `encryption-method` and any explicit `supportIkeV2` boolean at the top level of the community reply. A standard proposal can allow fallback even when the profile includes ML-KEM.

Open **API Collection** to see how many requests ran, which failed and what evidence PQE could use. Discovery runs once per session. The assessment counts belong to the latest run. Each inventory page and task poll counts as a separate request. Login and logout are excluded. The offline sample sends zero requests.

1. **Check request failures first.** Look for the command, target, HTTP status when available, error code or category and suggested next step. A successful request can still leave an evidence gap, such as a missing community IKE method.
2. **Check why results are Unknown.** Inspect the affected phase’s proposal flags. If multiple key exchanges are enabled, check whether the full community response or the profile lookup returned the base group and additional methods. For Phase 2, also check `ike-p2-use-pfs`. Confirm missing or inconsistent values in SmartConsole.
3. **Open a VPN community and select a result.** Read the evidence and recommendation together. Expand **Technical Details** to inspect the reported IKE method, proposal switches, exchange slots or PFS flag. For a tunnel cryptography finding, check which phase uses each cipher and DH group. These values are searchable while the section is closed. The meshed and star commands shown for standard fallback are manual examples only.

In the offline sample, open **Distribution Centers** to see **Quantum Safe Key Exchange Disabled**, **Phase 2 Key Exchange Depends on Phase 1** and **Tunnel Cryptography Requires Improvement**. The [sample walkthrough](PQE-DIGEST.md#worked-example) explains each result.

For help with a missing command, follow the [review workbook](PQE-DIGEST.md#review-workbook) and use the redacted debug export.

## Export reports

Open **Export reports** after the assessment finishes and before running another assessment, reloading or logging out. Your browser creates each download locally from the completed assessment. Search and filters affect only the on-screen view. Exporting makes no additional management requests and runs no gateway commands.

| Download | What it contains |
| --- | --- |
| **Save PDF report** | A landscape report with linked findings, supporting evidence and recommended actions. The browser downloads it directly without a print dialog. |
| **Save JSON** | The complete assessment, including the domain inventory, diagnostics, VPN results, recommendations and technical details. |
| **Save redacted debug JSON** | Request counts, issues and selected community settings for troubleshooting. Object names become aliases. Server details, gateway IP addresses, credentials, request bodies and raw responses are omitted. |

### Navigate the PDF

The **Table of Contents** follows the cover. Select a section or community name to jump to its page. Use the footer links or your PDF reader’s bookmarks to move between sections.

1. **Executive Summary** highlights how many communities require ML-KEM, which gateways support it and which findings need review.
2. **Managed Gateway Information** shows the configured and installed versions, Jumbo Hotfix take, SIC status, **Force ML-KEM** and ML-KEM support. Force ML-KEM reports the Kyber override. The community settings determine whether standard fallback is allowed.
3. **VPN Community Overview** compares the selected communities. Select a name for the phase settings, encryption, PFS, access controls and recommendations. External gateways appear under the communities they belong to. A gateway-only assessment skips these community pages.
4. **Recommended Action Plan** links actions to the evidence and explains how to confirm each result. It lists partner coordination separately, even when fallback is already off.
5. **How to Disable Standard Fallback** appears after the action plan only when a community with a custom encryption suite offers both ML-KEM and a standard proposal in an eligible phase. Open it from the action plan or table of contents. The examples use sample names and cover only the affected phases. Confirm that every member supports the same ML-KEM method before making a change. Then rerun the review and test that the tunnel connects and renews using ML-KEM.

Treat PDFs and full JSON files as sensitive. They can include company names, IP addresses and configuration details. Review the redacted debug file before sharing it.

**Log out** closes the management session. Idle sessions expire locally after 30 minutes.

## Reference and testing

See [Checks and API commands](PQE-DIGEST.md), the [searchable local guide](http://127.0.0.1:3182/digest.html) and the [API map](API-MAP.md). Verify permissions and results in a lab before production use.

From the project folder, run the offline checks on macOS, Linux or Windows Subsystem for Linux. The gateway parser tests use `/bin/sh` and `awk` with simulated output.

```sh
npm run check
npm run audit:commands
```

The command audit checks simulated requests against the bundled Management API catalogs. If you edit `PQE-DIGEST.md`, run `npm ci` followed by `npm run guide:build` to regenerate `public/digest.html`. Only that build needs the development dependency.

PQE is an independent third-party app derived from CP-API-Framework revision `b55a8fa`. Its login and evidence workbench follow the [Check Point Hardening App’s Open Public Edition](https://github.com/WadesWeaponShed/Check_Point_Hardening_App/tree/d05e9f381eb7efb8938ffa874985afa6862aee51). Shared stylesheets and the creator avatar are bundled locally.

PDF export uses a [local copy of pdf-lib 1.17.1](public/vendor/pdf-lib.js) with its license notices. The report artwork is included in the project.
