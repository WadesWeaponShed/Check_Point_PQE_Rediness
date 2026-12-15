import { isIP } from "node:net";

const text = value => typeof value === "string" ? value.trim() : "";
export const simple = type => /^(simple-gateway|CpmiGatewayCkp)$/i.test(text(type));
export const cluster = type => /^(simple-cluster|CpmiGatewayCluster)$/i.test(text(type));
export const memberType = type => /(?:cluster[-_ ]?member|^member$)/i.test(text(type));
const otherObject = type => /(?:host|management|log-server|smart-event|profile|^server$|^network$|^group$|^vpn-community-|^voip-domain-)/i.test(type);
const externalType = type => /external|interoperable|vpn-cloud|^CpmiGatewayPlain$/i.test(type);

// Diagnostic support is narrower than Check Point ownership. In particular,
// VSX and virtual systems must not be classified as third-party peers.
function checkPointType(type) {
  return simple(type) || cluster(type) || memberType(type) ||
    /^(?:cpmi|vsx|vs-|(?:legacy-)?virtual-system|virtual-router|virtual-switch|maestro|scalable-platform|security-group|security-gateway|checkpoint-|check-point-|smb-|spark-|cloudguard-|lsm-|small-office-)/i.test(type);
}

export function isGateway(row) {
  const type = text(row?.type);
  if (memberType(type) || otherObject(type)) return false;
  return /gateway|cluster|^cpmi(?:vsx|vs)netobj$|^(?:legacy-)?virtual-system$/i.test(type) ||
    row?.["externally-managed"] === true || /^NetworkObjects\/gateway$/i.test(text(row?.icon)) ||
    externalType(type) || row?.["network-security-blades"]?.firewall === true;
}

// Use this only for gateway inventory entries or members of a VPN community.
// A bare UID and an unreported type are insufficient evidence of ownership.
export function external(row) {
  const type = text(row?.type);
  if (memberType(type) || otherObject(type)) return false;
  if (row?.["externally-managed"] === true || externalType(type)) return true;
  return !!type && !checkPointType(type);
}

// An ambiguous management flag also disqualifies a diagnostic target.
export const skipDiagnostics = row => external(row) || externalType(text(row?.type)) ||
  (row?.["externally-managed"] !== undefined && row["externally-managed"] !== false);

// Only keep validated object addresses. Interface lists and nested domain
// objects can contain unrelated addresses and sensitive configuration.
export function gatewayAddress(row) {
  const addresses = [row?.["ipv4-address"], row?.["ipv6-address"], row?.["ip-address"],
    ...text(row?.ipAddress).split(",")].map(text);
  return [...new Set(addresses.filter(ip => isIP(ip) && !ip.includes("%") && ip !== "0.0.0.0" && ip !== "::"))].join(", ");
}
