// Standalone fictional lab. This path never authenticates to a management server.
const tunnels = [
  {uid:"partners", name:"Partner-East", type:"vpn-community-star"},
  {uid:"branches", name:"Branch Mesh", type:"vpn-community-meshed"},
  {uid:"logistics", name:"Distribution Centers", type:"vpn-community-star"}
];

export function sampleScope() {
  return {communities:tunnels.map(c=>({...c})),warnings:[]};
}

export function sampleSnapshot({communityUids,goal,gatewayCheck,versionCheck}) {
  const profile = { uid:"mke", name:"Hybrid ML-KEM 768", "key-exchange-methods":["group-15"],
    "additional-key-exchange-1-methods":["ML-KEM-768"] };
  const gateways = [
    ["hq","Chicago-Hub","R82.20"],["west","Denver-Branch","R82"],
    ["east","Boston-Branch","R82.20"],["depot","Depot-Edge","R81.20"]
  ].map(([uid,name,version])=>({uid,name,type:"simple-gateway",version}));
  gateways.push({uid:"vendor",name:"Partner-Gateway",type:"interoperable-device","ipv4-address":"192.0.2.15"});
  gateways.push({uid:"standalone",name:"Standalone-Gateway",type:"simple-gateway",version:"R82.10"});
  const phase = {"use-multiple-key-exchanges":true,"use-standard-proposal":false,
    "multiple-key-exchanges":profile, "encryption-algorithm":"aes-gcm-256","data-integrity":"sha384"};
  const pfs = {"ike-p2-use-pfs":true,"ike-p2-pfs-dh-grp":"group-19"};
  const common = {"granular-encryptions":[], "encryption-method":"ikev2 only", "encryption-suite":"custom",
    "ike-phase-1":{...phase,"diffie-hellman-group":"group-19"},"ike-phase-2":{...phase,...pfs},
    "encrypted-traffic":{enabled:false},"excluded-services":[],
    "wire-mode":{"allow-uninspected-encrypted-traffic":false,"allow-uninspected-encrypted-routing":false}};
  const communities = [
    {...tunnels[0],...common,"center-gateways":[gateways[0]],"satellite-gateways":[gateways[4]],
      "encrypted-traffic":{enabled:true,"community-members":"satellite gateways only"},
      "ike-phase-1":{...common["ike-phase-1"],"use-standard-proposal":true},
      "ike-phase-2":{...common["ike-phase-2"],"use-standard-proposal":true}},
    {...tunnels[1],...common,gateways:gateways.slice(0,3),
      "ike-phase-1":{...common["ike-phase-1"],"encryption-algorithm":"aes-gcm-128","data-integrity":"sha256"},
      "ike-phase-2":{...common["ike-phase-2"],"ike-p2-pfs-dh-grp":"group-20"}},
    {...tunnels[2],...common,"center-gateways":[gateways[0]],"satellite-gateways":[gateways[3]],
      "encryption-method":"prefer ikev2 but support ikev1",
      "ike-phase-1":{"use-multiple-key-exchanges":false,"use-standard-proposal":true,
        "multiple-key-exchanges":{"key-exchange-methods":["group-15"],"additional-key-exchange-1-methods":["ML-KEM-1024"]},
        "diffie-hellman-group":"group-14","encryption-algorithm":"aes-128","data-integrity":"sha256"},
      "ike-phase-2":{"ike-p2-use-pfs":false,"use-multiple-key-exchanges":false,
        "use-standard-proposal":true,"encryption-algorithm":"aes-128","data-integrity":"sha256"}}
  ].filter(c=>communityUids.includes(c.uid));
  const warnings=[];
  if (gatewayCheck) {
    const takes={hq:12,west:39,east:12,standalone:24};
    for (const g of gateways) {
      if (g.uid==="vendor") {
        g.diagnostics=[{name:g.name,sic:"skipped",value:null,reason:"Externally managed gateway. Confirm PQE support with its administrator."}];
      } else if (g.uid==="depot") {
        g.diagnostics=[{name:g.name,sic:"not communicating",value:null,reason:"SIC communication was not confirmed. Script skipped."}];
      } else if (g.uid==="west") {
        // The package reading still identifies an upgrade when the override read fails.
        g.diagnostics=[{name:g.name,sic:"communicating",value:null,reason:"No override value returned."}];
      } else {
        g.diagnostics=[{name:g.name,sic:"communicating",value:g.uid==="hq"?1:0,reason:""}];
      }
      if (versionCheck && g.diagnostics[0].sic==="communicating") {
        const release=g.version;
        const take=takes[g.uid];
        Object.assign(g,{installedRelease:release,jumboTake:take});
        Object.assign(g.diagnostics[0],{release,take,versionReason:""});
      }
    }
    warnings.push("Gateway override unverified for Denver-Branch and Depot-Edge. See Gateway PQE Support Status.");
  }
  const profiles=communities.some(c=>c["ike-phase-1"]["use-multiple-key-exchanges"]) ? [profile] : [];
  return {gateways,profiles,communities,
    options:{communityUids:[...communityUids],goal,...(gatewayCheck?{gatewayCheck:true}:{}),...(gatewayCheck && versionCheck?{versionCheck:true}:{})},warnings};
}
