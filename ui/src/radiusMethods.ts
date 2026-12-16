export const radiusPolicyMethods: Record<string, string> = {
  pap: "PAP",
  "peap-mschapv2": "PEAP/MS-CHAPv2",
  mschapv2: "MS-CHAPv2",
  "eap-tls": "EAP-TLS",
  "ad-machine-tls": "AD 计算机 EAP-TLS",
  "ttls-pap": "EAP-TTLS/PAP",
  mab: "MAB",
};

export const radiusMethodName = (value: string) => radiusPolicyMethods[value] ?? value;
