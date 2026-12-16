import {AndroidFilled, AppleFilled} from "@ant-design/icons";
import type {RadiusEndpoint} from "../radiusEndpoint";

type Fingerprint = Omit<NonNullable<RadiusEndpoint["dhcp"]>, "network">;

export function dhcpPlatform(profile?: Fingerprint) {
  if (profile?.confidence !== "inferred") return "";
  if (profile.platform === "Apple" || profile.platform === "Android") return profile.platform;
  if (profile.os_family === "Android") return "Android";
  return "";
}

export function DHCPPlatformIcon({platform, english}: {platform: string; english: boolean}) {
  const Mark = platform === "Apple" ? AppleFilled : platform === "Android" ? AndroidFilled : null;
  return Mark && <Mark className={"dhcp-platform-icon " + (platform === "Android" ? "dhcp-platform-android" : "dhcp-platform-apple")}
    role="img" aria-label={platform} title={english ? platform + " family (DHCP fingerprint)" : platform + " 系列（DHCP 指纹推测）"}/>;
}
