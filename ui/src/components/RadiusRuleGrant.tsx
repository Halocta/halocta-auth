import type { Outputs, RadiusProfile } from "../api";
import { getLang, t } from "../consoleI18n";
import { describeSeconds, vendorSetsTimeout } from "../radiusSession";
import type { useFieldValidation } from "./FormValidation";

type Props = {
  profile: string;
  onProfile: (name: string) => void;
  profiles: RadiusProfile[] | null;
  loadFailed: boolean;
  retry: () => void;
  legacy?: Outputs["radius"];
  replacing: boolean;
  confirmed: boolean;
  onConfirm: (yes: boolean) => void;
  validation: ReturnType<typeof useFieldValidation>;
};

function grantSummary(grant: Outputs["radius"], en: boolean) {
  if (!grant) return "";
  const duration = describeSeconds(grant.session_timeout ?? "", en);
  return [
    grant.vlan && "VLAN " + grant.vlan,
    grant.filter_id && "Filter-Id " + grant.filter_id,
    grant.acl && "ACL · " + grant.acl.rules.length,
    vendorSetsTimeout(grant.vendor_attributes)
      ? (en ? "Session limit varies by vendor" : "时长按厂商配置")
      : duration && (en ? "Session limit " : "会话上限 ") + duration,
    grant.idle_timeout && (en ? "Idle timeout " : "空闲超时 ") + describeSeconds(String(grant.idle_timeout), en),
  ].filter(Boolean).join(" · ");
}

// The selector stores one reference. Only the profile editor writes attributes.
export function RadiusRuleGrant(props: Props) {
  const { profile, profiles, legacy, validation } = props;
  const en = getLang() === "en";
  const selected = profiles?.find(p => p.name === profile);
  const summary = grantSummary(profile ? selected : legacy, en);
  const link = "#/authorization-profiles" + (selected ? "?q=" + encodeURIComponent(selected.name) : "");
  return <div className="result-row rule-radius-grant">
    <label className="result-label" htmlFor="rule-radius-profile">{t("RADIUS Access Permissions")}</label>
    <select id="rule-radius-profile" {...validation.field("rule-radius-profile", "rule-radius-help")}
      value={profile} onChange={e => props.onProfile(e.target.value)}>
      <option value="">{legacy ? (en ? "Keep existing attributes (legacy)" : "保留原有下发属性（旧版）") : t("None")}</option>
      {profile && !selected && <option value={profile}>{profile}</option>}
      {profiles?.map(p => <option key={p.name} value={p.name}>{p.name}</option>)}
    </select>
    {validation.error("rule-radius-profile")}
    <small id="rule-radius-help" className="rule-radius-help">
      {props.loadFailed ? <span role="alert">{en ? "Could not load RADIUS profiles." : "无法加载 RADIUS 接入权限。"}</span>
        : !profiles ? t("Loading…")
        : profile && !selected ? <span role="alert">{en ? "Profile not found." : "找不到所选档案。"}</span>
        : summary ? <span>{summary}</span>
        : !profile ? <span>{en ? "Set session limits, VLANs and ACLs in a profile." : "会话时长、VLAN 和 ACL 在授权档案中设置。"}</span>
        : null}
      <a href={link} target="_blank" rel="noopener noreferrer">{selected ? (en ? "View profile" : "查看档案") : (en ? "Manage profiles" : "管理接入权限")} ↗</a>
      <button type="button" className="link-button" onClick={props.retry} disabled={!profiles && !props.loadFailed}>
        {props.loadFailed ? t("Retry") : (en ? "Refresh list" : "刷新列表")}
      </button>
    </small>
    {props.replacing && <>
      <label className="rule-radius-confirm">
        <input type="checkbox" {...validation.field("replace-radius-attrs")} checked={props.confirmed}
          onChange={e => props.onConfirm(e.target.checked)}/>
        <span>{profile
          ? (en ? "Replace all legacy attributes with this profile, including VLAN, ACL and session limits." : "用此档案替换旧版全部下发属性，包括 VLAN、ACL 和会话时长。")
          : (en ? "Remove the profile and discard inactive legacy attributes." : "解除档案引用，同时移除未生效的旧版下发属性。")}</span>
      </label>
      {validation.error("replace-radius-attrs")}
    </>}
  </div>;
}
