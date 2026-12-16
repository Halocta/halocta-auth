import {type ReactNode} from "react";
import {CloseOutlined} from "@ant-design/icons";
import "./sso-settings.css";
import {useModalDialog} from "./useModalDialog";

export function SSODialog({title,children,close,busy=false,wide=false}:{title:string;children:ReactNode;close:()=>void;busy?:boolean;wide?:boolean}){
  const ref=useModalDialog();
  return <dialog ref={ref} className={`modal sso-modal ${wide?"sso-wide":""}`} aria-label={title} onCancel={event=>{event.preventDefault();if(!busy)close()}}>
    <header className="modal-header"><h2>{title}</h2><button type="button" className="icon-button" disabled={busy} onClick={close} aria-label={document.documentElement.lang.startsWith("en")?"Close":"关闭"}><CloseOutlined /></button></header>
    {children}
  </dialog>;
}

