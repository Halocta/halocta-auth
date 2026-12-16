import { Component, type ReactNode } from "react";

type Props = { page: string; english: boolean; children: ReactNode };

// Keep the shell usable if a route's dynamic import or render fails. Only a
// new document can retry a rejected import, but never reload a draft silently.
export class ConsolePageBoundary extends Component<Props, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  componentDidUpdate(previous: Props) {
    if (this.state.failed && previous.page !== this.props.page) this.setState({ failed: false });
  }
  render() {
    if (!this.state.failed) return this.props.children;
    const en = this.props.english;
    return <section className="panel console-page-recovery" role="alert">
      <h1>{en ? "Could not open this page" : "页面未能加载"}</h1>
      <p>{en
        ? "Check your connection and reload this page. Unsaved changes may be lost. You can still open other pages from the menu."
        : "请确认网络连接后重新加载页面。刷新可能丢失未保存的内容，你仍可通过菜单打开其他页面。"}</p>
      <button className="button primary" type="button" onClick={() => window.location.reload()}>
        {en ? "Reload page" : "重新加载页面"}
      </button>
    </section>;
  }
}
