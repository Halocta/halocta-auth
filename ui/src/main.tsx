import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import "./desktop.css";
import "./studio.css";
import "./console.css";
import "./legacy-navigation.css";
import "./console-colors.css";
import { savedAppearance } from "./components/Appearance";
import App from "./App";
import { MFAEnrollment } from "./components/MFAEnrollment";

document.documentElement.dataset.appearance = savedAppearance();
document.documentElement.dataset.readingSize = localStorage.getItem("halocta.reading-size")==="large"?"large":"standard";
const enrollment = /^#\/mfa-enroll(?:\/([A-Za-z0-9_-]+))?$/.exec(location.hash);
document.documentElement.lang = !enrollment && localStorage.getItem("lang") === "en" ? "en" : "zh-CN";
document.title = `Halocta Auth · ${document.documentElement.lang === "en" ? "Authentication Center" : "认证中心"}`;
if (enrollment) {
  history.replaceState(null,"",location.pathname+"#/mfa-enroll");
  createRoot(document.getElementById("root")!).render(<MFAEnrollment invitation={enrollment[1] || ""}/>);
} else {
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
