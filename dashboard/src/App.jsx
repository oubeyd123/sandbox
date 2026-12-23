import { useEffect, useState } from "react";
import { useApi } from "./api.js";
import Icon from "./components/Icon.jsx";
import History from "./pages/History.jsx";
import Live from "./pages/Live.jsx";
import Progress from "./pages/Progress.jsx";
import Result from "./pages/Result.jsx";
import Scan from "./pages/Scan.jsx";

const readRoute = () => {
  const [, page = "", id = ""] = location.hash.replace(/^#/, "").split("/");
  return { page, id: /^\d+$/.test(id) ? id : "" };
};

// The page is in the address after "#", so Back and reload work: #/ #/scan/7 #/result/7 #/history #/live
function useRoute() {
  const [route, setRoute] = useState(readRoute);
  useEffect(() => {
    const update = () => setRoute(readRoute());
    addEventListener("hashchange", update);
    return () => removeEventListener("hashchange", update);
  }, []);
  return route;
}

const NAV = [
  ["", "upload", "New scan"],
  ["history", "history", "History"],
  ["live", "live", "Live view"],
];

export default function App() {
  const { page, id } = useRoute();
  const { data: scanner } = useApi("/api/scanner", 3000);
  const active = { scan: "", result: "history" }[page] ?? page;

  let content;
  if (page === "scan" && id) content = <Progress key={id} id={id} />;
  else if (page === "result" && id) content = <Result key={id} id={id} />;
  else if (page === "history") content = <History />;
  else if (page === "live") content = <Live id={id} />;
  else content = <Scan scanner={scanner} />;

  return (
    <div className="app">
      <header>
        <span className="logo"><Icon name="shield" size={20} /></span>
        <h1>Sandbox</h1>
        <nav>
          {NAV.map(([name, icon, label]) => (
            <a key={name} href={`#/${name}`} className={active === name ? "on" : ""}
              aria-current={active === name ? "page" : undefined}>
              <Icon name={icon} size={15} /> {label}
            </a>
          ))}
        </nav>
        <span className="spacer" />
        {scanner?.current && !(page === "scan" && id === String(scanner.current)) && (
          <a className="running-link" href={`#/scan/${scanner.current}`}>
            <span className="pulse" /> Scan {scanner.current} is running
          </a>
        )}
      </header>
      {content}
    </div>
  );
}
