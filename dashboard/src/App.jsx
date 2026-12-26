import { useEffect, useState } from "react";
import { useApi } from "./api.js";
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
  ["", "New scan"],
  ["history", "History"],
  ["live", "Live view"],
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
        <a className="brand" href="#/"><img src="/fennec.png" width="40" height="40" alt="" /><h1>Fennec</h1></a>
        <nav>
          {NAV.map(([name, label]) => (
            <a key={name} href={`#/${name}`} className={active === name ? "on" : ""}
              aria-current={active === name ? "page" : undefined}>
              {label}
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
