import { VERDICTS } from "../events.js";
import Icon from "./Icon.jsx";

// Verdict of a finished scan, or its state while it runs. "Incomplete": the time limit ended it.
export default function VerdictBadge({ scan, big }) {
  if (["preparing", "waiting", "running"].includes(scan.status)) {
    return <span className="verdict neutral"><span className="pulse" /> Running</span>;
  }
  const failedClean = scan.status === "failed" && scan.verdict === "clean";
  const v = VERDICTS[failedClean ? "inconclusive" : scan.verdict] || VERDICTS.inconclusive;
  return (
    <span className="verdict-group">
      <span className={`verdict ${v.tone} ${big ? "big" : ""}`}><Icon name={v.icon} size={big ? 22 : 15} /> {v.label}</span>
      {scan.end_reason === "timeout" && (
        <span className="chip warn" title="The time limit ended the scan before the program ended">Incomplete</span>
      )}
    </span>
  );
}
