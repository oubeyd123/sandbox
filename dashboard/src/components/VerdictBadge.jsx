import { VERDICTS } from "../events.js";
import Icon from "./Icon.jsx";

// Why a scan ended before the program did.
const INCOMPLETE = {
  timeout: "The time limit ended the scan before the program ended",
  stopped: "You stopped the scan before the program ended",
  run_limit: "The limit for the whole run ended the scan before the program ended",
  vm_stopped: "The virtual machine switched off before the program ended",
  host_error: "A problem on this PC ended the scan",
};

// Verdict of a finished scan, or its state while it runs.
export default function VerdictBadge({ scan, big }) {
  if (scan.status === "queued") return <span className="verdict neutral">Waiting</span>;
  if (["preparing", "waiting", "running"].includes(scan.status)) {
    return <span className="verdict neutral"><span className="pulse" /> Running</span>;
  }
  const failedClean = scan.status === "failed" && scan.verdict === "clean";
  const v = VERDICTS[failedClean ? "inconclusive" : scan.verdict] || VERDICTS.inconclusive;
  return (
    <span className="verdict-group">
      <span className={`verdict ${v.tone} ${big ? "big" : ""}`}><Icon name={v.icon} size={big ? 22 : 15} /> {v.label}</span>
      {INCOMPLETE[scan.end_reason] && (
        <span className="chip warn" title={INCOMPLETE[scan.end_reason]}>Incomplete</span>
      )}
    </span>
  );
}
